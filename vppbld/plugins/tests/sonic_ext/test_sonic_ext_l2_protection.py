#!/usr/bin/env python3
"""sonic-ext l2-protection (SAI bridge-port protection, software mode) tests

A protected interface, such as a bond, and its VLAN sub-interfaces have a
group of members: tunnels to the peers that can still reach the hosts behind
it, each with the peer's router MAC. While the entry is active, every IP frame
the bridge would send out of the interface is sent over one member, chosen per
flow among the members of the frame's VRF (that of its bridge domain's BVI),
untagged, with the inner DMAC set to the peer's router MAC and the inner SMAC
to the VRF's local router MAC. Inactive entries pass frames through. Frames
that came in over a member tunnel of the entry, bridged or routed, are not
protected again by that entry: it drops them. Only the member tunnels of
active entries mark what they receive. Frames from another VTEP, or
from a member of another entry only, are protected as usual. Members are
VXLAN tunnels that keep their exact key, so they receive from their peer only;
a decap-any tunnel, which also receives from other VTEPs, cannot be one.

Topology:

    pg0   underlay of the VXLAN tunnels to the peers (L3)
    pg1   protected interface, in the bridge domain
    pg2   where the bridged frames come from, in the bridge domain
    pg3   bond member, for the bond tests
"""

import glob
import re
import struct
import unittest
from ipaddress import IPv4Network, ip_address

import cffi

from config import config
from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_acl import AclRule, VppAcl, VppAclInterface
from vpp_l2 import L2_PORT_TYPE, VppBridgeDomain, VppBridgeDomainPort, VppL2FibEntry
from vpp_bvi_interface import VppBviInterface
from vpp_ip_route import VppIpTable
from vpp_neighbor import VppNeighbor
from vpp_vxlan_tunnel import VppVxlanTunnel
from vpp_bond_interface import VppBondInterface
from vpp_sub_interface import VppDot1QSubint, L2_VTR_OP
from vpp_papi_exceptions import CliFailedCommandError

from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop
from scapy.layers.vxlan import VXLAN
from scapy.packet import Raw

N_PKTS = 65
BD_ID = 1
VNI = 5000
VLAN = 100
HOST_MAC = "00:00:5e:00:53:01"
HOST2_MAC = "00:00:5e:00:53:02"
ROUTER_MAC = "02:00:00:00:00:01"
ROUTER_MAC2 = "02:00:00:00:00:02"
PEER_RMACS = ["02:00:00:00:00:a1", "02:00:00:00:00:a2"]

BOND_MODE_XOR = 3
VXLAN_DECAP_ANY_L2 = (1 << 31) | 1
VXLAN_INPUT_NEXT_L2 = 1

# VNET_API_ERROR_*
NO_SUCH_ENTRY = -6
INVALID_VALUE = -7
INVALID_VALUE_2 = -8
INVALID_SW_IF_INDEX = -2
INVALID_SW_IF_INDEX_2 = -10
FEATURE_DISABLED = -30
INVALID_INTERFACE = -71
INVALID_VALUE_3 = -150
RSRC_IN_USE = -155


def err(arc, what):
    return "/err/sonic-ext-l2-protection-%s/%s" % (arc, what)


PROTECTED = "frames sent over a protection member"
NO_MEMBER = "frames dropped: protection active with no member in the VRF"
NON_IP = "non-IP frames dropped on the protection path"
FROM_PEER = "frames from a peer dropped on the protection path"
MARKED = "frames received from a protection peer"


def member(tun, rmac, table_id=0, src_mac=ROUTER_MAC):
    return {
        "tunnel_sw_if_index": tun.sw_if_index,
        "dst_mac": rmac,
        "table_id": table_id,
        "src_mac": src_mac,
    }


class SonicExtL2ProtectionBase(VppTestCase):
    """sonic-ext l2-protection test base"""

    extra_vpp_plugin_config = [
        "plugin",
        "linux_cp_plugin.so",
        "{",
        "enable",
        "}",
        "plugin",
        "sonic_ext_plugin.so",
        "{",
        "enable",
        "}",
    ]

    @classmethod
    def setUpClass(cls):
        super(SonicExtL2ProtectionBase, cls).setUpClass()
        cls.create_pg_interfaces(range(4))
        cls.pg0.generate_remote_hosts(len(PEER_RMACS))

    def setUp(self):
        super(SonicExtL2ProtectionBase, self).setUp()
        for i in self.pg_interfaces:
            i.admin_up()

        # Underlay. Static neighbors: sonic-ext arp-punt, on by default, hands
        # ARP to the host tap, which the tests don't have.
        self.pg0.config_ip4()
        self.peers = []
        for host, rmac in zip(self.pg0.remote_hosts, PEER_RMACS):
            VppNeighbor(
                self, self.pg0.sw_if_index, host.mac, host.ip4, is_static=True
            ).add_vpp_config()
            tun = VppVxlanTunnel(self, src=self.pg0.local_ip4, dst=host.ip4, vni=VNI)
            tun.add_vpp_config()
            tun.admin_up()
            self.peers.append((tun, host.ip4, rmac))

        self.bd = VppBridgeDomain(self, BD_ID, learn=0, arp_term=0).add_vpp_config()
        self.pg1_port = VppBridgeDomainPort(self, self.bd, self.pg1).add_vpp_config()
        VppBridgeDomainPort(self, self.bd, self.pg2).add_vpp_config()
        VppL2FibEntry(self, self.bd, HOST_MAC, self.pg1, static_mac=1).add_vpp_config()

    def tearDown(self):
        for e in self.vapi.sonic_ext_l2_protection_dump():
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=e.sw_if_index)
        super(SonicExtL2ProtectionBase, self).tearDown()
        self.pg0.unconfig_ip4()
        for i in self.pg_interfaces:
            i.admin_down()

    # -- helpers -------------------------------------------------------------

    def feature_enabled(self):
        return self.vapi.sonic_ext_feature_get(feature="l2-protection").enabled

    def protect(self, itf, active=True, peers=None, members=None):
        """Set itf's entry; peers is a list of indexes into self.peers, whose
        tunnels are then the members, in table 0."""
        if members is None:
            if peers is None:
                peers = range(len(self.peers))
            members = [member(self.peers[i][0], self.peers[i][2]) for i in peers]
        return self.vapi.sonic_ext_l2_protection_set(
            sw_if_index=itf.sw_if_index,
            active=active,
            n_members=len(members),
            members=members,
        )

    def pkt4(self, sport=1234, dst_mac=HOST_MAC):
        return (
            Ether(dst=dst_mac, src=self.pg2.remote_mac)
            / IP(src="10.1.0.1", dst="10.2.0.5", ttl=33)
            / UDP(sport=sport, dport=4321)
            / (b"\xa5" * 64)
        )

    def pkt6(self, sport=1234, dst_mac=HOST_MAC):
        return (
            Ether(dst=dst_mac, src=self.pg2.remote_mac)
            / IPv6(src="2001:db8:1::1", dst="2001:db8:2::5", hlim=33)
            / UDP(sport=sport, dport=4321)
            / (b"\xa5" * 64)
        )

    def flows4(self, n=N_PKTS, dst_mac=HOST_MAC):
        return [self.pkt4(sport=1000 + i, dst_mac=dst_mac) for i in range(n)]

    def expect_protected(self, pkts, inner_l3=IP, itf=None, vni=VNI, src_mac=ROUTER_MAC):
        """Send pkts on itf, pg2 by default; each must come out of one member,
        encapsulated. Returns {sport: peer IP}."""
        rx = self.send_and_expect(itf or self.pg2, pkts, self.pg0)
        rmac_of = {ip: rmac for _, ip, rmac in self.peers}
        sent = {p[UDP].sport: p for p in pkts}
        peer_of = {}
        for p in rx:
            self.assertEqual(p[Ether].src, self.pg0.local_mac)
            self.assertEqual(p[IP].src, self.pg0.local_ip4)
            self.assertIn(p[IP].dst, rmac_of)
            self.assertEqual(p[VXLAN].vni, vni)
            inner = p[VXLAN].payload
            self.assertNotIn(Dot1Q, inner)
            self.assertEqual(inner[Ether].dst, rmac_of[p[IP].dst])
            self.assertEqual(inner[Ether].src, src_mac)
            orig = sent[inner[inner_l3][UDP].sport]
            self.assertEqual(bytes(inner[inner_l3]), bytes(orig[inner_l3]))
            peer_of[inner[inner_l3][UDP].sport] = p[IP].dst
        return peer_of

    def expect_bridged(self, pkts, out, vlan=None):
        rx = self.send_and_expect(self.pg2, pkts, out)
        for p in rx:
            self.assertEqual(p[Ether].dst, pkts[0][Ether].dst)
            if vlan is None:
                self.assertNotIn(Dot1Q, p)
            else:
                self.assertEqual(p[Dot1Q].vlan, vlan)
        self.pg0.assert_nothing_captured(remark="frames should not be protected")

    def expect_dropped(self, pkts):
        self.send_and_assert_no_replies(self.pg2, pkts, remark="dropped")

    def counter(self, arc, what):
        return self.statistics.get_err_counter(err(arc, what))


class TestSonicExtL2Protection(SonicExtL2ProtectionBase):
    """sonic-ext l2-protection"""

    def test_feature_default_enabled(self):
        """l2-protection is a SAIVPP-owned feature, on by default"""
        self.assertTrue(self.feature_enabled())

    def test_standby(self):
        """a standby entry leaves the frames on the protected interface"""
        self.protect(self.pg1, active=False)
        self.expect_bridged(self.flows4(), self.pg1)

    def test_active_ip4(self):
        """an active entry sends IPv4 frames over a member, rewritten"""
        self.protect(self.pg1, peers=[0])
        before = self.counter("ip4", PROTECTED)
        peer_of = self.expect_protected(self.flows4())
        self.assertEqual(set(peer_of.values()), {self.peers[0][1]})
        self.assertEqual(self.counter("ip4", PROTECTED), before + N_PKTS)
        self.pg1.assert_nothing_captured(remark="protected")

    def test_active_ip6(self):
        """an active entry sends IPv6 frames over a member, rewritten"""
        self.protect(self.pg1, peers=[1])
        pkts = [self.pkt6(sport=1000 + i) for i in range(N_PKTS)]
        peer_of = self.expect_protected(pkts, inner_l3=IPv6)
        self.assertEqual(set(peer_of.values()), {self.peers[1][1]})

    def test_flows_spread(self):
        """flows spread over the members, and each flow keeps its member"""
        self.protect(self.pg1)
        first = self.expect_protected(self.flows4())
        self.assertEqual(set(first.values()), {ip for _, ip, _ in self.peers})
        self.assertEqual(self.expect_protected(self.flows4()), first)

    def test_switchover(self):
        """switching between standby and active moves every flow"""
        self.protect(self.pg1, active=True)
        self.expect_protected(self.flows4())
        self.protect(self.pg1, active=False)
        self.expect_bridged(self.flows4(), self.pg1)
        self.protect(self.pg1, active=True)
        self.expect_protected(self.flows4())

        # Removing the entry leaves the frames on the interface
        self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
        self.expect_bridged(self.flows4(), self.pg1)

    def test_flooded(self):
        """a flooded frame is protected on the protected interface and
        bridged unchanged out of the others"""
        VppBridgeDomainPort(self, self.bd, self.pg3).add_vpp_config()
        self.protect(self.pg1)
        # Longer than the clone head, so the copies share their tail
        pkts = [p / Raw(b"\x5a" * 300) for p in self.flows4(dst_mac=HOST2_MAC)]
        self.expect_protected(pkts)
        sent = {p[UDP].sport: bytes(p) for p in pkts}
        for p in self.pg3.get_capture(N_PKTS):
            self.assertEqual(bytes(p), sent[p[UDP].sport])
        self.pg1.assert_nothing_captured(remark="protected")

    def test_no_member_drops(self):
        """an active entry with no member drops, as an empty group does"""
        self.protect(self.pg1, peers=[])
        before = self.counter("ip4", NO_MEMBER)
        self.expect_dropped(self.flows4())
        self.assertEqual(self.counter("ip4", NO_MEMBER), before + N_PKTS)

    def test_vrfs(self):
        """frames go over the members of their VRF, that of the BVI of their
        bridge domain, with its router MAC; a VRF without members drops"""
        vrf = 10
        for is_ip6 in (0, 1):
            VppIpTable(self, vrf, is_ip6=is_ip6).add_vpp_config()
        bvi = VppBviInterface(self)
        self.addCleanup(bvi.remove_vpp_config)
        bvi.set_table_ip4(vrf)
        bvi.set_table_ip6(vrf)
        try:
            self.vrfs_with_bvi(vrf, bvi)
        finally:
            # Before tearDown removes the tables
            bvi.set_table_ip4(0)
            bvi.set_table_ip6(0)

    def vrfs_with_bvi(self, vrf, bvi):
        vni = VNI + 10
        bd = VppBridgeDomain(self, BD_ID + 2, learn=0, arp_term=0).add_vpp_config()
        VppBridgeDomainPort(self, bd, bvi, port_type=L2_PORT_TYPE.BVI).add_vpp_config()
        VppBridgeDomainPort(self, bd, self.pg3).add_vpp_config()
        subif = VppDot1QSubint(self, self.pg1, VLAN)
        self.addCleanup(subif.remove_vpp_config)
        subif.admin_up()
        VppBridgeDomainPort(self, bd, subif).add_vpp_config()
        subif.set_vtr(L2_VTR_OP.L2_POP_1)
        VppL2FibEntry(self, bd, HOST_MAC, subif, static_mac=1).add_vpp_config()
        members, l3vnis = [], []
        for tun, ip, rmac in self.peers:
            l3vni = VppVxlanTunnel(self, src=self.pg0.local_ip4, dst=ip, vni=vni)
            l3vni.add_vpp_config()
            l3vni.admin_up()
            l3vnis.append(l3vni)
            # Interleaved: the entry groups them
            members += [
                member(tun, rmac),
                member(l3vni, rmac, table_id=vrf, src_mac=ROUTER_MAC2),
            ]
        self.protect(self.pg1, members=members)
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual([m.table_id for m in e.members], [0, 0, vrf, vrf])

        # BD 1 has no BVI: table 0
        self.expect_protected(self.flows4())
        pkts6 = [self.pkt6(sport=1000 + i) for i in range(N_PKTS)]
        for pkts, l3 in ((self.flows4(), IP), (pkts6, IPv6)):
            peer_of = self.expect_protected(
                pkts, inner_l3=l3, itf=self.pg3, vni=vni, src_mac=ROUTER_MAC2
            )
            self.assertEqual(set(peer_of.values()), {ip for _, ip, _ in self.peers})

        # Each family takes its own table of the BVI
        bvi.set_table_ip6(0)
        self.expect_protected(pkts6, inner_l3=IPv6, itf=self.pg3)
        self.expect_protected(self.flows4(), itf=self.pg3, vni=vni, src_mac=ROUTER_MAC2)
        bvi.set_table_ip6(vrf)

        # VRF 10 loses its members
        self.protect(self.pg1)
        before = self.counter("ip4", NO_MEMBER)
        self.send_and_assert_no_replies(self.pg3, self.flows4(), remark="no member")
        self.assertEqual(self.counter("ip4", NO_MEMBER), before + N_PKTS)
        self.expect_protected(self.flows4())

        # And again as its tunnels are deleted: the other VRF keeps its group
        self.protect(self.pg1, members=members)
        l3vnis[0].remove_vpp_config()
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual([m.table_id for m in e.members], [0, 0, vrf])
        peer_of = self.expect_protected(
            self.flows4(), itf=self.pg3, vni=vni, src_mac=ROUTER_MAC2
        )
        self.assertEqual(set(peer_of.values()), {self.peers[1][1]})
        l3vnis[1].remove_vpp_config()
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual([m.table_id for m in e.members], [0, 0])
        before = self.counter("ip4", NO_MEMBER)
        self.send_and_assert_no_replies(self.pg3, self.flows4(), remark="no member")
        self.assertEqual(self.counter("ip4", NO_MEMBER), before + N_PKTS)
        peer_of = self.expect_protected(self.flows4())
        self.assertEqual(set(peer_of.values()), {ip for _, ip, _ in self.peers})

    def test_non_ip_drops(self):
        """an active entry drops non-IP frames"""
        self.protect(self.pg1)
        arp = Ether(dst=HOST_MAC, src=self.pg2.remote_mac) / ARP(
            hwsrc=self.pg2.remote_mac, psrc="10.1.0.1", pdst="10.2.0.5"
        )
        before = self.counter("nonip", NON_IP)
        self.expect_dropped(N_PKTS * [arp])
        self.assertEqual(self.counter("nonip", NON_IP), before + N_PKTS)

        # IP frames are still protected
        self.expect_protected(self.flows4())

    def test_vlan_subinterface(self):
        """a VLAN sub-interface is protected through its parent, untagged"""
        subif = VppDot1QSubint(self, self.pg1, VLAN)
        subif.admin_up()
        port = VppBridgeDomainPort(self, self.bd, subif).add_vpp_config()
        subif.set_vtr(L2_VTR_OP.L2_POP_1)
        VppL2FibEntry(self, self.bd, HOST2_MAC, subif, static_mac=1).add_vpp_config()
        try:
            self.protect(self.pg1, active=False)
            self.expect_bridged(self.flows4(dst_mac=HOST2_MAC), self.pg1, vlan=VLAN)

            # Output tag rewrite pushes the tag, and updates l2_len, before
            # the arc: the IP node gets the tagged frame
            self.protect(self.pg1, active=True)
            before = self.counter("ip4", PROTECTED)
            self.expect_protected(self.flows4(dst_mac=HOST2_MAC))
            self.assertEqual(self.counter("ip4", PROTECTED), before + N_PKTS)
            self.expect_protected(self.flows4())
        finally:
            port.remove_vpp_config()
            subif.remove_vpp_config()

        out = self.vapi.cli("show sonic-ext l2-protection")
        self.assertNotIn("%s.%d" % (self.pg1.name, VLAN), out)

    def test_vlan_subinterface_added_later(self):
        """a sub-interface created after the entry is covered"""
        self.protect(self.pg1, active=True)
        subif = VppDot1QSubint(self, self.pg1, VLAN)
        subif.admin_up()
        port = VppBridgeDomainPort(self, self.bd, subif).add_vpp_config()
        subif.set_vtr(L2_VTR_OP.L2_POP_1)
        VppL2FibEntry(self, self.bd, HOST2_MAC, subif, static_mac=1).add_vpp_config()
        try:
            # The add callback alone covers it: joining a bridge domain keeps
            # the L2 output arc bit it set
            self.expect_protected(self.flows4(dst_mac=HOST2_MAC))
            self.assertIn(
                "%s.%d" % (self.pg1.name, VLAN),
                self.vapi.cli("show sonic-ext l2-protection"),
            )

            # A set after the sub-interface joined the bridge domain
            self.protect(self.pg1, active=True)
            self.expect_protected(self.flows4(dst_mac=HOST2_MAC))
        finally:
            port.remove_vpp_config()
            subif.remove_vpp_config()

    def test_bridge_rejoin(self):
        """a set after the interface rejoined the bridge domain applies"""
        self.protect(self.pg1)
        self.pg1_port.remove_vpp_config()
        self.pg1_port.add_vpp_config()
        self.protect(self.pg1)
        self.expect_protected(self.flows4())

    def test_tunnel_deleted(self):
        """a deleted tunnel leaves the group"""
        self.protect(self.pg1)
        tun, gone_ip, _ = self.peers[0]
        tun.remove_vpp_config()

        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual(e.n_members, 1)
        self.assertEqual(e.members[0].tunnel_sw_if_index, self.peers[1][0].sw_if_index)
        peer_of = self.expect_protected(self.flows4())
        self.assertEqual(set(peer_of.values()), {self.peers[1][1]})

    def test_dump(self):
        """the dump shows the entry as set"""
        self.protect(self.pg1, active=True)
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual(e.sw_if_index, self.pg1.sw_if_index)
        self.assertTrue(e.active)
        self.assertEqual(
            [
                (m.tunnel_sw_if_index, str(m.dst_mac), m.table_id, str(m.src_mac))
                for m in e.members
            ],
            [(t.sw_if_index, rmac, 0, ROUTER_MAC) for t, _, rmac in self.peers],
        )

        # A set replaces the members
        self.protect(self.pg1, active=False, peers=[1])
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertFalse(e.active)
        self.assertEqual(e.n_members, 1)

    def test_cli(self):
        """the CLI sets, shows and removes an entry"""
        tun, _, rmac = self.peers[0]
        self.vapi.cli(
            "sonic-ext l2-protection %s active src-mac %s member %s %s"
            % (self.pg1.name, ROUTER_MAC, tun.name, rmac)
        )
        out = self.vapi.cli("show sonic-ext l2-protection")
        self.assertIn("%s: active" % self.pg1.name, out)
        self.assertIn("table 0, src-mac %s: 1" % ROUTER_MAC, out)
        self.assertIn(rmac, out)
        self.expect_protected(self.flows4())

        self.vapi.cli("sonic-ext l2-protection %s del" % self.pg1.name)
        self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)

    def test_truncated_headers(self):
        """frames whose L4 header would be past their end are protected"""
        eth = Ether(dst=HOST_MAC, src=self.pg2.remote_mac)
        # A hop-by-hop header, to UDP, longer than the frame
        hbh = eth / IPv6(src="2001:db8:1::1", dst="2001:db8:2::5", nh=0) / Raw(
            b"\x11\xff" + 6 * b"\x00"
        )
        # An IPv4 header length past the frame
        ihl = eth / IP(src="10.1.0.1", dst="10.2.0.5", ihl=15, proto=17) / Raw(
            8 * b"\x00"
        )
        self.protect(self.pg1)
        for arc, pkt in (("ip6", hbh), ("ip4", ihl)):
            before = self.counter(arc, PROTECTED)
            rx = self.send_and_expect(self.pg2, N_PKTS * [pkt], self.pg0)
            for p in rx:
                self.assertIn(p[IP].dst, [ip for _, ip, _ in self.peers])
                self.assertEqual(p[VXLAN].vni, VNI)
            self.assertEqual(self.counter(arc, PROTECTED), before + N_PKTS)

    def test_fragments(self):
        """the fragments of a datagram go to the same member"""
        self.protect(self.pg1)
        eth = Ether(dst=HOST_MAC, src=self.pg2.remote_mac)
        pkts = []
        for i in range(N_PKTS):
            ip = dict(src="10.1.0.1", dst="10.2.0.5", id=1000 + i, proto=17)
            pkts.append(
                eth
                / IP(flags="MF", **ip)
                / UDP(sport=1000 + i, dport=4321)
                / (b"\xa5" * 32)
            )
            pkts.append(eth / IP(frag=5, **ip) / (b"\xa5" * 32))
        rx = self.send_and_expect(self.pg2, pkts, self.pg0)
        peers_of = {}
        for p in rx:
            peers_of.setdefault(p[VXLAN].payload[IP].id, set()).add(p[IP].dst)
        self.assertEqual(len(peers_of), N_PKTS)
        for frag_id, peers in peers_of.items():
            self.assertEqual(len(peers), 1, frag_id)

    def test_fragments6(self):
        """the fragments of an IPv6 datagram go to the same member, also
        behind a hop-by-hop header"""
        self.protect(self.pg1)
        eth = Ether(dst=HOST_MAC, src=self.pg2.remote_mac)
        pkts = []
        for i in range(N_PKTS):
            ip = eth / IPv6(src="2001:db8:1::1", dst="2001:db8:2::5")
            if i % 2:
                ip = ip / IPv6ExtHdrHopByHop()
            pkts.append(
                ip
                / IPv6ExtHdrFragment(id=1000 + i, m=1, nh=17)
                / UDP(sport=1000 + i, dport=4321)
                / (b"\xa5" * 32)
            )
            pkts.append(
                ip / IPv6ExtHdrFragment(id=1000 + i, offset=5, nh=17) / (b"\xa5" * 32)
            )
        rx = self.send_and_expect(self.pg2, pkts, self.pg0)
        peers_of = {}
        for p in rx:
            frag = p[VXLAN].payload[IPv6ExtHdrFragment]
            peers_of.setdefault(frag.id, set()).add(p[IP].dst)
        self.assertEqual(len(peers_of), N_PKTS)
        for frag_id, peers in peers_of.items():
            self.assertEqual(len(peers), 1, frag_id)

    def test_cli_member_limit(self):
        """an entry has at most 1024 members"""
        tun, _, rmac = self.peers[0]
        cmd = "sonic-ext l2-protection %s active src-mac %s" % (
            self.pg1.name,
            ROUTER_MAC,
        )
        member = " member %s %s" % (tun.name, rmac)
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli(cmd + member * 1025)
        self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)
        self.vapi.cli(cmd + member * 1024)
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual(e.n_members, 1024)

    def test_cli_needs_src_mac(self):
        """the CLI needs a source MAC for the members of each table"""
        tun, _, rmac = self.peers[0]
        for cmd in (
            "%s active member %s %s",
            "%s active src-mac " + ROUTER_MAC + " table 10 member %s %s",
        ):
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(
                    "sonic-ext l2-protection " + cmd % (self.pg1.name, tun.name, rmac)
                )
            self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)

        # but not without members
        self.vapi.cli("sonic-ext l2-protection %s active" % self.pg1.name)
        (e,) = self.vapi.sonic_ext_l2_protection_dump()
        self.assertEqual(e.n_members, 0)

    def test_feature_order(self):
        """marking runs before the L2 input ACLs, protection after the output
        ACLs and isolation groups"""
        arcs, arc = {}, None
        for line in self.vapi.cli("show features").splitlines():
            if line.endswith(":") and not line.startswith(" "):
                arc = arcs.setdefault(line[:-1], [])
            elif arc is not None and line.strip():
                arc.append(line.strip())
        for af in ("ip4", "ip6", "nonip"):
            out = arcs["l2-output-" + af]
            self.assertLess(
                out.index("sonic-ext-l2-isolation-" + af),
                out.index("sonic-ext-l2-protection-" + af),
            )
        for af in ("ip4", "ip6"):
            out = arcs["l2-output-" + af]
            self.assertLess(
                out.index("acl-plugin-out-%s-l2" % af),
                out.index("sonic-ext-l2-protection-" + af),
            )
            inp = arcs["l2-input-" + af]
            peer = inp.index("sonic-ext-l2-protection-peer-" + af)
            self.assertLess(peer, inp.index("acl-plugin-in-%s-l2" % af))
            self.assertLess(peer, inp.index("sonic-ext-ip2me-" + af))

    def test_egress_acl(self):
        """an egress ACL of the protected interface applies before protection"""
        deny = AclRule(is_permit=0, dst_prefix=IPv4Network("10.2.0.5/32"))
        acl = VppAcl(self, [deny, AclRule(is_permit=1)]).add_vpp_config()
        VppAclInterface(self, self.pg1.sw_if_index, [acl]).add_vpp_config()
        self.protect(self.pg1)
        self.expect_dropped(self.flows4())

        pkts = self.flows4()
        for p in pkts:
            p[IP].dst = "10.2.0.6"
        self.expect_protected(pkts)

    def test_isolation_group(self):
        """a frame isolated from the protected interface is not protected"""
        group = 7
        self.vapi.sonic_ext_isolation_group_add_del(group_id=group, is_add=True)
        self.vapi.sonic_ext_isolation_group_member_add_del(
            group_id=group, sw_if_index=self.pg1.sw_if_index, is_add=True
        )
        self.vapi.sonic_ext_isolation_group_bind(
            sw_if_index=self.pg2.sw_if_index, group_id=group
        )
        try:
            self.protect(self.pg1)
            self.expect_dropped(self.flows4())
            self.expect_dropped([self.pkt6()])
        finally:
            self.vapi.sonic_ext_isolation_group_bind(
                sw_if_index=self.pg2.sw_if_index, group_id=0xFFFFFFFF
            )
            self.vapi.sonic_ext_isolation_group_member_add_del(
                group_id=group, sw_if_index=self.pg1.sw_if_index, is_add=False
            )
            self.vapi.sonic_ext_isolation_group_add_del(group_id=group, is_add=False)
        self.expect_protected(self.flows4())

    def test_arc_of_the_tags(self):
        """the frame's L2 output arc, from the tags VPP parsed, decides"""
        self.protect(self.pg1)
        eth = Ether(dst=HOST_MAC, src=self.pg2.remote_mac)

        # A second tag other than 0x8100 is not parsed: the frame is non-IP
        # to VPP and its IP egress ACLs, so it is not protected
        qinq = [
            eth / Dot1Q(vlan=10, type=0x9100) / Dot1Q(vlan=20) / p[IP]
            for p in self.flows4()
        ]
        before = self.counter("nonip", NON_IP)
        self.expect_dropped(qinq)
        self.assertEqual(self.counter("nonip", NON_IP), before + N_PKTS)

        # Standard QinQ tags are, so the frame is IPv4 and protected untagged
        tagged = [
            Ether(dst=HOST_MAC, src=self.pg2.remote_mac, type=0x88A8)
            / Dot1Q(vlan=10)
            / Dot1Q(vlan=20)
            / p[IP]
            for p in self.flows4()
        ]
        before = self.counter("ip4", PROTECTED)
        self.expect_protected(tagged)
        self.assertEqual(self.counter("ip4", PROTECTED), before + N_PKTS)

        # and on the IPv6 arc
        tagged6 = [
            Ether(dst=HOST_MAC, src=self.pg2.remote_mac, type=0x88A8)
            / Dot1Q(vlan=10)
            / Dot1Q(vlan=20)
            / self.pkt6(sport=1000 + i)[IPv6]
            for i in range(N_PKTS)
        ]
        before = self.counter("ip6", PROTECTED)
        self.expect_protected(tagged6, inner_l3=IPv6)
        self.assertEqual(self.counter("ip6", PROTECTED), before + N_PKTS)

    def test_short_ip_frames(self):
        """a frame on an IP arc too short for its IP header is dropped"""
        self.protect(self.pg1)
        eth = Ether(dst=HOST_MAC, src=self.pg2.remote_mac)
        for arc, ethertype in (("ip4", 0x0800), ("ip6", 0x86DD)):
            for tagged in (False, True):
                if tagged:
                    pkt = eth / Dot1Q(vlan=10, type=ethertype) / Raw(10 * b"\x45")
                else:
                    pkt = Ether(
                        dst=HOST_MAC, src=self.pg2.remote_mac, type=ethertype
                    ) / Raw(10 * b"\x45")
                before = self.counter(arc, NON_IP)
                self.expect_dropped(N_PKTS * [pkt])
                self.assertEqual(self.counter(arc, NON_IP), before + N_PKTS)

    def test_invalid(self):
        """bad entries are rejected"""
        subif = VppDot1QSubint(self, self.pg1, VLAN)
        mcast = VppVxlanTunnel(
            self,
            src=self.pg0.local_ip4,
            dst="239.1.1.1",
            vni=VNI + 1,
            mcast_sw_if_index=self.pg0.sw_if_index,
        )
        mcast.add_vpp_config()
        # Next 0 of vxlan4-input is error-drop: not decapsulated to l2-input
        no_l2 = VppVxlanTunnel(
            self,
            src=self.pg0.local_ip4,
            dst=self.pg0.remote_hosts[0].ip4,
            vni=VNI + 2,
            decap_next_index=0,
        )
        no_l2.add_vpp_config()
        decap_any = VppVxlanTunnel(
            self,
            src=self.pg0.local_ip4,
            dst=self.pg0.remote_hosts[0].ip4,
            vni=VNI + 3,
            decap_next_index=VXLAN_DECAP_ANY_L2,
        )
        decap_any.add_vpp_config()
        tun0, _, rmac0 = self.peers[0]
        tun1, _, rmac1 = self.peers[1]
        try:
            cases = [
                (INVALID_SW_IF_INDEX, dict(sw_if_index=0xFFFF)),
                (INVALID_SW_IF_INDEX, dict(sw_if_index=0)),
                (INVALID_INTERFACE, dict(sw_if_index=subif.sw_if_index)),
                (
                    INVALID_SW_IF_INDEX_2,
                    dict(members=[{"tunnel_sw_if_index": 0xFFFF, "dst_mac": PEER_RMACS[0]}]),
                ),
                # A member through the protected interface would loop
                (
                    INVALID_VALUE_2,
                    dict(
                        members=[
                            {"tunnel_sw_if_index": subif.sw_if_index, "dst_mac": PEER_RMACS[0]}
                        ]
                    ),
                ),
                # Members are VXLAN tunnels
                (
                    INVALID_SW_IF_INDEX_2,
                    dict(
                        members=[
                            {"tunnel_sw_if_index": self.pg2.sw_if_index, "dst_mac": PEER_RMACS[0]}
                        ]
                    ),
                ),
                # ... that a peer sends to from its own address, into L2
                (
                    INVALID_SW_IF_INDEX_2,
                    dict(
                        members=[
                            {"tunnel_sw_if_index": mcast.sw_if_index, "dst_mac": PEER_RMACS[0]}
                        ]
                    ),
                ),
                (
                    INVALID_SW_IF_INDEX_2,
                    dict(
                        members=[
                            {"tunnel_sw_if_index": no_l2.sw_if_index, "dst_mac": PEER_RMACS[0]}
                        ]
                    ),
                ),
                # ... and only the peer
                (
                    INVALID_SW_IF_INDEX_2,
                    dict(
                        members=[
                            {
                                "tunnel_sw_if_index": decap_any.sw_if_index,
                                "dst_mac": PEER_RMACS[0],
                            }
                        ]
                    ),
                ),
                # The members of a VRF send with one router MAC
                (
                    INVALID_VALUE_3,
                    dict(
                        members=[
                            member(tun0, rmac0, table_id=10),
                            member(tun1, rmac1),
                            member(tun1, rmac1, table_id=10, src_mac=ROUTER_MAC2),
                        ]
                    ),
                ),
            ]
            for retval, args in cases:
                req = dict(
                    sw_if_index=self.pg1.sw_if_index,
                    active=True,
                    members=[],
                )
                req.update(args)
                req["n_members"] = len(req["members"])
                with self.vapi.assert_negative_api_retval():
                    rv = self.vapi.sonic_ext_l2_protection_set(**req)
                self.assertEqual(rv.retval, retval, args)
            self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)

            with self.vapi.assert_negative_api_retval():
                rv = self.vapi.sonic_ext_l2_protection_del(
                    sw_if_index=self.pg1.sw_if_index
                )
            self.assertEqual(rv.retval, NO_SUCH_ENTRY)
        finally:
            decap_any.remove_vpp_config()
            no_l2.remove_vpp_config()
            mcast.remove_vpp_config()
            subif.remove_vpp_config()

    def test_truncated(self):
        """a set counting more members than it holds is rejected"""
        # VPP drops such a message from a socket client before the handler is
        # called, but not one from a shared memory client, as VAPI can be
        ffi = cffi.FFI()
        ffi.cdef(
            """
            void vac_mem_init (size_t size);
            int vac_connect (char *name, char *chroot_prefix, void *cb, int rx_qlen);
            int vac_disconnect (void);
            int vac_read (char **data, int *l, unsigned short timeout);
            int vac_write (char *data, int len);
            void vac_free (void *msg);
            """
        )
        lib = glob.glob(
            "%s/vpp/lib*/**/libvppapiclient.so" % config.vpp_install_dir, recursive=True
        )
        vac = ffi.dlopen(lib[0])
        vpp = self.vapi.vpp

        def msg_id(name):
            return vpp.transport.get_msg_index(
                "%s_%s" % (name, vpp.messages[name].crc[2:])
            )

        vac.vac_mem_init(0)
        self.assertEqual(
            vac.vac_connect(
                b"l2-protection-test",
                self.get_api_segment_prefix().encode(),
                ffi.NULL,
                32,
            ),
            0,
        )
        try:
            # The fixed part, then no members
            msg = struct.pack(
                ">HIIIBH",
                msg_id("sonic_ext_l2_protection_set"),
                0,
                1234,
                self.pg1.sw_if_index,
                1,
                3,
            )
            self.assertEqual(vac.vac_write(msg, len(msg)), 0)
            data, length = ffi.new("char **"), ffi.new("int *")
            self.assertEqual(vac.vac_read(data, length, 5), 0)
            reply = ffi.buffer(data[0], length[0])[:]
            vac.vac_free(data[0])
        finally:
            vac.vac_disconnect()
        self.assertEqual(
            struct.unpack_from(">HIi", reply),
            (msg_id("sonic_ext_l2_protection_set_reply"), 1234, INVALID_VALUE),
        )
        self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)


class TestSonicExtL2ProtectionPeer(SonicExtL2ProtectionBase):
    """sonic-ext l2-protection of frames from a peer"""

    TUN_BD_ID = 2

    def from_vtep(self, src, inner, outer=IP, src_mac=None):
        """inner, as VTEP src would send it over VXLAN"""
        dst = self.pg0.local_ip4 if outer is IP else self.pg0.local_ip6
        return (
            Ether(dst=self.pg0.local_mac, src=src_mac or self.pg0.remote_mac)
            / outer(src=src, dst=dst)
            / UDP(sport=10000 + inner[UDP].sport, dport=4789)
            / VXLAN(vni=VNI, flags=0x8)
            / inner
        )

    def from_peer(self, i, inner):
        """inner, as peer i would send it over its tunnel"""
        _, ip, _ = self.peers[i]
        outer = IP if ip_address(ip).version == 4 else IPv6
        return self.from_vtep(ip, inner, outer, self.pg0.remote_hosts[i % 2].mac)

    def peer_flows(self, i, n=N_PKTS, dst_mac=HOST_MAC, l3=IP):
        """n flows from peer i, to dst_mac: bridged, or routed by a BVI"""
        src_mac = self.peers[i][2]
        if l3 is IP:
            inner = [self.pkt4(sport=1000 + k, dst_mac=dst_mac) for k in range(n)]
        else:
            inner = [self.pkt6(sport=1000 + k, dst_mac=dst_mac) for k in range(n)]
        for p in inner:
            p[Ether].src = src_mac
        return [self.from_peer(i, p) for p in inner]

    def marked(self, what=MARKED):
        return self.statistics.get_err_counter(
            "/err/sonic-ext-l2-protection-peer-ip4/%s" % what
        )

    def promiscuous(self, i, local, remote, rmac):
        """An L3-promiscuous VXLAN tunnel to remote, bridged, as peer i, as a
        route next hop into an L3 VNI is"""
        tun = VppVxlanTunnel(
            self, src=local, dst=remote, vni=VNI, decap_next_index=VXLAN_INPUT_NEXT_L2
        )
        tun.add_vpp_config()
        tun.admin_up()
        self.vapi.vxlan_tunnel_set_l3_promiscuous(
            sw_if_index=tun.sw_if_index, enable=True
        )
        if i < len(self.peers):
            self.peers[i] = (tun, remote, rmac)
        else:
            self.peers.append((tun, remote, rmac))
        self.bridge_tunnel(i)

    def decap_term(self, local, remote):
        """A bridged decap-any VXLAN tunnel: what VTEPs without a tunnel of
        their own send lands on it"""
        tun = VppVxlanTunnel(
            self, src=local, dst=remote, vni=VNI, decap_next_index=VXLAN_DECAP_ANY_L2
        )
        tun.add_vpp_config()
        tun.admin_up()
        VppBridgeDomainPort(self, self.bd, tun).add_vpp_config()
        return tun

    def bridge_tunnel(self, i, bd=None):
        tun = self.peers[i][0]
        return VppBridgeDomainPort(self, bd or self.bd, tun).add_vpp_config()

    def test_bridged_from_peer(self):
        """frames bridged from a member tunnel are delivered, not protected"""
        self.bridge_tunnel(0)
        self.protect(self.pg1, active=False)
        self.send_and_expect(self.pg0, self.peer_flows(0), self.pg1)

        self.protect(self.pg1, active=True)
        before = self.counter("ip4", FROM_PEER)
        marked = self.marked()
        self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")
        self.assertEqual(self.counter("ip4", FROM_PEER), before + N_PKTS)
        self.assertEqual(self.marked(), marked + N_PKTS)

        # Local frames are still protected
        self.expect_protected(self.flows4())

        # The marking stops with the entry
        self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
        marked = self.marked()
        self.send_and_expect(self.pg0, self.peer_flows(0), self.pg1)
        self.assertEqual(self.marked(), marked)

    def test_bridged_from_peer_ip6(self):
        """IPv6 frames from a member tunnel are not protected again"""
        self.bridge_tunnel(1)
        self.protect(self.pg1, active=True)
        before = self.counter("ip6", FROM_PEER)
        self.send_and_assert_no_replies(
            self.pg0, self.peer_flows(1, l3=IPv6), remark="from a peer"
        )
        self.assertEqual(self.counter("ip6", FROM_PEER), before + N_PKTS)

    def test_from_non_member(self):
        """frames from a tunnel that is not a member are protected"""
        self.bridge_tunnel(0)
        self.protect(self.pg1, active=True)
        self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")

        # Tunnel 0 leaves the group: its frames are protected over tunnel 1
        self.protect(self.pg1, active=True, peers=[1])
        rx = self.send_and_expect(self.pg0, self.peer_flows(0), self.pg0)
        for p in rx:
            self.assertEqual(p[IP].dst, self.peers[1][1])
            self.assertEqual(p[VXLAN].payload[Ether].dst, self.peers[1][2])

    def test_marked_while_any_entry_has_it(self):
        """a tunnel stays marked while any active entry has it as a member"""
        self.bridge_tunnel(0)
        self.bond = VppBondInterface(self, mode=BOND_MODE_XOR)
        self.bond.add_vpp_config()
        self.bond.admin_up()
        try:
            self.protect(self.pg1, active=True, peers=[0])
            self.protect(self.bond, active=True, peers=[0])
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.bond.sw_if_index)
            self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")
        finally:
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
            self.bond.remove_vpp_config()

    def test_marked_while_active(self):
        """a member tunnel marks only while an active entry has it, and keeps
        its peer id across switchovers"""
        self.bridge_tunnel(0)
        self.bond = VppBondInterface(self, mode=BOND_MODE_XOR)
        self.bond.add_vpp_config()
        self.bond.admin_up()

        def peer_ids():
            return re.findall(r"\(peer (\d+)\)", self.vapi.cli("show sonic-ext l2-protection"))

        def delivered(marked_too):
            marked = self.marked()
            self.send_and_expect(self.pg0, self.peer_flows(0), self.pg1)
            self.assertEqual(self.marked(), marked + (N_PKTS if marked_too else 0))

        def dropped():
            marked = self.marked()
            self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")
            self.assertEqual(self.marked(), marked + N_PKTS)

        try:
            # Standby only: the peer id is taken, but nothing is marked
            self.protect(self.pg1, active=False, peers=[0])
            self.protect(self.bond, active=False, peers=[0])
            ids = peer_ids()
            self.assertEqual(len(ids), 2)
            self.assertEqual(ids[0], ids[1])
            delivered(marked_too=False)

            # One active entry marks it
            self.protect(self.pg1, active=True, peers=[0])
            dropped()
            self.assertEqual(peer_ids(), ids)

            # The other active entry keeps it marked; pg1's, on standby again,
            # passes the frames through
            self.protect(self.bond, active=True, peers=[0])
            self.protect(self.pg1, active=False, peers=[0])
            delivered(marked_too=True)
            self.protect(self.pg1, active=True, peers=[0])
            self.protect(self.bond, active=False, peers=[0])
            dropped()

            # The last active entry goes back to standby: marking stops
            self.protect(self.pg1, active=False, peers=[0])
            delivered(marked_too=False)
            self.assertEqual(peer_ids(), ids)

            # Deleting an active entry stops it too
            self.protect(self.bond, active=True, peers=[0])
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.bond.sw_if_index)
            delivered(marked_too=False)
        finally:
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
            self.bond.remove_vpp_config()

    def test_member_twice(self):
        """a tunnel that is a member twice is held, and released, twice"""
        self.bridge_tunnel(0)
        self.protect(self.pg1, active=True, peers=[0, 0, 1])
        self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")

        # Replaced without it: no reference is left
        self.protect(self.pg1, active=True, peers=[1])
        marked = self.marked()
        self.send_and_expect(self.pg0, self.peer_flows(0), self.pg0)
        self.assertEqual(self.marked(), marked)

        # Twice again, then the entry goes
        self.protect(self.pg1, active=True, peers=[0, 0])
        self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
        marked = self.marked()
        self.send_and_expect(self.pg0, self.peer_flows(0), self.pg1)
        self.assertEqual(self.marked(), marked)

    def test_flooded_from_peer(self):
        """a flooded frame from a member tunnel reaches the other ports; the
        copy for the protected one is dropped, or protected if it lost the
        mark, which a copy that is a new buffer does"""
        self.bridge_tunnel(0)
        self.protect(self.pg1, active=True)
        from_peer = self.counter("ip4", FROM_PEER)
        protected = self.counter("ip4", PROTECTED)
        # To an unknown MAC: l2-flood clones each frame to pg1 and pg2
        self.pg0.add_stream(self.peer_flows(0, dst_mac=HOST2_MAC))
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.pg2.get_capture(N_PKTS)
        self.pg1.assert_nothing_captured(remark="flooded from a peer")
        from_peer = self.counter("ip4", FROM_PEER) - from_peer
        protected = self.counter("ip4", PROTECTED) - protected
        self.assertEqual(from_peer + protected, N_PKTS)
        if protected:
            self.pg0.get_capture(protected)
        else:
            self.pg0.assert_nothing_captured(remark="flooded from a peer")

    def test_marked_for_another_entry(self):
        """frames from a member of another entry only are protected"""
        self.bridge_tunnel(0)
        self.bond = VppBondInterface(self, mode=BOND_MODE_XOR)
        self.bond.add_vpp_config()
        self.bond.admin_up()
        try:
            self.protect(self.bond, active=True, peers=[0])
            self.protect(self.pg1, active=True, peers=[1])
            marked = self.marked()
            rx = self.send_and_expect(self.pg0, self.peer_flows(0), self.pg0)
            self.assertEqual(self.marked(), marked + N_PKTS)
            for p in rx:
                self.assertEqual(p[IP].dst, self.peers[1][1])
                self.assertEqual(p[VXLAN].payload[Ether].dst, self.peers[1][2])
        finally:
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.bond.sw_if_index)
            self.bond.remove_vpp_config()

    def test_tunnel_bridge_rejoin(self):
        """a set after the tunnel rejoined its bridge domain marks it again"""
        port = self.bridge_tunnel(0)
        self.protect(self.pg1, active=True)
        port.remove_vpp_config()
        port.add_vpp_config()
        self.protect(self.pg1, active=True)
        self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")

    def test_tunnel_recreated(self):
        """a tunnel recreated after its deletion is marked when it is a member"""
        port = self.bridge_tunnel(0)
        self.protect(self.pg1, active=True)
        port.remove_vpp_config()
        old, ip, rmac = self.peers[0]
        old.remove_vpp_config()

        tun = VppVxlanTunnel(self, src=self.pg0.local_ip4, dst=ip, vni=VNI)
        tun.add_vpp_config()
        tun.admin_up()
        # VPP reuses the index, which the old peer arc was enabled on
        self.assertEqual(tun.sw_if_index, old.sw_if_index)
        self.peers[0] = (tun, ip, rmac)
        self.bridge_tunnel(0)

        # Not a member yet: not marked, so protected
        marked = self.marked()
        rx = self.send_and_expect(self.pg0, self.peer_flows(0), self.pg0)
        for p in rx:
            self.assertEqual(p[IP].dst, self.peers[1][1])
        self.assertEqual(self.marked(), marked)

        self.protect(self.pg1, active=True)
        self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")

    def test_other_vtep(self):
        """an L3-promiscuous member marks what its peer sends; what other
        VTEPs send lands on the decap-any term and is protected"""
        for i in (0, 1):
            old, ip, rmac = self.peers[i]
            old.remove_vpp_config()
            self.promiscuous(i, self.pg0.local_ip4, ip, rmac)
        self.decap_term(self.pg0.local_ip4, "192.0.2.255")
        self.protect(self.pg1, active=True)

        for i in (0, 1):
            marked = self.marked()
            self.send_and_assert_no_replies(self.pg0, self.peer_flows(i), remark="from a peer")
            self.assertEqual(self.marked(), marked + N_PKTS)

        other = str(ip_address(self.peers[1][1]) + 1)
        pkts = [self.from_vtep(other, p[VXLAN].payload) for p in self.peer_flows(0)]
        marked = self.marked()
        before = self.counter("ip4", PROTECTED)
        rx = self.send_and_expect(self.pg0, pkts, self.pg0)
        for p in rx:
            self.assertIn(p[IP].dst, [ip for _, ip, _ in self.peers])
        self.assertEqual(self.counter("ip4", PROTECTED), before + N_PKTS)
        self.assertEqual(self.marked(), marked)

    def test_other_vtep_ip6(self):
        """over IPv6, an L3-promiscuous member marks what its peer sends and
        what another VTEP sends is protected"""
        self.pg0.config_ip6()
        self.addCleanup(self.pg0.unconfig_ip6)
        self.vapi.sw_interface_ip6nd_ra_config(sw_if_index=self.pg0.sw_if_index, suppress=1)
        peer, other = self.pg0.remote_hosts
        VppNeighbor(
            self, self.pg0.sw_if_index, peer.mac, peer.ip6, is_static=True
        ).add_vpp_config()
        self.promiscuous(2, self.pg0.local_ip6, peer.ip6, PEER_RMACS[0])
        self.decap_term(self.pg0.local_ip6, "2001:db8::ff")
        self.protect(self.pg1, active=True, peers=[2])

        self.send_and_assert_no_replies(self.pg0, self.peer_flows(2), remark="from a peer")

        pkts = [
            self.from_vtep(other.ip6, p[VXLAN].payload, IPv6)
            for p in self.peer_flows(2)
        ]
        marked = self.marked()
        rx = self.send_and_expect(self.pg0, pkts, self.pg0)
        for p in rx:
            self.assertEqual(p[IPv6].src, self.pg0.local_ip6)
            self.assertEqual(p[IPv6].dst, peer.ip6)
            self.assertEqual(p[VXLAN].payload[Ether].dst, PEER_RMACS[0])
        self.assertEqual(self.marked(), marked)

    def test_tunnel_deleted_from_two_entries(self):
        """a tunnel deleted while two entries have it leaves both, and its
        references start again from zero"""
        self.bond = VppBondInterface(self, mode=BOND_MODE_XOR)
        self.bond.add_vpp_config()
        self.bond.admin_up()
        try:
            port = self.bridge_tunnel(0)
            self.protect(self.pg1, active=True)
            self.protect(self.bond, active=True)
            port.remove_vpp_config()
            old, ip, rmac = self.peers[0]
            old.remove_vpp_config()
            entries = self.vapi.sonic_ext_l2_protection_dump()
            self.assertEqual(len(entries), 2)
            for e in entries:
                self.assertEqual(
                    [m.tunnel_sw_if_index for m in e.members],
                    [self.peers[1][0].sw_if_index],
                )

            tun = VppVxlanTunnel(self, src=self.pg0.local_ip4, dst=ip, vni=VNI)
            tun.add_vpp_config()
            tun.admin_up()
            self.assertEqual(tun.sw_if_index, old.sw_if_index)
            self.peers[0] = (tun, ip, rmac)
            self.bridge_tunnel(0)

            # One entry takes it back: marked
            self.protect(self.pg1, active=True)
            marked = self.marked()
            self.send_and_assert_no_replies(self.pg0, self.peer_flows(0), remark="from a peer")
            self.assertEqual(self.marked(), marked + N_PKTS)

            # That entry goes: no reference is left from before the deletion
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
            marked = self.marked()
            self.send_and_expect(self.pg0, self.peer_flows(0), self.pg1)
            self.assertEqual(self.marked(), marked)
        finally:
            self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.bond.sw_if_index)
            self.bond.remove_vpp_config()

    def routed_topology(self, l3):
        """Tunnel 0 alone in a bridge domain whose BVI routes what it
        decapsulates, as an L3 VNI; the host behind pg1 is a neighbor of the
        BVI of BD 1. Returns the two BVIs and the host IP."""
        tun_bvi, host_bvi = VppBviInterface(self), VppBviInterface(self)
        for bvi in (tun_bvi, host_bvi):
            self.addCleanup(bvi.remove_vpp_config)
        tun_bd = VppBridgeDomain(self, self.TUN_BD_ID, learn=0, arp_term=0).add_vpp_config()
        self.bridge_tunnel(0, bd=tun_bd)
        for bvi, bd in ((tun_bvi, tun_bd), (host_bvi, self.bd)):
            bvi.admin_up()
            VppBridgeDomainPort(self, bd, bvi, port_type=L2_PORT_TYPE.BVI).add_vpp_config()
            if l3 is IP:
                bvi.config_ip4()
            else:
                bvi.config_ip6()
                self.vapi.sw_interface_ip6nd_ra_config(sw_if_index=bvi.sw_if_index, suppress=1)
        host_ip = host_bvi.remote_ip4 if l3 is IP else host_bvi.remote_ip6
        VppNeighbor(self, host_bvi.sw_if_index, HOST_MAC, host_ip, is_static=True).add_vpp_config()
        if l3 is IPv6:
            # past the MLD reports of the BVIs, which BD 1 floods
            self.sleep(1.5)
        return tun_bvi, host_bvi, host_ip

    def routed_from_peer(self, l3):
        tun_bvi, host_bvi, host_ip = self.routed_topology(l3)
        arc = "ip4" if l3 is IP else "ip6"
        pkts = self.peer_flows(0, dst_mac=tun_bvi.local_mac, l3=l3)
        for p in pkts:
            p[VXLAN].payload[l3].dst = host_ip

        self.protect(self.pg1, active=False)
        rx = self.send_and_expect(self.pg0, pkts, self.pg1)
        for p in rx:
            self.assertEqual(p[Ether].dst, HOST_MAC)
            self.assertEqual(p[Ether].src, host_bvi.local_mac)
            self.assertEqual(p[IP].ttl if l3 is IP else p[IPv6].hlim, 32)

        # Routing replaced the RX interface; the mark is on the buffer
        self.protect(self.pg1, active=True)
        before = self.counter(arc, FROM_PEER)
        self.send_and_assert_no_replies(self.pg0, pkts, remark="routed from a peer")
        self.assertEqual(self.counter(arc, FROM_PEER), before + N_PKTS)

    def test_routed_from_peer(self):
        """IPv4 routed from a member tunnel's BVI is not protected again"""
        self.routed_from_peer(IP)

    def test_routed_from_peer_ip6(self):
        """IPv6 routed from a member tunnel's BVI is not protected again"""
        self.routed_from_peer(IPv6)


class TestSonicExtL2ProtectionBond(SonicExtL2ProtectionBase):
    """sonic-ext l2-protection on a bond"""

    def setUp(self):
        super(TestSonicExtL2ProtectionBond, self).setUp()
        self.bond = VppBondInterface(self, mode=BOND_MODE_XOR)
        self.bond.add_vpp_config()
        self.bond.admin_up()
        self.bond.add_member_vpp_bond_interface(sw_if_index=self.pg3.sw_if_index)
        self.bond_port = VppBridgeDomainPort(self, self.bd, self.bond).add_vpp_config()
        VppL2FibEntry(
            self, self.bd, HOST2_MAC, self.bond, static_mac=1
        ).add_vpp_config()

    def tearDown(self):
        if self.bond is not None:
            self.bond_port.remove_vpp_config()
            self.bond.remove_vpp_config()
        super(TestSonicExtL2ProtectionBond, self).tearDown()

    def test_bond_link_down(self):
        """an active entry protects a bond with no member left"""
        self.protect(self.bond, active=False)
        self.expect_bridged(self.flows4(dst_mac=HOST2_MAC), self.pg3)

        # The last link goes: frames to the bond are lost until it is active
        self.bond.detach_vpp_bond_interface(sw_if_index=self.pg3.sw_if_index)
        self.expect_dropped(self.flows4(dst_mac=HOST2_MAC))

        self.protect(self.bond, active=True)
        self.expect_protected(self.flows4(dst_mac=HOST2_MAC))

    def test_bond_deleted(self):
        """a deleted bond loses its entry"""
        self.protect(self.bond, active=True)
        self.bond_port.remove_vpp_config()
        self.bond.remove_vpp_config()
        self.bond = None
        self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)


class TestSonicExtL2ProtectionBufmon(SonicExtL2ProtectionBase):
    """sonic-ext l2-protection and bufmon, which share the buffer callbacks"""

    extra_vpp_plugin_config = SonicExtL2ProtectionBase.extra_vpp_plugin_config + [
        "plugin",
        "bufmon_plugin.so",
        "{",
        "enable",
        "}",
    ]

    def test_bufmon(self):
        """an entry needs the side-band, which bufmon holds while it traces"""
        self.vapi.cli("set buffer traces on")
        try:
            with self.vapi.assert_negative_api_retval():
                rv = self.protect(self.pg1)
            self.assertEqual(rv.retval, RSRC_IN_USE)
            self.assertEqual(len(self.vapi.sonic_ext_l2_protection_dump()), 0)
        finally:
            self.vapi.cli("set buffer traces off")

        self.protect(self.pg1)
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli("set buffer traces on")
        self.expect_protected(self.flows4())

        # The last entry gives it back
        self.vapi.sonic_ext_l2_protection_del(sw_if_index=self.pg1.sw_if_index)
        self.vapi.cli("set buffer traces on")
        self.vapi.cli("set buffer traces off")


class TestSonicExtL2ProtectionStartupOff(SonicExtL2ProtectionBase):
    """sonic-ext l2-protection off in startup.conf"""

    extra_vpp_config = ["sonic-ext", "{", "l2-protection", "off", "}"]

    def test_startup_off(self):
        """l2-protection off at startup rejects entries"""
        self.assertFalse(self.feature_enabled())
        with self.vapi.assert_negative_api_retval():
            rv = self.protect(self.pg1)
        self.assertEqual(rv.retval, FEATURE_DISABLED)
        self.expect_bridged(self.flows4(), self.pg1)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
