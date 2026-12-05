#!/usr/bin/env python3
"""sonic-ext subnet-decap (SAI MP2MP tunnel termination) tests

An IP-in-IP packet whose outer source is in an entry's source prefix and whose
outer destination is in the entry's destination prefix -- a subnet behind pg2,
not one of our addresses -- is decapsulated as if received on the entry's
decap tunnel, and the inner packet is routed. Stock ipip only decapsulates
packets addressed to a tunnel's own address.

Encapsulated packets come in on pg0. Inner packets are routed to pg1. The
decap subnets are pg2's: without decap, the outer packet is routed to pg2.
"""

import ipaddress
import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_ipip_tun_interface import VppIpIpTunInterface
from vpp_neighbor import VppNeighbor
from vpp_papi_provider import CliFailedCommandError
from vpp_papi import VppEnum

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

# A burst reaches the subnet-decap node in one frame.
N_PKTS = 67
INNER_TTL = 34

TUNNEL_DECAP_COPY_ECN = 0x10

SRC4 = "20.20.20.0/24"
SRC6 = "fc01::/120"
SRC4_IN = "20.20.20.10"
SRC4_OUT = "30.30.30.10"
SRC6_IN = "fc01::10"
SRC6_OUT = "fc01::10:10"
REMOTE_MAC = "02:00:00:00:02:c8"
# Remote ends of the decap tunnels; decap never sends to them.
TUN_DST = ["10.255.0.1", "10.255.0.2", "10.255.0.3"]


class SonicExtSubnetDecapBase(VppTestCase):
    """sonic-ext subnet-decap test base"""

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
        super(SonicExtSubnetDecapBase, cls).setUpClass()
        cls.create_pg_interfaces(range(3))

    def setUp(self):
        super(SonicExtSubnetDecapBase, self).setUp()
        # Static neighbors: sonic-ext nd-punt, on by default, hands neighbor
        # discovery to the host tap, which the tests don't have.
        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.config_ip6()
            i.disable_ipv6_ra()
            for remote_ip in (i.remote_ip4, i.remote_ip6):
                VppNeighbor(
                    self, i.sw_if_index, i.remote_mac, remote_ip, is_static=True
                ).add_vpp_config()

        self.subnet4 = str(
            ipaddress.ip_interface(
                "%s/%d" % (self.pg2.local_ip4, self.pg2.local_ip4_prefix_len)
            ).network
        )
        self.subnet6 = str(
            ipaddress.ip_interface(
                "%s/%d" % (self.pg2.local_ip6, self.pg2.local_ip6_prefix_len)
            ).network
        )
        net4 = ipaddress.ip_network(self.subnet4)
        net6 = ipaddress.ip_network(self.subnet6)
        # Hosts in the subnet: one in its upper half, one in its lower half.
        self.host4_hi = str(net4[200])
        self.host4_lo = str(net4[10])
        self.host6 = str(net6[0x200])
        for host in (self.host4_hi, self.host4_lo, self.host6):
            VppNeighbor(
                self, self.pg2.sw_if_index, REMOTE_MAC, host, is_static=True
            ).add_vpp_config()

        self.tun = self.add_decap_tunnel(TUN_DST[0])
        self.entries = []

    def tearDown(self):
        for args in list(self.entries):
            self.del_entry(*args)
        super(SonicExtSubnetDecapBase, self).tearDown()
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()

    # -- helpers -------------------------------------------------------------

    def add_decap_tunnel(self, dst):
        """A decap-only tunnel with no address: only its sw_if_index matters
        to the node, and the entry enables IP on it."""
        tun = VppIpIpTunInterface(self, self.pg0, self.pg0.local_ip4, dst)
        tun.add_vpp_config()
        tun.admin_up()
        return tun

    def add_entry(self, dst, src, tun=None, flags=0):
        tun = tun or self.tun
        self.vapi.sonic_ext_subnet_decap_add_del(
            is_add=1,
            table_id=0,
            dst=dst,
            src=src,
            sw_if_index=tun.sw_if_index,
            flags=flags,
        )
        if (dst, src) not in self.entries:
            self.entries.append((dst, src))

    def del_entry(self, dst, src):
        self.vapi.sonic_ext_subnet_decap_add_del(
            is_add=0, table_id=0, dst=dst, src=src, sw_if_index=0, flags=0
        )
        self.entries.remove((dst, src))

    def dump(self):
        return {
            (str(d.dst), str(d.src)): (d.sw_if_index, int(d.flags))
            for d in self.vapi.sonic_ext_subnet_decap_dump()
        }

    def feature_enabled(self):
        return self.vapi.sonic_ext_feature_get(feature="subnet-decap").enabled

    def rx_packets(self, sw_if_index):
        return sum(
            thread[sw_if_index]["packets"]
            for thread in self.statistics.get_counter("/if/rx")
        )

    def err(self, af, name):
        return self.statistics.get_err_counter(
            "/err/sonic-ext-%s-subnet-decap/%s" % (af, name)
        )

    def inner4(self, tos=0):
        return (
            IP(src="1.1.1.1", dst=self.pg1.remote_ip4, ttl=INNER_TTL, tos=tos)
            / UDP(sport=1234, dport=4321)
            / (b"\xa5" * 64)
        )

    def inner6(self, tc=0):
        return (
            IPv6(src="1::1", dst=self.pg1.remote_ip6, hlim=INNER_TTL, tc=tc)
            / UDP(sport=1234, dport=4321)
            / (b"\xa5" * 64)
        )

    def o4(self, src, dst, inner, tos=0, flags=0):
        return (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=src, dst=dst, ttl=64, tos=tos, flags=flags)
            / inner
        )

    def o6(self, src, dst, inner, tc=0):
        return (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IPv6(src=src, dst=dst, hlim=64, tc=tc)
            / inner
        )

    def expect_decapped4(self, pkt):
        rx = self.send_and_expect(self.pg0, N_PKTS * [pkt], self.pg1)
        for p in rx:
            self.assert_packet_checksums_valid(p)
            self.assertEqual(p[IP].src, "1.1.1.1")
            self.assertEqual(p[IP].dst, self.pg1.remote_ip4)
            self.assertEqual(p[IP].ttl, INNER_TTL - 1)
            self.assertNotIn(IP, p[IP].payload)
        return rx

    def expect_decapped6(self, pkt):
        rx = self.send_and_expect(self.pg0, N_PKTS * [pkt], self.pg1)
        for p in rx:
            self.assertEqual(p[IPv6].src, "1::1")
            self.assertEqual(p[IPv6].dst, self.pg1.remote_ip6)
            self.assertEqual(p[IPv6].hlim, INNER_TTL - 1)
            self.assertNotIn(IPv6, p[IPv6].payload)
        return rx

    def expect_routed4(self, pkt, dst_if):
        """The outer packet is routed like any other, unchanged but its TTL."""
        rx = self.send_and_expect(self.pg0, N_PKTS * [pkt], dst_if)
        for p in rx:
            self.assert_packet_checksums_valid(p)
            self.assertEqual(p[IP].src, pkt[IP].src)
            self.assertEqual(p[IP].dst, pkt[IP].dst)
            self.assertEqual(p[IP].ttl, pkt[IP].ttl - 1)
            self.assertEqual(p[IP].proto, pkt[IP].proto)
        return rx

    def expect_routed6(self, pkt, dst_if):
        rx = self.send_and_expect(self.pg0, N_PKTS * [pkt], dst_if)
        for p in rx:
            self.assertEqual(p[IPv6].src, pkt[IPv6].src)
            self.assertEqual(p[IPv6].dst, pkt[IPv6].dst)
            self.assertEqual(p[IPv6].hlim, pkt[IPv6].hlim - 1)
            self.assertEqual(p[IPv6].nh, pkt[IPv6].nh)
        return rx


class TestSonicExtSubnetDecap(SonicExtSubnetDecapBase):
    """sonic-ext subnet-decap"""

    def test_feature_default_enabled(self):
        """subnet-decap is a SAIVPP-owned feature, on by default"""
        self.assertTrue(self.feature_enabled())

    def test_no_entry(self):
        """without an entry the outer packet is routed to the subnet"""
        self.expect_routed4(
            self.o4(SRC4_IN, self.host4_hi, self.inner4()), self.pg2
        )

    def test_4o4(self):
        """IPv4-in-IPv4 to a subnet host is decapsulated and routed"""
        self.add_entry(self.subnet4, SRC4)
        rx_before = self.rx_packets(self.tun.sw_if_index)
        decapped = self.err("ip4", "decapsulated")

        self.expect_decapped4(self.o4(SRC4_IN, self.host4_hi, self.inner4()))

        self.assertEqual(self.rx_packets(self.tun.sw_if_index), rx_before + N_PKTS)
        self.assertEqual(self.err("ip4", "decapsulated"), decapped + N_PKTS)

    def test_6o4(self):
        """IPv6-in-IPv4 is decapsulated and routed"""
        self.add_entry(self.subnet4, SRC4)
        self.expect_decapped6(self.o4(SRC4_IN, self.host4_hi, self.inner6()))

    def test_6o6(self):
        """IPv6-in-IPv6 to a subnet host is decapsulated and routed"""
        self.add_entry(self.subnet6, SRC6)
        self.expect_decapped6(self.o6(SRC6_IN, self.host6, self.inner6()))

    def test_4o6(self):
        """IPv4-in-IPv6 is decapsulated and routed"""
        self.add_entry(self.subnet6, SRC6)
        self.expect_decapped4(self.o6(SRC6_IN, self.host6, self.inner4()))

    def test_saivpp_decap_tunnel(self):
        """decap on the MP2P tunnels SAIVPP creates, of a placeholder source"""
        mp2p = VppEnum.vl_api_tunnel_mode_t.TUNNEL_API_MODE_MP2P
        with self.assertRaises(Exception):
            VppIpIpTunInterface(
                self, self.pg0, "0.0.0.0", "0.0.0.0", mode=mp2p
            ).add_vpp_config()

        tun4 = VppIpIpTunInterface(self, self.pg0, "0.0.0.1", "0.0.0.0", mode=mp2p)
        tun4.add_vpp_config()
        tun4.admin_up()
        tun6 = VppIpIpTunInterface(self, self.pg0, "::1", "::", mode=mp2p)
        tun6.add_vpp_config()
        tun6.admin_up()
        self.add_entry(self.subnet4, SRC4, tun=tun4)
        self.add_entry(self.subnet6, SRC6, tun=tun6)

        self.expect_decapped4(self.o4(SRC4_IN, self.host4_hi, self.inner4()))
        self.expect_decapped6(self.o4(SRC4_IN, self.host4_hi, self.inner6()))
        self.expect_decapped6(self.o6(SRC6_IN, self.host6, self.inner6()))
        self.expect_decapped4(self.o6(SRC6_IN, self.host6, self.inner4()))

    def test_source_miss(self):
        """a source outside the source prefix is routed to the subnet"""
        self.add_entry(self.subnet4, SRC4)
        self.add_entry(self.subnet6, SRC6)
        no_match = self.err("ip4", "IP-in-IP, no subnet decap entry")

        self.expect_routed4(
            self.o4(SRC4_OUT, self.host4_hi, self.inner4()), self.pg2
        )
        self.expect_routed6(self.o6(SRC6_OUT, self.host6, self.inner6()), self.pg2)

        self.assertEqual(
            self.err("ip4", "IP-in-IP, no subnet decap entry"), no_match + N_PKTS
        )

    def test_destination_miss(self):
        """a destination outside the subnet is routed as is"""
        self.add_entry(self.subnet4, SRC4)
        self.expect_routed4(
            self.o4(SRC4_IN, self.pg1.remote_ip4, self.inner4()), self.pg1
        )

    def test_not_ip_in_ip(self):
        """a non IP-in-IP packet matching an entry is routed as is"""
        self.add_entry(self.subnet4, SRC4)
        pkt = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=SRC4_IN, dst=self.host4_hi, ttl=64)
            / UDP(sport=1234, dport=4321)
            / (b"\xa5" * 64)
        )
        self.expect_routed4(pkt, self.pg2)

    def test_overlap(self):
        """the longest destination prefix wins, then the longest source"""
        tun_vip = self.add_decap_tunnel(TUN_DST[1])
        tun_src = self.add_decap_tunnel(TUN_DST[2])
        net4 = ipaddress.ip_network(self.subnet4)
        upper = str(list(net4.subnets(prefixlen_diff=1))[1])

        self.add_entry(self.subnet4, SRC4)
        self.add_entry(upper, SRC4, tun=tun_vip)
        self.add_entry(self.subnet4, "20.20.20.0/28", tun=tun_src)

        def rx_counts():
            return [
                self.rx_packets(t.sw_if_index) for t in (self.tun, tun_vip, tun_src)
            ]

        before = rx_counts()
        self.expect_decapped4(self.o4(SRC4_IN, self.host4_hi, self.inner4()))
        self.assertEqual(rx_counts(), [before[0], before[1] + N_PKTS, before[2]])

        before = rx_counts()
        self.expect_decapped4(self.o4(SRC4_IN, self.host4_lo, self.inner4()))
        self.assertEqual(rx_counts(), [before[0], before[1], before[2] + N_PKTS])

        before = rx_counts()
        self.expect_decapped4(self.o4("20.20.20.100", self.host4_lo, self.inner4()))
        self.assertEqual(rx_counts(), [before[0] + N_PKTS, before[1], before[2]])

    def test_ecn(self):
        """the outer ECN is copied only with the decap-copy-ecn flag"""
        pkt = self.o4(SRC4_IN, self.host4_hi, self.inner4(tos=0x08), tos=0x03)

        self.add_entry(self.subnet4, SRC4)
        for p in self.expect_decapped4(pkt):
            self.assertEqual(p[IP].tos, 0x08)

        self.add_entry(self.subnet4, SRC4, flags=TUNNEL_DECAP_COPY_ECN)
        for p in self.expect_decapped4(pkt):
            self.assertEqual(p[IP].tos, 0x0B)

        self.add_entry(self.subnet6, SRC6, flags=TUNNEL_DECAP_COPY_ECN)
        pkt6 = self.o6(SRC6_IN, self.host6, self.inner6(tc=0x08), tc=0x03)
        for p in self.expect_decapped6(pkt6):
            self.assertEqual(p[IPv6].tc, 0x0B)

    def test_outer_fragment(self):
        """an outer fragment is dropped"""
        self.add_entry(self.subnet4, SRC4)
        before = self.err("ip4", "outer fragment, dropped")
        self.send_and_assert_no_replies(
            self.pg0,
            N_PKTS * [self.o4(SRC4_IN, self.host4_hi, self.inner4(), flags="MF")],
        )
        self.assertEqual(self.err("ip4", "outer fragment, dropped"), before + N_PKTS)

    def test_outer_fragment6(self):
        """an outer IPv6 fragment, first or not, is dropped"""
        self.add_entry(self.subnet6, SRC6)
        first = self.o6(
            SRC6_IN,
            self.host6,
            IPv6ExtHdrFragment(nh=4, m=1, offset=0, id=1) / self.inner4(),
        )
        later = self.o6(
            SRC6_IN,
            self.host6,
            IPv6ExtHdrFragment(nh=41, m=0, offset=8, id=2) / (b"\xa5" * 64),
        )
        before = self.err("ip6", "outer fragment, dropped")
        self.send_and_assert_no_replies(self.pg0, N_PKTS * [first] + N_PKTS * [later])
        self.assertEqual(
            self.err("ip6", "outer fragment, dropped"), before + 2 * N_PKTS
        )

        self.expect_routed6(
            self.o6(
                SRC6_OUT,
                self.host6,
                IPv6ExtHdrFragment(nh=41, m=1, id=3) / self.inner6(),
            ),
            self.pg2,
        )

    def test_bad_inner(self):
        """an inner header of the wrong IP version is dropped"""
        self.add_entry(self.subnet4, SRC4)
        before = self.err("ip4", "bad inner header, dropped")
        pkt = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=SRC4_IN, dst=self.host4_hi, ttl=64, proto=4)
            / (b"\x60" + b"\x00" * 39)
        )
        self.send_and_assert_no_replies(self.pg0, N_PKTS * [pkt])
        self.assertEqual(
            self.err("ip4", "bad inner header, dropped"), before + N_PKTS
        )

    def test_ip_not_enabled(self):
        """IP-in-IP on an interface without IP enabled is dropped, not decapsulated"""
        self.add_entry(self.subnet4, SRC4)
        self.add_entry(self.subnet6, SRC6)
        decapped4 = self.err("ip4", "decapsulated")
        decapped6 = self.err("ip6", "decapsulated")
        self.pg0.unconfig_ip4()
        self.pg0.unconfig_ip6()
        try:
            self.send_and_assert_no_replies(
                self.pg0,
                N_PKTS * [self.o4(SRC4_IN, self.host4_hi, self.inner4())]
                + N_PKTS * [self.o6(SRC6_IN, self.host6, self.inner6())],
            )
        finally:
            self.pg0.config_ip4()
            self.pg0.config_ip6()
        self.assertEqual(self.err("ip4", "decapsulated"), decapped4)
        self.assertEqual(self.err("ip6", "decapsulated"), decapped6)

    def test_inner_past_outer(self):
        """an inner packet running past the outer one is dropped"""
        self.add_entry(self.subnet4, SRC4)
        inner = self.inner4()
        pkt = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=SRC4_IN, dst=self.host4_hi, ttl=64, proto=4, len=20 + 40)
            / inner
        )
        before = self.err("ip4", "bad inner header, dropped")
        self.send_and_assert_no_replies(self.pg0, N_PKTS * [pkt])
        self.assertEqual(
            self.err("ip4", "bad inner header, dropped"), before + N_PKTS
        )

    def test_bad_outer_length(self):
        """an outer IPv6 payload length past the packet is dropped"""
        self.add_entry(self.subnet6, SRC6)
        inner = self.inner6()
        pkt = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IPv6(src=SRC6_IN, dst=self.host6, hlim=64, nh=41, plen=len(inner) + 100)
            / inner
        )
        before = self.err("ip6", "bad outer length, dropped")
        self.send_and_assert_no_replies(self.pg0, N_PKTS * [pkt])
        self.assertEqual(
            self.err("ip6", "bad outer length, dropped"), before + N_PKTS
        )

    def test_trailing_bytes(self):
        """bytes past the outer packet are not forwarded with the inner one"""
        self.add_entry(self.subnet4, SRC4)
        inner = bytes(self.inner4())
        pkt = (
            Ether(dst=self.pg0.local_mac, src=self.pg0.remote_mac)
            / IP(src=SRC4_IN, dst=self.host4_hi, ttl=64, proto=4, len=20 + len(inner))
            / (inner + b"\x5a" * 30)
        )
        for p in self.expect_decapped4(pkt):
            self.assertEqual(len(p), len(Ether()) + len(inner))

    def test_add_replace_del_dump(self):
        """entries are added, replaced, dumped and deleted"""
        tun2 = self.add_decap_tunnel(TUN_DST[1])
        self.add_entry(self.subnet4, SRC4)
        self.add_entry(self.subnet6, SRC6, flags=TUNNEL_DECAP_COPY_ECN)
        self.assertEqual(
            self.dump(),
            {
                (self.subnet4, SRC4): (self.tun.sw_if_index, 0),
                (self.subnet6, SRC6): (self.tun.sw_if_index, TUNNEL_DECAP_COPY_ECN),
            },
        )

        # A repeated add replaces the tunnel and flags.
        self.add_entry(self.subnet4, SRC4, tun=tun2, flags=TUNNEL_DECAP_COPY_ECN)
        self.assertEqual(
            self.dump()[(self.subnet4, SRC4)],
            (tun2.sw_if_index, TUNNEL_DECAP_COPY_ECN),
        )

        # Host bits of a prefix are ignored.
        self.vapi.sonic_ext_subnet_decap_add_del(
            is_add=0,
            table_id=0,
            dst=self.host4_hi + "/" + self.subnet4.split("/")[1],
            src=SRC4,
            sw_if_index=0,
            flags=0,
        )
        self.entries.remove((self.subnet4, SRC4))
        self.del_entry(self.subnet6, SRC6)
        self.assertEqual(self.dump(), {})

        # With the last entry gone, the packet is routed to the subnet again.
        self.expect_routed4(
            self.o4(SRC4_IN, self.host4_hi, self.inner4()), self.pg2
        )

    def test_invalid(self):
        """invalid entries and deletes are rejected"""
        with self.assertRaises(Exception):
            self.vapi.sonic_ext_subnet_decap_add_del(
                is_add=1,
                table_id=0,
                dst=self.subnet4,
                src=SRC6,
                sw_if_index=self.tun.sw_if_index,
                flags=0,
            )
        with self.assertRaises(Exception):
            self.vapi.sonic_ext_subnet_decap_add_del(
                is_add=1,
                table_id=4242,
                dst=self.subnet4,
                src=SRC4,
                sw_if_index=self.tun.sw_if_index,
                flags=0,
            )
        with self.assertRaises(Exception):
            self.vapi.sonic_ext_subnet_decap_add_del(
                is_add=1,
                table_id=0,
                dst=self.subnet4,
                src=SRC4,
                sw_if_index=0xFFFF,
                flags=0,
            )
        with self.assertRaises(Exception):
            self.vapi.sonic_ext_subnet_decap_add_del(
                is_add=0, table_id=0, dst=self.subnet4, src=SRC4, sw_if_index=0,
                flags=0,
            )
        self.assertEqual(self.dump(), {})

    def test_deleted_tunnel(self):
        """deleting a decap tunnel deletes its entries"""
        tun2 = self.add_decap_tunnel(TUN_DST[1])
        self.add_entry(self.subnet4, SRC4, tun=tun2)
        tun2.remove_vpp_config()
        self.entries.remove((self.subnet4, SRC4))
        self.assertEqual(self.dump(), {})
        self.expect_routed4(
            self.o4(SRC4_IN, self.host4_hi, self.inner4()), self.pg2
        )

    def test_cli(self):
        """entries are added and deleted by the CLI"""
        plen = self.subnet4.split("/")[1]
        self.vapi.cli(
            "sonic-ext subnet-decap add dst %s/%s src %s via %s decap-copy-ecn"
            % (self.host4_hi, plen, SRC4, self.tun.name)
        )
        self.vapi.cli(
            "sonic-ext subnet-decap add dst %s src %s via %s"
            % (self.subnet6, SRC6, self.tun.name)
        )
        self.assertEqual(
            self.dump(),
            {
                (self.subnet4, SRC4): (self.tun.sw_if_index, TUNNEL_DECAP_COPY_ECN),
                (self.subnet6, SRC6): (self.tun.sw_if_index, 0),
            },
        )
        self.assertIn(self.subnet4, self.vapi.cli("show sonic-ext subnet-decap"))

        self.vapi.cli(
            "sonic-ext subnet-decap add dst %s src ::/0 via %s"
            % (self.subnet6, self.tun.name)
        )
        self.assertIn("src ::/0", self.vapi.cli("show sonic-ext subnet-decap"))
        self.vapi.cli("sonic-ext subnet-decap del dst %s src ::/0" % self.subnet6)

        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli(
                "sonic-ext subnet-decap add dst %s/33 src %s via %s"
                % (self.host4_hi, SRC4, self.tun.name)
            )

        self.vapi.cli("sonic-ext subnet-decap del dst %s src %s" % (self.subnet4, SRC4))
        self.vapi.cli("sonic-ext subnet-decap del dst %s src %s" % (self.subnet6, SRC6))
        self.assertEqual(self.dump(), {})


class TestSonicExtSubnetDecapStartupOff(SonicExtSubnetDecapBase):
    """sonic-ext subnet-decap off in startup.conf"""

    extra_vpp_config = ["sonic-ext", "{", "subnet-decap", "off", "}"]

    def test_startup_off(self):
        """subnet-decap off at startup leaves IP-in-IP routed as is"""
        self.assertFalse(self.feature_enabled())
        self.vapi.sonic_ext_subnet_decap_add_del(
            is_add=1,
            table_id=0,
            dst=self.subnet4,
            src=SRC4,
            sw_if_index=self.tun.sw_if_index,
            flags=0,
        )
        self.assertEqual(self.dump(), {})
        self.expect_routed4(
            self.o4(SRC4_IN, self.host4_hi, self.inner4()), self.pg2
        )


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
