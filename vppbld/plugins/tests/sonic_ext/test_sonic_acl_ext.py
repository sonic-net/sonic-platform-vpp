#!/usr/bin/env python3
"""sonic-ext ACL rule extensions: outer-VLAN and ingress-port qualifiers.

Rules carry a SONiC extension through sonic_acl_add_replace and are matched
by the ACL plugin's rule extension hooks (patch 0016). Covers VLAN
collisions and masks on the hash path, inherited ingress-port scope on
bridged sub-interfaces, hash/linear lookup selection, tuplemerge collision
splits, bind-time validation and the dump.
"""

import os
import re
import unittest
from ipaddress import ip_address, ip_network

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import Dot1Q, Dot1AD, Ether
from scapy.layers.vxlan import VXLAN
from scapy.packet import Raw

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase

NO_INDEX = 0xFFFFFFFF

# sonic_ext_acl.api
SONIC_ACL_EXT_IN_PORT = 0x1
SONIC_ACL_EXT_OUTER_VLAN = 0x2
SONIC_ACL_EXT_SET_INNER_SRC_MAC = 0x8

VNET_API_ERROR_INVALID_VALUE = -7
VNET_API_ERROR_FEATURE_DISABLED = -30
VNET_API_ERROR_UNSUPPORTED = -126


class SonicAclExtCase(VppTestCase):
    """Shared setup and helpers for the SONiC ACL extension tests."""

    vpp_worker_count = 0
    extra_vpp_plugin_config = [
        "plugin", "acl_plugin.so", "{", "enable", "}",
        "plugin", "linux_cp_plugin.so", "{", "enable", "}",
        "plugin", "sonic_ext_plugin.so", "{", "enable", "}",
    ]

    @classmethod
    def setUpClass(cls):
        # run_tests.py supplies cores; also support direct VppTestRunner use.
        if not cls.cpus:
            cls.assign_cores([[min(os.sched_getaffinity(0))]])
        super().setUpClass()

    def setUp(self):
        super().setUp()
        self.api = self.vapi.papi
        self.stats = self.statistics
        self.bridge_domains = set()
        self.bridged_interfaces = set()
        self.bound_interfaces = set()
        self.acls = set()
        self.subinterfaces = []
        self.addresses = []
        self.neighbors = []
        self.created_pg_interfaces = []
        self.cleaning = False
        self.cleaned = False
        # Cleanup also runs when a test assertion or subsequent setup fails.
        self.addCleanup(self.cleanup_config)
        self.create_pg_interfaces(range(3))
        self.created_pg_interfaces = list(self.pg_interfaces)
        self.pgs = [interface.sw_if_index for interface in self.pg_interfaces]
        for i, interface in enumerate(self.pg_interfaces):
            interface.admin_up()
            self.rpc("sw_interface_set_mac_address",
                     sw_if_index=interface.sw_if_index,
                     mac_address=f"02:00:00:00:00:{i + 1:02x}")
        self.cli("set acl-plugin use-hash-acl-matching 1")
        self.rpc("acl_stats_intf_counters_enable", enable=1)

    def tearDown(self):
        # Leave the framework's diagnostics in place before removing raw API
        # objects. unittest then runs cleanup_config before the next method.
        super().tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.cli("show acl-plugin acl"))
        self.logger.info(self.cli("show acl-plugin interface"))
        self.logger.info(self.cli("show sonic-ext acl-ext"))

    def rpc(self, name, **kwargs):
        reply = getattr(self.api, name)(**kwargs)
        self.assertEqual(reply.retval, 0, (name, kwargs, reply))
        if self.cleaning:
            return reply
        if name == "sonic_acl_add_replace":
            self.acls.add(reply.acl_index)
        elif name == "acl_interface_set_acl_list":
            self.bound_interfaces.add(kwargs["sw_if_index"])
        elif name in ("create_subif", "create_vlan_subif"):
            self.subinterfaces.append(reply.sw_if_index)
        elif name == "bridge_domain_add_del_v2" and kwargs.get("is_add", 1):
            self.bridge_domains.add(kwargs["bd_id"])
        elif name == "sw_interface_set_l2_bridge":
            if kwargs.get("enable", 1):
                self.bridged_interfaces.add(kwargs["rx_sw_if_index"])
            else:
                self.bridged_interfaces.discard(kwargs["rx_sw_if_index"])
        elif name == "sw_interface_add_del_address" and kwargs.get("is_add", 1):
            self.addresses.append((kwargs["sw_if_index"], kwargs["prefix"]))
        elif name == "ip_neighbor_add_del" and kwargs.get("is_add", 1):
            self.neighbors.append(dict(kwargs["neighbor"]))
        return reply

    def cli(self, command):
        return self.vapi.cli(command)

    def cleanup_config(self):
        if self.cleaned or self.vpp_dead:
            return
        self.cleaning = True
        errors = []

        def remove(name, **kwargs):
            try:
                self.rpc(name, **kwargs)
            except Exception as error:
                errors.append(f"{name} {kwargs}: {error}")

        # One cleanup pass uses current objects, not historical VLAN moves:
        # detach policies before deleting ACLs, detach members before BDs,
        # and delete all children before their packet-generator parents.
        for interface in sorted(self.bound_interfaces):
            remove("acl_interface_set_acl_list", sw_if_index=interface,
                   n_input=0, count=0, acls=[])
        for acl in sorted(self.acls, reverse=True):
            remove("acl_del", acl_index=acl)
        for neighbor in reversed(self.neighbors):
            remove("ip_neighbor_add_del", is_add=0, neighbor=neighbor)
        for interface, prefix in reversed(self.addresses):
            remove("sw_interface_add_del_address", sw_if_index=interface,
                   is_add=0, prefix=prefix)
        for interface in sorted(self.bridged_interfaces):
            remove("sw_interface_set_l2_bridge", rx_sw_if_index=interface,
                   bd_id=0, enable=0)
        for interface in reversed(self.subinterfaces):
            remove("sw_interface_set_flags", sw_if_index=interface, flags=0)
            remove("delete_subif", sw_if_index=interface)
        for vlan in sorted(self.bridge_domains, reverse=True):
            remove("bridge_domain_add_del_v2", bd_id=vlan, is_add=0)
        for interface in reversed(self.created_pg_interfaces):
            try:
                interface.admin_down()
                interface.remove_vpp_config()
            except Exception as error:
                errors.append(f"remove {interface.name}: {error}")
        remove("acl_stats_intf_counters_enable", enable=0)
        self.cleaned = True
        self.assertEqual(errors, [], "VPP configuration cleanup failed")
        # Every extension entry is released with its rule.
        self.assertIn("extended rules: 0", self.cli("show sonic-ext acl-ext"))

    def bridge(self, interfaces, vlan=100):
        if vlan not in self.bridge_domains:
            self.rpc("bridge_domain_add_del_v2", bd_id=vlan, is_add=1,
                     flood=1, uu_flood=1, learn=0, forward=1)
            self.bridge_domains.add(vlan)
        for interface in interfaces:
            self.rpc("sw_interface_set_l2_bridge", rx_sw_if_index=interface,
                     bd_id=vlan, enable=1)

    def child(self, parent, vlan=100, dot1ad=False):
        # A single outer tag classification without exact-match also accepts
        # QinQ. POP_1 must leave the inner customer tag intact.
        child = self.rpc("create_subif", sw_if_index=parent, sub_id=vlan,
                         outer_vlan_id=vlan, sub_if_flags=2 | (8 if dot1ad else 0))
        self.rpc("sw_interface_set_flags", sw_if_index=child.sw_if_index, flags=1)
        self.rpc("l2_interface_vlan_tag_rewrite", sw_if_index=child.sw_if_index,
                 vtr_op=3, push_dot1q=not dot1ad)
        return child.sw_if_index

    def rule(self, vlan=0, mask=0, action=1, ipv6=False, in_port=None, src=None):
        flags = (SONIC_ACL_EXT_OUTER_VLAN if mask else 0) | \
                (SONIC_ACL_EXT_IN_PORT if in_port is not None else 0)
        return dict(
            rule=dict(is_permit=action,
                      src_prefix=src or ("::/0" if ipv6 else "0.0.0.0/0"),
                      dst_prefix="::/0" if ipv6 else "0.0.0.0/0", proto=0,
                      srcport_or_icmptype_last=65535,
                      dstport_or_icmpcode_last=65535),
            ext=dict(flags=flags, outer_vlan_id=vlan, outer_vlan_id_mask=mask,
                     in_sw_if_index=in_port or 0))

    def add_replace(self, rules, index=NO_INDEX):
        return self.api.sonic_acl_add_replace(acl_index=index, count=len(rules),
                                              r=rules, tag="sonic-acl-ext")

    def acl(self, rules, index=NO_INDEX):
        return self.rpc("sonic_acl_add_replace", acl_index=index, count=len(rules),
                        r=rules, tag="sonic-acl-ext").acl_index

    def bind(self, interface, acl, ingress=True):
        self.rpc("acl_interface_set_acl_list", sw_if_index=interface,
                 n_input=int(ingress), count=1, acls=[acl])

    def ext_of(self, acl, rule=0):
        return self.api.sonic_acl_dump(acl_index=acl)[0].r[rule].ext

    def packet(self, ipv6=False, tags=(), dot1ad=False, fragment=False,
               routed=False, src=None):
        packet = Ether(src="02:00:00:00:10:01",
                       dst="02:00:00:00:00:01" if routed else "02:00:00:00:10:02")
        for i, vlan in enumerate(tags):
            packet /= Dot1AD(vlan=vlan) if dot1ad and i == 0 else Dot1Q(vlan=vlan)
        packet /= (IPv6(src="2001:db8:1::2", dst="2001:db8:2::2") if ipv6
                   else IP(src="192.0.2.2", dst="198.51.100.2"))
        if fragment:
            if ipv6:
                packet /= IPv6ExtHdrFragment(nh=17, offset=1, id=1)
            else:
                packet[IP].frag = 1
                packet[IP].proto = 17
            packet /= Raw(b"fragment payload" * 4)
        else:
            packet /= UDP(sport=12345, dport=23456) / Raw(b"ACL VLAN regression" * 3)
        if src:
            packet[IPv6 if ipv6 else IP].src = src
        return packet

    def transmit(self, packet, expect=1, dst_pg=1):
        self.pg0.add_stream([packet])
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        destination = self.pg_interfaces[dst_pg]
        if expect:
            return destination.get_capture(expect, timeout=1)
        destination.assert_nothing_captured(timeout=0.05)
        return []

    def counter(self, acl, rule):
        return self.stats[f"/acl/{acl}/matches"][:, rule].sum_packets()

    def hash_hits(self, acl, rule):
        # Only the hash matcher increments this applied-entry hitcount. The
        # normal ACL rule counter below increments on either lookup path.
        dump = self.cli("show acl-plugin tables applied")
        matches = re.findall(
            rf"\bacl\s+{acl}\s+rule\s+{rule}\b[^\n]*\bhitcount\s+(\d+)", dump
        )
        self.assertTrue(matches, (acl, rule, dump))
        return sum(map(int, matches))

    def check_lookup(self, acl, rule, packet, hashed, expect=1):
        before_hash = self.hash_hits(acl, rule)
        before_rule = self.counter(acl, rule)
        captured = self.transmit(packet, expect=expect)
        self.assertEqual(self.counter(acl, rule) - before_rule, 1)
        self.assertEqual(self.hash_hits(acl, rule) - before_hash, int(hashed))
        return captured


@unittest.skipIf("acl" in config.excluded_plugins, "Exclude ACL plugin tests")
@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
@unittest.skipIf("sonic_ext" in config.excluded_plugins, "Exclude sonic-ext plugin tests")
@unittest.skipIf("vxlan" in config.excluded_plugins, "Exclude VXLAN plugin tests")
class TestSonicVxlanAcl(SonicAclExtCase):
    """Match VXLAN inner headers and rewrite only the winning permit rule."""

    extra_vpp_plugin_config = SonicAclExtCase.extra_vpp_plugin_config + [
        "plugin", "vxlan_plugin.so", "{", "enable", "}",
    ]
    port = 47890
    original_mac = "02:00:00:00:20:01"
    rewrite_mac = "02:00:00:00:20:09"

    def add_listener(self, ipv6):
        tunnel = dict(src_address="2001:db8:3::1" if ipv6 else "203.0.113.1",
                      dst_address="2001:db8:3::2" if ipv6 else "203.0.113.2",
                      src_port=self.port, dst_port=self.port, vni=1,
                      mcast_sw_if_index=NO_INDEX, decap_next_index=NO_INDEX)
        self.rpc("vxlan_add_del_tunnel_v3", is_add=1, **tunnel)
        self.addCleanup(self.rpc, "vxlan_add_del_tunnel_v3", is_add=0, **tunnel)

    def rewrite_rule(self, ipv6=False):
        rule = self.rule(ipv6=ipv6, src="2001:db8:4::/64" if ipv6 else "10.1.0.0/16")
        rule["rule"]["dst_prefix"] = "2001:db8:5::/64" if ipv6 else "10.2.0.0/16"
        rule["ext"] = dict(flags=SONIC_ACL_EXT_SET_INNER_SRC_MAC, tunnel_vni=0x12345,
                           tunnel_vni_mask=0xFFFFF0, inner_src_mac=self.rewrite_mac)
        return rule

    def vxlan_packet(self, outer_ip6, inner_ip6=False, vni=0x12349, inner_dst=None,
                     dport=None, udp_checksum=None):
        datagram = self.packet(outer_ip6)[Ether]
        datagram[UDP].remove_payload()
        datagram[UDP].dport = self.port if dport is None else dport
        datagram[UDP].chksum = udp_checksum
        datagram /= VXLAN(flags=0x08, vni=vni)
        datagram /= Ether(src=self.original_mac, dst="02:00:00:00:20:02") / Dot1Q(vlan=17)
        if inner_ip6:
            datagram /= IPv6(src="2001:db8:4::1", dst=inner_dst or "2001:db8:5::2")
        else:
            datagram /= IP(src="10.1.0.1", dst=inner_dst or "10.2.0.1")
        return datagram / UDP() / Raw(b"VXLAN inner ACL rewrite")

    def assert_vxlan_source(self, packet, expected):
        original_checksum = packet[UDP].chksum
        self.assertEqual(VXLAN(bytes(packet[UDP].payload))[Ether].src, expected)
        if original_checksum:
            del packet[UDP].chksum
            self.assertEqual(Ether(bytes(packet))[UDP].chksum, original_checksum)

    def test_rewrite_matches_inner_prefixes_and_vni(self):
        self.bridge(self.pgs[:2])
        for outer_ip6 in (False, True):
            self.add_listener(outer_ip6)

        rules = [self.rewrite_rule(), self.rewrite_rule(ipv6=True),
                 self.rule(), self.rule(ipv6=True)]
        acl = self.acl(rules)
        self.bind(self.pgs[1], acl, ingress=False)
        ext = self.ext_of(acl)
        self.assertEqual(ext.tunnel_vni, 0x12340)
        self.assertEqual(ext.tunnel_vni_mask, 0xFFFFF0)
        self.assertEqual(str(ext.inner_src_mac), self.rewrite_mac)

        for hashed in (True, False):
            self.cli(f"set acl-plugin use-hash-acl-matching {int(hashed)}")
            for outer_ip6 in (False, True):
                for inner_ip6 in (False, True):
                    packet = self.vxlan_packet(outer_ip6, inner_ip6)
                    captured = self.check_lookup(acl, int(inner_ip6), packet, hashed)
                    self.assert_vxlan_source(captured[0], self.rewrite_mac)

                for packet in (
                    self.vxlan_packet(outer_ip6, vni=0x12350),
                    self.vxlan_packet(outer_ip6, inner_dst="10.3.0.1"),
                    self.vxlan_packet(outer_ip6, dport=self.port + 1),
                ):
                    captured = self.check_lookup(acl, 2 + int(outer_ip6), packet, hashed)
                    self.assert_vxlan_source(captured[0], self.original_mac)

        packet = self.vxlan_packet(False, udp_checksum=0)
        captured = self.transmit(packet)[0]
        self.assert_vxlan_source(captured, self.rewrite_mac)
        self.assertEqual(captured[UDP].chksum, 0)

        # A higher-priority native rule still wins over the inner match.
        self.acl([self.rule(action=0), *rules], index=acl)
        for hashed in (True, False):
            self.cli(f"set acl-plugin use-hash-acl-matching {int(hashed)}")
            self.check_lookup(acl, 0, self.vxlan_packet(False), hashed, expect=0)

    def test_rewrite_rule_validation(self):
        rule = self.rewrite_rule()
        acl = self.acl([rule])
        reply = self.api.acl_interface_set_acl_list(
            sw_if_index=self.pgs[0], n_input=1, count=1, acls=[acl])
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)

        self.bind(self.pgs[1], acl, ingress=False)
        self.assertEqual(self.add_replace([rule, self.rule(action=2)], acl).retval,
                         VNET_API_ERROR_UNSUPPORTED)

        for kwargs in (dict(tunnel_vni_mask=0x1000000), dict(tunnel_vni=0x1000000)):
            invalid = dict(rule, ext=dict(rule["ext"], **kwargs))
            self.assertEqual(self.add_replace([invalid], acl).retval,
                             VNET_API_ERROR_INVALID_VALUE)

        invalid = dict(rule, rule=dict(rule["rule"], proto=17))
        self.assertEqual(self.add_replace([invalid], acl).retval,
                         VNET_API_ERROR_UNSUPPORTED)
        self.assertEqual(self.ext_of(acl).tunnel_vni, 0x12340)


@unittest.skipIf("acl" in config.excluded_plugins, "Exclude ACL plugin tests")
@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
@unittest.skipIf("sonic_ext" in config.excluded_plugins, "Exclude sonic-ext plugin tests")
class TestSonicAclExt(SonicAclExtCase):
    """SONiC ACL extension qualifiers and hash/linear lookup selection."""

    def test_hash_collisions_masks_wildcard_and_fragments(self):
        """VLAN collisions, wildcard/masked matches, and fragment fallback."""
        self.bridge(self.pgs[:2])
        for ipv6 in (False, True):
            rules = [self.rule(200, 0xfff, ipv6=ipv6),
                     self.rule(100, 0xfff, action=0, ipv6=ipv6),
                     self.rule(ipv6=ipv6)]
            acl = self.acl(rules)
            self.bind(self.pgs[0], acl)
            for hashed in (1, 0):
                self.cli(f"set acl-plugin use-hash-acl-matching {hashed}")
                self.transmit(self.packet(ipv6), expect=0)
                # Nonfirst fragments take the linear fallback in hash mode.
                self.transmit(self.packet(ipv6, fragment=True), expect=0)
            self.assertEqual(self.counter(acl, 1), 4)
            # All IP/L4 fields remain identical, only membership/PVID changes.
            self.bridge(self.pgs[:2], vlan=200)
            self.cli("set acl-plugin use-hash-acl-matching 1")
            self.transmit(self.packet(ipv6))
            self.assertEqual(self.counter(acl, 0), 1)
            self.bridge(self.pgs[:2], vlan=300)
            self.transmit(self.packet(ipv6))
            self.assertEqual(self.counter(acl, 2), 1)
            # Partial masks retain only the specified VID bits.
            acl = self.acl([self.rule(0x120, 0xff0, ipv6=ipv6),
                            self.rule(action=0, ipv6=ipv6)], index=acl)
            self.bridge(self.pgs[:2], vlan=0x12f)
            self.transmit(self.packet(ipv6))
            self.bridge(self.pgs[:2], vlan=0x130)
            self.transmit(self.packet(ipv6), expect=0)
            self.assertEqual(self.counter(acl, 0), 1)
            self.assertEqual(self.counter(acl, 1), 1)
            self.bridge(self.pgs[:2])

    def test_qinq_ingress_parent_and_exact_child_scope(self):
        """QinQ ingress preserves service VID and parent/exact-child scope."""
        child = self.child(self.pgs[0])
        self.bridge([child, self.pgs[1]])
        for ipv6 in (False, True):
            for in_port in (self.pgs[0], child):
                acl = self.acl([self.rule(100, 0xfff, ipv6=ipv6, in_port=in_port),
                                self.rule(action=0, ipv6=ipv6)])
                self.bind(child, acl)
                captured = self.transmit(self.packet(ipv6, tags=(100, 10)))
                self.assertEqual(captured[0][Dot1Q].vlan, 10)
                self.assertEqual(self.counter(acl, 0), 1)
        # A different physical parent must still fail its scoped rule.
        acl = self.acl([self.rule(100, 0xfff, in_port=self.pgs[2]),
                        self.rule(action=0)])
        self.bind(child, acl)
        self.transmit(self.packet(tags=(100, 10)), expect=0)
        self.assertEqual(self.counter(acl, 1), 1)

    def test_qinq_egress_untagged_pvid_and_tagged_member(self):
        """QinQ egress uses native PVID or the output child service VID."""
        ingress = self.child(self.pgs[0])
        self.bridge([ingress, self.pgs[1]])
        for ipv6 in (False, True):
            acl = self.acl([self.rule(10, 0xfff, action=0, ipv6=ipv6),
                            self.rule(100, 0xfff, ipv6=ipv6),
                            self.rule(action=0, ipv6=ipv6)])
            self.bind(self.pgs[1], acl, ingress=False)
            captured = self.transmit(self.packet(ipv6, tags=(100, 10)))
            self.assertEqual(captured[0][Dot1Q].vlan, 10)
            self.assertEqual(self.counter(acl, 1), 1)
        # Output POP_1 is reversed to PUSH_1. The VLAN to be put on the
        # wire, rather than the surviving inner tag, must select the rule.
        self.rpc("sw_interface_set_l2_bridge", rx_sw_if_index=self.pgs[1],
                 bd_id=100, enable=0)
        egress = self.child(self.pgs[1], vlan=200, dot1ad=True)
        self.bridge([ingress, egress])
        for ipv6 in (False, True):
            acl = self.acl([self.rule(100, 0xfff, action=0, ipv6=ipv6),
                            self.rule(200, 0xfff, ipv6=ipv6),
                            self.rule(action=0, ipv6=ipv6)])
            self.bind(egress, acl, ingress=False)
            captured = self.transmit(self.packet(ipv6, tags=(100, 10)))
            self.assertEqual(captured[0][Dot1AD].vlan, 200)
            self.assertEqual(captured[0][Dot1Q].vlan, 10)
            self.assertEqual(self.counter(acl, 1), 1)

    def test_routed_subinterface_vlan_metadata(self):
        """Routed VLAN ingress and egress use different interface VLANs."""
        ingress = self.rpc("create_vlan_subif", sw_if_index=self.pgs[0],
                           vlan_id=100).sw_if_index
        egress = self.rpc("create_vlan_subif", sw_if_index=self.pgs[1],
                          vlan_id=200).sw_if_index
        for interface in (ingress, egress):
            self.rpc("sw_interface_set_flags", sw_if_index=interface, flags=1)
        for ipv6 in (False, True):
            for interface, prefix in ((ingress, "2001:db8:1::1/64" if ipv6 else "192.0.2.1/24"),
                                      (egress, "2001:db8:2::1/64" if ipv6 else "198.51.100.1/24")):
                self.rpc("sw_interface_add_del_address", sw_if_index=interface,
                         is_add=1, prefix=prefix)
            self.rpc("ip_neighbor_add_del", is_add=1,
                     neighbor=dict(sw_if_index=egress, flags=1,
                                   ip_address="2001:db8:2::2" if ipv6 else "198.51.100.2",
                                   mac_address="02:00:00:00:10:02"))
            acl_in = self.acl([self.rule(100, 0xfff, ipv6=ipv6),
                               self.rule(action=0, ipv6=ipv6)])
            acl_out = self.acl([self.rule(200, 0xfff, ipv6=ipv6),
                                self.rule(action=0, ipv6=ipv6)])
            self.bind(ingress, acl_in)
            self.bind(egress, acl_out, ingress=False)
            captured = self.transmit(self.packet(ipv6, tags=(100,), routed=True))
            self.assertEqual(captured[0][Dot1Q].vlan, 200)
            self.assertEqual(self.counter(acl_in, 0), 1)
            self.assertEqual(self.counter(acl_out, 0), 1)

    def test_api_dump_and_reflect_conflicts_are_atomic(self):
        """Dump preserves the extension and conflicts preserve old policy."""
        reply = self.add_replace([self.rule(100, 0xfff, action=2)])
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
        vlan = self.acl([self.rule(100, 0xfff)])
        reflect = self.acl([self.rule(action=2)])
        self.bind(self.pgs[0], reflect)
        reply = self.api.acl_interface_set_acl_list(sw_if_index=self.pgs[0],
                                                    n_input=2, count=2,
                                                    acls=[reflect, vlan])
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
        binding = self.api.acl_interface_list_dump(sw_if_index=self.pgs[0])[0]
        self.assertEqual(list(binding.acls), [reflect])
        # Replacing a bound ACL cannot create an incompatible mixed context.
        wildcard = self.acl([self.rule()])
        self.rpc("acl_interface_set_acl_list", sw_if_index=self.pgs[0],
                 n_input=2, count=2, acls=[reflect, wildcard])
        reply = self.add_replace([self.rule(100, 0xfff)], index=wildcard)
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
        self.assertEqual(int(self.ext_of(wildcard).flags), 0)
        ext = self.ext_of(vlan)
        self.assertEqual(int(ext.flags), SONIC_ACL_EXT_OUTER_VLAN)
        self.assertEqual((ext.outer_vlan_id, ext.outer_vlan_id_mask), (100, 0xfff))
        for value, mask in ((4096, 0xfff), (100, 4096)):
            reply = self.add_replace([self.rule(value, mask)], index=vlan)
            self.assertEqual(reply.retval, VNET_API_ERROR_INVALID_VALUE)
        # The upstream API still sees the base rule; the dump of all ACLs
        # covers every live index.
        self.assertEqual(int(self.api.acl_dump(acl_index=vlan)[0].r[0].is_permit), 1)
        dumped = {d.acl_index for d in self.api.sonic_acl_dump(acl_index=NO_INDEX)}
        self.assertEqual(dumped, {vlan, reflect, wildcard})
        # A zero mask drops the VLAN qualifier altogether.
        self.acl([self.rule(300, 0)], index=vlan)
        self.assertEqual(int(self.ext_of(vlan).flags), 0)

    def test_old_reflect_session_cannot_bypass_new_vlan_rule(self):
        """A cached session cannot bypass a subsequently added VLAN rule."""
        self.bridge(self.pgs[:2])
        acl = self.acl([self.rule(action=2)])
        self.bind(self.pgs[0], acl)
        self.transmit(self.packet())
        sessions = self.cli("show acl-plugin sessions")
        self.assertRegex(sessions, r"Sessions total: add\s+1 - del\s+0 =\s+1")
        self.assertRegex(sessions, r"Sessions active: add\s+1 - deact\s+0 =\s+1")
        self.acl([self.rule(100, 0xfff, action=0), self.rule()], index=acl)
        self.transmit(self.packet(), expect=0)
        self.assertEqual(self.counter(acl, 0), 1)

    def test_context_qualifiers_replace_and_rebind(self):
        """Add/remove VLAN and IN_PORT requirements on an existing context."""
        child = self.child(self.pgs[0])
        self.bridge([child, self.pgs[1]])
        for ipv6 in (False, True):
            packet = self.packet(ipv6, tags=(100, 10))
            deny = self.rule(action=0, ipv6=ipv6)
            acl = self.acl([self.rule(ipv6=ipv6), deny])
            self.bind(child, acl)
            # No qualifiers: a bridged child must retain the ordinary hash path.
            self.check_lookup(acl, 0, packet, hashed=True)
            # IN_PORT on a bridged child needs both parent and exact-child
            # identity, which the hash key cannot hold: linear lookup.
            for in_port, rule, expect in ((self.pgs[0], 0, 1),
                                          (child, 0, 1),
                                          (self.pgs[2], 1, 0)):
                self.acl([self.rule(ipv6=ipv6, in_port=in_port), deny], index=acl)
                self.check_lookup(acl, rule, packet, hashed=False, expect=expect)
            # Replace IN_PORT with VLAN-only: the VLAN must be filled, while
            # removing IN_PORT restores hash lookup even on a bridged child.
            self.acl([self.rule(100, 0xfff, ipv6=ipv6), deny], index=acl)
            captured = self.check_lookup(acl, 0, packet, hashed=True)
            self.assertEqual(captured[0][Dot1Q].vlan, 10)
            self.acl([self.rule(100, 0xfff, ipv6=ipv6,
                                in_port=self.pgs[0]), deny], index=acl)
            self.check_lookup(acl, 0, packet, hashed=False)
            # A zero mask removes VLAN sensitivity; removing the last scoped
            # rule clears the RX-port field and restores the ordinary hash path.
            self.acl([self.rule(200, 0, ipv6=ipv6), deny], index=acl)
            self.check_lookup(acl, 0, packet, hashed=True)
            # Rebinding changes the context's ACL vector without replacing any
            # rules. This must refresh the context too, including reuse.
            scoped = self.acl([self.rule(ipv6=ipv6, in_port=self.pgs[0]), deny])
            self.bind(child, scoped)
            self.check_lookup(scoped, 0, packet, hashed=False)
            self.bind(child, acl)
            self.check_lookup(acl, 0, packet, hashed=True)
            self.rpc("acl_interface_set_acl_list", sw_if_index=child,
                     n_input=0, count=0, acls=[])
            self.bind(child, acl)
            self.check_lookup(acl, 0, packet, hashed=True)

    def test_in_port_on_plain_interface_stays_hashed(self):
        """IN_PORT on a non-sub-interface is a native hash key field."""
        self.bridge(self.pgs[:2])
        for ipv6 in (False, True):
            packet = self.packet(ipv6)
            deny = self.rule(action=0, ipv6=ipv6)
            acl = self.acl([self.rule(ipv6=ipv6, in_port=self.pgs[0]), deny])
            self.bind(self.pgs[0], acl)
            self.check_lookup(acl, 0, packet, hashed=True)
            # Another port's rule misses in the hash and falls to the deny.
            self.acl([self.rule(ipv6=ipv6, in_port=self.pgs[2]), deny], index=acl)
            self.check_lookup(acl, 1, packet, hashed=True, expect=0)

    def test_egress_child_keeps_hash_and_rejects_in_port(self):
        """Egress VLAN lookup stays hashed; IN_PORT is ingress-only."""
        ingress = self.child(self.pgs[0])
        egress = self.child(self.pgs[1])
        self.bridge([ingress, egress])
        for ipv6 in (False, True):
            packet = self.packet(ipv6, tags=(100, 10))
            deny = self.rule(action=0, ipv6=ipv6)
            acl = self.acl([self.rule(100, 0xfff, ipv6=ipv6), deny])
            self.bind(egress, acl, ingress=False)
            captured = self.check_lookup(acl, 0, packet, hashed=True)
            self.assertEqual(captured[0][Dot1Q].vlan, 100)
            self.assertEqual(captured[0][Dot1Q:2].vlan, 10)
            # A replace adding IN_PORT to an egress-bound ACL is rejected
            # and the old rules keep forwarding.
            for in_port in (self.pgs[1], egress):
                reply = self.add_replace([self.rule(ipv6=ipv6, in_port=in_port),
                                          deny], index=acl)
                self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
                self.assertEqual(int(self.ext_of(acl).flags),
                                 SONIC_ACL_EXT_OUTER_VLAN)
                self.check_lookup(acl, 0, packet, hashed=True)
            # So is binding an IN_PORT ACL on egress.
            scoped = self.acl([self.rule(ipv6=ipv6, in_port=egress), deny])
            reply = self.api.acl_interface_set_acl_list(
                sw_if_index=egress, n_input=0, count=1, acls=[scoped])
            self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
            binding = self.api.acl_interface_list_dump(sw_if_index=egress)[0]
            self.assertEqual(list(binding.acls), [acl])


@unittest.skipIf("acl" in config.excluded_plugins, "Exclude ACL plugin tests")
@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
@unittest.skipIf("sonic_ext" in config.excluded_plugins, "Exclude sonic-ext plugin tests")
class TestSonicAclExtSplit(SonicAclExtCase):
    """Tuplemerge collision splits over extended rules."""

    extra_vpp_config = ["acl-plugin", "{", "tuple", "merge", "split",
                        "threshold", "2", "}"]

    # source prefix, VLAN (None = any), ingress pg index (None = any), action
    RULES = (("192.0.0.0/16", 300, None, 1),
             ("192.0.0.0/20", 200, None, 0),
             ("192.0.2.0/24", 100, 2, 1),
             ("192.0.2.0/28", 100, None, 0),
             ("192.0.2.2/32", None, None, 1),
             ("192.0.2.0/24", None, None, 1))

    def first_match(self, vlan, src):
        for index, (prefix, rule_vlan, in_port, action) in enumerate(self.RULES):
            if (ip_address(src) in ip_network(prefix) and
                    rule_vlan in (None, vlan) and in_port in (None, 0)):
                return index, action
        return None, 0

    def mask_types(self, acl):
        dump = self.cli("show acl-plugin tables applied")
        return set(re.findall(
            rf"\bacl\s+{acl}\s+rule\s+\d+\b[^\n]*\bmask type index:\s*(\d+)", dump))

    def test_collision_split_matches_linear_lookup(self):
        """A split moves VLAN and ingress-port rules without changing a result."""
        self.bridge(self.pgs[:2])
        acl = self.acl([
            self.rule(vlan or 0, 0xfff if vlan else 0, action,
                      in_port=None if in_port is None else self.pgs[in_port],
                      src=prefix)
            for prefix, vlan, in_port, action in self.RULES])
        self.bind(self.pgs[0], acl)
        # Every longer prefix fits the /16 rule's relaxed mask type and
        # collides there until split_partition () narrows the mask.
        self.assertGreater(len(self.mask_types(acl)), 1,
                           self.cli("show acl-plugin tables applied"))
        n_rules = len(self.RULES)
        for vlan, src in ((100, "192.0.2.2"), (200, "192.0.2.2"),
                          (300, "192.0.2.2"), (400, "192.0.2.2"),
                          (100, "192.0.2.20"), (200, "192.0.5.1"),
                          (300, "192.0.200.1"), (100, "192.0.200.1"),
                          (100, "10.0.0.1")):
            self.bridge(self.pgs[:2], vlan=vlan)
            rule, action = self.first_match(vlan, src)
            expected = [int(i == rule) for i in range(n_rules)]
            for hashed in (1, 0):
                self.cli(f"set acl-plugin use-hash-acl-matching {hashed}")
                before = [self.counter(acl, i) for i in range(n_rules)]
                before_hash = self.hash_hits(acl, rule) if rule is not None else 0
                self.transmit(self.packet(src=src), expect=action)
                after = [self.counter(acl, i) for i in range(n_rules)]
                self.assertEqual([a - b for a, b in zip(after, before)], expected,
                                 (vlan, src, hashed))
                if rule is not None:
                    self.assertEqual(self.hash_hits(acl, rule) - before_hash, hashed,
                                     (vlan, src, hashed))
        self.cli("set acl-plugin use-hash-acl-matching 1")


@unittest.skipIf("acl" in config.excluded_plugins, "Exclude ACL plugin tests")
@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
@unittest.skipIf("sonic_ext" in config.excluded_plugins, "Exclude sonic-ext plugin tests")
class TestSonicAclExtDisabled(VppTestCase):
    """sonic-ext { acl-ext off }: only rules without an extension."""

    vpp_worker_count = 0
    extra_vpp_plugin_config = SonicAclExtCase.extra_vpp_plugin_config
    extra_vpp_config = ["sonic-ext", "{", "acl-ext", "off", "}"]

    def test_extension_rules_rejected(self):
        """Plain rules are accepted, extended rules are FEATURE_DISABLED."""
        api = self.vapi.papi
        self.assertFalse(api.sonic_ext_feature_get(feature="acl-ext").enabled)
        self.assertIn("acl rule extensions: disabled",
                      self.vapi.cli("show sonic-ext acl-ext"))

        def rule(flags):
            return dict(rule=dict(is_permit=1, src_prefix="0.0.0.0/0",
                                  dst_prefix="0.0.0.0/0", proto=0,
                                  srcport_or_icmptype_last=65535,
                                  dstport_or_icmpcode_last=65535),
                        ext=dict(flags=flags, outer_vlan_id=100,
                                 outer_vlan_id_mask=0xfff))

        reply = api.sonic_acl_add_replace(acl_index=NO_INDEX, count=1,
                                          r=[rule(SONIC_ACL_EXT_OUTER_VLAN)])
        self.assertEqual(reply.retval, VNET_API_ERROR_FEATURE_DISABLED)
        self.assertIn("extended rules: 0", self.vapi.cli("show sonic-ext acl-ext"))
        reply = api.sonic_acl_add_replace(acl_index=NO_INDEX, count=1, r=[rule(0)])
        self.assertEqual(reply.retval, 0)
        self.assertEqual(api.acl_del(acl_index=reply.acl_index).retval, 0)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
