#!/usr/bin/env python3
"""Masked DSCP match on IPv4 TOS and IPv6 Traffic Class via sonic_ext.

Rules carry SONIC_ACL_EXT_DSCP through sonic_acl_add_replace. DSCP is a
verify-only MATCH qualifier (same shape as outer VLAN): extract once in
fill(), compare in match(), and skip the session cache. ECN never
participates. A zero mask matches any DSCP, as if the flag were clear.
"""

import os
import re
import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Raw

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase

NO_INDEX = 0xFFFFFFFF

# sonic_ext_acl.api
SONIC_ACL_EXT_DSCP = 0x8

VNET_API_ERROR_INVALID_VALUE = -7
VNET_API_ERROR_UNSUPPORTED = -126


@unittest.skipIf("acl" in config.excluded_plugins, "Exclude ACL plugin tests")
@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
@unittest.skipIf("sonic_ext" in config.excluded_plugins, "Exclude sonic-ext plugin tests")
class TestSonicAclDscp(VppTestCase):
    """DSCP-qualified ACLs on hash and linear lookup."""

    vpp_worker_count = 0
    extra_vpp_plugin_config = [
        "plugin", "acl_plugin.so", "{", "enable", "}",
        "plugin", "linux_cp_plugin.so", "{", "enable", "}",
        "plugin", "sonic_ext_plugin.so", "{", "enable", "}",
    ]

    @classmethod
    def setUpClass(cls):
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
        self.addCleanup(self.cleanup_config)
        self.create_pg_interfaces(range(2))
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
        self.assertIn("extended rules: 0", self.cli("show sonic-ext acl-ext"))

    def bridge(self, interfaces, vlan=100):
        if vlan not in self.bridge_domains:
            self.rpc("bridge_domain_add_del_v2", bd_id=vlan, is_add=1,
                     flood=1, uu_flood=1, learn=0, forward=1)
            self.bridge_domains.add(vlan)
        for interface in interfaces:
            self.rpc("sw_interface_set_l2_bridge", rx_sw_if_index=interface,
                     bd_id=vlan, enable=1)

    def rule(self, dscp=0, mask=0, action=1, ipv6=False):
        flags = SONIC_ACL_EXT_DSCP if mask else 0
        return dict(
            rule=dict(is_permit=action,
                      src_prefix="::/0" if ipv6 else "0.0.0.0/0",
                      dst_prefix="::/0" if ipv6 else "0.0.0.0/0", proto=0,
                      srcport_or_icmptype_last=65535,
                      dstport_or_icmpcode_last=65535),
            ext=dict(flags=flags, dscp=dscp, dscp_mask=mask))

    def add_replace(self, rules, index=NO_INDEX):
        return self.api.sonic_acl_add_replace(acl_index=index, count=len(rules),
                                              r=rules, tag="sonic-acl-dscp")

    def acl(self, rules, index=NO_INDEX):
        return self.rpc("sonic_acl_add_replace", acl_index=index,
                        count=len(rules), r=rules,
                        tag="sonic-acl-dscp").acl_index

    def bind(self, interface, acl, ingress=True):
        self.rpc("acl_interface_set_acl_list", sw_if_index=interface,
                 n_input=int(ingress), count=1, acls=[acl])

    def ext_of(self, acl, rule=0):
        return self.api.sonic_acl_dump(acl_index=acl)[0].r[rule].ext

    def packet(self, ipv6=False, dscp=0, ecn=0, fragment=False, routed=False,
               tags=()):
        tc = ((dscp & 0x3f) << 2) | (ecn & 0x3)
        packet = Ether(src="02:00:00:00:10:01",
                       dst="02:00:00:00:00:01" if routed else "02:00:00:00:10:02")
        for vlan in tags:
            packet /= Dot1Q(vlan=vlan)
        packet /= (IPv6(src="2001:db8:1::2", dst="2001:db8:2::2", tc=tc) if ipv6
                   else IP(src="192.0.2.2", dst="198.51.100.2", tos=tc))
        if fragment:
            if ipv6:
                packet /= IPv6ExtHdrFragment(nh=17, offset=1, id=1)
            else:
                packet[IP].frag = 1
                packet[IP].proto = 17
            packet /= Raw(b"fragment payload" * 4)
        else:
            packet /= UDP(sport=12345, dport=23456) / Raw(b"ACL DSCP regression" * 3)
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

    def test_exact_ecn_fragments_hash_and_linear(self):
        """Exact DSCP 51/9, ECN ignore, fragments, hash and linear paths."""
        self.bridge(self.pgs[:2])
        for ipv6 in (False, True):
            for dscp in (51, 9):
                other = 9 if dscp == 51 else 51
                acl = self.acl([self.rule(dscp, 0x3f, ipv6=ipv6),
                                self.rule(action=0, ipv6=ipv6)])
                self.bind(self.pgs[0], acl)
                for hashed in (1, 0):
                    self.cli(f"set acl-plugin use-hash-acl-matching {hashed}")
                    self.transmit(self.packet(ipv6, dscp=dscp))
                    self.transmit(self.packet(ipv6, dscp=dscp, ecn=3))
                    self.transmit(self.packet(ipv6, dscp=dscp, fragment=True))
                    self.transmit(self.packet(ipv6, dscp=other), expect=0)
                self.assertEqual(self.counter(acl, 0), 6)
                self.assertEqual(self.counter(acl, 1), 2)

    def test_partial_mask_and_wildcard(self):
        """Partial DSCP masks match the specified bits; mask 0 is any DSCP."""
        self.bridge(self.pgs[:2])
        for ipv6 in (False, True):
            acl = self.acl([self.rule(0x33, 0x30, ipv6=ipv6),
                            self.rule(action=0, ipv6=ipv6)])
            self.bind(self.pgs[0], acl)
            self.transmit(self.packet(ipv6, dscp=0x33))
            self.transmit(self.packet(ipv6, dscp=0x3f))
            self.transmit(self.packet(ipv6, dscp=0x20), expect=0)
            self.assertEqual(self.counter(acl, 0), 2)
            self.assertEqual(self.counter(acl, 1), 1)
            acl = self.acl([self.rule(51, 0, ipv6=ipv6),
                            self.rule(action=0, ipv6=ipv6)], index=acl)
            self.assertEqual(int(self.ext_of(acl).flags), 0)
            self.transmit(self.packet(ipv6, dscp=0))
            self.transmit(self.packet(ipv6, dscp=51))
            self.assertEqual(self.counter(acl, 0), 2)
            self.assertEqual(self.counter(acl, 1), 0)

    def test_api_dump_reject_and_reflect_conflicts_are_atomic(self):
        """Dump preserves DSCP; conflicts preserve old policy."""
        reply = self.add_replace([self.rule(51, 0x3f, action=2)])
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
        dscp = self.acl([self.rule(51, 0x3f)])
        reflect = self.acl([self.rule(action=2)])
        self.bind(self.pgs[0], reflect)
        reply = self.api.acl_interface_set_acl_list(sw_if_index=self.pgs[0],
                                                    n_input=2, count=2,
                                                    acls=[reflect, dscp])
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
        binding = self.api.acl_interface_list_dump(sw_if_index=self.pgs[0])[0]
        self.assertEqual(list(binding.acls), [reflect])
        wildcard = self.acl([self.rule()])
        self.rpc("acl_interface_set_acl_list", sw_if_index=self.pgs[0],
                 n_input=2, count=2, acls=[reflect, wildcard])
        reply = self.add_replace([self.rule(51, 0x3f)], index=wildcard)
        self.assertEqual(reply.retval, VNET_API_ERROR_UNSUPPORTED)
        self.assertEqual(int(self.ext_of(wildcard).flags), 0)
        ext = self.ext_of(dscp)
        self.assertEqual(int(ext.flags), SONIC_ACL_EXT_DSCP)
        self.assertEqual((ext.dscp, ext.dscp_mask), (51, 0x3f))
        self.assertIn("dscp: 1", self.cli("show sonic-ext acl-ext"))
        self.assertIn("dscp 51 mask 0x3f", self.cli("show acl-plugin acl"))
        # A zero mask with the flag set is stored as a plain upstream rule.
        any_dscp = self.acl([dict(rule=self.rule()["rule"],
                                  ext=dict(flags=SONIC_ACL_EXT_DSCP,
                                           dscp=51, dscp_mask=0))])
        self.assertEqual(int(self.ext_of(any_dscp).flags), 0)
        for value, mask in ((64, 0x3f), (51, 64)):
            reply = self.add_replace([self.rule(value, mask)], index=dscp)
            self.assertEqual(reply.retval, VNET_API_ERROR_INVALID_VALUE)
        self.assertEqual(int(self.api.acl_dump(acl_index=dscp)[0].r[0].is_permit), 1)
        dumped = {d.acl_index for d in self.api.sonic_acl_dump(acl_index=NO_INDEX)}
        self.assertEqual(dumped, {dscp, reflect, wildcard, any_dscp})

    def test_old_reflect_session_cannot_bypass_new_dscp_rule(self):
        """A cached session cannot bypass a subsequently added DSCP deny."""
        self.bridge(self.pgs[:2])
        acl = self.acl([self.rule(action=2)])
        self.bind(self.pgs[0], acl)
        self.transmit(self.packet(dscp=51))
        sessions = self.cli("show acl-plugin sessions")
        self.assertRegex(sessions, r"Sessions total: add\s+1 - del\s+0 =\s+1")
        self.assertRegex(sessions, r"Sessions active: add\s+1 - deact\s+0 =\s+1")
        self.acl([self.rule(51, 0x3f, action=0), self.rule()], index=acl)
        self.transmit(self.packet(dscp=51), expect=0)
        self.assertEqual(self.counter(acl, 0), 1)

    def test_routed_ingress_and_egress_l3_offset(self):
        """L3 input (offset 0) and L3 output (save_rewrite_length) extract DSCP."""
        ingress = self.rpc("create_vlan_subif", sw_if_index=self.pgs[0],
                           vlan_id=100).sw_if_index
        egress = self.rpc("create_vlan_subif", sw_if_index=self.pgs[1],
                          vlan_id=200).sw_if_index
        for interface in (ingress, egress):
            self.rpc("sw_interface_set_flags", sw_if_index=interface, flags=1)
        for ipv6 in (False, True):
            for interface, prefix in (
                    (ingress, "2001:db8:1::1/64" if ipv6 else "192.0.2.1/24"),
                    (egress, "2001:db8:2::1/64" if ipv6 else "198.51.100.1/24")):
                self.rpc("sw_interface_add_del_address", sw_if_index=interface,
                         is_add=1, prefix=prefix)
            self.rpc("ip_neighbor_add_del", is_add=1,
                     neighbor=dict(sw_if_index=egress, flags=1,
                                   ip_address="2001:db8:2::2" if ipv6 else "198.51.100.2",
                                   mac_address="02:00:00:00:10:02"))
            deny = self.rule(action=0, ipv6=ipv6)
            acl_in = self.acl([self.rule(51, 0x3f, ipv6=ipv6), deny])
            acl_out = self.acl([self.rule(51, 0x3f, ipv6=ipv6), deny])
            self.bind(ingress, acl_in)
            self.bind(egress, acl_out, ingress=False)
            captured = self.transmit(
                self.packet(ipv6, dscp=51, tags=(100,), routed=True))
            self.assertEqual(captured[0][Dot1Q].vlan, 200)
            self.assertEqual(self.counter(acl_in, 0), 1)
            self.assertEqual(self.counter(acl_out, 0), 1)
            self.transmit(self.packet(ipv6, dscp=9, tags=(100,), routed=True),
                          expect=0)
            self.assertEqual(self.counter(acl_in, 1), 1)
            self.assertEqual(self.counter(acl_out, 0), 1)

    def test_dscp_hash_collision_same_5tuple(self):
        """Two DSCP MATCH rules on one 5-tuple still classify after collision."""
        self.bridge(self.pgs[:2])
        self.cli("set acl-plugin use-hash-acl-matching 1")
        for ipv6 in (False, True):
            acl = self.acl([self.rule(51, 0x3f, ipv6=ipv6),
                            self.rule(9, 0x3f, action=0, ipv6=ipv6),
                            self.rule(ipv6=ipv6)])
            self.bind(self.pgs[0], acl)
            before = [self.hash_hits(acl, rule) for rule in (0, 1)]
            self.transmit(self.packet(ipv6, dscp=51))
            self.transmit(self.packet(ipv6, dscp=9), expect=0)
            self.assertEqual(self.counter(acl, 0), 1)
            self.assertEqual(self.counter(acl, 1), 1)
            self.assertEqual(self.counter(acl, 2), 0)
            self.assertEqual(self.hash_hits(acl, 0) - before[0], 1)
            self.assertEqual(self.hash_hits(acl, 1) - before[1], 1)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
