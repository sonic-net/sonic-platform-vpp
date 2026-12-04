#!/usr/bin/env python3
"""sonic-ext ingress-mtu tests

SAI_ROUTER_INTERFACE_ATTR_MTU is an ingress check: a routed packet whose IP
length exceeds the RX RIF MTU is dropped even when the egress interface is
larger. VPP only checks the egress adjacency, so sonic-ext-ip4-ingress-mtu
and sonic-ext-ip6-ingress-mtu sit on ip4-unicast / ip6-unicast and compare
the IP length against the RX interface protocol MTU.

The VLAN-RIF case (a BVI) is the one the OCP IngressMtuTest exercises:
the frame arrives on a bridge member and is handed to ip4-input with
VLIB_RX rewritten to the BVI, so the check has to run on the BVI.
"""

import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_neighbor import VppNeighbor
from vpp_bvi_interface import VppBviInterface
from vpp_l2 import VppBridgeDomain, VppBridgeDomainPort, L2_PORT_TYPE

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

# SAI IngressMtuTest sets the RIF MTU to 200 and sends IP length 201.
INGRESS_MTU = 200
IP_OK = 200
IP_OVER = 201


class SonicExtIngressMtuBase(VppTestCase):
    """sonic-ext ingress-mtu test base"""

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
        super(SonicExtIngressMtuBase, cls).setUpClass()
        cls.create_pg_interfaces(range(2))

    def setUp(self):
        super(SonicExtIngressMtuBase, self).setUp()
        for pg in self.pg_interfaces:
            pg.admin_up()
            pg.config_ip4()
            pg.config_ip6()
            VppNeighbor(
                self,
                pg.sw_if_index,
                pg.remote_mac,
                pg.remote_ip4,
                is_static=True,
            ).add_vpp_config()
            VppNeighbor(
                self,
                pg.sw_if_index,
                pg.remote_mac,
                pg.remote_ip6,
                is_static=True,
            ).add_vpp_config()

    def tearDown(self):
        super(SonicExtIngressMtuBase, self).tearDown()
        for pg in self.pg_interfaces:
            pg.unconfig_ip6()
            pg.unconfig_ip4()
            pg.admin_down()

    def feature_enabled(self):
        return self.vapi.sonic_ext_feature_get(feature="ingress-mtu").enabled

    def set_l3_mtu(self, sw_if_index, mtu):
        # L3, IP4, IP6, MPLS. Zero protocol slots fall back to L3 inside
        # vnet_sw_interface_get_mtu; fill IP4/IP6 so the ingress nodes
        # read the programmed value directly.
        self.vapi.sw_interface_set_mtu(
            sw_if_index=sw_if_index, mtu=[mtu, mtu, mtu, 0]
        )

    def v4_pkt(self, src_pg, dst_pg, ip_len, dmac=None):
        payload = max(ip_len - 40, 0)
        return (
            Ether(dst=dmac or src_pg.local_mac, src=src_pg.remote_mac)
            / IP(src=src_pg.remote_ip4, dst=dst_pg.remote_ip4, ttl=64)
            / TCP(sport=1234, dport=80)
            / (b"x" * payload)
        )

    def v6_pkt(self, src_pg, dst_pg, ip_len, dmac=None):
        # ip_len is the IPv6 packet size (header + payload), matching
        # SAI IngressMtuTestV6's Ethernet pktlen - 14.
        payload = max(ip_len - 60, 0)
        return (
            Ether(dst=dmac or src_pg.local_mac, src=src_pg.remote_mac)
            / IPv6(src=src_pg.remote_ip6, dst=dst_pg.remote_ip6, hlim=64)
            / TCP(sport=1234, dport=80)
            / (b"x" * payload)
        )

    def drops4(self):
        return self.statistics.get_err_counter(
            "/err/sonic-ext-ip4-ingress-mtu/ingress mtu exceeded"
        )

    def drops6(self):
        return self.statistics.get_err_counter(
            "/err/sonic-ext-ip6-ingress-mtu/ingress mtu exceeded"
        )


class TestSonicExtIngressMtu(SonicExtIngressMtuBase):
    """sonic-ext ingress-mtu"""

    def test_feature_default_enabled(self):
        """ingress-mtu is a VPP-owned feature, on by default"""
        self.assertTrue(self.feature_enabled())
        out = self.vapi.cli("show interface features %s" % self.pg0.name)
        self.assertIn("sonic-ext-ip4-ingress-mtu", out)
        self.assertIn("sonic-ext-ip6-ingress-mtu", out)

    def test_port_v4_oversize_dropped(self):
        """IPv4 length > RX port MTU is dropped; length == MTU is forwarded"""
        self.set_l3_mtu(self.pg0.sw_if_index, INGRESS_MTU)
        before = self.drops4()
        rx = self.send_and_expect(
            self.pg0, [self.v4_pkt(self.pg0, self.pg1, IP_OK)], self.pg1
        )
        self.assertEqual(len(rx), 1)
        self.assertEqual(rx[0][IP].ttl, 63)
        self.send_and_assert_no_replies(
            self.pg0, [self.v4_pkt(self.pg0, self.pg1, IP_OVER)]
        )
        self.assertEqual(self.drops4(), before + 1)

    def test_port_v6_oversize_dropped(self):
        """IPv6 packet size > RX port MTU is dropped"""
        self.set_l3_mtu(self.pg0.sw_if_index, INGRESS_MTU)
        before = self.drops6()
        rx = self.send_and_expect(
            self.pg0, [self.v6_pkt(self.pg0, self.pg1, IP_OK)], self.pg1
        )
        self.assertEqual(len(rx), 1)
        self.send_and_assert_no_replies(
            self.pg0, [self.v6_pkt(self.pg0, self.pg1, IP_OVER)]
        )
        self.assertEqual(self.drops6(), before + 1)

class TestSonicExtIngressMtuBvi(SonicExtIngressMtuBase):
    """VLAN RIF (BVI) ingress MTU, matching OCP IngressMtuTest topology"""

    def setUp(self):
        super(SonicExtIngressMtuBase, self).setUp()
        self.pg0.admin_up()
        self.pg1.admin_up()
        self.pg1.config_ip4()
        VppNeighbor(
            self,
            self.pg1.sw_if_index,
            self.pg1.remote_mac,
            self.pg1.remote_ip4,
            is_static=True,
        ).add_vpp_config()

        self.bvi = VppBviInterface(self)
        self.bvi.admin_up()
        self.bd = VppBridgeDomain(self, 10, arp_term=0).add_vpp_config()
        self.bd_ports = [
            VppBridgeDomainPort(self, self.bd, self.pg0).add_vpp_config(),
            VppBridgeDomainPort(
                self, self.bd, self.bvi, port_type=L2_PORT_TYPE.BVI
            ).add_vpp_config(),
        ]
        self.vapi.sw_interface_add_del_address(
            sw_if_index=self.bvi.sw_if_index, prefix="10.10.10.1/24"
        )

    def tearDown(self):
        super(SonicExtIngressMtuBase, self).tearDown()
        self.pg1.unconfig_ip4()
        self.pg0.admin_down()
        self.pg1.admin_down()

    def test_bvi_v4_oversize_dropped(self):
        """oversized IPv4 arriving on a VLAN member is dropped on the BVI"""
        self.set_l3_mtu(self.bvi.sw_if_index, INGRESS_MTU)
        pkt_ok = self.v4_pkt(self.pg0, self.pg1, IP_OK, dmac=self.bvi.local_mac)
        pkt_ok[IP].src = "10.10.10.2"
        pkt_over = self.v4_pkt(self.pg0, self.pg1, IP_OVER, dmac=self.bvi.local_mac)
        pkt_over[IP].src = "10.10.10.2"

        before = self.drops4()
        rx = self.send_and_expect(self.pg0, [pkt_ok], self.pg1)
        self.assertEqual(len(rx), 1)
        self.send_and_assert_no_replies(self.pg0, [pkt_over])
        self.assertEqual(self.drops4(), before + 1)


class TestSonicExtIngressMtuStartupOff(SonicExtIngressMtuBase):
    """sonic-ext ingress-mtu off in startup.conf"""

    extra_vpp_config = ["sonic-ext", "{", "ingress-mtu", "off", "}"]

    def test_startup_off(self):
        """ingress-mtu off leaves oversized packets forwarded"""
        self.assertFalse(self.feature_enabled())
        out = self.vapi.cli("show interface features %s" % self.pg0.name)
        self.assertNotIn("sonic-ext-ip4-ingress-mtu", out)
        self.set_l3_mtu(self.pg0.sw_if_index, INGRESS_MTU)
        rx = self.send_and_expect(
            self.pg0, [self.v4_pkt(self.pg0, self.pg1, IP_OVER)], self.pg1
        )
        self.assertEqual(len(rx), 1)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
