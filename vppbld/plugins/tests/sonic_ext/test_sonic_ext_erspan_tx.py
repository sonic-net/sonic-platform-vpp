#!/usr/bin/env python3
"""sonic-ext mirror-encap-fixup sampling and inner-frame truncation tests.

SPAN clones every packet onto a TEB GRE tunnel; sonic-ext-mirror-encap-fixup
then stamps GRE 0x88BE / outer TTL and applies optional 1:N sampling and
inner L2 truncation.  Topology matches the upstream SPAN-into-TEB GRE case:

    pg0  SPAN source (L2 xconnect with pg1)
    pg1  original destination
    pg2  GRE underlay / collector
"""

import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether, GRE
from scapy.packet import Raw

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_gre_interface import VppGreInterface
from vpp_papi import VppEnum

GRE_TEB = 0x6558
GRE_ERSPAN = 0x88BE
MIRROR_TTL = 255
OUTER_IP_GRE = 20 + 4
BD_ID = 55


@unittest.skipIf("gre" in config.excluded_plugins, "Exclude GRE plugin tests")
@unittest.skipIf(
    "linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests"
)
@unittest.skipIf(
    "sonic_ext" in config.excluded_plugins, "Exclude sonic-ext plugin tests"
)
class TestSonicExtErspanTx(VppTestCase):
    """SPAN + TEB GRE + sonic-ext-mirror-encap-fixup sampling/truncation."""

    # Single worker so 1:N sampling is exactly count % N, not a per-thread mix.
    vpp_worker_count = 0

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
        super(TestSonicExtErspanTx, cls).setUpClass()
        cls.create_pg_interfaces(range(3))
        for pg in cls.pg_interfaces:
            pg.admin_up()
            pg.config_ip4()
            pg.resolve_arp()

    def setUp(self):
        super(TestSonicExtErspanTx, self).setUp()
        self.gre_if = VppGreInterface(
            self,
            self.pg2.local_ip4,
            self.pg2.remote_ip4,
            type=VppEnum.vl_api_gre_tunnel_type_t.GRE_API_TUNNEL_TYPE_TEB,
        )
        self.gre_if.add_vpp_config()
        self.gre_if.admin_up()
        self.addCleanup(self.gre_if.remove_vpp_config)

        self.vapi.sw_interface_set_l2_bridge(
            rx_sw_if_index=self.gre_if.sw_if_index, bd_id=BD_ID, enable=1
        )
        self.addCleanup(
            self.vapi.sw_interface_set_l2_bridge,
            rx_sw_if_index=self.gre_if.sw_if_index,
            bd_id=BD_ID,
            enable=0,
        )

        self.vapi.sw_interface_set_l2_xconnect(
            self.pg0.sw_if_index, self.pg1.sw_if_index, enable=1
        )
        self.vapi.sw_interface_set_l2_xconnect(
            self.pg1.sw_if_index, self.pg0.sw_if_index, enable=1
        )
        self.addCleanup(
            self.vapi.sw_interface_set_l2_xconnect,
            self.pg1.sw_if_index,
            self.pg0.sw_if_index,
            enable=0,
        )
        self.addCleanup(
            self.vapi.sw_interface_set_l2_xconnect,
            self.pg0.sw_if_index,
            self.pg1.sw_if_index,
            enable=0,
        )

        self.vapi.sw_interface_span_enable_disable(
            self.pg0.sw_if_index, self.gre_if.sw_if_index, is_l2=1
        )
        self.addCleanup(
            self.vapi.sw_interface_span_enable_disable,
            self.pg0.sw_if_index,
            self.gre_if.sw_if_index,
            state=0,
            is_l2=1,
        )

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show sonic-ext mirror-encap"))
        self.logger.info(self.vapi.cli("show interface span"))

    def enable_fixup(self, sample_rate=0, truncate_size=0, cleanup=True):
        self.vapi.sonic_ext_mirror_encap_fixup_enable_disable(
            sw_if_index=self.gre_if.sw_if_index,
            gre_protocol=GRE_ERSPAN,
            hop_limit=MIRROR_TTL,
            enable=True,
            sample_rate=sample_rate,
            truncate_size=truncate_size,
        )
        if cleanup:
            self.addCleanup(
                self.vapi.sonic_ext_mirror_encap_fixup_enable_disable,
                sw_if_index=self.gre_if.sw_if_index,
                gre_protocol=0,
                hop_limit=0,
                enable=False,
                sample_rate=0,
                truncate_size=0,
            )

    def inner_frame(self, pktlen):
        hdr = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=4321)
        )
        payload_len = pktlen - len(hdr)
        self.assertGreaterEqual(payload_len, 0)
        pkt = hdr / Raw(b"x" * payload_len)
        self.assertEqual(len(pkt), pktlen)
        return pkt

    @staticmethod
    def inner_len(pkt):
        return pkt[IP].len - OUTER_IP_GRE

    def burst(self, pkt, n):
        return [pkt.copy() for _ in range(n)]

    def send_and_collect(self, pkts, expected):
        n = len(pkts)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg0.add_stream(pkts)
        self.pg_start()
        rx = self.pg2.get_capture(expected)
        # Originals still go pg0 -> pg1 regardless of sampling.
        self.pg1.get_capture(n)
        return rx

    def test_baseline_rewrites_gre_and_keeps_full_inner(self):
        """sample_rate=0: every clone, GRE 0x88BE, full inner length"""
        self.enable_fixup()
        cap = self.send_and_collect(self.burst(self.inner_frame(128), 4), 4)
        for pkt in cap:
            self.assertEqual(pkt[GRE].proto, GRE_ERSPAN)
            self.assertEqual(pkt[IP].ttl, MIRROR_TTL)
            self.assertEqual(self.inner_len(pkt), 128)

    def test_sample_rate_2_keeps_half(self):
        """sample_rate=2: even send count yields N/2 mirrored copies"""
        self.enable_fixup(sample_rate=2)
        n = 20
        cap = self.send_and_collect(self.burst(self.inner_frame(128), n), n // 2)
        self.assertEqual(len(cap), n // 2)
        for pkt in cap:
            self.assertEqual(pkt[GRE].proto, GRE_ERSPAN)
            self.assertEqual(self.inner_len(pkt), 128)

    def test_truncate_1500_to_128(self):
        """truncate_size=128 caps a 1500B inner frame; outer IP length matches"""
        self.enable_fixup(truncate_size=128)
        cap = self.send_and_collect(self.burst(self.inner_frame(1500), 1), 1)
        pkt = cap[0]
        self.assertEqual(pkt[GRE].proto, GRE_ERSPAN)
        self.assertEqual(self.inner_len(pkt), 128)
        self.assertEqual(pkt[IP].len, OUTER_IP_GRE + 128)

    def test_truncate_leaves_short_frame(self):
        """a frame shorter than truncate_size is not padded or cut"""
        self.enable_fixup(truncate_size=128)
        cap = self.send_and_collect(self.burst(self.inner_frame(64), 1), 1)
        pkt = cap[0]
        self.assertEqual(pkt[GRE].proto, GRE_ERSPAN)
        self.assertEqual(self.inner_len(pkt), 64)

    def test_sample_and_truncate_combined(self):
        """1:2 sampling with truncate_size=128 on 1500B frames"""
        self.enable_fixup(sample_rate=2, truncate_size=128)
        n = 20
        cap = self.send_and_collect(
            self.burst(self.inner_frame(1500), n), n // 2
        )
        self.assertEqual(len(cap), n // 2)
        for pkt in cap:
            self.assertEqual(pkt[GRE].proto, GRE_ERSPAN)
            self.assertEqual(self.inner_len(pkt), 128)
            self.assertEqual(pkt[IP].len, OUTER_IP_GRE + 128)

    def test_disable_restores_teb_gre_protocol(self):
        """after disable, clones still leave the tunnel as stock TEB 0x6558"""
        self.enable_fixup(cleanup=False)
        cap = self.send_and_collect(self.burst(self.inner_frame(128), 1), 1)
        self.assertEqual(cap[0][GRE].proto, GRE_ERSPAN)

        self.vapi.sonic_ext_mirror_encap_fixup_enable_disable(
            sw_if_index=self.gre_if.sw_if_index,
            gre_protocol=0,
            hop_limit=0,
            enable=False,
            sample_rate=0,
            truncate_size=0,
        )
        cap = self.send_and_collect(self.burst(self.inner_frame(128), 1), 1)
        self.assertEqual(cap[0][GRE].proto, GRE_TEB)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
