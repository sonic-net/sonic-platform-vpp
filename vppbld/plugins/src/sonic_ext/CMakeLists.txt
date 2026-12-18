# Copyright (c) 2026 SONiC-VPP contributors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

include_directories(${CMAKE_SOURCE_DIR})

# for generated API headers (sonic_ext_copp.api.*, sonic_ext_trim.api.*, sonic_ext_tunnel.api.*, sonic_ext_subnet_decap.api.*,
# sonic_ext_isolation.api.*, sonic_ext_acl.api.*, sonic_ext_macsec.api.*):
include_directories(${CMAKE_BINARY_DIR})

add_vpp_plugin(sonic_ext
  SOURCES
  sonic_ext.c
  sonic_ext_api.c
  copp_api.c
  capture_node.c
  aggr_tap_redirect_node.c
  glean_redirect_node.c
  host_xc_node.c
  l2_trap_fixup_node.c
  l2_trap_learn_node.c
  l2_vlan_filter_node.c
  l2_isolation.c
  isolation_api.c
  ip2me_node.c
  drop_member_stats_node.c
  drop_reason_stats_node.c
  copp_ifout_node.c
  copp_ip2me_node.c
  copp_udld_node.c
  copp_ttl_punt_node.c
  cli.c
  egress_mirror_node.c
  mirror_encap_fixup_node.c
  sonic_ext_vnet_buf.c
  pbh.c
  pbh_node.c
  ip4_loopback_node.c
  ip6_loopback_node.c
  tunnel_encap_ttl_node.c
  tunnel_api.c
  vxlan_api.c
  subnet_decap.c
  subnet_decap_api.c
  subnet_decap_node.c
  trim_admission_node.c
  trim_api.c
  trim_cli.c
  acl_ext.c
  acl_ext_api.c
  macsec.c
  macsec_api.c
  macsec_cli.c
  macsec_encrypt_node.c
  macsec_decrypt_node.c

  API_FILES
  sonic_ext.api
  sonic_ext_copp.api
  sonic_ext_trim.api
  sonic_ext_macsec.api
  sonic_ext_tunnel.api
  sonic_ext_vxlan.api
  sonic_ext_subnet_decap.api
  sonic_ext_acl.api
  sonic_ext_isolation.api

  LINK_LIBRARIES
  lcp
)
