/*
 * Copyright (c) 2026 Cisco and/or its affiliates.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef __included_ip_validate_h__
#define __included_ip_validate_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>

typedef struct
{
  /* API message ID base */
  u16 msg_id_base;

  /*
   * Drop packets whose source or destination is in the link-local range
   * (169.254.0.0/16).  Enabled by default; turn it off with
   * "ip-validate { link-local-drop off }" in startup.conf.
   */
  u8 link_local_drop;

  /*
   * IPv4 / IPv6 MTU of each interface, indexed by sw_if_index, ~0 when the
   * interface is gone.  Kept current by the MTU-change callback so the
   * nodes need no sw_interface pool lookup per packet.  Only resized under
   * the worker barrier, on interface creation.
   */
  u32 *ip4_mtu_by_sw_if_index;
  u32 *ip6_mtu_by_sw_if_index;
} ip_validate_main_t;

extern ip_validate_main_t ip_validate_main;

/*
 * SAI router interface MTU is an ingress check: a routed packet larger than
 * the MTU of the interface it arrived on is dropped.  VPP itself only checks
 * MTU on egress, in ip4-rewrite / ip6-rewrite.
 */
static_always_inline int
ip_validate_exceeds_rx_mtu (const u32 *mtu_by_sw_if_index, u32 sw_if_index,
			    u32 packet_length)
{
  return sw_if_index < vec_len (mtu_by_sw_if_index) &&
	 packet_length > mtu_by_sw_if_index[sw_if_index];
}

extern vlib_node_registration_t ip4_validate_node;
extern vlib_node_registration_t ip6_validate_node;

#define IP_VALIDATE_PLUGIN_BUILD_VER "1.0"

#endif /* __included_ip_validate_h__ */
