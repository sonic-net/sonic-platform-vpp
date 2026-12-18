/*
 * Copyright (c) 2026 SONiC-VPP contributors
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

/* 6-bit DSCP from IPv4 TOS / IPv6 Traffic Class for the SONiC ACL qualifier. */

#ifndef included_sonic_ext_acl_dscp_h
#define included_sonic_ext_acl_dscp_h

#include <vnet/buffer.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>

static_always_inline int
sonic_acl_l3_offset (vlib_buffer_t *b, int is_input, int is_l2_path)
{
  if (is_l2_path)
    return ethernet_buffer_header_size (b);
  if (is_input)
    return 0;
  return vnet_buffer (b)->ip.save_rewrite_length;
}

/* Extract the 6-bit DSCP. Returns 0 if the L3 header is not in the buffer. */
static_always_inline int
sonic_acl_fill_dscp (vlib_buffer_t *b, int is_ip6, int is_input, int is_l2_path,
		     u8 *dscp)
{
  int l3_offset = sonic_acl_l3_offset (b, is_input, is_l2_path);
  u32 need = is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t);

  if (l3_offset < 0 || (u32) l3_offset + need > b->current_length)
    return 0;

  if (is_ip6)
    {
      ip6_header_t *ip6 = vlib_buffer_get_current (b) + l3_offset;
      *dscp = ip6_dscp_network_order (ip6);
    }
  else
    {
      ip4_header_t *ip4 = vlib_buffer_get_current (b) + l3_offset;
      *dscp = ip4_header_get_dscp (ip4);
    }
  return 1;
}

static_always_inline int
sonic_acl_match_dscp (u8 pkt_dscp, u8 rule_dscp, u8 mask)
{
  if (!mask)
    return 1;
  return ((pkt_dscp ^ rule_dscp) & mask) == 0;
}

#endif /* included_sonic_ext_acl_dscp_h */
