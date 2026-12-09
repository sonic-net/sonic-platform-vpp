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
#ifndef __included_sonic_ext_subnet_decap_h__
#define __included_sonic_ext_subnet_decap_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/fib/fib_types.h>
#include <vnet/fib/fib_source.h>
#include <vnet/tunnel/tunnel.h>

/*
 * Subnet decap (SAI MP2MP tunnel termination, SONiC SUBNET_DECAP).
 *
 * An IP-in-IP packet whose outer source is in src and whose outer destination
 * is in dst -- a subnet, not one of our addresses -- is decapsulated, as if it
 * had been received on the decap-only tunnel interface sw_if_index, and the
 * inner packet is forwarded. Stock ipip only decapsulates packets addressed to
 * a tunnel's own local address, which reach it through ip4/ip6-local.
 *
 * The sonic-ext-ip4/ip6-subnet-decap nodes run on the ip4/ip6-unicast arcs,
 * before the lookup, on every interface while at least one entry exists.
 */

typedef struct
{
  ip46_address_t dst;
  ip46_address_t dst_mask;
  ip46_address_t src;
  ip46_address_t src_mask;
  u32 fib_index;
  u32 table_id;
  u32 sw_if_index;
  tunnel_encap_decap_flags_t flags;
  u8 dst_len;
  u8 src_len;
} sonic_ext_subnet_decap_entry_t;

typedef struct
{
  /* Per outer address family (FIB_PROTOCOL_IP4/IP6), sorted by dst_len, then
   * src_len, longest first: the first entry that matches is the most
   * specific. Written only from the main thread under the worker barrier;
   * read by the nodes on worker threads. */
  sonic_ext_subnet_decap_entry_t *entries[FIB_PROTOCOL_IP_MAX];

  /* Set while the nodes are enabled on every interface. */
  u8 arc_enabled;

  /* Source the entries lock their VRF's FIB table with. */
  fib_source_t fib_source;
} sonic_ext_subnet_decap_main_t;

extern sonic_ext_subnet_decap_main_t sonic_ext_subnet_decap_main;

extern vlib_node_registration_t sonic_ext_ip4_subnet_decap_node;
extern vlib_node_registration_t sonic_ext_ip6_subnet_decap_node;

/* Add (or replace the tunnel and flags of) or delete the entry for
 * {table_id, dst, src}. dst and src must be of the same address family. The
 * nodes are enabled on every interface with the first entry and disabled with
 * the last. Returns 0 or a VNET_API_ERROR_*. Honours the subnet_decap feature
 * toggle. */
int sonic_ext_subnet_decap_add_del (u32 table_id, const fib_prefix_t *dst,
				    const fib_prefix_t *src, u32 sw_if_index,
				    tunnel_encap_decap_flags_t flags,
				    int is_add);

static_always_inline int
sonic_ext_subnet_decap_entry_match4 (const sonic_ext_subnet_decap_entry_t *e,
				     u32 fib_index, const ip4_header_t *ip)
{
  return (e->fib_index == fib_index &&
	  (ip->dst_address.as_u32 & e->dst_mask.ip4.as_u32) ==
	    e->dst.ip4.as_u32 &&
	  (ip->src_address.as_u32 & e->src_mask.ip4.as_u32) ==
	    e->src.ip4.as_u32);
}

static_always_inline int
sonic_ext_subnet_decap_entry_match6 (const sonic_ext_subnet_decap_entry_t *e,
				     u32 fib_index, const ip6_header_t *ip)
{
  return (e->fib_index == fib_index &&
	  ip6_address_is_equal_masked (&ip->dst_address, &e->dst.ip6,
				       &e->dst_mask.ip6) &&
	  ip6_address_is_equal_masked (&ip->src_address, &e->src.ip6,
				       &e->src_mask.ip6));
}

#endif /* __included_sonic_ext_subnet_decap_h__ */
