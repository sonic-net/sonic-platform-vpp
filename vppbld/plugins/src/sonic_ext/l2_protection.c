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

/*
 * L2 output protection, the SAI bridge-port protection model
 * (SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_*, software mode).
 *
 * A protected interface (a bond and its VLAN sub-interfaces) has a group of
 * members: tunnels to the peers that can still reach the same hosts, each
 * with the peer's router MAC, and each carrying one VRF's frames, as an L3
 * VNI does. While its entry is active, every IP frame that the bridge would
 * send out of the interface is sent instead over one member of the frame's
 * VRF, chosen per flow: any VLAN tag is removed, the inner DMAC becomes the
 * peer's router MAC and the inner SMAC the VRF's local router MAC, and the
 * frame goes to the tunnel's output (encap) node. A frame's VRF is that of
 * its bridge domain's BVI, for the frame's IP version, or table 0 for a
 * bridge domain with no BVI. An active entry with no member in that VRF
 * drops, as an empty next-hop group does; non-IP frames are dropped too,
 * since the tunnels carry routed traffic only. A frame is IP if VPP put it on
 * an IP arc, from the tags it parsed. Inactive entries pass frames through.
 *
 * The nodes sit on the l2-output-ip4/ip6/nonip arcs, which run before the
 * output interface's link state is looked at, so they still see the frames
 * of a bond with no active member. Activating or deactivating an entry is one
 * flag write, the same cost whatever the number of hosts behind it. They run
 * after the ACL plugin's L2 output ACLs; the L2 output features after the arc
 * (l2-output-acl, l2-output-classify, EFP filter, SPAN) apply to frames that
 * stay on the interface only.
 *
 * A frame that a member's peer sent over that member tunnel is never
 * protected again by the entry: an active entry drops it. Otherwise two peers
 * that have both lost their link to a host would send its traffic back and
 * forth until the TTL runs out. Routing in between replaces the RX interface,
 * so the peer-marking nodes, first on the l2-input-ip4/ip6 arcs of every
 * member tunnel, record the tunnel's peer id in the buffer's side-band
 * (sonic_ext_vnet_buf.h) for what the tunnel receives from its peer VTEP.
 * A tunnel that decapsulates for any source (VXLAN decap-any) also receives
 * what other VTEPs send: the outer source tells them apart. Frames from
 * other VTEPs, from tunnels that are not members of the entry, and from
 * ports are protected as usual. Members are unicast VXLAN tunnels.
 *
 * Side-band slots do not follow a frame into the copies l2-flood makes of it,
 * so a flooded copy of a frame from a peer can be protected once more. The
 * peer it reaches receives it over a member tunnel and marks it again, and,
 * as its inner DMAC is that peer's router MAC, routes it, so each such hop
 * also costs it a TTL.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip4.h>
#include <vnet/ip/ip6.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_output.h>
#include <vnet/l2/l2_in_out_feat_arc.h>
#include <vnet/plugin/plugin.h>
#include <vxlan/vxlan.h>
#include <sonic_ext/sonic_ext.h>
#include <sonic_ext/sonic_ext_vnet_buf.h>

typedef enum
{
  L2_PROT_ARC_IP4,
  L2_PROT_ARC_IP6,
  L2_PROT_ARC_NONIP,
} l2_prot_arc_t;

STATIC_ASSERT (L2_PROT_ARC_NONIP + 1 == SONIC_EXT_L2_PROT_N_ARCS,
	       "one arc node per l2-output arc");

static const char *const l2_prot_arcs[SONIC_EXT_L2_PROT_N_ARCS][2] = {
  [L2_PROT_ARC_IP4] = { "l2-output-ip4", "sonic-ext-l2-protection-ip4" },
  [L2_PROT_ARC_IP6] = { "l2-output-ip6", "sonic-ext-l2-protection-ip6" },
  [L2_PROT_ARC_NONIP] = { "l2-output-nonip", "sonic-ext-l2-protection-nonip" },
};

typedef enum
{
  L2_PROT_ACTION_PASS,
  L2_PROT_ACTION_REDIRECT,
  L2_PROT_ACTION_DROP_EMPTY,
  L2_PROT_ACTION_DROP_NON_IP,
  L2_PROT_ACTION_DROP_FROM_PEER,
} l2_prot_action_t;

typedef struct
{
  u32 tx_sw_if_index;
  u32 member_sw_if_index;
  u32 flow_hash;
  u32 table_id;
  u8 action;
} l2_prot_trace_t;

static u8 *
format_l2_prot_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  l2_prot_trace_t *t = va_arg (*args, l2_prot_trace_t *);

  s = format (s, "SONIC-EXT-L2-PROTECTION: tx %d", t->tx_sw_if_index);
  switch (t->action)
    {
    case L2_PROT_ACTION_REDIRECT:
      s = format (s, " protected via %d table %u hash 0x%08x",
		  t->member_sw_if_index, t->table_id, t->flow_hash);
      break;
    case L2_PROT_ACTION_DROP_EMPTY:
      s = format (s, " protected, no member in table %u (drop)",
		  t->table_id);
      break;
    case L2_PROT_ACTION_DROP_NON_IP:
      s = format (s, " protected, not IP (drop)");
      break;
    case L2_PROT_ACTION_DROP_FROM_PEER:
      s = format (s, " protected, from a peer (drop)");
      break;
    default:
      s = format (s, " primary");
      break;
    }
  return s;
}

#define foreach_l2_prot_error                                                 \
  _ (PROTECTED, "frames sent over a protection member")                      \
  _ (NO_MEMBER, "frames dropped: protection active with no member in the VRF") \
  _ (NON_IP, "non-IP frames dropped on the protection path")                 \
  _ (FROM_PEER, "frames from a peer dropped on the protection path")

typedef enum
{
#define _(sym, str) L2_PROT_ERROR_##sym,
  foreach_l2_prot_error
#undef _
    L2_PROT_N_ERROR,
} l2_prot_error_t;

static char *l2_prot_error_strings[] = {
#define _(sym, string) string,
  foreach_l2_prot_error
#undef _
};

typedef enum
{
  L2_PROT_NEXT_DROP,
  L2_PROT_N_NEXT,
} l2_prot_next_t;

/* The entry covering an L2 TX interface, or 0 */
static_always_inline sonic_ext_l2_prot_t *
l2_prot_of_tx (sonic_ext_main_t *sem, u32 tx)
{
  u32 pi;

  if (tx >= vec_len (sem->l2_prot_index_by_tx))
    return 0;
  pi = sem->l2_prot_index_by_tx[tx];
  if (pi == ~0)
    return 0;
  return pool_elt_at_index (sem->l2_prots, pi);
}

/*
 * The flow hash of an IP packet of n bytes: its addresses and protocol, and
 * the ports of an unfragmented TCP or UDP packet that has them. It reads no
 * byte past n, and every fragment of a packet hashes alike.
 */
static_always_inline u32
l2_prot_flow_hash (const u8 *l3, u32 n, u16 type)
{
  u32 a, b, c, ports = 0, off;
  u8 proto;

  if (type == ETHERNET_TYPE_IP4)
    {
      const ip4_header_t *ip = (const ip4_header_t *) l3;

      off = ip4_header_bytes (ip);
      proto = ip->protocol;
      if ((proto == IP_PROTOCOL_TCP || proto == IP_PROTOCOL_UDP) &&
	  off >= sizeof (*ip) && !ip4_is_fragment (ip) && n >= off + 4)
	ports = clib_mem_unaligned (l3 + off, u32);
      a = ip->src_address.as_u32;
      b = ip->dst_address.as_u32;
      c = ports;
      hash_v3_mix32 (a, b, c);
    }
  else
    {
      const ip6_header_t *ip = (const ip6_header_t *) l3;

      off = sizeof (*ip);
      proto = ip->protocol;
      /* Past one hop-by-hop header; a fragment header leaves no ports */
      if (proto == IP_PROTOCOL_IP6_HOP_BY_HOP_OPTIONS && n >= off + 2)
	{
	  proto = l3[off];
	  off += (l3[off + 1] + 1) * 8;
	}
      if ((proto == IP_PROTOCOL_TCP || proto == IP_PROTOCOL_UDP) &&
	  n >= off + 4)
	ports = clib_mem_unaligned (l3 + off, u32);
      a = ip->src_address.as_u32[0];
      b = ip->src_address.as_u32[1];
      c = ip->src_address.as_u32[2];
      hash_v3_mix32 (a, b, c);
      a += ip->src_address.as_u32[3];
      b += ip->dst_address.as_u32[0];
      c += ip->dst_address.as_u32[1];
      hash_v3_mix32 (a, b, c);
      a += ip->dst_address.as_u32[2];
      b += ip->dst_address.as_u32[3];
      c += ports;
      hash_v3_mix32 (a, b, c);
    }
  a += proto;
  hash_v3_finalize32 (a, b, c);
  return c;
}

/*
 * The VRF of a frame on an IP arc: its bridge domain's BVI's table for the
 * frame's IP version, or table 0 for a bridge domain with no BVI. l2-input
 * set the bridge domain, which the L2 output path keeps.
 */
static_always_inline u32
l2_prot_table_id (vlib_buffer_t *b, l2_prot_arc_t arc)
{
  l2input_main_t *l2im = &l2input_main;
  u32 bd = vnet_buffer (b)->l2.bd_index, bvi, *fib_index_by_sw_if_index;
  fib_table_t *fibs;

  if (bd >= vec_len (l2im->bd_configs))
    return 0;
  bvi = vec_elt (l2im->bd_configs, bd).bvi_sw_if_index;
  if (bvi == ~0)
    return 0;
  if (arc == L2_PROT_ARC_IP4)
    {
      fib_index_by_sw_if_index = ip4_main.fib_index_by_sw_if_index;
      fibs = ip4_main.fibs;
    }
  else
    {
      fib_index_by_sw_if_index = ip6_main.fib_index_by_sw_if_index;
      fibs = ip6_main.fibs;
    }
  if (bvi >= vec_len (fib_index_by_sw_if_index))
    return 0;
  return pool_elt_at_index (fibs, fib_index_by_sw_if_index[bvi])->ft_table_id;
}

/* The members of an entry that carry a VRF's frames, or 0 */
static_always_inline sonic_ext_l2_prot_vrf_t *
l2_prot_vrf (sonic_ext_l2_prot_t *p, u32 table_id)
{
  sonic_ext_l2_prot_vrf_t *v;

  vec_foreach (v, p->vrfs)
    if (v->table_id == table_id)
      return v;
  return 0;
}

/* Send one frame of an active entry over a member; returns the action */
static_always_inline l2_prot_action_t
l2_prot_redirect (vlib_node_runtime_t *node, vlib_buffer_t *b,
		  sonic_ext_l2_prot_t *p, l2_prot_arc_t arc, u16 *next,
		  u32 *member_sw_if_index, u32 *flow_hash, u32 *table_id)
{
  ethernet_header_t *eh = vlib_buffer_get_current (b);
  sonic_ext_l2_prot_member_t *m;
  sonic_ext_l2_prot_vrf_t *v;
  u32 l2_len = vnet_buffer (b)->l2.l2_len, tag_bytes, l3_bytes;
  u16 type = arc == L2_PROT_ARC_IP4 ? ETHERNET_TYPE_IP4 : ETHERNET_TYPE_IP6;
  u8 *l3 = (u8 *) eh + l2_len;

  /* The L2 header is the one the output arc was chosen by: l2_len covers the
   * tags ethernet-input parsed and those output tag rewrite pushed. A frame
   * on the non-IP arc is never redirected, so the IP egress ACLs it skipped
   * cannot be bypassed whatever is behind tags VPP did not parse. */
  l3_bytes = arc == L2_PROT_ARC_IP4 ? sizeof (ip4_header_t) :
	     arc == L2_PROT_ARC_IP6 ? sizeof (ip6_header_t) :
				      0;
  if (l3_bytes == 0 || l2_len < sizeof (*eh) ||
      b->current_length < l2_len + l3_bytes ||
      clib_net_to_host_u16 (clib_mem_unaligned (l3 - 2, u16)) != type)
    {
      *next = L2_PROT_NEXT_DROP;
      b->error = node->errors[L2_PROT_ERROR_NON_IP];
      return L2_PROT_ACTION_DROP_NON_IP;
    }

  *table_id = l2_prot_table_id (b, arc);
  v = l2_prot_vrf (p, *table_id);
  if (PREDICT_FALSE (!v || v->n_members == 0))
    {
      *next = L2_PROT_NEXT_DROP;
      b->error = node->errors[L2_PROT_ERROR_NO_MEMBER];
      return L2_PROT_ACTION_DROP_EMPTY;
    }

  *flow_hash = l2_prot_flow_hash (l3, b->current_length - l2_len, type);
  m = vec_elt_at_index (p->members, v->first + *flow_hash % v->n_members);

  /* The new Ethernet header ends where the IP header starts, so writing all
   * of it after dropping the tags leaves the IP header alone. */
  tag_bytes = l2_len - sizeof (*eh);
  vlib_buffer_advance (b, tag_bytes);
  eh = vlib_buffer_get_current (b);
  mac_address_to_bytes (&m->dst_mac, eh->dst_address);
  mac_address_to_bytes (&v->src_mac, eh->src_address);
  eh->type = clib_host_to_net_u16 (type);
  vnet_buffer (b)->l2_hdr_offset = b->current_data;
  vnet_buffer (b)->l2.l2_len = sizeof (*eh);
  ethernet_buffer_set_vlan_count (b, 0);

  vnet_buffer (b)->sw_if_index[VLIB_TX] = m->tunnel_sw_if_index;
  *next = m->next_index[arc];
  *member_sw_if_index = m->tunnel_sw_if_index;
  return L2_PROT_ACTION_REDIRECT;
}

/* Whether a member tunnel of an entry received the frame from its peer */
static_always_inline int
l2_prot_from_member (vlib_main_t *vm, sonic_ext_l2_prot_t *p, vlib_buffer_t *b)
{
  sonic_ext_vnet_buf_t *sb =
    sonic_ext_vnet_buf_slot_if_set (vm, b, SONIC_EXT_VNET_BUF_PROTECTION_PEER);
  sonic_ext_l2_prot_member_t *m;

  if (!sb)
    return 0;
  vec_foreach (m, p->members)
    if (m->peer_id == sb->protection_peer)
      return 1;
  return 0;
}

static_always_inline uword
l2_prot_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		vlib_frame_t *frame, l2_prot_arc_t arc)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  u32 n_left_from, *from, n_protected = 0;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left_from);
  b = bufs;
  next = nexts;

  while (n_left_from > 0)
    {
      u32 tx = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
      sonic_ext_l2_prot_t *p = l2_prot_of_tx (sem, tx);
      u32 member = ~0, flow_hash = 0, table_id = ~0;
      l2_prot_action_t action = L2_PROT_ACTION_PASS;

      if (p && p->active)
	{
	  if (PREDICT_FALSE (l2_prot_from_member (vm, p, b[0])))
	    {
	      next[0] = L2_PROT_NEXT_DROP;
	      b[0]->error = node->errors[L2_PROT_ERROR_FROM_PEER];
	      action = L2_PROT_ACTION_DROP_FROM_PEER;
	    }
	  else
	    action = l2_prot_redirect (node, b[0], p, arc, next, &member,
				       &flow_hash, &table_id);
	  n_protected += action == L2_PROT_ACTION_REDIRECT;
	}
      else
	{
	  u32 fnext = 0;
	  vnet_feature_next (&fnext, b[0]);
	  next[0] = (u16) fnext;
	}

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			 (b[0]->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  l2_prot_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->tx_sw_if_index = tx;
	  t->member_sw_if_index = member;
	  t->flow_hash = flow_hash;
	  t->table_id = table_id;
	  t->action = action;
	}

      b += 1;
      next += 1;
      n_left_from -= 1;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  if (n_protected)
    vlib_node_increment_counter (vm, node->node_index,
				 L2_PROT_ERROR_PROTECTED, n_protected);

  return frame->n_vectors;
}

VLIB_NODE_FN (sonic_ext_l2_protection_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return l2_prot_inline (vm, node, frame, L2_PROT_ARC_IP4);
}

VLIB_NODE_FN (sonic_ext_l2_protection_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return l2_prot_inline (vm, node, frame, L2_PROT_ARC_IP6);
}

VLIB_NODE_FN (sonic_ext_l2_protection_nonip_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return l2_prot_inline (vm, node, frame, L2_PROT_ARC_NONIP);
}

#define l2_prot_node_registration(sym, node_name)                             \
  VLIB_REGISTER_NODE (sym) = {                                                \
    .name = node_name,                                                        \
    .vector_size = sizeof (u32),                                              \
    .format_trace = format_l2_prot_trace,                                     \
    .type = VLIB_NODE_TYPE_INTERNAL,                                          \
    .n_errors = ARRAY_LEN (l2_prot_error_strings),                            \
    .error_strings = l2_prot_error_strings,                                   \
    .n_next_nodes = L2_PROT_N_NEXT,                                           \
    .next_nodes = {                                                           \
      [L2_PROT_NEXT_DROP] = "error-drop",                                     \
    },                                                                        \
  }

l2_prot_node_registration (sonic_ext_l2_protection_ip4_node,
			   "sonic-ext-l2-protection-ip4");
l2_prot_node_registration (sonic_ext_l2_protection_ip6_node,
			   "sonic-ext-l2-protection-ip6");
l2_prot_node_registration (sonic_ext_l2_protection_nonip_node,
			   "sonic-ext-l2-protection-nonip");

/* After the egress filters, so a frame they drop is not sent to a peer
 * either: an isolated frame redirected to a peer could come back. */
VNET_FEATURE_INIT (sonic_ext_l2_protection_ip4_feat, static) = {
  .arc_name = "l2-output-ip4",
  .node_name = "sonic-ext-l2-protection-ip4",
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip4-l2",
			       "sonic-ext-l2-isolation-ip4"),
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

VNET_FEATURE_INIT (sonic_ext_l2_protection_ip6_feat, static) = {
  .arc_name = "l2-output-ip6",
  .node_name = "sonic-ext-l2-protection-ip6",
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip6-l2",
			       "sonic-ext-l2-isolation-ip6"),
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

VNET_FEATURE_INIT (sonic_ext_l2_protection_nonip_feat, static) = {
  .arc_name = "l2-output-nonip",
  .node_name = "sonic-ext-l2-protection-nonip",
  .runs_after = VNET_FEATURES ("sonic-ext-l2-isolation-nonip"),
  .runs_before = VNET_FEATURES ("l2-output-feat-arc-end"),
};

/* Peer marking, on the L2 input of member tunnels */

typedef struct
{
  u32 rx_sw_if_index;
  u16 peer_id;
  u8 marked;
} l2_prot_peer_trace_t;

static u8 *
format_l2_prot_peer_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  l2_prot_peer_trace_t *t = va_arg (*args, l2_prot_peer_trace_t *);

  if (!t->marked)
    return format (s, "SONIC-EXT-L2-PROTECTION-PEER: rx %d from another VTEP",
		   t->rx_sw_if_index);
  return format (s, "SONIC-EXT-L2-PROTECTION-PEER: rx %d marked peer %u",
		 t->rx_sw_if_index, t->peer_id);
}

#define foreach_l2_prot_peer_error                                            \
  _ (MARKED, "frames received from a protection peer")                       \
  _ (OTHER_VTEP, "frames a member tunnel received from another VTEP")

typedef enum
{
#define _(sym, str) L2_PROT_PEER_ERROR_##sym,
  foreach_l2_prot_peer_error
#undef _
    L2_PROT_PEER_N_ERROR,
} l2_prot_peer_error_t;

static char *l2_prot_peer_error_strings[] = {
#define _(sym, string) string,
  foreach_l2_prot_peer_error
#undef _
};

/* VXLAN decap leaves the outer IP, UDP and VXLAN headers in front of the
 * inner frame. It takes the outer IPv4 header to have no options. No L2
 * input feature ahead of the arc moves current_data. */
#define L2_PROT_VXLAN4_OUTER                                                  \
  (sizeof (ip4_header_t) + sizeof (udp_header_t) + sizeof (vxlan_header_t))
#define L2_PROT_VXLAN6_OUTER                                                  \
  (sizeof (ip6_header_t) + sizeof (udp_header_t) + sizeof (vxlan_header_t))

/*
 * Whether a frame that member tunnel rx received came from the tunnel's peer
 * VTEP, by the outer source. When the outer header is not where VXLAN leaves
 * it, the frame is taken to come from the peer: dropping it is the safe side.
 */
static_always_inline int
l2_prot_from_peer (sonic_ext_main_t *sem, vlib_buffer_t *b, u32 rx)
{
  const ip46_address_t *peer;
  i32 off;
  u8 *outer;

  if (rx >= vec_len (sem->l2_prot_peer_addrs))
    return 1;
  peer = vec_elt_at_index (sem->l2_prot_peer_addrs, rx);
  if (ip46_address_is_zero (peer))
    return 1;

  off = ip46_address_is_ip4 (peer) ? L2_PROT_VXLAN4_OUTER :
				     L2_PROT_VXLAN6_OUTER;
  if (b->current_data - off < -VLIB_BUFFER_PRE_DATA_SIZE)
    return 1;
  outer = (u8 *) vlib_buffer_get_current (b) - off;

  if (ip46_address_is_ip4 (peer))
    {
      ip4_header_t *ip4 = (ip4_header_t *) outer;

      if (ip4->ip_version_and_header_length != 0x45 ||
	  ip4->protocol != IP_PROTOCOL_UDP)
	return 1;
      return ip4->src_address.as_u32 == peer->ip4.as_u32;
    }
  else
    {
      ip6_header_t *ip6 = (ip6_header_t *) outer;

      if ((clib_net_to_host_u32 (
	     ip6->ip_version_traffic_class_and_flow_label) >>
	   28) != 6 ||
	  ip6->protocol != IP_PROTOCOL_UDP)
	return 1;
      return ip6_address_is_equal (&ip6->src_address, &peer->ip6);
    }
}

static_always_inline uword
l2_prot_peer_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		     vlib_frame_t *frame)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  u32 n_left_from, *from, n_marked = 0;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left_from);
  b = bufs;
  next = nexts;

  while (n_left_from > 0)
    {
      u32 rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      u16 peer_id = vec_elt (sem->l2_prot_peer_ids, rx);
      int marked = l2_prot_from_peer (sem, b[0], rx);
      sonic_ext_vnet_buf_t *sb;
      u32 fnext = 0;

      if (marked)
	{
	  /* The bit first: the first set of an incarnation resets the slot */
	  sb = sonic_ext_vnet_buf_flags_set (
	    vm, b[0], SONIC_EXT_VNET_BUF_PROTECTION_PEER,
	    SONIC_EXT_VNET_BUF_PROTECTION_PEER);
	  sb->protection_peer = peer_id;
	  n_marked++;
	}
      vnet_feature_next (&fnext, b[0]);
      next[0] = (u16) fnext;

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
			 (b[0]->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  l2_prot_peer_trace_t *t =
	    vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->rx_sw_if_index = rx;
	  t->peer_id = peer_id;
	  t->marked = marked;
	}

      b += 1;
      next += 1;
      n_left_from -= 1;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  if (n_marked)
    vlib_node_increment_counter (vm, node->node_index,
				 L2_PROT_PEER_ERROR_MARKED, n_marked);
  if (n_marked != frame->n_vectors)
    vlib_node_increment_counter (vm, node->node_index,
				 L2_PROT_PEER_ERROR_OTHER_VTEP,
				 frame->n_vectors - n_marked);

  return frame->n_vectors;
}

VLIB_NODE_FN (sonic_ext_l2_protection_peer_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return l2_prot_peer_inline (vm, node, frame);
}

VLIB_NODE_FN (sonic_ext_l2_protection_peer_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return l2_prot_peer_inline (vm, node, frame);
}

/* The next nodes come from the feature arc, through vnet_feature_next() */
#define l2_prot_peer_node_registration(sym, node_name)                        \
  VLIB_REGISTER_NODE (sym) = {                                                \
    .name = node_name,                                                        \
    .vector_size = sizeof (u32),                                              \
    .format_trace = format_l2_prot_peer_trace,                                \
    .type = VLIB_NODE_TYPE_INTERNAL,                                          \
    .n_errors = ARRAY_LEN (l2_prot_peer_error_strings),                       \
    .error_strings = l2_prot_peer_error_strings,                              \
  }

l2_prot_peer_node_registration (sonic_ext_l2_protection_peer_ip4_node,
				"sonic-ext-l2-protection-peer-ip4");
l2_prot_peer_node_registration (sonic_ext_l2_protection_peer_ip6_node,
				"sonic-ext-l2-protection-peer-ip6");

/* First on the arc, ahead of the nodes that can take a frame off it */
VNET_FEATURE_INIT (sonic_ext_l2_protection_peer_ip4_feat, static) = {
  .arc_name = "l2-input-ip4",
  .node_name = "sonic-ext-l2-protection-peer-ip4",
  .runs_before = VNET_FEATURES ("sonic-ext-ip2me-ip4", "acl-plugin-in-ip4-l2",
				"l2-input-feat-arc-end"),
};

VNET_FEATURE_INIT (sonic_ext_l2_protection_peer_ip6_feat, static) = {
  .arc_name = "l2-input-ip6",
  .node_name = "sonic-ext-l2-protection-peer-ip6",
  .runs_before = VNET_FEATURES ("sonic-ext-ip2me-ip6", "acl-plugin-in-ip6-l2",
				"l2-input-feat-arc-end"),
};

#ifndef CLIB_MARCH_VARIANT

static vlib_node_registration_t *const l2_prot_nodes[] = {
  [L2_PROT_ARC_IP4] = &sonic_ext_l2_protection_ip4_node,
  [L2_PROT_ARC_IP6] = &sonic_ext_l2_protection_ip6_node,
  [L2_PROT_ARC_NONIP] = &sonic_ext_l2_protection_nonip_node,
};

static sonic_ext_l2_prot_t *
l2_prot_get (u32 sw_if_index)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  sonic_ext_l2_prot_t *p = l2_prot_of_tx (sem, sw_if_index);

  return p && p->sw_if_index == sw_if_index ? p : 0;
}

static const char *const l2_prot_peer_arcs[2][2] = {
  { "l2-input-ip4", "sonic-ext-l2-protection-peer-ip4" },
  { "l2-input-ip6", "sonic-ext-l2-protection-peer-ip6" },
};

/* Turn n (arc, node) features on or off for an interface, all or none */
static int
l2_prot_feats_enable_disable (const char *const (*feats)[2], int n,
			      u32 sw_if_index, int enable)
{
  int i, rv;

  for (i = 0; i < n; i++)
    {
      rv = vnet_l2_feature_enable_disable (feats[i][0], feats[i][1],
					   sw_if_index, enable, 0, 0);
      if (rv)
	{
	  while (--i >= 0)
	    vnet_l2_feature_enable_disable (feats[i][0], feats[i][1],
					    sw_if_index, !enable, 0, 0);
	  return rv;
	}
    }
  return 0;
}

static int
l2_prot_arcs_enable_disable (u32 sw_if_index, int enable)
{
  return l2_prot_feats_enable_disable (l2_prot_arcs, ARRAY_LEN (l2_prot_arcs),
				       sw_if_index, enable);
}

/* The VXLAN tunnel of an interface, or 0. The VXLAN plugin is looked up when
 * first needed: plugins are loaded with local symbols. */
static vxlan_tunnel_t *
l2_prot_vxlan_tunnel (u32 sw_if_index)
{
  static vxlan_main_t *vxm;
  u32 ti;

  if (!vxm)
    vxm = vlib_get_plugin_symbol ("vxlan_plugin.so", "vxlan_main");
  if (!vxm || sw_if_index >= vec_len (vxm->tunnel_index_by_sw_if_index))
    return 0;
  ti = vxm->tunnel_index_by_sw_if_index[sw_if_index];
  return ti == ~0 ? 0 : pool_elt_at_index (vxm->tunnels, ti);
}

/* One more entry has this member tunnel: mark what it receives with a peer
 * id of its own */
static int
l2_prot_peer_hold (u32 tun)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  u32 *pt, id;
  int rv;

  vec_validate (sem->l2_prot_peer_refs, tun);
  if (sem->l2_prot_peer_refs[tun] == 0)
    {
      pool_get (sem->l2_prot_peer_tunnels, pt);
      id = pt - sem->l2_prot_peer_tunnels;
      /* The side-band has 16 bits for it */
      if (id > 0xffff)
	{
	  pool_put (sem->l2_prot_peer_tunnels, pt);
	  return VNET_API_ERROR_TABLE_TOO_BIG;
	}
      *pt = tun;
      vec_validate (sem->l2_prot_peer_ids, tun);
      sem->l2_prot_peer_ids[tun] = id;
      vec_validate (sem->l2_prot_peer_addrs, tun);
      sem->l2_prot_peer_addrs[tun] = l2_prot_vxlan_tunnel (tun)->dst;
      rv = l2_prot_feats_enable_disable (
	l2_prot_peer_arcs, ARRAY_LEN (l2_prot_peer_arcs), tun, 1);
      if (rv)
	{
	  ip46_address_reset (&sem->l2_prot_peer_addrs[tun]);
	  pool_put (sem->l2_prot_peer_tunnels, pt);
	  return rv;
	}
    }
  sem->l2_prot_peer_refs[tun]++;
  return 0;
}

/* No entry has this member tunnel any more */
static void
l2_prot_peer_unmark (u32 tun)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  l2_prot_feats_enable_disable (l2_prot_peer_arcs,
				ARRAY_LEN (l2_prot_peer_arcs), tun, 0);
  pool_put_index (sem->l2_prot_peer_tunnels, sem->l2_prot_peer_ids[tun]);
  ip46_address_reset (&sem->l2_prot_peer_addrs[tun]);
  sem->l2_prot_peer_refs[tun] = 0;
}

/* One fewer entry has this member tunnel. A deleted tunnel is already at 0. */
static void
l2_prot_peer_release (u32 tun)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  if (tun >= vec_len (sem->l2_prot_peer_refs) ||
      sem->l2_prot_peer_refs[tun] == 0)
    return;
  if (sem->l2_prot_peer_refs[tun] == 1)
    l2_prot_peer_unmark (tun);
  else
    sem->l2_prot_peer_refs[tun]--;
}

static void
l2_prot_peer_release_members (sonic_ext_l2_prot_member_t *members)
{
  sonic_ext_l2_prot_member_t *m;

  vec_foreach (m, members)
    l2_prot_peer_release (m->tunnel_sw_if_index);
}

/* Cover one more L2 TX interface (the protected one or a sub-interface) */
static int
l2_prot_tx_attach (sonic_ext_l2_prot_t *p, u32 tx)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  int rv = l2_prot_arcs_enable_disable (tx, 1);

  if (rv)
    return rv;
  vec_validate_init_empty (sem->l2_prot_index_by_tx, tx, ~0);
  sem->l2_prot_index_by_tx[tx] = p - sem->l2_prots;
  vec_add1 (p->tx_sw_if_indices, tx);
  return 0;
}

/* Stop covering an L2 TX interface. The interface add/del callbacks run
 * before VPP's feature cleanup, so a deleted interface's arcs are turned off
 * here too, and a reused index inherits nothing. */
static void
l2_prot_tx_detach (sonic_ext_l2_prot_t *p, u32 tx)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  u32 i;

  l2_prot_arcs_enable_disable (tx, 0);
  sem->l2_prot_index_by_tx[tx] = ~0;
  vec_foreach_index (i, p->tx_sw_if_indices)
    {
      if (p->tx_sw_if_indices[i] == tx)
	{
	  vec_del1 (p->tx_sw_if_indices, i);
	  break;
	}
    }
}

/* Index the VRF groups of an entry's members, which are grouped by VRF */
static void
l2_prot_index_vrfs (sonic_ext_l2_prot_t *p)
{
  sonic_ext_l2_prot_member_t *m;
  sonic_ext_l2_prot_vrf_t *v = 0;
  u32 i;

  vec_reset_length (p->vrfs);
  vec_foreach_index (i, p->members)
    {
      m = vec_elt_at_index (p->members, i);
      if (!v || v->table_id != m->table_id)
	{
	  vec_add2 (p->vrfs, v, 1);
	  v->table_id = m->table_id;
	  mac_address_copy (&v->src_mac, &m->src_mac);
	  v->first = i;
	  v->n_members = 0;
	}
      v->n_members++;
    }
}

/* Every entry holds a side-band reference, taken when it is created */
static void
l2_prot_free (sonic_ext_l2_prot_t *p)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  while (vec_len (p->tx_sw_if_indices))
    l2_prot_tx_detach (p, vec_elt (p->tx_sw_if_indices, 0));
  vec_free (p->tx_sw_if_indices);
  l2_prot_peer_release_members (p->members);
  vec_free (p->members);
  vec_free (p->vrfs);
  pool_put (sem->l2_prots, p);
  sonic_ext_vnet_buf_unref (vlib_get_main ());
}

int
sonic_ext_l2_protection_set (u32 sw_if_index, u8 active,
			     const sonic_ext_l2_prot_member_t *members,
			     u32 n_members)
{
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  vnet_interface_main_t *im = &vnm->interface_main;
  sonic_ext_main_t *sem = &sonic_ext_main;
  sonic_ext_l2_prot_member_t *new_members = 0, *m;
  const sonic_ext_l2_prot_member_t *in;
  sonic_ext_l2_prot_t *p;
  vnet_sw_interface_t *sw;
  vxlan_tunnel_t *t;
  u32 *firsts = 0, *order = 0, i, g, tx;
  int k, rv = 0, is_new = 0;

  if (!sem->l2_protection)
    return VNET_API_ERROR_FEATURE_DISABLED;

  if (sw_if_index == 0 /* local0 */ ||
      pool_is_free_index (im->sw_interfaces, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  sw = vnet_get_sw_interface (vnm, sw_if_index);
  /* Sub-interfaces are covered through their parent */
  if (sw->sup_sw_if_index != sw_if_index)
    return VNET_API_ERROR_INVALID_INTERFACE;

  if (n_members > SONIC_EXT_L2_PROT_MAX_MEMBERS)
    return VNET_API_ERROR_INVALID_VALUE;
  for (i = 0; i < n_members; i++)
    {
      u32 tun = members[i].tunnel_sw_if_index;

      if (pool_is_free_index (im->sw_interfaces, tun))
	return VNET_API_ERROR_INVALID_SW_IF_INDEX_2;
      /* A member through the protected interface would loop */
      if (vnet_get_sup_sw_interface (vnm, tun)->sw_if_index == sw_if_index)
	return VNET_API_ERROR_INVALID_VALUE_2;
      /* The peer marking reads the outer header that VXLAN leaves. It runs
       * on the L2 input arcs, which a tunnel that decapsulates elsewhere
       * never reaches, and matches the outer source with the tunnel's
       * destination, which for a multicast tunnel is the group. */
      t = l2_prot_vxlan_tunnel (tun);
      if (!t || ip46_address_is_multicast (&t->dst) ||
	  t->decap_next_index != VXLAN_INPUT_NEXT_L2_INPUT)
	return VNET_API_ERROR_INVALID_SW_IF_INDEX_2;
    }

  /* Group the members by VRF, in order of first appearance. All the members
   * of a VRF send with its router MAC. */
  for (i = 0; i < n_members; i++)
    {
      in = members + i;
      for (g = 0; g < vec_len (firsts); g++)
	if (members[firsts[g]].table_id == in->table_id)
	  break;
      if (g == vec_len (firsts))
	vec_add1 (firsts, i);
      else if (!mac_address_equal (&members[firsts[g]].src_mac, &in->src_mac))
	{
	  rv = VNET_API_ERROR_INVALID_VALUE_3;
	  goto out;
	}
    }
  vec_foreach_index (g, firsts)
    for (i = 0; i < n_members; i++)
      if (members[i].table_id == members[firsts[g]].table_id)
	vec_add1 (order, i);

  vlib_worker_thread_barrier_sync (vm);

  p = l2_prot_get (sw_if_index);
  if (!p)
    {
      vnet_hw_interface_t *hi = vnet_get_sup_hw_interface (vnm, sw_if_index);
      u64 id;
      uword sub;

      /* bufmon, for one, can hold the buffer callbacks */
      if (sonic_ext_vnet_buf_ref (vm))
	{
	  rv = VNET_API_ERROR_RSRC_IN_USE;
	  goto done;
	}
      pool_get_zero (sem->l2_prots, p);
      p->sw_if_index = sw_if_index;
      is_new = 1;
      rv = l2_prot_tx_attach (p, sw_if_index);
      if (!rv)
	hash_foreach (id, sub, hi->sub_interface_sw_if_index_by_id, ({
			if (!rv)
			  rv = l2_prot_tx_attach (p, sub);
		      }));
      if (rv)
	{
	  l2_prot_free (p);
	  goto done;
	}
    }

  /* VPP clears an interface's L2 output feature bitmap when it leaves a
   * bridge domain, while its feature arcs stay configured, so a set after it
   * rejoined one turns the arc back on. */
  vec_foreach_index (i, p->tx_sw_if_indices)
    {
      tx = vec_elt (p->tx_sw_if_indices, i);
      l2output_intf_bitmap_enable (tx, L2OUTPUT_FEAT_OUTPUT_FEAT_ARC, 1);
    }

  vec_validate (new_members, n_members ? n_members - 1 : 0);
  vec_set_len (new_members, n_members);
  for (i = 0; i < n_members; i++)
    {
      vnet_hw_interface_t *thi;

      in = members + order[i];
      thi = vnet_get_sup_hw_interface (vnm, in->tunnel_sw_if_index);
      m = vec_elt_at_index (new_members, i);
      m->tunnel_sw_if_index = in->tunnel_sw_if_index;
      mac_address_copy (&m->dst_mac, &in->dst_mac);
      m->table_id = in->table_id;
      mac_address_copy (&m->src_mac, &in->src_mac);
      for (k = 0; k < SONIC_EXT_L2_PROT_N_ARCS; k++)
	m->next_index[k] = vlib_node_add_next (vm, l2_prot_nodes[k]->index,
					       thi->output_node_index);
    }

  /* The new members are held before the old ones are released, so a tunnel
   * in both keeps its marking and peer id. As with the output arcs above, the
   * input arc is turned back on in case the tunnel left and rejoined a bridge
   * domain. */
  vec_foreach_index (i, new_members)
    {
      m = vec_elt_at_index (new_members, i);
      rv = l2_prot_peer_hold (m->tunnel_sw_if_index);
      if (rv)
	{
	  vec_set_len (new_members, i);
	  l2_prot_peer_release_members (new_members);
	  vec_free (new_members);
	  if (is_new)
	    l2_prot_free (p);
	  goto done;
	}
      m->peer_id = vec_elt (sem->l2_prot_peer_ids, m->tunnel_sw_if_index);
      l2input_intf_bitmap_enable (m->tunnel_sw_if_index,
				  L2INPUT_FEAT_INPUT_FEAT_ARC, 1);
    }

  l2_prot_peer_release_members (p->members);
  vec_free (p->members);
  p->members = new_members;
  l2_prot_index_vrfs (p);
  p->active = active;

done:
  vlib_worker_thread_barrier_release (vm);
out:
  vec_free (firsts);
  vec_free (order);
  return rv;
}

int
sonic_ext_l2_protection_del (u32 sw_if_index)
{
  vlib_main_t *vm = vlib_get_main ();
  sonic_ext_main_t *sem = &sonic_ext_main;
  sonic_ext_l2_prot_t *p;
  int rv = 0;

  if (!sem->l2_protection)
    return VNET_API_ERROR_FEATURE_DISABLED;

  vlib_worker_thread_barrier_sync (vm);
  p = l2_prot_get (sw_if_index);
  if (p)
    l2_prot_free (p);
  else
    rv = VNET_API_ERROR_NO_SUCH_ENTRY;
  vlib_worker_thread_barrier_release (vm);
  return rv;
}

/*
 * A new sub-interface of a protected interface is covered at once. A deleted
 * protected interface loses its entry, a deleted sub-interface its coverage,
 * and a deleted tunnel its membership, so a reused index inherits nothing.
 */
static clib_error_t *
l2_prot_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  vlib_main_t *vm = vlib_get_main ();
  sonic_ext_main_t *sem = &sonic_ext_main;
  sonic_ext_l2_prot_t *p;
  u32 i;

  if (pool_elts (sem->l2_prots) == 0)
    return 0;

  vlib_worker_thread_barrier_sync (vm);

  if (is_add)
    {
      vnet_sw_interface_t *sw = vnet_get_sw_interface (vnm, sw_if_index);

      p = sw->sup_sw_if_index != sw_if_index ?
	    l2_prot_get (sw->sup_sw_if_index) :
	    0;
      if (p && l2_prot_tx_attach (p, sw_if_index))
	clib_warning ("sonic-ext: l2-protection not enabled on sw_if_index %u",
		      sw_if_index);
      goto done;
    }

  p = l2_prot_of_tx (sem, sw_if_index);
  if (p && p->sw_if_index == sw_if_index)
    l2_prot_free (p);
  else if (p)
    l2_prot_tx_detach (p, sw_if_index);

  pool_foreach (p, sem->l2_prots)
    {
      u32 n = vec_len (p->members);

      for (i = 0; i < vec_len (p->members);)
	{
	  if (p->members[i].tunnel_sw_if_index == sw_if_index)
	    vec_delete (p->members, 1, i);
	  else
	    i++;
	}
      if (vec_len (p->members) != n)
	l2_prot_index_vrfs (p);
    }
  if (sw_if_index < vec_len (sem->l2_prot_peer_refs) &&
      sem->l2_prot_peer_refs[sw_if_index])
    l2_prot_peer_unmark (sw_if_index);

done:
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (l2_prot_sw_interface_add_del);

static clib_error_t *
sonic_ext_l2_protection_command_fn (vlib_main_t *vm, unformat_input_t *input,
				    vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  /* table and src-mac apply to the members that follow them */
  sonic_ext_l2_prot_member_t *members = 0, member = {};
  u32 sw_if_index = ~0;
  u8 active = 0, is_del = 0, have_src_mac = 0;
  clib_error_t *error = 0;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (sw_if_index == ~0 &&
	  unformat (input, "%U", unformat_vnet_sw_interface, vnm,
		    &sw_if_index))
	;
      else if (unformat (input, "del"))
	is_del = 1;
      else if (unformat (input, "active"))
	active = 1;
      else if (unformat (input, "standby"))
	active = 0;
      else if (unformat (input, "table %u", &member.table_id))
	have_src_mac = 0;
      else if (unformat (input, "src-mac %U", unformat_mac_address_t,
			 &member.src_mac))
	have_src_mac = 1;
      else if (unformat (input, "member %U %U", unformat_vnet_sw_interface,
			 vnm, &member.tunnel_sw_if_index,
			 unformat_mac_address_t, &member.dst_mac))
	{
	  if (!have_src_mac)
	    {
	      error = clib_error_return (0, "src-mac required");
	      goto done;
	    }
	  vec_add1 (members, member);
	}
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, input);
	  goto done;
	}
    }

  if (sw_if_index == ~0)
    {
      error = clib_error_return (0, "interface required");
      goto done;
    }

  rv = is_del ? sonic_ext_l2_protection_del (sw_if_index) :
		sonic_ext_l2_protection_set (sw_if_index, active, members,
					     vec_len (members));
  if (rv)
    error = clib_error_return (0, "failed: %U", format_vnet_api_errno, rv);

done:
  vec_free (members);
  return error;
}

VLIB_CLI_COMMAND (sonic_ext_l2_protection_command, static) = {
  .path = "sonic-ext l2-protection",
  .short_help = "sonic-ext l2-protection <interface> [active|standby] "
		"[[table <id>] src-mac <mac> "
		"[member <vxlan-tunnel> <peer-router-mac>]...]... | "
		"<interface> del",
  .function = sonic_ext_l2_protection_command_fn,
};

static clib_error_t *
show_sonic_ext_l2_protection_command_fn (vlib_main_t *vm,
					 unformat_input_t *input,
					 vlib_cli_command_t *cmd)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  vnet_main_t *vnm = vnet_get_main ();
  sonic_ext_l2_prot_member_t *m;
  sonic_ext_l2_prot_vrf_t *v;
  sonic_ext_l2_prot_t *p;
  u32 *tx, i;

  pool_foreach (p, sem->l2_prots)
    {
      vlib_cli_output (vm, "%U: %s", format_vnet_sw_if_index_name, vnm,
		       p->sw_if_index, p->active ? "active" : "standby");
      vlib_cli_output (vm, "  covers:");
      vec_foreach (tx, p->tx_sw_if_indices)
	vlib_cli_output (vm, "    %U", format_vnet_sw_if_index_name, vnm,
			 tx[0]);
      vlib_cli_output (vm, "  members: %u", vec_len (p->members));
      vec_foreach (v, p->vrfs)
	{
	  vlib_cli_output (vm, "    table %u, src-mac %U: %u", v->table_id,
			   format_mac_address_t, &v->src_mac, v->n_members);
	  for (i = v->first; i < v->first + v->n_members; i++)
	    {
	      m = vec_elt_at_index (p->members, i);
	      vlib_cli_output (vm, "      %U %U (peer %u)",
			       format_vnet_sw_if_index_name, vnm,
			       m->tunnel_sw_if_index, format_mac_address_t,
			       &m->dst_mac, m->peer_id);
	    }
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_l2_protection_command, static) = {
  .path = "show sonic-ext l2-protection",
  .short_help = "show sonic-ext l2-protection",
  .function = show_sonic_ext_l2_protection_command_fn,
};

#endif /* CLIB_MARCH_VARIANT */
