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
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/tunnel/tunnel_dp.h>
#include <sonic_ext/sonic_ext.h>
#include <sonic_ext/subnet_decap.h>

/*
 * sonic-ext-ip4-subnet-decap / sonic-ext-ip6-subnet-decap
 *
 * Feature nodes on the ip4-unicast / ip6-unicast arcs, ahead of the lookup.
 * An IPv4-in-IP or IPv6-in-IP packet matching a subnet decap entry by outer
 * {VRF, destination, source} is decapsulated the way ipip[46]-input does it
 * for a tunnel's own address: the ECN fixup of the tunnel's decap flags, the
 * receive interface set to the decap tunnel, its RX counter, and the inner
 * packet handed to ip4-input / ip6-input. Anything else continues on the arc.
 *
 * Outer fragments are dropped, as ipip[46]-input drops them.
 */

typedef enum
{
  SONIC_EXT_SUBNET_DECAP_NEXT_DROP,
  SONIC_EXT_SUBNET_DECAP_NEXT_IP4_INPUT,
  SONIC_EXT_SUBNET_DECAP_NEXT_IP6_INPUT,
  SONIC_EXT_SUBNET_DECAP_N_NEXT,
} sonic_ext_subnet_decap_next_t;

#define foreach_sonic_ext_subnet_decap_error                                  \
  _ (DECAPPED, "decapsulated")                                                \
  _ (NO_MATCH, "IP-in-IP, no subnet decap entry")                             \
  _ (FRAGMENT, "outer fragment, dropped")                                     \
  _ (BAD_OUTER_LENGTH, "bad outer length, dropped")                           \
  _ (BAD_INNER, "bad inner header, dropped")

typedef enum
{
#define _(sym, str) SONIC_EXT_SUBNET_DECAP_ERROR_##sym,
  foreach_sonic_ext_subnet_decap_error
#undef _
    SONIC_EXT_SUBNET_DECAP_N_ERROR,
} sonic_ext_subnet_decap_error_t;

static char *sonic_ext_subnet_decap_error_strings[] = {
#define _(sym, string) string,
  foreach_sonic_ext_subnet_decap_error
#undef _
};

typedef struct
{
  u32 rx_sw_if_index;
  u32 tunnel_sw_if_index; /* ~0: not decapsulated */
  u8 error;		  /* sonic_ext_subnet_decap_error_t, or ~0 */
} sonic_ext_subnet_decap_trace_t;

static u8 *
format_sonic_ext_subnet_decap_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  sonic_ext_subnet_decap_trace_t *t =
    va_arg (*args, sonic_ext_subnet_decap_trace_t *);

  s = format (s, "SONIC-EXT-SUBNET-DECAP: rx sw_if_index %u",
	      t->rx_sw_if_index);
  if (t->error == (u8) ~0)
    s = format (s, " passthru");
  else
    s = format (s, " %s", sonic_ext_subnet_decap_error_strings[t->error]);
  if (t->tunnel_sw_if_index != ~0)
    s = format (s, " tunnel sw_if_index %u", t->tunnel_sw_if_index);
  return s;
}

static_always_inline const sonic_ext_subnet_decap_entry_t *
sonic_ext_subnet_decap_lookup4 (const sonic_ext_subnet_decap_entry_t *entries,
				u32 fib_index, const ip4_header_t *ip)
{
  const sonic_ext_subnet_decap_entry_t *e;

  vec_foreach (e, entries)
    if (sonic_ext_subnet_decap_entry_match4 (e, fib_index, ip))
      return e;
  return 0;
}

static_always_inline const sonic_ext_subnet_decap_entry_t *
sonic_ext_subnet_decap_lookup6 (const sonic_ext_subnet_decap_entry_t *entries,
				u32 fib_index, const ip6_header_t *ip)
{
  const sonic_ext_subnet_decap_entry_t *e;

  vec_foreach (e, entries)
    if (sonic_ext_subnet_decap_entry_match6 (e, fib_index, ip))
      return e;
  return 0;
}

/* The inner header follows the outer one in the first buffer, is of the
 * family the outer protocol says, and the inner packet fits in the outer
 * payload. */
static_always_inline int
sonic_ext_subnet_decap_inner_ok (vlib_buffer_t *b, u8 inner_proto,
				 u32 payload)
{
  const u8 *inner = vlib_buffer_get_current (b);
  u32 avail = clib_min (payload, b->current_length);

  if (inner_proto == IP_PROTOCOL_IP_IN_IP)
    {
      const ip4_header_t *ip4 = (const ip4_header_t *) inner;

      return avail >= sizeof (*ip4) && (inner[0] >> 4) == 4 &&
	     ip4_header_bytes (ip4) <= avail &&
	     clib_net_to_host_u16 (ip4->length) <= payload;
    }
  else
    {
      const ip6_header_t *ip6 = (const ip6_header_t *) inner;

      return avail >= sizeof (*ip6) && (inner[0] >> 4) == 6 &&
	     sizeof (*ip6) + clib_net_to_host_u16 (ip6->payload_length) <=
	       payload;
    }
}

static_always_inline void
sonic_ext_subnet_decap_one (vlib_main_t *vm, vlib_node_runtime_t *node,
			    const sonic_ext_subnet_decap_entry_t *entries,
			    vlib_buffer_t *b, u16 *next, int is_ip6,
			    u32 *counts)
{
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  const sonic_ext_subnet_decap_entry_t *e = 0;
  u32 rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  u8 error = (u8) ~0;
  u8 inner_proto;
  int is_frag = 0;
  u32 outer_hdr_len, outer_len;
  void *outer = vlib_buffer_get_current (b);

  if (is_ip6)
    {
      ip6_header_t *ip6 = outer;

      /* Every fragment's Fragment header carries the original Next Header. */
      inner_proto = ip6->protocol;
      if (PREDICT_FALSE (inner_proto == IP_PROTOCOL_IPV6_FRAGMENTATION) &&
	  b->current_length >= sizeof (*ip6) + sizeof (ip6_frag_hdr_t))
	{
	  inner_proto = ((ip6_frag_hdr_t *) (ip6 + 1))->next_hdr;
	  is_frag = 1;
	}
    }
  else
    inner_proto = ((ip4_header_t *) outer)->protocol;

  if (PREDICT_TRUE (inner_proto != IP_PROTOCOL_IP_IN_IP &&
		    inner_proto != IP_PROTOCOL_IPV6))
    {
      vnet_feature_next_u16 (next, b);
      goto trace;
    }

  if (is_ip6)
    e = sonic_ext_subnet_decap_lookup6 (
      entries, ip6_fib_table_get_index_for_sw_if_index (rx_sw_if_index),
      outer);
  else
    e = sonic_ext_subnet_decap_lookup4 (
      entries, ip4_fib_table_get_index_for_sw_if_index (rx_sw_if_index),
      outer);

  if (!e)
    {
      error = SONIC_EXT_SUBNET_DECAP_ERROR_NO_MATCH;
      counts[error]++;
      vnet_feature_next_u16 (next, b);
      goto trace;
    }

  *next = SONIC_EXT_SUBNET_DECAP_NEXT_DROP;

  if (is_ip6)
    {
      ip6_header_t *ip6 = outer;

      if (PREDICT_FALSE (is_frag))
	{
	  error = SONIC_EXT_SUBNET_DECAP_ERROR_FRAGMENT;
	  goto drop;
	}
      outer_hdr_len = sizeof (*ip6);
      outer_len = outer_hdr_len + clib_net_to_host_u16 (ip6->payload_length);
    }
  else
    {
      ip4_header_t *ip4 = outer;

      if (PREDICT_FALSE (ip4_is_fragment (ip4)))
	{
	  error = SONIC_EXT_SUBNET_DECAP_ERROR_FRAGMENT;
	  goto drop;
	}
      outer_hdr_len = ip4_header_bytes (ip4);
      outer_len = clib_net_to_host_u16 (ip4->length);
    }

  /* ip6-input does not check the outer length against the buffer, and
   * ip4-input lets the buffer run past it; bytes past it are not the outer
   * packet's. */
  if (PREDICT_FALSE (outer_len < outer_hdr_len ||
		     outer_hdr_len > b->current_length ||
		     outer_len > vlib_buffer_length_in_chain (vm, b)))
    {
      error = SONIC_EXT_SUBNET_DECAP_ERROR_BAD_OUTER_LENGTH;
      goto drop;
    }
  if (PREDICT_FALSE (b->current_length > outer_len) &&
      !(b->flags & VLIB_BUFFER_NEXT_PRESENT))
    b->current_length = outer_len;
  vlib_buffer_advance (b, outer_hdr_len);

  if (PREDICT_FALSE (!sonic_ext_subnet_decap_inner_ok (
	b, inner_proto, outer_len - outer_hdr_len)))
    {
      error = SONIC_EXT_SUBNET_DECAP_ERROR_BAD_INNER;
      goto drop;
    }

  if (inner_proto == IP_PROTOCOL_IP_IN_IP)
    {
      ip4_header_t *inner = vlib_buffer_get_current (b);

      if (is_ip6)
	tunnel_decap_fixup_4o6 (e->flags, inner, outer);
      else
	tunnel_decap_fixup_4o4 (e->flags, inner, outer);
      *next = SONIC_EXT_SUBNET_DECAP_NEXT_IP4_INPUT;
    }
  else
    {
      ip6_header_t *inner = vlib_buffer_get_current (b);

      if (is_ip6)
	tunnel_decap_fixup_6o6 (e->flags, inner, outer);
      else
	tunnel_decap_fixup_6o4 (e->flags, inner, outer);
      *next = SONIC_EXT_SUBNET_DECAP_NEXT_IP6_INPUT;
    }

  /* The inner packet is received on the tunnel, and looked up in the
   * tunnel's VRF. */
  vnet_buffer (b)->sw_if_index[VLIB_RX] = e->sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vlib_increment_combined_counter (
    im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX, vm->thread_index,
    e->sw_if_index, 1, vlib_buffer_length_in_chain (vm, b));
  error = SONIC_EXT_SUBNET_DECAP_ERROR_DECAPPED;
  counts[error]++;
  goto trace;

drop:
  /* error-drop counts it */
  b->error = node->errors[error];

trace:

  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) &&
		     (b->flags & VLIB_BUFFER_IS_TRACED)))
    {
      sonic_ext_subnet_decap_trace_t *t =
	vlib_add_trace (vm, node, b, sizeof (*t));
      t->rx_sw_if_index = rx_sw_if_index;
      t->tunnel_sw_if_index =
	error == SONIC_EXT_SUBNET_DECAP_ERROR_DECAPPED ? e->sw_if_index : ~0;
      t->error = error;
    }
}

static_always_inline uword
sonic_ext_subnet_decap_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
			       vlib_frame_t *frame, int is_ip6)
{
  /* Only the main thread changes the entries, under the worker barrier, so
   * they cannot change while a frame is processed. */
  const sonic_ext_subnet_decap_entry_t *entries =
    sonic_ext_subnet_decap_main
      .entries[is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4];
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next;
  u32 counts[SONIC_EXT_SUBNET_DECAP_N_ERROR] = { 0 };
  u32 n_left_from, *from, i;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left_from);
  b = bufs;
  next = nexts;

  while (n_left_from > 0)
    {
      if (n_left_from > 2)
	{
	  vlib_prefetch_buffer_header (b[2], LOAD);
	  vlib_prefetch_buffer_data (b[1], LOAD);
	}

      sonic_ext_subnet_decap_one (vm, node, entries, b[0], next, is_ip6,
				  counts);

      b += 1;
      next += 1;
      n_left_from -= 1;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);

  for (i = 0; i < SONIC_EXT_SUBNET_DECAP_N_ERROR; i++)
    if (counts[i])
      vlib_node_increment_counter (vm, node->node_index, i, counts[i]);

  return frame->n_vectors;
}

VLIB_NODE_FN (sonic_ext_ip4_subnet_decap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return sonic_ext_subnet_decap_inline (vm, node, frame, 0 /* is_ip6 */);
}

VLIB_NODE_FN (sonic_ext_ip6_subnet_decap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return sonic_ext_subnet_decap_inline (vm, node, frame, 1 /* is_ip6 */);
}

VLIB_REGISTER_NODE (sonic_ext_ip4_subnet_decap_node) = {
  .name = "sonic-ext-ip4-subnet-decap",
  .vector_size = sizeof (u32),
  .format_trace = format_sonic_ext_subnet_decap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (sonic_ext_subnet_decap_error_strings),
  .error_strings = sonic_ext_subnet_decap_error_strings,
  .n_next_nodes = SONIC_EXT_SUBNET_DECAP_N_NEXT,
  .next_nodes = {
    [SONIC_EXT_SUBNET_DECAP_NEXT_DROP] = "ip4-drop",
    [SONIC_EXT_SUBNET_DECAP_NEXT_IP4_INPUT] = "ip4-input",
    [SONIC_EXT_SUBNET_DECAP_NEXT_IP6_INPUT] = "ip6-input",
  },
};

VLIB_REGISTER_NODE (sonic_ext_ip6_subnet_decap_node) = {
  .name = "sonic-ext-ip6-subnet-decap",
  .vector_size = sizeof (u32),
  .format_trace = format_sonic_ext_subnet_decap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (sonic_ext_subnet_decap_error_strings),
  .error_strings = sonic_ext_subnet_decap_error_strings,
  .n_next_nodes = SONIC_EXT_SUBNET_DECAP_N_NEXT,
  .next_nodes = {
    [SONIC_EXT_SUBNET_DECAP_NEXT_DROP] = "ip6-drop",
    [SONIC_EXT_SUBNET_DECAP_NEXT_IP4_INPUT] = "ip4-input",
    [SONIC_EXT_SUBNET_DECAP_NEXT_IP6_INPUT] = "ip6-input",
  },
};

/* After ingress ACLs and source validation have seen the outer packet, and
 * ahead of the lookup that would route it to the subnet. */
VNET_FEATURE_INIT (sonic_ext_ip4_subnet_decap_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "sonic-ext-ip4-subnet-decap",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa", "ip4-validate",
			       "ip4-not-enabled"),
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (sonic_ext_ip6_subnet_decap_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "sonic-ext-ip6-subnet-decap",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip6-fa", "ip6-validate",
			       "ip6-not-enabled"),
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};
