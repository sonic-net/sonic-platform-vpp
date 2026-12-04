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
#include <sonic_ext/sonic_ext.h>

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/interface.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>

/*
 * sonic-ext-ip4-ingress-mtu / sonic-ext-ip6-ingress-mtu
 *
 * VPP enforces MTU on the egress adjacency (ip4-rewrite / ip6-rewrite).
 * SAI_ROUTER_INTERFACE_ATTR_MTU is an ingress check: a packet whose IP
 * length exceeds the RX RIF MTU is dropped even when the egress interface
 * is larger.  That matters for a VLAN RIF, whose VPP object is a BVI:
 * L2 hands the frame to ip4-input / ip6-input with VLIB_RX rewritten to
 * the BVI, and there is no second frame-size check there.
 *
 * These nodes sit on ip4-unicast / ip6-unicast, compare the IP length
 * against vnet_sw_interface_get_mtu(RX, IP4/IP6), and drop on exceed.
 * They are VPP-owned and enabled on every interface; SAI programs the
 * protocol MTU via sw_interface_set_mtu.
 */

typedef struct
{
  u32 rx_sw_if_index;
  u32 packet_len;
  u32 mtu;
  u8 dropped;
} sonic_ext_ingress_mtu_trace_t;

static u8 *
format_sonic_ext_ingress_mtu_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  sonic_ext_ingress_mtu_trace_t *t =
    va_arg (*args, sonic_ext_ingress_mtu_trace_t *);

  s = format (s, "SONIC-EXT-INGRESS-MTU: rx %u len %u mtu %u %s",
	      t->rx_sw_if_index, t->packet_len, t->mtu,
	      t->dropped ? "(drop)" : "");
  return s;
}

#define foreach_sonic_ext_ingress_mtu_error \
  _ (MTU_EXCEEDED, "ingress mtu exceeded")

typedef enum
{
#define _(sym, str) SONIC_EXT_INGRESS_MTU_ERROR_##sym,
  foreach_sonic_ext_ingress_mtu_error
#undef _
    SONIC_EXT_INGRESS_MTU_N_ERROR,
} sonic_ext_ingress_mtu_error_t;

static char *sonic_ext_ingress_mtu_error_strings[] = {
#define _(sym, string) string,
  foreach_sonic_ext_ingress_mtu_error
#undef _
};

typedef enum
{
  SONIC_EXT_INGRESS_MTU_NEXT_DROP,
  SONIC_EXT_INGRESS_MTU_N_NEXT,
} sonic_ext_ingress_mtu_next_t;

static_always_inline int
sonic_ext_ingress_mtu_exceeded (vlib_buffer_t *b, u32 rx, vnet_mtu_t af,
				u32 pkt_len, u32 *mtu_out)
{
  u32 mtu;

  if (PREDICT_FALSE (b->flags & VNET_BUFFER_F_LOCALLY_ORIGINATED))
    {
      *mtu_out = 0;
      return 0;
    }

  mtu = vnet_sw_interface_get_mtu (vnet_get_main (), rx, af);
  *mtu_out = mtu;
  return pkt_len > mtu;
}

static_always_inline uword
sonic_ext_ingress_mtu_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
			      vlib_frame_t *frame, int is_ip6)
{
  u32 n_left_from, *from;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next;
  vnet_mtu_t af = is_ip6 ? VNET_MTU_IP6 : VNET_MTU_IP4;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  vlib_get_buffers (vm, from, bufs, n_left_from);
  b = bufs;
  next = nexts;

  while (n_left_from > 0)
    {
      u32 rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      u32 pkt_len;
      u32 mtu = 0;
      u8 dropped = 0;

      if (is_ip6)
	{
	  ip6_header_t *ip6 = vlib_buffer_get_current (b[0]);
	  pkt_len = (u32) clib_net_to_host_u16 (ip6->payload_length) +
		    sizeof (ip6_header_t);
	}
      else
	{
	  ip4_header_t *ip4 = vlib_buffer_get_current (b[0]);
	  pkt_len = clib_net_to_host_u16 (ip4->length);
	}

      if (PREDICT_FALSE (
	    sonic_ext_ingress_mtu_exceeded (b[0], rx, af, pkt_len, &mtu)))
	{
	  next[0] = SONIC_EXT_INGRESS_MTU_NEXT_DROP;
	  b[0]->error = node->errors[SONIC_EXT_INGRESS_MTU_ERROR_MTU_EXCEEDED];
	  dropped = 1;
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
	  sonic_ext_ingress_mtu_trace_t *t =
	    vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->rx_sw_if_index = rx;
	  t->packet_len = pkt_len;
	  t->mtu = mtu;
	  t->dropped = dropped;
	}

      b += 1;
      next += 1;
      n_left_from -= 1;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (sonic_ext_ip4_ingress_mtu_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return sonic_ext_ingress_mtu_inline (vm, node, frame, 0 /* is_ip6 */);
}

VLIB_NODE_FN (sonic_ext_ip6_ingress_mtu_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return sonic_ext_ingress_mtu_inline (vm, node, frame, 1 /* is_ip6 */);
}

VLIB_REGISTER_NODE (sonic_ext_ip4_ingress_mtu_node) = {
  .name = "sonic-ext-ip4-ingress-mtu",
  .vector_size = sizeof (u32),
  .format_trace = format_sonic_ext_ingress_mtu_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (sonic_ext_ingress_mtu_error_strings),
  .error_strings = sonic_ext_ingress_mtu_error_strings,
  .n_next_nodes = SONIC_EXT_INGRESS_MTU_N_NEXT,
  .next_nodes = {
    [SONIC_EXT_INGRESS_MTU_NEXT_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (sonic_ext_ip6_ingress_mtu_node) = {
  .name = "sonic-ext-ip6-ingress-mtu",
  .vector_size = sizeof (u32),
  .format_trace = format_sonic_ext_ingress_mtu_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (sonic_ext_ingress_mtu_error_strings),
  .error_strings = sonic_ext_ingress_mtu_error_strings,
  .n_next_nodes = SONIC_EXT_INGRESS_MTU_N_NEXT,
  .next_nodes = {
    [SONIC_EXT_INGRESS_MTU_NEXT_DROP] = "error-drop",
  },
};

VNET_FEATURE_INIT (sonic_ext_ip4_ingress_mtu_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "sonic-ext-ip4-ingress-mtu",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (sonic_ext_ip6_ingress_mtu_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "sonic-ext-ip6-ingress-mtu",
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};

static void
sonic_ext_ingress_mtu_enable (u32 sw_if_index)
{
  if (!sonic_ext_main.ingress_mtu)
    return;

  if (vnet_feature_is_enabled ("ip4-unicast", "sonic-ext-ip4-ingress-mtu",
			       sw_if_index) > 0)
    return;

  vnet_feature_enable_disable ("ip4-unicast", "sonic-ext-ip4-ingress-mtu",
			       sw_if_index, 1 /* enable */, 0, 0);
  vnet_feature_enable_disable ("ip6-unicast", "sonic-ext-ip6-ingress-mtu",
			       sw_if_index, 1 /* enable */, 0, 0);
}

static clib_error_t *
sonic_ext_ingress_mtu_sw_if_add_del (vnet_main_t *vnm, u32 sw_if_index,
				     u32 is_add)
{
  (void) vnm;
  if (is_add)
    sonic_ext_ingress_mtu_enable (sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (sonic_ext_ingress_mtu_sw_if_add_del);

static clib_error_t *
sonic_ext_ingress_mtu_loop_enter (vlib_main_t *vm)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_interface_main_t *im = &vnm->interface_main;
  vnet_sw_interface_t *si;

  (void) vm;
  pool_foreach (si, im->sw_interfaces)
    {
      sonic_ext_ingress_mtu_enable (si->sw_if_index);
    }
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (sonic_ext_ingress_mtu_loop_enter);
