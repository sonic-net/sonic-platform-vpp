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
 * SONiC ACL rule extensions: the ACL plugin hook callbacks.
 *
 *   IN_PORT     MATCH | HASH    full RX index compare in match (), also
 *                               accepting the parent of a bridged
 *                               sub-interface; low 16 bits as a native hash
 *                               key field
 *   OUTER_VLAN  MATCH           masked VLAN compare in match () only
 *   MIRROR      ACTION          deferred stamp or immediate clone
 *   VXLAN       MATCH_ONLY      match inner IP prefixes and VNI, then
 *                               rewrite the inner source MAC
 *
 * A context with MATCH rules skips the ACL session cache and so may not
 * hold permit+reflect rules; the ACL plugin enforces that.
 */

#include <vnet/vnet.h>
#include <vnet/interface_funcs.h>
#include <vlib/unix/plugin.h>

#include <sonic_ext/sonic_ext.h>
#include <sonic_ext/acl_ext.h>
#include <sonic_ext/outer_vlan.h>
#include <sonic_ext/vxlan_rewrite.h>

enum
{
  SONIC_ACL_HASH_VXLAN4 = 1,
  SONIC_ACL_HASH_VXLAN6,
};

static u32 sonic_acl_vxlan_input_nodes[2] = { ~0, ~0 };

static_always_inline sonic_acl_ext_entry_t *
sonic_acl_ext_get (u32 ext_index)
{
  return pool_elt_at_index (sonic_ext_main.acl_exts, ext_index);
}

static void
sonic_acl_ext_fill (vlib_buffer_t *b, u32 sw_if_index, int is_input,
		    int is_l2_path, int is_ip6, u16 ctx_fields,
		    acl_ext_pkt_t *p)
{
  sonic_acl_ext_pkt_t *sp = (sonic_acl_ext_pkt_t *) p;

  if (ctx_fields & SONIC_ACL_FIELD_RX_PORT)
    {
      sp->rx_sw_if_index = sw_if_index;
      sp->rx_sup_sw_if_index = ~0;
      if (is_input && sonic_acl_is_bridged_subif (sw_if_index))
	{
	  sp->rx_sup_sw_if_index = sonic_acl_sup_sw_if_index (sw_if_index);
	  /* the hash key holds only the sub-interface's index */
	  sp->acl_flags |= ACL_EXT_PKT_F_FORCE_LINEAR;
	}
      sp->valid |= SONIC_ACL_FIELD_RX_PORT;
    }

  if (ctx_fields & SONIC_ACL_FIELD_OUTER_VLAN)
    {
      u16 vid;
      if (sonic_acl_outer_vlan (b, sw_if_index, is_input, is_l2_path, &vid))
	{
	  sp->outer_vlan_id = vid;
	  sp->valid |= SONIC_ACL_FIELD_OUTER_VLAN;
	}
    }
  if ((ctx_fields & SONIC_ACL_FIELD_VXLAN) && !is_input &&
      sonic_acl_vxlan_fill (b, is_ip6, is_l2_path, sonic_acl_vxlan_input_nodes[is_ip6], sp))
    sp->valid |= SONIC_ACL_FIELD_VXLAN;
}

static int
sonic_acl_ext_match (u32 ext_index, const fa_5tuple_t *t,
		     const acl_ext_pkt_t *p)
{
  const sonic_acl_ext_pkt_t *sp = (const sonic_acl_ext_pkt_t *) p;
  const sonic_acl_ext_entry_t *e;

  /* caller outside the ACL dataplane nodes: fail closed */
  if (PREDICT_FALSE (!sp))
    return 0;

  e = sonic_acl_ext_get (ext_index);
  if (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    {
      if (!(sp->valid & SONIC_ACL_FIELD_VXLAN) || sp->inner_is_ip6 != e->inner_is_ip6 ||
	  (sp->tunnel_vni & e->tunnel_vni_mask) != e->tunnel_vni)
	return 0;

      for (u32 i = 0; i < ARRAY_LEN (e->inner_addr); i++)
	for (u32 word = 0; word < 2; word++)
	  if ((sp->inner_addr[i].as_u64[word] & e->inner_mask[i].as_u64[word]) !=
	      e->inner_addr[i].as_u64[word])
	    return 0;
      return 1;
    }
  if (e->flags & SONIC_ACL_F_IN_PORT)
    {
      if (!(sp->valid & SONIC_ACL_FIELD_RX_PORT))
	return 0;
      if (sp->rx_sw_if_index != e->in_sw_if_index &&
	  sp->rx_sup_sw_if_index != e->in_sw_if_index)
	return 0;
    }
  if (e->flags & SONIC_ACL_F_OUTER_VLAN)
    {
      if (!(sp->valid & SONIC_ACL_FIELD_OUTER_VLAN))
	return 0;
      if ((sp->outer_vlan_id ^ e->outer_vlan_id) & e->outer_vlan_id_mask)
	return 0;
    }
  return 1;
}

static_always_inline void
sonic_acl_mirror_clone (vlib_main_t *vm, vnet_main_t *vnm, vlib_buffer_t *b,
			u32 mirror_sw_if_index, int is_input)
{
  word l2_rewind = 0;
  vlib_buffer_t *clone;

  /* On the input arc the original L2 frame sits in the headroom in front
   * of current_data; vlib_buffer_copy () copies from current_data only, so
   * rewind to l2_hdr_offset for the full frame the mirror tunnel expects.
   * On the output arc current_data is already the egress rewrite while
   * l2_hdr_offset still describes the ingress frame, so never rewind. */
  if (is_input &&
      PREDICT_TRUE (b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
    {
      l2_rewind = (word) b->current_data - vnet_buffer (b)->l2_hdr_offset;
      if (l2_rewind > 0)
	vlib_buffer_advance (b, -l2_rewind);
      else
	l2_rewind = 0;
    }

  clone = vlib_buffer_copy (vm, b);

  if (l2_rewind > 0)
    vlib_buffer_advance (b, l2_rewind);

  if (PREDICT_TRUE (clone != 0))
    {
      vlib_frame_t *f;
      u32 *to_next;

      vnet_buffer (clone)->sw_if_index[VLIB_TX] = mirror_sw_if_index;
      clone->flags |= VNET_BUFFER_F_SPAN_CLONE;

      f = vnet_get_frame_to_sw_interface (vnm, mirror_sw_if_index);
      to_next = vlib_frame_vector_args (f);
      to_next += f->n_vectors;
      to_next[0] = vlib_get_buffer_index (vm, clone);
      f->n_vectors++;
      vnet_put_frame_to_sw_interface (vnm, mirror_sw_if_index, f);
    }
}

static int
sonic_acl_ext_action (vlib_main_t *vm, vlib_buffer_t *b, u32 ext_index,
		      u32 sw_if_index, int is_input, int action,
		      const acl_ext_pkt_t *pkt)
{
  const sonic_acl_ext_entry_t *e = sonic_acl_ext_get (ext_index);

  if (!action)
    return action;

  if (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    {
      const sonic_acl_ext_pkt_t *sp = (const sonic_acl_ext_pkt_t *) pkt;
      sonic_acl_vxlan_rewrite (b, sp, e->inner_src_mac);
      return action;
    }

  if (!(e->flags & SONIC_ACL_F_MIRROR))
    return action;

  vnet_main_t *vnm = vnet_get_main ();
  u32 mirror_sw_if_index = e->mirror_sw_if_index;

  /* Never mirror a mirror clone: an encapped copy re-entering an ACL node
   * would stack another encap on every pass. The destination comes from
   * the control plane and may be stale or down while a mirror session is
   * re-pointed; vnet_get_frame_to_sw_interface () doesn't check it, and
   * vnet_sw_interface_is_valid () never dereferences it. */
  if ((b->flags & VNET_BUFFER_F_SPAN_CLONE) ||
      !vnet_sw_interface_is_valid (vnm, mirror_sw_if_index) ||
      !vnet_sw_interface_is_admin_up (vnm, mirror_sw_if_index))
    return action;

  /* An ingress deferred rule wants the post-route/post-encap wire form:
   * sonic-ext-egress-mirror takes the clone on interface-output. */
  if ((e->mirror_flags & SONIC_ACL_MIRROR_DEFERRED) && is_input)
    sonic_ext_acl_deferred_mirror_stamp (b, sw_if_index, mirror_sw_if_index);
  else
    sonic_acl_mirror_clone (vm, vnm, b, mirror_sw_if_index, is_input);

  return action;
}

static u16
sonic_acl_ext_hash_mask (u32 ext_index, int is_ip6, fa_5tuple_t *mask,
			 fa_5tuple_t *match)
{
  const sonic_acl_ext_entry_t *e = sonic_acl_ext_get (ext_index);

  if (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    {
      /* The generic ACL left these bits empty for an owner-only match.
       * Use the address slots for inner prefixes and the ports for the VNI. */
      for (u32 i = 0; i < ARRAY_LEN (e->inner_addr); i++)
	if (e->inner_is_ip6)
	  {
	    mask->ip6_addr[i] = e->inner_mask[i].ip6;
	    match->ip6_addr[i] = e->inner_addr[i].ip6;
	  }
	else
	  {
	    mask->ip4_addr[i] = e->inner_mask[i].ip4;
	    match->ip4_addr[i] = e->inner_addr[i].ip4;
	  }
      mask->l4.port[0] = (u16) e->tunnel_vni_mask;
      mask->l4.port[1] = e->tunnel_vni_mask >> 16;
      match->l4.port[0] = (u16) e->tunnel_vni;
      match->l4.port[1] = e->tunnel_vni >> 16;
      return e->inner_is_ip6 ? SONIC_ACL_HASH_VXLAN6 : SONIC_ACL_HASH_VXLAN4;
    }

  /* Native field: the tuple already carries the RX interface on the input
   * arc. match () still compares the full index. */
  if (e->flags & SONIC_ACL_F_IN_PORT)
    {
      mask->l4.lsb_of_sw_if_index = 0xffff;
      match->l4.lsb_of_sw_if_index = e->in_sw_if_index & 0xffff;
    }
  return 0;
}

static int
sonic_acl_ext_hash_fill (const acl_ext_pkt_t *p, u16 ext_layout, int is_ip6,
			 const fa_5tuple_t *mask, fa_5tuple_t *key)
{
  const sonic_acl_ext_pkt_t *sp = (const sonic_acl_ext_pkt_t *) p;
  if (!(sp->valid & SONIC_ACL_FIELD_VXLAN))
    return 0;

  u16 layout = sp->inner_is_ip6 ? SONIC_ACL_HASH_VXLAN6 : SONIC_ACL_HASH_VXLAN4;
  if (ext_layout != layout)
    return 0;

  for (u32 i = 0; i < ARRAY_LEN (sp->inner_addr); i++)
    if (sp->inner_is_ip6)
      {
	key->ip6_addr[i] = sp->inner_addr[i].ip6;
	ip6_address_mask (&key->ip6_addr[i], &mask->ip6_addr[i]);
      }
    else
      key->ip4_addr[i].as_u32 = sp->inner_addr[i].ip4.as_u32 & mask->ip4_addr[i].as_u32;
  key->l4.port[0] = (u16) sp->tunnel_vni & mask->l4.port[0];
  key->l4.port[1] = (sp->tunnel_vni >> 16) & mask->l4.port[1];
  return 1;
}

static int
sonic_acl_ext_validate_bind (u32 ext_index, u32 sw_if_index, int is_input)
{
  const sonic_acl_ext_entry_t *e = sonic_acl_ext_get (ext_index);

  if (is_input)
    return (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC) ? VNET_API_ERROR_UNSUPPORTED : 0;
  if (e->flags & SONIC_ACL_F_IN_PORT)
    return VNET_API_ERROR_UNSUPPORTED;
  if ((e->flags & SONIC_ACL_F_MIRROR) &&
      (e->mirror_flags & SONIC_ACL_MIRROR_DEFERRED))
    return VNET_API_ERROR_UNSUPPORTED;
  return 0;
}

void
sonic_acl_ext_free (u32 ext_index)
{
  if (ext_index != ~0)
    pool_put_index (sonic_ext_main.acl_exts, ext_index);
}

static void
sonic_acl_ext_release (u32 ext_index)
{
  sonic_acl_ext_free (ext_index);
}

static u8 *
format_sonic_acl_ext (u8 *s, va_list *args)
{
  u32 ext_index = va_arg (*args, u32);
  const sonic_acl_ext_entry_t *e = sonic_acl_ext_get (ext_index);
  vnet_main_t *vnm = vnet_get_main ();

  if (e->flags & SONIC_ACL_F_IN_PORT)
    s = format (s, "in-port %U ", format_vnet_sw_if_index_name, vnm,
		e->in_sw_if_index);
  if (e->flags & SONIC_ACL_F_OUTER_VLAN)
    s = format (s, "outer-vlan %u mask 0x%x ", e->outer_vlan_id,
		e->outer_vlan_id_mask);
  if (e->flags & SONIC_ACL_F_MIRROR)
    {
      if (vnet_sw_interface_is_valid (vnm, e->mirror_sw_if_index))
	s = format (s, "mirror %U", format_vnet_sw_if_index_name, vnm,
		    e->mirror_sw_if_index);
      else
	s = format (s, "mirror %u", e->mirror_sw_if_index);
      if (e->mirror_flags & SONIC_ACL_MIRROR_DEFERRED)
	s = format (s, " deferred");
    }
  if (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    s = format (s, "vxlan-vni %u mask 0x%x set-inner-src-mac %U", e->tunnel_vni, e->tunnel_vni_mask,
		format_ethernet_address, e->inner_src_mac);
  return s;
}

int
sonic_acl_ext_validate (const sonic_acl_ext_entry_t *e, u8 is_permit)
{
  if (e->flags & ~SONIC_ACL_F_ALL)
    return VNET_API_ERROR_INVALID_VALUE;
  if ((e->flags & SONIC_ACL_F_IN_PORT) &&
      !vnet_sw_interface_is_valid (vnet_get_main (), e->in_sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if ((e->flags & SONIC_ACL_F_OUTER_VLAN) &&
      ((e->outer_vlan_id | e->outer_vlan_id_mask) & ~0xfff))
    return VNET_API_ERROR_INVALID_VALUE;
  if (e->flags & SONIC_ACL_F_MIRROR)
    {
      if (e->mirror_flags & ~SONIC_ACL_MIRROR_DEFERRED)
	return VNET_API_ERROR_INVALID_VALUE;
      if (is_permit != 1)
	return VNET_API_ERROR_INVALID_VALUE;
    }
  if (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    {
      if (e->flags != SONIC_ACL_F_SET_INNER_SRC_MAC)
	return VNET_API_ERROR_UNSUPPORTED;
      if (is_permit != 1 || ((e->tunnel_vni | e->tunnel_vni_mask) & ~SONIC_ACL_VXLAN_VNI_MASK))
	return VNET_API_ERROR_INVALID_VALUE;
    }
  /* a qualifier skips the session cache, which reflect relies on */
  if ((e->flags & (SONIC_ACL_F_IN_PORT | SONIC_ACL_F_OUTER_VLAN)) &&
      is_permit == 2)
    return VNET_API_ERROR_UNSUPPORTED;
  return 0;
}

void
sonic_acl_ext_attach (const sonic_acl_ext_entry_t *e, acl_ext_rule_t *ext)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  sonic_acl_ext_entry_t *entry;
  u32 flags = e->flags;

  /* a zero VLAN mask matches any VLAN */
  if ((flags & SONIC_ACL_F_OUTER_VLAN) && !e->outer_vlan_id_mask)
    flags &= ~SONIC_ACL_F_OUTER_VLAN;

  ext->ext_index = ~0;
  ext->ext_flags = 0;
  ext->ext_fields = 0;
  if (!flags)
    return;

  pool_get_zero (sem->acl_exts, entry);
  *entry = *e;
  entry->flags = flags;
  entry->outer_vlan_id &= entry->outer_vlan_id_mask;
  entry->tunnel_vni &= entry->tunnel_vni_mask;

  ext->ext_index = entry - sem->acl_exts;
  if (flags & SONIC_ACL_F_IN_PORT)
    {
      ext->ext_flags |= ACL_EXT_F_MATCH | ACL_EXT_F_HASH;
      ext->ext_fields |= SONIC_ACL_FIELD_RX_PORT;
    }
  if (flags & SONIC_ACL_F_OUTER_VLAN)
    {
      ext->ext_flags |= ACL_EXT_F_MATCH;
      ext->ext_fields |= SONIC_ACL_FIELD_OUTER_VLAN;
    }
  if (flags & SONIC_ACL_F_MIRROR)
    ext->ext_flags |= ACL_EXT_F_ACTION;
  if (flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    {
      ext->ext_flags |= ACL_EXT_F_MATCH | ACL_EXT_F_MATCH_ONLY | ACL_EXT_F_HASH | ACL_EXT_F_ACTION;
      ext->ext_fields |= SONIC_ACL_FIELD_VXLAN;
    }
}

void
sonic_acl_ext_init (vlib_main_t *vm)
{
  sonic_acl_ext_plugin_t *ap = &sonic_ext_main.acl_plugin;
  const acl_ext_hooks_t hooks = {
    .fill = sonic_acl_ext_fill,
    .match = sonic_acl_ext_match,
    .action = sonic_acl_ext_action,
    .hash_mask = sonic_acl_ext_hash_mask,
    .hash_fill = sonic_acl_ext_hash_fill,
    .validate_bind = sonic_acl_ext_validate_bind,
    .release = sonic_acl_ext_release,
    .format = format_sonic_acl_ext,
  };
  int rv;

  ap->register_hooks =
    vlib_get_plugin_symbol ("acl_plugin.so", "acl_ext_register");
  ap->add_list = vlib_get_plugin_symbol ("acl_plugin.so", "acl_ext_add_list");
  ap->get_list = vlib_get_plugin_symbol ("acl_plugin.so", "acl_ext_get_list");
  if (!ap->register_hooks || !ap->add_list || !ap->get_list)
    {
      clib_warning ("sonic_ext: acl plugin has no rule extension hooks; "
		    "sonic_acl_add_replace is unavailable");
      ap->add_list = 0;
      ap->get_list = 0;
      return;
    }

  /* Without hooks sonic_acl_add_replace still takes rules that have no
   * extension; acl_ext_add_list () refuses the others. */
  if (!sonic_ext_main.acl_ext)
    {
      clib_warning ("sonic_ext: acl-ext off; ACL rules with SONiC "
		    "extensions are rejected");
      return;
    }

  const vlib_node_t *vxlan4 = vlib_get_node_by_name (vm, (u8 *) "vxlan4-input");
  const vlib_node_t *vxlan6 = vlib_get_node_by_name (vm, (u8 *) "vxlan6-input");
  if (vxlan4)
    sonic_acl_vxlan_input_nodes[0] = vxlan4->index;
  if (vxlan6)
    sonic_acl_vxlan_input_nodes[1] = vxlan6->index;

  rv = ap->register_hooks (&hooks);
  if (rv)
    clib_warning ("sonic_ext: acl rule extension registration failed (%d); "
		  "only rules without extensions are accepted",
		  rv);
  else
    ap->registered = 1;
}

static clib_error_t *
sonic_ext_show_acl_ext_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  sonic_acl_ext_entry_t *e;
  u32 n_in_port = 0, n_outer_vlan = 0, n_mirror = 0, n_deferred = 0;
  u32 n_vxlan_rewrite = 0;

  pool_foreach (e, sem->acl_exts)
    {
      n_in_port += (e->flags & SONIC_ACL_F_IN_PORT) != 0;
      n_outer_vlan += (e->flags & SONIC_ACL_F_OUTER_VLAN) != 0;
      n_vxlan_rewrite += (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC) != 0;
      if (e->flags & SONIC_ACL_F_MIRROR)
	{
	  n_mirror++;
	  n_deferred += (e->mirror_flags & SONIC_ACL_MIRROR_DEFERRED) != 0;
	}
    }

  vlib_cli_output (vm, "acl rule extensions: %s",
		   sem->acl_plugin.registered ? "registered" :
		   !sem->acl_plugin.add_list  ? "acl plugin unavailable" :
		   !sem->acl_ext	      ? "disabled" :
						"not registered");
  vlib_cli_output (vm, "  extended rules: %u", pool_elts (sem->acl_exts));
  vlib_cli_output (vm, "  in-port: %u", n_in_port);
  vlib_cli_output (vm, "  outer-vlan: %u", n_outer_vlan);
  vlib_cli_output (vm, "  mirror: %u (deferred %u)", n_mirror, n_deferred);
  vlib_cli_output (vm, "  vxlan inner source MAC rewrite: %u", n_vxlan_rewrite);
  return 0;
}

VLIB_CLI_COMMAND (sonic_ext_show_acl_ext_command, static) = {
  .path = "show sonic-ext acl-ext",
  .short_help = "show sonic-ext acl-ext",
  .function = sonic_ext_show_acl_ext_fn,
};
