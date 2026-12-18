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
#include <sonic_ext/acl_ext.h>

#include <vnet/ethernet/ethernet_types_api.h>
#include <vnet/ip/format.h>
#include <vnet/ip/ip_types_api.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>

#include <sonic_ext/sonic_ext_acl.api_enum.h>
#include <sonic_ext/sonic_ext_acl.api_types.h>

#define REPLY_MSG_ID_BASE sonic_ext_main.acl_msg_id_base
#include <vlibapi/api_helper_macros.h>

static int
sonic_acl_vxlan_decode (const vl_api_acl_rule_t *rule, sonic_acl_ext_entry_t *e)
{
  const vl_api_prefix_t *prefixes[] = { &rule->src_prefix, &rule->dst_prefix };

  if (rule->proto || rule->tcp_flags_mask || rule->tcp_flags_value ||
      rule->srcport_or_icmptype_first || rule->dstport_or_icmpcode_first ||
      (rule->srcport_or_icmptype_last && rule->srcport_or_icmptype_last != (u16) ~0) ||
      (rule->dstport_or_icmpcode_last && rule->dstport_or_icmpcode_last != (u16) ~0))
    return VNET_API_ERROR_UNSUPPORTED;

  e->inner_is_ip6 = rule->src_prefix.address.af == ADDRESS_IP6;
  for (u32 i = 0; i < ARRAY_LEN (prefixes); i++)
    {
      const vl_api_prefix_t *src = prefixes[i];
      ip_prefix_t prefix;

      if (src->address.af != (e->inner_is_ip6 ? ADDRESS_IP6 : ADDRESS_IP4) ||
	  ip_prefix_decode2 (src, &prefix))
	return VNET_API_ERROR_INVALID_VALUE;

      if (e->inner_is_ip6)
	{
	  e->inner_addr[i].ip6 = ip_prefix_v6 (&prefix);
	  ip6_preflen_to_mask (prefix.len, &e->inner_mask[i].ip6);
	  ip6_address_mask (&e->inner_addr[i].ip6, &e->inner_mask[i].ip6);
	}
      else
	{
	  ip4_preflen_to_mask (prefix.len, &e->inner_mask[i].ip4);
	  e->inner_addr[i].ip4.as_u32 = ip_prefix_v4 (&prefix).as_u32 & e->inner_mask[i].ip4.as_u32;
	}
    }
  return 0;
}

static int
sonic_acl_ext_decode (const vl_api_sonic_acl_rule_t *rule, sonic_acl_ext_entry_t *e)
{
  const vl_api_sonic_acl_ext_t *in = &rule->ext;

  clib_memset (e, 0, sizeof (*e));
  e->flags = clib_net_to_host_u32 (in->flags);
  e->in_sw_if_index = clib_net_to_host_u32 (in->in_sw_if_index);
  e->outer_vlan_id = clib_net_to_host_u16 (in->outer_vlan_id);
  e->outer_vlan_id_mask = clib_net_to_host_u16 (in->outer_vlan_id_mask);
  e->mirror_sw_if_index = clib_net_to_host_u32 (in->mirror_sw_if_index);
  e->mirror_flags = clib_net_to_host_u32 (in->mirror_flags);
  if (e->flags & SONIC_ACL_F_SET_INNER_SRC_MAC)
    {
      e->tunnel_vni = clib_net_to_host_u32 (in->tunnel_vni);
      e->tunnel_vni_mask = clib_net_to_host_u32 (in->tunnel_vni_mask);
      clib_memcpy_fast (e->inner_src_mac, in->inner_src_mac, sizeof (e->inner_src_mac));
      return sonic_acl_vxlan_decode (&rule->rule, e);
    }
  return 0;
}

static void
sonic_acl_ext_encode (const sonic_acl_ext_entry_t *e,
		      vl_api_sonic_acl_ext_t *out)
{
  out->flags = clib_host_to_net_u32 (e->flags);
  out->in_sw_if_index = clib_host_to_net_u32 (e->in_sw_if_index);
  out->outer_vlan_id = clib_host_to_net_u16 (e->outer_vlan_id);
  out->outer_vlan_id_mask = clib_host_to_net_u16 (e->outer_vlan_id_mask);
  out->mirror_sw_if_index = clib_host_to_net_u32 (e->mirror_sw_if_index);
  out->mirror_flags = clib_host_to_net_u32 (e->mirror_flags);
  out->tunnel_vni = clib_host_to_net_u32 (e->tunnel_vni);
  out->tunnel_vni_mask = clib_host_to_net_u32 (e->tunnel_vni_mask);
  clib_memcpy_fast (out->inner_src_mac, e->inner_src_mac, sizeof (e->inner_src_mac));
}

static void
vl_api_sonic_acl_add_replace_t_handler (vl_api_sonic_acl_add_replace_t *mp)
{
  sonic_acl_ext_plugin_t *ap = &sonic_ext_main.acl_plugin;
  vl_api_sonic_acl_add_replace_reply_t *rmp;
  u32 acl_index = clib_net_to_host_u32 (mp->acl_index);
  u32 count = clib_net_to_host_u32 (mp->count);
  u64 expected_len = sizeof (*mp) + (u64) count * sizeof (mp->r[0]);
  vl_api_acl_rule_t *rules = 0;
  acl_ext_rule_t *ext = 0;
  sonic_acl_ext_entry_t e;
  int rv = 0;
  u32 i;

  if (vl_msg_api_get_msg_length (mp) != expected_len)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto done;
    }
  if (!ap->add_list)
    {
      rv = VNET_API_ERROR_FEATURE_DISABLED;
      goto done;
    }

  /* validate every rule before allocating any extension */
  for (i = 0; i < count; i++)
    {
      rv = sonic_acl_ext_decode (&mp->r[i], &e);
      if (rv)
	goto done;
      if (e.flags && !ap->registered)
	rv = VNET_API_ERROR_FEATURE_DISABLED;
      else
	rv = sonic_acl_ext_validate (&e, mp->r[i].rule.is_permit);
      if (rv)
	goto done;
    }

  if (count)
    {
      vec_validate (rules, count - 1);
      vec_validate (ext, count - 1);
    }
  for (i = 0; i < count; i++)
    {
      rules[i] = mp->r[i].rule;
      /* Decode the rules already validated above. */
      sonic_acl_ext_decode (&mp->r[i], &e);
      sonic_acl_ext_attach (&e, &ext[i]);
    }

  rv = ap->add_list (count, rules, ext, &acl_index, mp->tag);
  if (rv)
    for (i = 0; i < count; i++)
      sonic_acl_ext_free (ext[i].ext_index);

done:
  vec_free (rules);
  vec_free (ext);
  REPLY_MACRO2 (VL_API_SONIC_ACL_ADD_REPLACE_REPLY,
		({ rmp->acl_index = clib_host_to_net_u32 (acl_index); }));
}

static void
send_sonic_acl_details (vl_api_registration_t *reg, u32 context,
			u32 acl_index, vl_api_acl_rule_t *rules,
			u32 *ext_index, u8 *tag)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  vl_api_sonic_acl_details_t *mp;
  u32 n = vec_len (rules);
  u32 i;

  mp = vl_msg_api_alloc_zero (sizeof (*mp) + n * sizeof (mp->r[0]));
  mp->_vl_msg_id =
    clib_host_to_net_u16 (VL_API_SONIC_ACL_DETAILS + sem->acl_msg_id_base);
  mp->context = context;
  mp->acl_index = clib_host_to_net_u32 (acl_index);
  snprintf ((char *) mp->tag, sizeof (mp->tag), "%s", (char *) tag);
  mp->count = clib_host_to_net_u32 (n);
  for (i = 0; i < n; i++)
    {
      mp->r[i].rule = rules[i];
      if (ext_index[i] != ~0 && !pool_is_free_index (sem->acl_exts,
						      ext_index[i]))
	sonic_acl_ext_encode (pool_elt_at_index (sem->acl_exts, ext_index[i]),
			      &mp->r[i].ext);
    }
  vl_api_send_msg (reg, (u8 *) mp);
}

static int
sonic_acl_dump_one (vl_api_registration_t *reg, u32 context, u32 acl_index)
{
  sonic_acl_ext_plugin_t *ap = &sonic_ext_main.acl_plugin;
  vl_api_acl_rule_t *rules = 0;
  u32 *ext_index = 0;
  u8 *tag = 0;
  int rv;

  rv = ap->get_list (acl_index, &rules, &ext_index, &tag);
  if (rv)
    return rv;
  vec_add1 (tag, 0);
  send_sonic_acl_details (reg, context, acl_index, rules, ext_index, tag);
  vec_free (rules);
  vec_free (ext_index);
  vec_free (tag);
  return 0;
}

static void
vl_api_sonic_acl_dump_t_handler (vl_api_sonic_acl_dump_t *mp)
{
  sonic_acl_ext_plugin_t *ap = &sonic_ext_main.acl_plugin;
  vl_api_registration_t *reg;
  u32 acl_index = clib_net_to_host_u32 (mp->acl_index);
  u32 i;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg || !ap->get_list)
    return;

  if (acl_index != ~0)
    {
      sonic_acl_dump_one (reg, mp->context, acl_index);
      return;
    }
  for (i = 0;; i++)
    if (sonic_acl_dump_one (reg, mp->context, i) ==
	VNET_API_ERROR_INVALID_VALUE)
      break;
}

#include <vnet/format_fns.h>
#include <sonic_ext/sonic_ext_acl.api.c>

clib_error_t *
sonic_ext_acl_api_hookup (vlib_main_t *vm)
{
  sonic_ext_main.acl_msg_id_base = setup_message_id_table ();
  return 0;
}
