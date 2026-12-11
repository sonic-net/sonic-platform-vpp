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

/**
 * @file
 * @brief sonic_ext L2 output protection binary API.
 *
 * Lets the SAI-VPP layer realize SAI bridge-port protection (software mode)
 * with the sonic-ext-l2-protection nodes. It has its own API namespace
 * (sonic_ext_l2_protection.api) so that adding it does not change the
 * sonic_ext API CRC an older sairedis image is compiled against.
 */

#include <sonic_ext/sonic_ext.h>

#include <vnet/ethernet/ethernet_types_api.h>
#include <vnet/format_fns.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>

#include <sonic_ext/sonic_ext_l2_protection.api_enum.h>
#include <sonic_ext/sonic_ext_l2_protection.api_types.h>

#define REPLY_MSG_ID_BASE sonic_ext_main.l2_protection_msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_sonic_ext_l2_protection_set_t_handler (
  vl_api_sonic_ext_l2_protection_set_t *mp)
{
  vl_api_sonic_ext_l2_protection_set_reply_t *rmp;
  sonic_ext_l2_prot_member_t *members = 0, *m;
  u32 i, n_members = ntohs (mp->n_members);
  int rv;

  if (vl_msg_api_get_msg_length (mp) <
      sizeof (*mp) + n_members * sizeof (mp->members[0]))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto exit;
    }

  for (i = 0; i < n_members; i++)
    {
      vec_add2 (members, m, 1);
      m->tunnel_sw_if_index = ntohl (mp->members[i].tunnel_sw_if_index);
      mac_address_decode (mp->members[i].dst_mac, &m->dst_mac);
      m->table_id = ntohl (mp->members[i].table_id);
      mac_address_decode (mp->members[i].src_mac, &m->src_mac);
    }

  rv = sonic_ext_l2_protection_set (ntohl (mp->sw_if_index), mp->active,
				    members, n_members);
  vec_free (members);

exit:
  REPLY_MACRO (VL_API_SONIC_EXT_L2_PROTECTION_SET_REPLY);
}

static void
vl_api_sonic_ext_l2_protection_del_t_handler (
  vl_api_sonic_ext_l2_protection_del_t *mp)
{
  vl_api_sonic_ext_l2_protection_del_reply_t *rmp;
  int rv = sonic_ext_l2_protection_del (ntohl (mp->sw_if_index));

  REPLY_MACRO (VL_API_SONIC_EXT_L2_PROTECTION_DEL_REPLY);
}

static void
send_sonic_ext_l2_protection_details (sonic_ext_l2_prot_t *p,
				      vl_api_registration_t *reg, u32 context)
{
  vl_api_sonic_ext_l2_protection_details_t *rmp;
  u32 i, n_members = vec_len (p->members);

  rmp = vl_msg_api_alloc_zero (sizeof (*rmp) +
			       n_members * sizeof (rmp->members[0]));
  rmp->_vl_msg_id = htons (VL_API_SONIC_EXT_L2_PROTECTION_DETAILS +
			   REPLY_MSG_ID_BASE);
  rmp->context = context;
  rmp->sw_if_index = htonl (p->sw_if_index);
  rmp->active = p->active;
  rmp->n_members = htons (n_members);
  for (i = 0; i < n_members; i++)
    {
      rmp->members[i].tunnel_sw_if_index =
	htonl (p->members[i].tunnel_sw_if_index);
      mac_address_encode (&p->members[i].dst_mac, rmp->members[i].dst_mac);
      rmp->members[i].table_id = htonl (p->members[i].table_id);
      mac_address_encode (&p->members[i].src_mac, rmp->members[i].src_mac);
    }

  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_sonic_ext_l2_protection_dump_t_handler (
  vl_api_sonic_ext_l2_protection_dump_t *mp)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  vl_api_registration_t *reg;
  sonic_ext_l2_prot_t *p;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  pool_foreach (p, sem->l2_prots)
    send_sonic_ext_l2_protection_details (p, reg, mp->context);
}

#include <sonic_ext/sonic_ext_l2_protection.api.c>

clib_error_t *
sonic_ext_l2_protection_api_hookup (vlib_main_t *vm)
{
  sonic_ext_main.l2_protection_msg_id_base = setup_message_id_table ();
  return 0;
}
