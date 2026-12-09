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
 * @brief sonic_ext subnet decap binary API.
 *
 * Exposes the subnet decap (SAI MP2MP tunnel termination) entries to the
 * SAI-VPP layer. It has its own API namespace (sonic_ext_subnet_decap.api)
 * so that adding it does not change the CRC of an API an older sairedis
 * image is compiled against.
 */

#include <sonic_ext/sonic_ext.h>
#include <sonic_ext/subnet_decap.h>

#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/tunnel/tunnel_types_api.h>

#include <sonic_ext/sonic_ext_subnet_decap.api_enum.h>
#include <sonic_ext/sonic_ext_subnet_decap.api_types.h>

#define REPLY_MSG_ID_BASE sonic_ext_main.subnet_decap_msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_sonic_ext_subnet_decap_add_del_t_handler (
  vl_api_sonic_ext_subnet_decap_add_del_t *mp)
{
  vl_api_sonic_ext_subnet_decap_add_del_reply_t *rmp;
  tunnel_encap_decap_flags_t flags;
  fib_prefix_t dst, src;
  int rv;

  rv = tunnel_encap_decap_flags_decode (mp->flags, &flags);
  if (rv)
    goto exit;

  ip_prefix_decode (&mp->dst, &dst);
  ip_prefix_decode (&mp->src, &src);

  rv = sonic_ext_subnet_decap_add_del (ntohl (mp->table_id), &dst, &src,
				       ntohl (mp->sw_if_index), flags,
				       mp->is_add);

exit:
  REPLY_MACRO (VL_API_SONIC_EXT_SUBNET_DECAP_ADD_DEL_REPLY);
}

static void
sonic_ext_subnet_decap_prefix_encode (fib_protocol_t fproto,
				      const ip46_address_t *addr, u8 len,
				      vl_api_prefix_t *out)
{
  fib_prefix_t pfx = {
    .fp_proto = fproto,
    .fp_len = len,
    .fp_addr = *addr,
  };

  ip_prefix_encode (&pfx, out);
}

static void
vl_api_sonic_ext_subnet_decap_dump_t_handler (
  vl_api_sonic_ext_subnet_decap_dump_t *mp)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;
  vl_api_sonic_ext_subnet_decap_details_t *rmp;
  sonic_ext_subnet_decap_entry_t *e;
  vl_api_registration_t *reg;
  fib_protocol_t fproto;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  for (fproto = FIB_PROTOCOL_IP4; fproto < FIB_PROTOCOL_IP_MAX; fproto++)
    vec_foreach (e, sdm->entries[fproto])
      {
	rmp = vl_msg_api_alloc_zero (sizeof (*rmp));
	rmp->_vl_msg_id = htons (VL_API_SONIC_EXT_SUBNET_DECAP_DETAILS +
				 sonic_ext_main.subnet_decap_msg_id_base);
	rmp->context = mp->context;
	rmp->table_id = htonl (e->table_id);
	sonic_ext_subnet_decap_prefix_encode (fproto, &e->dst, e->dst_len,
					      &rmp->dst);
	sonic_ext_subnet_decap_prefix_encode (fproto, &e->src, e->src_len,
					      &rmp->src);
	rmp->sw_if_index = htonl (e->sw_if_index);
	rmp->flags = tunnel_encap_decap_flags_encode (e->flags);
	vl_api_send_msg (reg, (u8 *) rmp);
      }
}

#include <vnet/format_fns.h>
#include <sonic_ext/sonic_ext_subnet_decap.api.c>

clib_error_t *
sonic_ext_subnet_decap_api_hookup (vlib_main_t *vm)
{
  sonic_ext_main.subnet_decap_msg_id_base = setup_message_id_table ();
  return 0;
}
