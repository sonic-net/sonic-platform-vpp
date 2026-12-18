/* SPDX-License-Identifier: Apache-2.0 */

#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>
#include <vnet/api_errno.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>

#include <sonic_ext/sonic_ext_vxlan.api_enum.h>
#include <sonic_ext/sonic_ext_vxlan.api_types.h>

static u16 msg_id_base;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_sonic_ext_vxlan_udp_src_port_range_set_t_handler (
  vl_api_sonic_ext_vxlan_udp_src_port_range_set_t *mp)
{
  vl_api_sonic_ext_vxlan_udp_src_port_range_set_reply_t *rmp;
  int (*set_range) (u8, u16, u8) =
    vlib_get_plugin_symbol ("vxlan_plugin.so", "vxlan_set_udp_src_port_range");
  int rv = VNET_API_ERROR_UNIMPLEMENTED;

  if (set_range)
    rv = set_range (mp->enable, ntohs (mp->base), mp->mask_bits);

  REPLY_MACRO (VL_API_SONIC_EXT_VXLAN_UDP_SRC_PORT_RANGE_SET_REPLY);
}

#include <sonic_ext/sonic_ext_vxlan.api.c>

static clib_error_t *
sonic_ext_vxlan_api_hookup (vlib_main_t *vm)
{
  msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (sonic_ext_vxlan_api_hookup);
