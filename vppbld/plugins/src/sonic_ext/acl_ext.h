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
 * SONiC ACL rule extensions on top of the ACL plugin's rule extension hooks
 * (plugins/acl/acl_ext.h): ingress port, outer VLAN, Everflow mirror and
 * VXLAN inner source MAC rewrite.
 * Each extended rule owns one entry of sonic_ext_main.acl_exts; the ACL
 * plugin stores the entry index in the rule and hands it back to release ()
 * when the rule goes away.
 */

#ifndef included_sonic_ext_acl_ext_h
#define included_sonic_ext_acl_ext_h

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <plugins/acl/acl_ext.h>

/* sonic_acl_ext_entry_t.flags: the API enum sonic_acl_ext_flags values */
#define SONIC_ACL_F_IN_PORT	      (1 << 0)
#define SONIC_ACL_F_OUTER_VLAN	      (1 << 1)
#define SONIC_ACL_F_MIRROR	      (1 << 2)
#define SONIC_ACL_F_SET_INNER_SRC_MAC (1 << 3)
#define SONIC_ACL_F_ALL                                                                            \
  (SONIC_ACL_F_IN_PORT | SONIC_ACL_F_OUTER_VLAN | SONIC_ACL_F_MIRROR |                             \
   SONIC_ACL_F_SET_INNER_SRC_MAC)

#define SONIC_ACL_VXLAN_VNI_MASK 0xffffffU

/* sonic_acl_ext_entry_t.mirror_flags: the API enum sonic_acl_mirror_flags */
#define SONIC_ACL_MIRROR_DEFERRED (1 << 0)

/* Per-packet fields (acl_ext_rule_t.ext_fields, sonic_acl_ext_pkt_t.valid) */
#define SONIC_ACL_FIELD_RX_PORT	   (1 << 0)
#define SONIC_ACL_FIELD_OUTER_VLAN (1 << 1)
#define SONIC_ACL_FIELD_VXLAN	   (1 << 2)

typedef struct
{
  u32 flags; /* SONIC_ACL_F_* */
  u32 in_sw_if_index;
  u16 outer_vlan_id; /* already masked */
  u16 outer_vlan_id_mask;
  u32 mirror_sw_if_index;
  u32 mirror_flags; /* SONIC_ACL_MIRROR_* */

  /* VXLAN inner address values and masks, in packet byte order. */
  ip46_address_t inner_addr[2];
  ip46_address_t inner_mask[2];
  u32 tunnel_vni;
  u32 tunnel_vni_mask;
  u8 inner_src_mac[6];
  u8 inner_is_ip6;
} sonic_acl_ext_entry_t;

/* Overlay of acl_ext_pkt_t: fixed slots, valid only under their bit */
typedef struct
{
  u16 valid;	 /* SONIC_ACL_FIELD_* */
  u16 acl_flags; /* ACL-owned, ACL_EXT_PKT_F_* */

  /* SONIC_ACL_FIELD_RX_PORT */
  u32 rx_sw_if_index;
  u32 rx_sup_sw_if_index; /* parent if RX is a bridged sub-interface, or ~0 */

  /* SONIC_ACL_FIELD_OUTER_VLAN */
  u16 outer_vlan_id;

  /* SONIC_ACL_FIELD_VXLAN; offsets are relative to current_data. */
  u16 vxlan_udp_offset;
  u16 vxlan_inner_l2_offset;
  u8 inner_is_ip6;
  u32 tunnel_vni;
  ip46_address_t inner_addr[2];

  u8 spare[8];
} sonic_acl_ext_pkt_t;

STATIC_ASSERT (sizeof (sonic_acl_ext_pkt_t) == sizeof (acl_ext_pkt_t),
	       "sonic_acl_ext_pkt_t must overlay acl_ext_pkt_t exactly");
STATIC_ASSERT (STRUCT_OFFSET_OF (sonic_acl_ext_pkt_t, acl_flags) ==
		 STRUCT_OFFSET_OF (acl_ext_pkt_t, acl_flags),
	       "the ACL-owned header must stay in place");

/* Exported by acl_plugin.so, resolved at startup; NULL if not loaded */
typedef struct
{
  acl_ext_register_fn_t register_hooks;
  acl_ext_add_list_fn_t add_list;
  acl_ext_get_list_fn_t get_list;
  u8 registered; /* hooks accepted by the ACL plugin */
} sonic_acl_ext_plugin_t;

/* Validate one API extension (host byte order) against its rule. */
int sonic_acl_ext_validate (const sonic_acl_ext_entry_t *e, u8 is_permit);

/* Allocate an entry for e and fill the ACL plugin's rule extension; e with
 * no flags yields { ~0, 0, 0 }. */
void sonic_acl_ext_attach (const sonic_acl_ext_entry_t *e, acl_ext_rule_t *ext);

/* Free an entry allocated by sonic_acl_ext_attach () that the ACL plugin
 * didn't take. */
void sonic_acl_ext_free (u32 ext_index);

/* Resolve the ACL plugin exports and register the hooks. */
void sonic_acl_ext_init (vlib_main_t *vm);

clib_error_t *sonic_ext_acl_api_hookup (vlib_main_t *vm);

#endif /* included_sonic_ext_acl_ext_h */
