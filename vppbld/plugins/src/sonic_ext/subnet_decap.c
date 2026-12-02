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
#include <sonic_ext/subnet_decap.h>

#include <vnet/feature/feature.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip6_link.h>

sonic_ext_subnet_decap_main_t sonic_ext_subnet_decap_main;

static u32
sonic_ext_subnet_decap_n_entries (void)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;

  return vec_len (sdm->entries[FIB_PROTOCOL_IP4]) +
	 vec_len (sdm->entries[FIB_PROTOCOL_IP6]);
}

static int
sonic_ext_subnet_decap_feature_set (u32 sw_if_index, int enable)
{
  int rv;

  rv = vnet_feature_enable_disable ("ip4-unicast",
				    "sonic-ext-ip4-subnet-decap", sw_if_index,
				    enable, 0, 0);
  if (rv)
    return rv;

  rv = vnet_feature_enable_disable ("ip6-unicast",
				    "sonic-ext-ip6-subnet-decap", sw_if_index,
				    enable, 0, 0);
  if (rv)
    vnet_feature_enable_disable ("ip4-unicast", "sonic-ext-ip4-subnet-decap",
				 sw_if_index, !enable, 0, 0);
  return rv;
}

/*
 * A subnet decap packet can arrive on any routed interface, so the nodes are
 * enabled on every interface, but only while an entry exists: without one no
 * interface pays the per-packet cost.
 */
static int
sonic_ext_subnet_decap_arc_set (int enable)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  vnet_sw_interface_t *sw_if;
  u32 *changed = 0;
  int rv = 0;

  enable = !!enable;
  if (sdm->arc_enabled == enable)
    return 0;

  pool_foreach (sw_if, im->sw_interfaces)
    {
      rv = sonic_ext_subnet_decap_feature_set (sw_if->sw_if_index, enable);
      if (rv)
	goto rollback;
      vec_add1 (changed, sw_if->sw_if_index);
    }

  sdm->arc_enabled = enable;
  vec_free (changed);
  return 0;

rollback:
  while (vec_len (changed) > 0)
    sonic_ext_subnet_decap_feature_set (vec_pop (changed), !enable);
  vec_free (changed);
  return rv;
}

/*
 * The decap tunnel interface of an entry has no address of its own, yet
 * ip4-input and ip6-input drop what arrives on an interface IP is not enabled
 * on: each entry holds an IPv4 and an IPv6 enable on it, for the inner packet
 * may be of either family. Both are refcounted by VPP.
 */
static int
sonic_ext_subnet_decap_ip_lock (u32 sw_if_index, int lock)
{
  int rv;

  if (!lock)
    {
      ip4_sw_interface_enable_disable (sw_if_index, 0);
      ip6_link_disable (sw_if_index);
      return 0;
    }

  ip4_sw_interface_enable_disable (sw_if_index, 1);
  /* An enabled link takes the lock too, but says so. */
  rv = ip6_link_enable (sw_if_index, NULL);
  if (rv == VNET_API_ERROR_VALUE_EXIST)
    rv = 0;
  if (rv)
    ip4_sw_interface_enable_disable (sw_if_index, 0);
  return rv;
}

static void
sonic_ext_subnet_decap_prefix_to_key (const fib_prefix_t *pfx,
				      ip46_address_t *addr,
				      ip46_address_t *mask)
{
  clib_memset (addr, 0, sizeof (*addr));
  clib_memset (mask, 0, sizeof (*mask));

  if (pfx->fp_proto == FIB_PROTOCOL_IP4)
    {
      ip4_preflen_to_mask (pfx->fp_len, &mask->ip4);
      addr->ip4.as_u32 = pfx->fp_addr.ip4.as_u32 & mask->ip4.as_u32;
    }
  else
    {
      ip6_preflen_to_mask (pfx->fp_len, &mask->ip6);
      addr->ip6.as_u64[0] = pfx->fp_addr.ip6.as_u64[0] & mask->ip6.as_u64[0];
      addr->ip6.as_u64[1] = pfx->fp_addr.ip6.as_u64[1] & mask->ip6.as_u64[1];
    }
}

static u32
sonic_ext_subnet_decap_find (sonic_ext_subnet_decap_entry_t *entries,
			     const sonic_ext_subnet_decap_entry_t *key)
{
  sonic_ext_subnet_decap_entry_t *e;

  vec_foreach (e, entries)
    {
      if (e->fib_index == key->fib_index && e->dst_len == key->dst_len &&
	  e->src_len == key->src_len &&
	  ip46_address_is_equal (&e->dst, &key->dst) &&
	  ip46_address_is_equal (&e->src, &key->src))
	return e - entries;
    }
  return ~0;
}

/* Where an entry goes to keep the vector sorted, most specific first. */
static u32
sonic_ext_subnet_decap_insert_pos (sonic_ext_subnet_decap_entry_t *entries,
				   const sonic_ext_subnet_decap_entry_t *key)
{
  sonic_ext_subnet_decap_entry_t *e;

  vec_foreach (e, entries)
    {
      if (key->dst_len > e->dst_len ||
	  (key->dst_len == e->dst_len && key->src_len > e->src_len))
	return e - entries;
    }
  return vec_len (entries);
}

int
sonic_ext_subnet_decap_add_del (u32 table_id, const fib_prefix_t *dst,
				const fib_prefix_t *src, u32 sw_if_index,
				tunnel_encap_decap_flags_t flags, int is_add)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;
  sonic_ext_subnet_decap_entry_t key = { 0 }, *e;
  fib_protocol_t fproto = dst->fp_proto;
  u32 fib_index, i, max_len;
  int rv;

  if (!sonic_ext_main.subnet_decap)
    {
      if (is_add)
	clib_warning ("sonic-ext: subnet-decap off, ignoring entry %U from %U",
		      format_fib_prefix, dst, format_fib_prefix, src);
      return 0;
    }

  if (fproto != src->fp_proto ||
      (fproto != FIB_PROTOCOL_IP4 && fproto != FIB_PROTOCOL_IP6))
    return VNET_API_ERROR_INVALID_ADDRESS_FAMILY;

  max_len = fproto == FIB_PROTOCOL_IP4 ? 32 : 128;
  if (dst->fp_len > max_len || src->fp_len > max_len)
    return VNET_API_ERROR_INVALID_VALUE;

  fib_index = fib_table_find (fproto, table_id);
  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  key.fib_index = fib_index;
  key.table_id = table_id;
  key.dst_len = dst->fp_len;
  key.src_len = src->fp_len;
  sonic_ext_subnet_decap_prefix_to_key (dst, &key.dst, &key.dst_mask);
  sonic_ext_subnet_decap_prefix_to_key (src, &key.src, &key.src_mask);

  i = sonic_ext_subnet_decap_find (sdm->entries[fproto], &key);

  if (!is_add)
    {
      if (i == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;

      /* Stop the nodes before the last entry goes, so a failure leaves the
       * entry and the nodes in place, and a retry can still remove it. */
      if (sonic_ext_subnet_decap_n_entries () == 1)
	{
	  rv = sonic_ext_subnet_decap_arc_set (0);
	  if (rv)
	    return rv;
	}
      e = vec_elt_at_index (sdm->entries[fproto], i);
      sonic_ext_subnet_decap_ip_lock (e->sw_if_index, 0);
      vec_delete (sdm->entries[fproto], 1, i);
      fib_table_unlock (fib_index, fproto, sdm->fib_source);
      return 0;
    }

  if (pool_is_free_index (vnet_get_main ()->interface_main.sw_interfaces,
			  sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  /* A repeated add replaces the tunnel and flags of the entry. */
  if (i != ~0)
    {
      e = vec_elt_at_index (sdm->entries[fproto], i);
      if (e->sw_if_index != sw_if_index)
	{
	  rv = sonic_ext_subnet_decap_ip_lock (sw_if_index, 1);
	  if (rv)
	    return rv;
	  sonic_ext_subnet_decap_ip_lock (e->sw_if_index, 0);
	  e->sw_if_index = sw_if_index;
	}
      e->flags = flags;
      return 0;
    }

  rv = sonic_ext_subnet_decap_ip_lock (sw_if_index, 1);
  if (rv)
    return rv;

  /* Enable the nodes before the first entry is visible to them; a failure
   * leaves no entry behind. */
  if (sonic_ext_subnet_decap_n_entries () == 0)
    {
      rv = sonic_ext_subnet_decap_arc_set (1);
      if (rv)
	{
	  sonic_ext_subnet_decap_ip_lock (sw_if_index, 0);
	  return rv;
	}
    }

  key.sw_if_index = sw_if_index;
  key.flags = flags;
  vec_insert_elts (sdm->entries[fproto], &key, 1,
		   sonic_ext_subnet_decap_insert_pos (sdm->entries[fproto],
						      &key));
  /* Keep the VRF of an entry from being deleted under it. */
  fib_table_lock (fib_index, fproto, sdm->fib_source);
  return 0;
}

/*
 * Interfaces created while an entry exists get the nodes too. When a decap
 * tunnel interface is deleted, its entries go with it, so a recycled
 * sw_if_index cannot inherit them.
 */
static clib_error_t *
sonic_ext_subnet_decap_sw_if_add_del (vnet_main_t *vnm, u32 sw_if_index,
				      u32 is_add)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;
  fib_protocol_t fproto;
  int rv;
  (void) vnm;

  if (is_add)
    {
      if (!sdm->arc_enabled)
	return 0;
      rv = sonic_ext_subnet_decap_feature_set (sw_if_index, 1);
      if (rv)
	return clib_error_return (
	  0, "sonic_ext: enable subnet decap on sw_if_index %u failed: %d",
	  sw_if_index, rv);
      return 0;
    }

  for (fproto = FIB_PROTOCOL_IP4; fproto < FIB_PROTOCOL_IP_MAX; fproto++)
    {
      u32 i = 0;

      while (i < vec_len (sdm->entries[fproto]))
	{
	  sonic_ext_subnet_decap_entry_t *e = &sdm->entries[fproto][i];

	  if (e->sw_if_index != sw_if_index)
	    {
	      i++;
	      continue;
	    }
	  clib_warning ("sonic-ext: subnet decap tunnel sw_if_index %u "
			"deleted, removing its entry in table %u",
			sw_if_index, e->table_id);
	  sonic_ext_subnet_decap_ip_lock (sw_if_index, 0);
	  fib_table_unlock (e->fib_index, fproto, sdm->fib_source);
	  vec_delete (sdm->entries[fproto], 1, i);
	}
    }

  if (sdm->arc_enabled && sonic_ext_subnet_decap_n_entries () == 0)
    sonic_ext_subnet_decap_arc_set (0);

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (sonic_ext_subnet_decap_sw_if_add_del);

static clib_error_t *
sonic_ext_subnet_decap_init (vlib_main_t *vm)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;
  (void) vm;

  sdm->fib_source = fib_source_allocate (
    "sonic-ext-subnet-decap", FIB_SOURCE_PRIORITY_LOW, FIB_SOURCE_BH_SIMPLE);
  return 0;
}

VLIB_INIT_FUNCTION (sonic_ext_subnet_decap_init);
