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
#include <vlib/threads.h>
#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vnet/interface.h>
#include <vnet/ip/icmp6.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_bvi.h>
#include <vnet/l2/l2_in_out_feat_arc.h>
#include <vpp/app/version.h>
#include <vlib/unix/plugin.h>
#include <plugins/linux-cp/lcp_interface.h>
#include <sonic_ext/acl_ext.h>

sonic_ext_main_t sonic_ext_main;

/*
 * Default-disabled, like linux_cp_plugin.so which this plugin depends on:
 * sonic-ext nodes name linux-cp nodes directly in their next-node arcs
 * (e.g. sonic-ext-l2-trap-fixup -> "linux-cp-punt"), so loading sonic-ext
 * without linux-cp makes vlib_node_main_init() fail to resolve them and
 * aborts VPP startup.  Both SONiC startup.conf templates enable this
 * plugin explicitly.
 */
VLIB_PLUGIN_REGISTER () = {
  .version = SONIC_EXT_PLUGIN_BUILD_VER,
  .description = "SONiC VPP extensions: punt-via-member, host-xc, packet-trim, macsec",
  .default_disabled = 1,
};

/*
 * A "device-input" feature must never be toggled on a sub-interface.
 *
 * The driver input nodes start that arc from the *device's* own
 * sw_if_index -- e.g. virtio (all linux-cp taps) calls
 * vnet_feature_start_device_input (vif->sw_if_index, ...) and dpdk
 * calls it with xd->sw_if_index -- so a sub-interface never gets a
 * device-input dispatch of its own; it always rides its parent's.
 * Enabling there is therefore a no-op, but *disabling* is actively
 * destructive: vnet_config feature strings are interned and shared by
 * every interface with an identical feature set, so removing the
 * feature via the sub-interface rewrites the very config the parent is
 * still pointing at.  The parent silently loses the feature and its
 * input node falls back to the arc's end node (ethernet-input).
 *
 * Concretely: creating and then deleting a physical sub-port such as
 * Ethernet64.20 used to strip host-xc off Ethernet64's tap.  Every
 * later Linux-originated VLAN-tagged frame on that tap then reached
 * ethernet-input instead of host-xc, and -- the tap having no VLAN
 * sub-interface of its own -- was dropped as "unknown vlan".  That is
 * exactly the path a LAG sub-port's ARP takes once the port has been
 * enslaved (PortChannel1.20 -> team -> Ethernet64 tap), so the
 * neighbour never resolved and LAG sub-port forwarding died -- but
 * only when a physical sub-port had been created and removed earlier
 * in the same session.
 */
static int
sonic_ext_sw_is_sub (u32 sw_if_index)
{
  vnet_sw_interface_t *swi =
    vnet_get_sw_interface_or_null (vnet_get_main (), sw_if_index);

  return swi && swi->type == VNET_SW_INTERFACE_TYPE_SUB;
}

/*
 * Per-interface feature enable helpers.  All three live in this file
 * (rather than in the per-node files) so that the LCP pair add/del
 * callback, the sw_if_index add/del callback and the CLI all share the
 * same code path.
 */
void
sonic_ext_capture_enable_disable (u32 sw_if_index, int enable)
{
  if (sonic_ext_sw_is_sub (sw_if_index))
    return;

  vnet_feature_enable_disable ("device-input", "sonic-ext-capture",
			       sw_if_index, enable, 0, 0);
}

void
sonic_ext_host_xc_enable_disable (u32 sw_if_index, int enable)
{
  if (sonic_ext_sw_is_sub (sw_if_index))
    return;

  vnet_feature_enable_disable ("device-input", "sonic-ext-host-xc",
			       sw_if_index, enable, 0, 0);
}

void
sonic_ext_aggr_tap_redirect_enable_disable (u32 sw_if_index, int enable)
{
  vnet_feature_enable_disable ("interface-output",
			       "sonic-ext-aggr-tap-redirect", sw_if_index,
			       enable, 0, 0);
}

/*
 * Enable / disable sonic-ext-glean-redirect on the ip4-drop / ip6-drop
 * arcs.  Those arcs are dispatched with sw_if_index 0 (ip_drop_or_punt
 * hardcodes it), so this is a single global toggle -- not per phy.
 * The node scopes itself per packet: it only acts on buffers that
 * carry a capture cookie (i.e. ingressed on a real wire phy) whose
 * VLIB_TX adjacency is an unresolved glean / arp adjacency.
 */
void
sonic_ext_glean_redirect_enable_disable (int enable)
{
  vnet_feature_enable_disable ("ip4-drop", "sonic-ext-glean-redirect", 0,
			       enable, 0, 0);
  vnet_feature_enable_disable ("ip6-drop", "sonic-ext-glean-redirect", 0,
			       enable, 0, 0);
}

int
sonic_ext_redirect_to_ingress_tap (vlib_buffer_t *b, u32 orig_rx,
				   u32 excluded_tap, u32 *host_tap,
				   u16 *pushed_tpid, u16 *pushed_vlan_id)
{
  vnet_main_t *vnm = vnet_get_main ();
  /* copp-ttl-punt calls this without a capture cookie too */
  sonic_ext_buffer_opaque_t *seb = sonic_ext_buffer_captured (b);
  vnet_sw_interface_t *swo;
  const lcp_itf_pair_t *lip;
  index_t lipi;
  u32 phy_sw;
  u32 saved_vlan_tag = seb ? seb->orig_vlan_tag : 0;
  i32 adv;

  *host_tap = ~0;
  *pushed_tpid = 0;
  *pushed_vlan_id = 0;

  swo = vnet_get_sw_interface_or_null (vnm, orig_rx);
  if (!swo)
    return 0;

  if (swo->type == VNET_SW_INTERFACE_TYPE_SUB)
    phy_sw = swo->sup_sw_if_index;
  else
    phy_sw = orig_rx;

  lipi = lcp_itf_pair_find_by_phy (phy_sw);
  if (lipi == INDEX_INVALID)
    return 0;

  lip = lcp_itf_pair_get (lipi);
  *host_tap = lip->lip_host_sw_if_index;
  if (*host_tap == excluded_tap)
    return 0;

  sonic_ext_buffer_consume (b);

  /* Restore the original wire L2 position.  ethernet-input may have
   * advanced past the Ethernet header before either redirect node runs. */
  adv = (i32) vnet_buffer (b)->l2_hdr_offset - (i32) b->current_data;
  vlib_buffer_advance (b, adv);

  /* Re-push the captured outer tag only if the restored frame does not
   * already contain one.  The raw TPID+TCI snapshot preserves the exact
   * ingress tag without relying on sub-interface configuration. */
  if (saved_vlan_tag && b->current_data >= 4)
    {
      u8 *cur = vlib_buffer_get_current (b);
      u16 cur_etype = clib_net_to_host_u16 (*(u16 *) (cur + 12));

      if (cur_etype != ETHERNET_TYPE_VLAN &&
	  cur_etype != ETHERNET_TYPE_DOT1AD &&
	  cur_etype != ETHERNET_TYPE_VLAN_9100)
	{
	  u8 save_macs[12];
	  u8 *new_cur;

	  clib_memcpy_fast (save_macs, cur, 12);
	  vlib_buffer_advance (b, -4);
	  new_cur = vlib_buffer_get_current (b);
	  clib_memcpy_fast (new_cur, save_macs, 12);
	  clib_memcpy_fast (new_cur + 12, &saved_vlan_tag, 4);
	  vnet_buffer (b)->l2_hdr_offset -= 4;
	  *pushed_tpid = clib_net_to_host_u16 (*(u16 *) &saved_vlan_tag);
	  *pushed_vlan_id =
	    clib_net_to_host_u16 (*((u16 *) &saved_vlan_tag + 1)) & 0x0fff;
	}
    }

  vnet_buffer (b)->sw_if_index[VLIB_TX] = *host_tap;
  return 1;
}

/*
 * Enable / disable the "receive-DPO check before ACL" feature on an L2
 * port.  Both the ip4 and ip6 flavours are toggled together on the
 * l2-input-ip4 / l2-input-ip6 feature arcs (via the L2-specific
 * vnet_l2_feature_enable_disable, which also flips the port's
 * L2INPUT_FEAT_INPUT_FEAT_ARC bitmap so the sub-arc is dispatched).
 * VNET_FEATURE_INIT ordering (.runs_before acl-plugin-in-ip*-l2)
 * guarantees the ip2me node runs ahead of any ingress drop ACL.
 */
void
sonic_ext_ip2me_enable_disable (u32 sw_if_index, int enable)
{
  vnet_l2_feature_enable_disable ("l2-input-ip4", "sonic-ext-ip2me-ip4",
				  sw_if_index, enable, 0, 0);
  vnet_l2_feature_enable_disable ("l2-input-ip6", "sonic-ext-ip2me-ip6",
				  sw_if_index, enable, 0, 0);
}

/*
 * RIF loopback (hairpin) packet action. The SAIVPP layer calls this from its
 * SAI_ROUTER_INTERFACE_ATTR_LOOPBACK_PACKET_ACTION handler. The per-interface
 * action is stored in loopback_action_by_sw_if_index and the
 * sonic-ext-ip4/ip6-loopback output-arc nodes are enabled only while the
 * action is DROP, so a FORWARD (default) interface pays zero per-packet cost.
 * Gated by the iface_loopback feature toggle, consistent with the other
 * SAIVPP-owned sonic-ext features.
 */
int
sonic_ext_iface_loopback_set_action (u32 sw_if_index, u8 action)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  int enable = (action == SONIC_EXT_LOOPBACK_ACTION_DROP);
  u8 prev;
  int rv;

  /* Reject anything that is not one of the two defined actions, so an
   * out-of-range value can never be stored and then mis-read as FORWARD. */
  if (action != SONIC_EXT_LOOPBACK_ACTION_FORWARD &&
      action != SONIC_EXT_LOOPBACK_ACTION_DROP)
    return VNET_API_ERROR_INVALID_VALUE;

  /* Feature globally off (sonic-ext { iface-loopback off }): behave like the
   * other SAIVPP-owned features and do not wire anything. */
  if (!sem->iface_loopback)
    {
      if (enable)
	clib_warning ("sonic-ext: iface-loopback off, ignoring DROP on "
		      "sw_if_index %u",
		      sw_if_index);
      return 0;
    }

  /* loopback_action_by_sw_if_index is written only here, from the main/API
   * thread. The ip4/ip6-loopback nodes read it on worker threads, but
   * vnet_feature_enable_disable() below performs a worker barrier sync, so the
   * vector growth/update is visible before the feature (and thus the node) is
   * enabled on this interface. */
  vec_validate_init_empty (sem->loopback_action_by_sw_if_index, sw_if_index,
			   SONIC_EXT_LOOPBACK_ACTION_FORWARD);
  prev = sem->loopback_action_by_sw_if_index[sw_if_index];

  /* Idempotent: VPP feature enable/disable is ref-counted, so a repeated SET
   * to the same action (e.g. a SAI attribute replay) would enable the
   * output-arc feature more than once and a single later disable would leave
   * the drop node installed. Only toggle the arcs on a real FORWARD<->DROP
   * transition. */
  if (prev == action)
    return 0;

  /* Set the action before enabling so the node sees DROP the moment the arc
   * is live; on DROP->FORWARD the node keeps forwarding until it is disabled. */
  sem->loopback_action_by_sw_if_index[sw_if_index] = action;

  rv = vnet_feature_enable_disable ("ip4-output", "sonic-ext-ip4-loopback",
				    sw_if_index, enable, 0, 0);
  if (rv)
    {
      sem->loopback_action_by_sw_if_index[sw_if_index] = prev;
      return rv;
    }

  rv = vnet_feature_enable_disable ("ip6-output", "sonic-ext-ip6-loopback",
				    sw_if_index, enable, 0, 0);
  if (rv)
    {
      /* Roll back the ip4 arc and the stored action to avoid a half-enabled
       * state. */
      vnet_feature_enable_disable ("ip4-output", "sonic-ext-ip4-loopback",
				   sw_if_index, !enable, 0, 0);
      sem->loopback_action_by_sw_if_index[sw_if_index] = prev;
    }

  return rv;
}

/*
 * On interface delete, reset the loopback action so a recycled sw_if_index
 * cannot inherit a stale DROP. The output-arc features themselves are torn
 * down by VPP when the interface goes away.
 */
static clib_error_t *
sonic_ext_iface_loopback_sw_if_add_del (vnet_main_t *vnm, u32 sw_if_index,
					u32 is_add)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  (void) vnm;

  if (!is_add
      && sw_if_index < vec_len (sem->loopback_action_by_sw_if_index))
    sem->loopback_action_by_sw_if_index[sw_if_index] =
      SONIC_EXT_LOOPBACK_ACTION_FORWARD;

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (sonic_ext_iface_loopback_sw_if_add_del);

/*
 * Tunnel encap TTL (SAI pipe TTL model). The SAIVPP layer calls this for an
 * IPIP tunnel whose SAI tunnel has SAI_TUNNEL_ATTR_ENCAP_TTL_MODE = PIPE, with
 * SAI_TUNNEL_ATTR_ENCAP_TTL_VAL. The TTL is stored in
 * tunnel_encap_ttl_by_sw_if_index and the sonic-ext-ip4/ip6-tunnel-encap-ttl
 * output-arc nodes are enabled while it is non-zero, so a tunnel without one
 * pays no per-packet cost. TTL 0 removes it. Gated by the tunnel_encap_ttl
 * feature toggle, consistent with the other SAIVPP-owned sonic-ext features.
 */
int
sonic_ext_tunnel_encap_ttl_set (u32 sw_if_index, u8 ttl)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  int enable = (ttl != 0);
  u8 prev;
  int rv;

  if (!sem->tunnel_encap_ttl)
    {
      if (enable)
	clib_warning ("sonic-ext: tunnel-encap-ttl off, ignoring TTL %u on "
		      "sw_if_index %u",
		      ttl, sw_if_index);
      return 0;
    }

  if (!enable && sw_if_index >= vec_len (sem->tunnel_encap_ttl_by_sw_if_index))
    return 0;

  /* The binary API calls this under the worker barrier, so the nodes on
   * worker threads never read the vector while it moves. */
  vec_validate_init_empty (sem->tunnel_encap_ttl_by_sw_if_index, sw_if_index,
			   0);
  prev = sem->tunnel_encap_ttl_by_sw_if_index[sw_if_index];

  /* VPP feature enable/disable is ref-counted: toggle the arcs only when the
   * tunnel gets or loses its TTL, and otherwise just change the value. */
  if ((prev != 0) == enable)
    {
      sem->tunnel_encap_ttl_by_sw_if_index[sw_if_index] = ttl;
      return 0;
    }

  /* Set the TTL before enabling so the nodes stamp it the moment the arcs
   * are live; on removal they pass packets through until disabled. */
  sem->tunnel_encap_ttl_by_sw_if_index[sw_if_index] = ttl;

  rv = vnet_feature_enable_disable ("ip4-output",
				    "sonic-ext-ip4-tunnel-encap-ttl",
				    sw_if_index, enable, 0, 0);
  if (rv)
    {
      sem->tunnel_encap_ttl_by_sw_if_index[sw_if_index] = prev;
      return rv;
    }

  rv = vnet_feature_enable_disable ("ip6-output",
				    "sonic-ext-ip6-tunnel-encap-ttl",
				    sw_if_index, enable, 0, 0);
  if (rv)
    {
      /* Roll back the ip4 arc and the stored TTL to avoid a half-enabled
       * state. */
      vnet_feature_enable_disable ("ip4-output",
				   "sonic-ext-ip4-tunnel-encap-ttl",
				   sw_if_index, !enable, 0, 0);
      sem->tunnel_encap_ttl_by_sw_if_index[sw_if_index] = prev;
    }

  return rv;
}

/*
 * On interface delete, clear the encap TTL so a recycled sw_if_index cannot
 * inherit it. VPP tears down the output-arc features with the interface.
 */
static clib_error_t *
sonic_ext_tunnel_encap_ttl_sw_if_add_del (vnet_main_t *vnm, u32 sw_if_index,
					  u32 is_add)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  (void) vnm;

  if (!is_add &&
      sw_if_index < vec_len (sem->tunnel_encap_ttl_by_sw_if_index))
    sem->tunnel_encap_ttl_by_sw_if_index[sw_if_index] = 0;

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (sonic_ext_tunnel_encap_ttl_sw_if_add_del);


/*
 * Is `phy_sw_if_index` a BVI (bridge-virtual interface)?  Used by
 * the aggregate-detection helper.  Distinct from is_aggregate so
 * that future bond support can be added to is_aggregate without
 * dragging bvi-specific helpers along for the ride.
 */
int
sonic_ext_phy_is_bvi (u32 phy_sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  l2input_main_t *l2im = &l2input_main;
  vnet_sw_interface_t *swi;

  if (phy_sw_if_index == ~0)
    return 0;
  swi = vnet_get_sw_interface_or_null (vnm, phy_sw_if_index);
  if (!swi || swi->type == VNET_SW_INTERFACE_TYPE_SUB)
    return 0;

  if (phy_sw_if_index < vec_len (l2im->configs))
    {
      l2_input_config_t *cfg = vec_elt_at_index (l2im->configs,
						 phy_sw_if_index);
      if (l2_input_is_bvi (cfg))
	return 1;
    }
  return 0;
}

/*
 * Is `phy_sw_if_index` a bond (port-channel) master, or a sub-interface
 * whose super (parent) hw is a bond master?  Used by the aggregate
 * detection helper and the sub-interface funnel.  We test the device
 * class name rather than linking against the bonding symbols so this
 * stays decoupled from the bonding implementation.
 */
int
sonic_ext_phy_is_bond (u32 phy_sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_sw_interface_t *swi;
  vnet_hw_interface_t *hw;
  vnet_device_class_t *dc;

  if (phy_sw_if_index == ~0)
    return 0;
  swi = vnet_get_sw_interface_or_null (vnm, phy_sw_if_index);
  if (!swi)
    return 0;
  hw = vnet_get_sup_hw_interface (vnm, phy_sw_if_index);
  if (!hw)
    return 0;
  dc = vnet_get_device_class (vnm, hw->dev_class_index);
  if (dc && dc->name && !strcmp ((char *) dc->name, "bond"))
    return 1;
  return 0;
}

/*
 * Is `phy_sw_if_index` an "aggregate" parent whose linux-cp host tap
 * should receive aggr-tap-redirect?  Today that means a BVI (loop /
 * bridge-virtual interface), a bond / port-channel master, or a routed
 * sub-interface of a bond.  For the bond sub-interface case the host
 * sub-tap (be<id>.<vlan>) is where linux-cp-punt-xc / ip[46]-punt land
 * the punted frame, and aggr-tap-redirect steers it to the originating
 * member (with the wire VLAN tag re-pushed from the capture cookie).
 */
int
sonic_ext_phy_is_aggregate (u32 phy_sw_if_index)
{
  if (sonic_ext_phy_is_bvi (phy_sw_if_index))
    return 1;

  /* A bond master OR a sub-interface of a bond (is_bond resolves the
   * super hw, so it is true for both). */
  if (sonic_ext_phy_is_bond (phy_sw_if_index))
    return 1;

  return 0;
}

/*
 * lcp_itf_pair_walk callback: enable host-xc on this pair's host tap.
 * Used at toggle-on time to catch every pair that was created before
 * the operator flipped host_xc on; subsequent pair add/del go via the
 * LCP vft callbacks.
 */
static walk_rc_t
sonic_ext_host_xc_walk_enable_cb (index_t lipi, void *ctx)
{
  const lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);
  if (lip)
    sonic_ext_host_xc_enable_disable (lip->lip_host_sw_if_index, 1);
  return WALK_CONTINUE;
}

/*
 * lcp_itf_pair_walk callback: enable sonic-ext-capture on this pair's
 * phy if (and only if) the phy is a real wire port -- i.e. NOT an
 * "aggregate" pseudo-phy (BVI / bond master).  Capture's job is to
 * stamp the original wire-ingress sw_if_index + VLAN tag into the
 * buffer cookie before any L2 bridging mangles VLIB_RX, so it must
 * fire on the actual member port, not on synthetic interfaces.
 *
 * Sub-interfaces share their parent's device-input dispatch -- we
 * never enable on the sub directly, only on the parent phy.
 */
static walk_rc_t
sonic_ext_capture_walk_enable_cb (index_t lipi, void *ctx)
{
  const lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);
  if (lip && !sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_capture_enable_disable (lip->lip_phy_sw_if_index, 1);
  return WALK_CONTINUE;
}

/*
 * lcp_itf_pair_walk callback: catches aggregate pairs that already existed
 * when punt-via-member was turned on; later ones go via the LCP vft.
 */
static walk_rc_t
sonic_ext_aggr_tap_redirect_walk_enable_cb (index_t lipi, void *ctx)
{
  const lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);
  if (lip && sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_aggr_tap_redirect_enable_disable (lip->lip_host_sw_if_index, 1);
  return WALK_CONTINUE;
}

/*
 * Capture has no keyword of its own: it produces the cookie the other
 * features consume, so it is derived from whichever of them is enabled.
 */
void
sonic_ext_capture_enable_all (void)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  if (sem->capture_enabled)
    return;

  lcp_itf_pair_walk (sonic_ext_capture_walk_enable_cb, NULL);
  sem->capture_enabled = 1;
}

void
sonic_ext_set_punt_via_member (u8 is_enable)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  sem->punt_via_member = (is_enable != 0);

  /* Gate only -- detaching is unsafe, see the device-input warning at the top
   * of this file.  startup.conf provides the real never-attach. */
  if (!is_enable)
    return;

  sonic_ext_capture_enable_all ();

  /* Global, not per-interface: the drop arcs dispatch with sw_if_index 0. */
  if (!sem->glean_redirect_enabled)
    {
      sonic_ext_glean_redirect_enable_disable (1);
      sem->glean_redirect_enabled = 1;
    }

  /* The walk catches existing pairs; the latch makes the LCP add callback
   * wire the ones created later. */
  if (!sem->aggr_tap_redirect_enabled)
    {
      lcp_itf_pair_walk (sonic_ext_aggr_tap_redirect_walk_enable_cb, NULL);
      sem->aggr_tap_redirect_enabled = 1;
    }
}

/* NEIGHBOR_MISS owns the unresolved-neighbour redirect independently of the
 * broader punt-via-member feature. Keep the public feature latch unchanged:
 * when it is off, only packets carrying an active NEIGHBOR_MISS reason may
 * pass glean-redirect's run-time gate. */
void
sonic_ext_neighbor_miss_enable_redirect (void)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  sonic_ext_capture_enable_all ();
  if (!sem->glean_redirect_enabled)
    {
      sonic_ext_glean_redirect_enable_disable (1);
      sem->glean_redirect_enabled = 1;
    }
}

void
sonic_ext_set_host_xc (u8 is_enable)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  sem->host_xc = (is_enable != 0);

  /* host-xc is only meaningful on LCP host taps -- it steers Linux-
   * originated traffic out the corresponding phy.  Enable on every
   * existing pair's host tap, and let the LCP pair add/del callback
   * keep the set in sync going forward.  Don't iterate every sw_if:
   * on phys / sub-ifs / BVIs the feature would always be a no-op
   * (lcp_itf_pair_find_by_host returns INDEX_INVALID) but still
   * costs a feature-arc dispatch per packet. */
  if (is_enable && !sem->host_xc_enabled)
    {
      lcp_itf_pair_walk (sonic_ext_host_xc_walk_enable_cb, NULL);
      sem->host_xc_enabled = 1;
    }
}

/*
 * nd-punt: hand IPv6 Neighbor Discovery to the kernel, as ARP already is.
 *
 * saivpp diverts every ARP packet to the linux-cp host tap, so Linux answers
 * and learns, and a neighbor reaches VPP only when SONiC creates it through
 * SAI.  ND has no such diversion: ip6-icmp-input hands RS/RA/NS/NA to VPP's
 * own ND nodes, which answer solicitations themselves and learn neighbors
 * SONiC never created.  Such an entry keeps its /128 host route even when
 * SONiC then creates the same neighbor with NO_HOST_ROUTE, as it does for
 * dual-ToR mux neighbors.
 *
 * Pointing the four ND types at ip6-punt instead sends them where linux-cp
 * already sends punted IPv6 -- the ingress port's host tap -- which is also
 * where a hardware switch's ND trap sends them.  Redirect (137) has no VPP
 * handler, so it is punted already.
 *
 * ip6-punt is ip6-icmp-input's existing punt next, so either direction only
 * rewrites that node's per-type dispatch table: no graph change, no barrier.
 * VPP's own handlers are registered static, hence looked up by name.
 */
static const struct
{
  icmp6_type_t type;
  char *vpp_node;
} sonic_ext_nd_types[] = {
  { ICMP6_router_solicitation, "icmp6-router-solicitation" },
  { ICMP6_router_advertisement, "icmp6-router-advertisement" },
  { ICMP6_neighbor_solicitation, "icmp6-neighbor-solicitation" },
  { ICMP6_neighbor_advertisement, "icmp6-neighbor-advertisement" },
};

void
sonic_ext_set_nd_punt (u8 is_enable)
{
  vlib_main_t *vm = vlib_get_main ();
  int i;

  for (i = 0; i < ARRAY_LEN (sonic_ext_nd_types); i++)
    {
      u32 node_index = ip6_punt_node.index;

      if (!is_enable)
	{
	  vlib_node_t *n =
	    vlib_get_node_by_name (vm, (u8 *) sonic_ext_nd_types[i].vpp_node);

	  if (!n)
	    {
	      clib_warning ("sonic-ext: nd-punt: no node %s",
			    sonic_ext_nd_types[i].vpp_node);
	      continue;
	    }
	  node_index = n->index;
	}

      icmp6_register_type (vm, sonic_ext_nd_types[i].type, node_index);
    }

  sonic_ext_main.nd_punt = (is_enable != 0);
}

/*
 * LCP pair add/del: when a new linux-cp pair appears, enable the per-
 * interface sonic-ext features that apply.
 *
 *   - sonic-ext-capture on the phy   -- only if phy is a real wire
 *     port (not BVI / bond master) and punt-via-member is enabled.
 *   - sonic-ext-host-xc on the host  -- only if host-xc is enabled.
 *   - sonic-ext-aggr-tap-redirect on the host  -- only if phy is an
 *     aggregate (BVI today, bond tomorrow) and punt-via-member is on.
 *
 * DHCP client traffic is trapped or copied by the classifier sessions
 * installed by sairedis; the resulting host-bound packet is policed by
 * sonic-ext-copp-ifout on the selected LCP TAP.
 *
 * This is the only place we know both (a) the host tap sw_if_index
 * and (b) which phy it shadows.
 */
static void
sonic_ext_lcp_pair_add_cb (lcp_itf_pair_t *lip)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  if (!lip)
    return;
  if (sem->capture_enabled
      && !sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_capture_enable_disable (lip->lip_phy_sw_if_index, 1);
  if (sem->host_xc_enabled)
    sonic_ext_host_xc_enable_disable (lip->lip_host_sw_if_index, 1);
  if (sem->aggr_tap_redirect_enabled
      && sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_aggr_tap_redirect_enable_disable (lip->lip_host_sw_if_index, 1);
  if (sem->copp && !sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_copp_ifout_enable_disable (lip->lip_host_sw_if_index, 1);
}

static void
sonic_ext_lcp_pair_del_cb (lcp_itf_pair_t *lip)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  if (!lip)
    return;
  if (sem->capture_enabled
      && !sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_capture_enable_disable (lip->lip_phy_sw_if_index, 0);
  if (sem->host_xc_enabled)
    sonic_ext_host_xc_enable_disable (lip->lip_host_sw_if_index, 0);
  if (sem->aggr_tap_redirect_enabled
      && sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_aggr_tap_redirect_enable_disable (lip->lip_host_sw_if_index, 0);
  if (sem->copp && !sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_copp_ifout_enable_disable (lip->lip_host_sw_if_index, 0);
}

static walk_rc_t
sonic_ext_copp_ifout_walk_enable_cb (index_t lipi, void *ctx)
{
  const lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);
  if (lip && !sonic_ext_phy_is_aggregate (lip->lip_phy_sw_if_index))
    sonic_ext_copp_ifout_enable_disable (lip->lip_host_sw_if_index, 1);
  return WALK_CONTINUE;
}

static uword
unformat_sonic_ext_onoff (unformat_input_t *input, va_list *args)
{
  u8 *result = va_arg (*args, u8 *);

  if (unformat (input, "on") || unformat (input, "enable"))
    *result = 1;
  else if (unformat (input, "off") || unformat (input, "disable"))
    *result = 0;
  else
    return 0;

  return 1;
}

/*
 * "sonic-ext { ... }" in startup.conf.  Records the choice only;
 * sonic_ext_apply_config() does the wiring.  Assigning rather than acting is
 * also what lets a second stanza merge with the first, per keyword.
 *
 * ip2me, l2-trap-fixup, l2-trap-learn and l2-vlan-filter are stored but never
 * acted on here: saivpp wires those, and asks for them over
 * sonic_ext_feature_get().
 */
static clib_error_t *
sonic_ext_config (vlib_main_t *vm, unformat_input_t *input)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      u8 enable;

#define _(symbol, field, name, default_enabled, owner)                        \
  if (unformat (input, name " %U", unformat_sonic_ext_onoff, &enable))        \
    {                                                                         \
      sem->field = enable;                                                    \
      continue;                                                               \
    }
      foreach_sonic_ext_feature
#undef _

      return clib_error_return (0, "unknown sonic-ext setting `%U'",
				format_unformat_error, input);
    }

  return 0;
}

VLIB_CONFIG_FUNCTION (sonic_ext_config, "sonic-ext");

/*
 * Deferred egress mirror (Everflow MIRROR_EGRESS).
 *
 * The ACL dataplane node stamps the mirror destination into the per-buffer
 * sonic_ext cookie and sets MIRROR_PENDING; the sonic-ext-egress-mirror
 * feature on interface-output does the late post-route/post-encap clone.
 * A mirrored data packet can egress any port, so the feature is enabled on
 * *every* interface -- but only while at least one MIRROR_EGRESS action is
 * installed, tracked by active_egress_mirror_actions so the arc cost is
 * paid only when the feature is in use (HLD 12.4).
 */
static int
sonic_ext_egress_mirror_arc_set (int enable)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_interface_main_t *im = &vnm->interface_main;
  vnet_sw_interface_t *sw_if;
  u32 *changed = 0;
  int rv = 0;

  enable = !!enable;
  if (sonic_ext_main.egress_mirror_arc_enabled == enable)
    return 0;

  pool_foreach (sw_if, im->sw_interfaces)
    {
      rv = vnet_feature_enable_disable ("interface-output",
					"sonic-ext-egress-mirror",
					sw_if->sw_if_index, enable, 0, 0);
      if (rv)
	goto rollback;
      vec_add1 (changed, sw_if->sw_if_index);
    }

  sonic_ext_main.egress_mirror_arc_enabled = enable;
  vec_free (changed);
  return 0;

rollback:
  while (vec_len (changed) > 0)
    {
      u32 sw_if_index = vec_pop (changed);
      vnet_feature_enable_disable ("interface-output",
				   "sonic-ext-egress-mirror", sw_if_index,
				   !enable, 0, 0);
    }
  vec_free (changed);
  return rv;
}

int
sonic_ext_egress_mirror_enable_disable (u8 enable)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  /* Commit the refcount only after the arc transition succeeds. If the
   * feature enable/disable fails, leaving the count unchanged lets a later
   * retry re-attempt the transition instead of returning a false success. */
  if (enable)
    {
      if (sem->active_egress_mirror_actions == 0)
	{
	  int rv = sonic_ext_egress_mirror_arc_set (1);
	  if (rv)
	    return rv;
	}
      sem->active_egress_mirror_actions++;
      return 0;
    }

  if (sem->active_egress_mirror_actions == 0)
    return 0; /* balanced disable underflow guard */
  if (sem->active_egress_mirror_actions == 1)
    {
      int rv = sonic_ext_egress_mirror_arc_set (0);
      if (rv)
	return rv;
    }
  sem->active_egress_mirror_actions--;
  return 0;
}

/* New interfaces created while at least one MIRROR_EGRESS action is
 * installed must have the feature enabled too, since the mirrored data
 * packet could egress the new port. */
static clib_error_t *
sonic_ext_egress_mirror_sw_interface_add_del (vnet_main_t *vnm,
					      u32 sw_if_index, u32 is_add)
{
  int rv;
  (void) vnm;

  if (!is_add || !sonic_ext_main.egress_mirror_arc_enabled)
    return 0;

  rv = vnet_feature_enable_disable ("interface-output",
				    "sonic-ext-egress-mirror", sw_if_index, 1,
				    0, 0);
  if (rv)
    return clib_error_return (
      0, "sonic_ext: enable egress mirror on sw_if_index %u failed: %d",
      sw_if_index, rv);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (
  sonic_ext_egress_mirror_sw_interface_add_del);

/*
 * Everflow mirror encap fixup.
 *
 * A stock TEB GRE mirror tunnel does not carry the mirror ethertype and
 * lets the underlay decrement the outer TTL.  This records the desired
 * {gre_protocol, ttl, sample_rate, truncate_size} for the tunnel's
 * sw_if_index and enables the sonic-ext-mirror-encap-fixup feature on
 * its ethernet-output arc, which rewrites the encapped copy and applies
 * optional 1:N sampling and inner-frame truncation.  Re-calling with
 * enable=1 while already enabled only refreshes the values (used on a
 * SAI SET), so it never re-toggles the feature arc.
 */
int
sonic_ext_mirror_encap_fixup_enable_disable (u32 sw_if_index, u16 gre_protocol,
					     u8 ttl, u32 sample_rate,
					     u16 truncate_size, int enable)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  vlib_thread_main_t *tm = &vlib_thread_main;
  sonic_ext_mirror_encap_cfg_t *cfg;
  u32 n_threads;
  int rv;

  if (enable)
    {
      u8 was_enabled;

      vec_validate (sem->mirror_encap_cfg, sw_if_index);
      cfg = vec_elt_at_index (sem->mirror_encap_cfg, sw_if_index);
      was_enabled = cfg->enabled;
      cfg->gre_protocol = gre_protocol;
      cfg->ttl = ttl;
      cfg->sample_rate = sample_rate;
      cfg->truncate_size = truncate_size;
      cfg->enabled = 1;

      n_threads = tm->n_vlib_mains ? tm->n_vlib_mains : 1;
      vec_validate_init_empty (cfg->sample_seq, n_threads - 1, 0);
      clib_memset (cfg->sample_seq, 0,
		   vec_len (cfg->sample_seq) * sizeof (cfg->sample_seq[0]));

      if (was_enabled)
	return 0;

      rv = vnet_feature_enable_disable ("ethernet-output",
					"sonic-ext-mirror-encap-fixup",
					sw_if_index, 1, 0, 0);
      if (rv)
	{
	  cfg->enabled = 0;
	  vec_free (cfg->sample_seq);
	}
      return rv;
    }

  rv = vnet_feature_enable_disable ("ethernet-output",
				    "sonic-ext-mirror-encap-fixup", sw_if_index,
				    0, 0, 0);
  if (sw_if_index < vec_len (sem->mirror_encap_cfg))
    {
      cfg = vec_elt_at_index (sem->mirror_encap_cfg, sw_if_index);
      cfg->enabled = 0;
      cfg->gre_protocol = 0;
      cfg->ttl = 0;
      cfg->sample_rate = 0;
      cfg->truncate_size = 0;
      vec_free (cfg->sample_seq);
    }
  return rv;
}

static clib_error_t *
sonic_ext_init (vlib_main_t *vm)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  lcp_itf_pair_vft_t sonic_ext_lcp_vft = {
    .pair_add_fn = sonic_ext_lcp_pair_add_cb,
    .pair_del_fn = sonic_ext_lcp_pair_del_cb,
  };
  clib_memset (sem, 0, sizeof (*sem));
  sem->copp_neighbor_miss_entry_index = ~0;
  sem->isolation_group_index_by_id = hash_create (0, sizeof (uword));
  lcp_itf_pair_register_vft (&sonic_ext_lcp_vft);

  /* Defaults only -- no arcs are touched here, so a "sonic-ext { }" stanza
   * parsed after this point can still keep a feature off them entirely. */
#define _(symbol, field, name, default_enabled, owner)                        \
  sem->field = default_enabled;
  foreach_sonic_ext_feature
#undef _

  /* Keep new CoPP RPCs in their own API namespace so adding one does not
   * change the legacy sonic_ext API CRC used by an older sairedis image. */
  {
    clib_error_t *error = sonic_ext_copp_api_hookup (vm);
    if (error)
      return error;
  }

  /* Likewise for the tunnel RPCs (sets tunnel_msg_id_base). */
  {
    clib_error_t *error = sonic_ext_tunnel_api_hookup (vm);
    if (error)
      return error;
  }

  /* And for the subnet decap RPCs (sets subnet_decap_msg_id_base). */
  {
    clib_error_t *error = sonic_ext_subnet_decap_api_hookup (vm);
    if (error)
      return error;
  }

  /* And for the L2 isolation group RPCs (sets isolation_msg_id_base). */
  {
    clib_error_t *error = sonic_ext_isolation_api_hookup (vm);
    if (error)
      return error;
  }

  /* Register the packet-trim binary API (sets trim_msg_id_base). */
  {
    clib_error_t *error = sonic_ext_trim_api_hookup (vm);
    if (error)
      return error;
  }

  /* And the ACL rule extension RPCs (sets acl_msg_id_base). */
  {
    clib_error_t *error = sonic_ext_acl_api_hookup (vm);
    if (error)
      return error;
  }

  /* Register the MACsec binary API (sets macsec_msg_id_base). */
  {
    clib_error_t *error = sonic_ext_macsec_api_hookup (vm);
    if (error)
      return error;
  }

  return 0;
}

VLIB_INIT_FUNCTION (sonic_ext_init);

/*
 * Must be main-loop-enter rather than part of sonic_ext_config(): a config
 * function only runs when its stanza is present, so the defaults would
 * otherwise never be applied.  No LCP pair exists yet, so the walks below are
 * empty on a cold boot -- it is the latches they set that drive
 * sonic_ext_lcp_pair_add_cb.
 */
static clib_error_t *
sonic_ext_apply_config (vlib_main_t *vm)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  /* After every init function: acl_init () resets acl_main, hooks included */
  sonic_acl_ext_init (vm);

  if (sem->punt_via_member)
    sonic_ext_set_punt_via_member (1);
  else if (sem->drop_member_stats || sem->drop_reason_stats)
    /* Remaining cookie consumers, so capture still has to run. */
    sonic_ext_capture_enable_all ();

  if (sem->host_xc)
    sonic_ext_set_host_xc (1);

  /* After ip6_nd_init / ip6_ra_init have registered VPP's own ND handlers. */
  if (sem->nd_punt)
    sonic_ext_set_nd_punt (1);

  if (sem->copp)
    {
      lcp_itf_pair_walk (sonic_ext_copp_ifout_walk_enable_cb, NULL);
      vnet_feature_enable_disable ("ip4-punt", "sonic-ext-copp-ip2me", 0, 1,
                                   0, 0);
      vnet_feature_enable_disable ("ip6-punt", "sonic-ext-copp-ip2me-ip6", 0,
                                   1, 0, 0);
      sonic_ext_copp_udld_enable (vm);
    }

  /* Nothing to wire for these -- saivpp does it, once it has asked.  Logged
   * so an old saivpp that never asks does not make the setting look applied. */
#define _(symbol, field, name, default_enabled, owner)                        \
  if (SONIC_EXT_OWNER_##owner == SONIC_EXT_OWNER_SAIVPP && !sem->field)       \
    clib_warning ("sonic-ext: %s off, awaiting saivpp query", name);
  foreach_sonic_ext_feature
#undef _

  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (sonic_ext_apply_config) = {
  .runs_before = VLIB_INITS ("start_workers"),
};
