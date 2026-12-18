/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_sonic_ext_vxlan_rewrite_h
#define included_sonic_ext_vxlan_rewrite_h

#include <plugins/vxlan/vxlan_packet.h>
#include <sonic_ext/acl_ext.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/udp/udp.h>

/* Parse only headers in the first buffer, including the inner Ethernet
 * header the action needs to write. The outer UDP payload can be chained. */
static_always_inline int
sonic_acl_vxlan_fill (vlib_buffer_t *b, int is_ip6, int is_l2_path, u32 input_node,
		      sonic_acl_ext_pkt_t *p)
{
  u8 *data = vlib_buffer_get_current (b);
  u32 length = b->current_length;
  u32 offset =
    is_l2_path ? ethernet_buffer_header_size (b) : vnet_buffer (b)->ip.save_rewrite_length;
  u32 ip_header_len = is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t);
  u32 ip_payload_len;

  if (input_node == ~0 || offset + ip_header_len > length)
    return 0;

  if (is_ip6)
    {
      const ip6_header_t *ip = (void *) (data + offset);
      if (ip->protocol != IP_PROTOCOL_UDP)
	return 0;
      ip_payload_len = clib_net_to_host_u16 (ip->payload_length);
    }
  else
    {
      const ip4_header_t *ip = (void *) (data + offset);
      u32 ip_len = clib_net_to_host_u16 (ip->length);
      if (ip->protocol != IP_PROTOCOL_UDP || ip4_is_fragment (ip))
	return 0;
      ip_header_len = ip4_header_bytes (ip);
      if (ip_header_len < sizeof (*ip) || ip_header_len > ip_len)
	return 0;
      ip_payload_len = ip_len - ip_header_len;
    }

  offset += ip_header_len;
  const u32 headers = sizeof (udp_header_t) + sizeof (vxlan_header_t) + sizeof (ethernet_header_t);
  if (offset + headers > length)
    return 0;

  const udp_header_t *udp = (void *) (data + offset);
  u32 udp_len = clib_net_to_host_u16 (udp->length);
  if (udp_len < headers || udp_len > ip_payload_len ||
      (offset + udp_len > length && !(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    return 0;

  u16 dst_port = clib_net_to_host_u16 (udp->dst_port);
  if (!udp_is_valid_dst_port (dst_port, !is_ip6))
    return 0;
  const udp_dst_port_info_t *port = udp_get_dst_port_info (&udp_main, dst_port, !is_ip6);
  if (!port || port->node_index != input_node)
    return 0;

  const vxlan_header_t *vxlan = (void *) (udp + 1);
  if (vxlan->flags != VXLAN_FLAGS_I)
    return 0;

  length = clib_min (length, offset + udp_len);
  p->vxlan_udp_offset = offset;
  p->vxlan_inner_l2_offset = offset + sizeof (*udp) + sizeof (*vxlan);
  const ethernet_header_t *inner = (void *) (vxlan + 1);
  u16 type = clib_net_to_host_u16 (inner->type);
  offset += headers;
  while (ethernet_frame_is_tagged (type))
    {
      const ethernet_vlan_header_t *tag = (void *) (data + offset);
      if (offset + sizeof (*tag) > length)
	return 0;
      type = clib_net_to_host_u16 (tag->type);
      offset += sizeof (*tag);
    }

  if (type == ETHERNET_TYPE_IP4 && offset + sizeof (ip4_header_t) <= length)
    {
      const ip4_header_t *ip = (void *) (data + offset);
      u32 inner_header_len = ip4_header_bytes (ip);
      if ((data[offset] >> 4) != 4 || inner_header_len < sizeof (*ip) ||
	  offset + inner_header_len > length)
	return 0;
      p->inner_addr[0] = (ip46_address_t){ .ip4 = ip->src_address };
      p->inner_addr[1] = (ip46_address_t){ .ip4 = ip->dst_address };
      p->inner_is_ip6 = 0;
    }
  else if (type == ETHERNET_TYPE_IP6 && offset + sizeof (ip6_header_t) <= length)
    {
      const ip6_header_t *ip = (void *) (data + offset);
      if ((data[offset] >> 4) != 6)
	return 0;
      p->inner_addr[0].ip6 = ip->src_address;
      p->inner_addr[1].ip6 = ip->dst_address;
      p->inner_is_ip6 = 1;
    }
  else
    return 0;

  p->tunnel_vni = clib_net_to_host_u32 (clib_mem_unaligned (&vxlan->vni_reserved, u32)) >> 8;
  return 1;
}

static_always_inline void
sonic_acl_vxlan_rewrite (vlib_buffer_t *b, const sonic_acl_ext_pkt_t *p, const u8 *mac)
{
  u8 *data = vlib_buffer_get_current (b);
  udp_header_t *udp = (void *) (data + p->vxlan_udp_offset);
  ethernet_header_t *inner = (void *) (data + p->vxlan_inner_l2_offset);

  /* Hardware offload includes the replacement MAC. For a software checksum,
   * update just the three changed words. A zero IPv4 UDP checksum stays zero. */
  if (udp->checksum && !((b->flags & VNET_BUFFER_F_OFFLOAD) &&
			 (vnet_buffer (b)->oflags & VNET_BUFFER_OFFLOAD_F_OUTER_UDP_CKSUM)))
    {
      ip_csum_t sum = udp->checksum;
      for (u32 i = 0; i < sizeof (inner->src_address); i += sizeof (u16))
	{
	  u16 old = clib_mem_unaligned (inner->src_address + i, u16);
	  u16 replacement = clib_mem_unaligned (mac + i, u16);
	  sum = ip_csum_update_inline (sum, old, replacement, 0, sizeof (u16));
	}
      u16 checksum = ip_csum_fold (sum);
      udp->checksum = checksum ? checksum : 0xffff;
    }
  clib_memcpy_fast (inner->src_address, mac, sizeof (inner->src_address));
}

#endif
