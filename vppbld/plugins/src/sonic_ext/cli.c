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
#include <sonic_ext/pbh.h>
#include <sonic_ext/subnet_decap.h>

#include <vlib/vlib.h>
#include <vppinfra/format.h>
#include <vnet/ip/format.h>
#include <vnet/ip/ip_types.h>

static clib_error_t *
sonic_ext_punt_via_member_command_fn (vlib_main_t *vm,
				      unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "on") || unformat (line_input, "enable"))
	sonic_ext_set_punt_via_member (1);
      else if (unformat (line_input, "off") ||
	       unformat (line_input, "disable"))
	sonic_ext_set_punt_via_member (0);
      else
	{
	  unformat_free (line_input);
	  return clib_error_return (0, "unknown input `%U'",
				    format_unformat_error, line_input);
	}
    }

  unformat_free (line_input);
  return 0;
}

VLIB_CLI_COMMAND (sonic_ext_punt_via_member_command, static) = {
  .path = "sonic-ext punt-via-member",
  .short_help = "sonic-ext punt-via-member [on|enable|off|disable]",
  .function = sonic_ext_punt_via_member_command_fn,
};

static clib_error_t *
sonic_ext_host_xc_command_fn (vlib_main_t *vm, unformat_input_t *input,
			      vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "on") || unformat (line_input, "enable"))
	sonic_ext_set_host_xc (1);
      else if (unformat (line_input, "off") ||
	       unformat (line_input, "disable"))
	sonic_ext_set_host_xc (0);
      else
	{
	  unformat_free (line_input);
	  return clib_error_return (0, "unknown input `%U'",
				    format_unformat_error, line_input);
	}
    }

  unformat_free (line_input);
  return 0;
}

VLIB_CLI_COMMAND (sonic_ext_host_xc_command, static) = {
  .path = "sonic-ext host-xc",
  .short_help = "sonic-ext host-xc [on|enable|off|disable]",
  .function = sonic_ext_host_xc_command_fn,
};

static clib_error_t *
sonic_ext_nd_punt_command_fn (vlib_main_t *vm, unformat_input_t *input,
			      vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  clib_error_t *error = 0;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "on") || unformat (line_input, "enable"))
	sonic_ext_set_nd_punt (1);
      else if (unformat (line_input, "off") ||
	       unformat (line_input, "disable"))
	sonic_ext_set_nd_punt (0);
      else
	{
	  error = clib_error_return (0, "unknown input `%U'",
				     format_unformat_error, line_input);
	  break;
	}
    }

  unformat_free (line_input);
  return error;
}

VLIB_CLI_COMMAND (sonic_ext_nd_punt_command, static) = {
  .path = "sonic-ext nd-punt",
  .short_help = "sonic-ext nd-punt [on|enable|off|disable]",
  .function = sonic_ext_nd_punt_command_fn,
};

static clib_error_t *
sonic_ext_ip2me_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = ~0;
  int enable = 1;
  int got_enable = 0;
  clib_error_t *error = 0;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "%U", unformat_vnet_sw_interface, vnm,
		    &sw_if_index))
	;
      else if (unformat (line_input, "on") ||
	       unformat (line_input, "enable"))
	{
	  enable = 1;
	  got_enable = 1;
	}
      else if (unformat (line_input, "off") ||
	       unformat (line_input, "disable"))
	{
	  enable = 0;
	  got_enable = 1;
	}
      else
	{
	  error = clib_error_return (0, "unknown input `%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  if (sw_if_index == ~0)
    {
      error = clib_error_return (0, "please specify an interface");
      goto done;
    }
  if (!got_enable)
    {
      error = clib_error_return (0, "please specify on|off");
      goto done;
    }

  sonic_ext_ip2me_enable_disable (sw_if_index, enable);

done:
  unformat_free (line_input);
  return error;
}

VLIB_CLI_COMMAND (sonic_ext_ip2me_command, static) = {
  .path = "sonic-ext ip2me",
  .short_help = "sonic-ext ip2me <interface> <on|enable|off|disable>",
  .function = sonic_ext_ip2me_command_fn,
};

static clib_error_t *
sonic_ext_copp_ttl_punt_bind_command_fn (vlib_main_t *vm,
					 unformat_input_t *input,
					 vlib_cli_command_t *cmd)
{
  int is_bind = 1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_bind = 0;
      else
	return clib_error_return (0, "unknown input `%U'",
				   format_unformat_error, input);
    }

  {
    int rv = sonic_ext_copp_ttl_punt_bind (is_bind);
    if (rv)
      return clib_error_return (0, "bind failed: rv %d", rv);
  }

  return 0;
}

/*
 * Debug/manual-test CLI for the SAI TTL_ERROR punt-to-host toggle (see
 * copp_ttl_punt_node.c). SAI/redis has no path to install this trap in
 * this testbed's default copp_cfg.json, so this is the only way to
 * exercise sonic-ext-copp-ttl-punt without a live SAI trap object --
 * intended for manual verification, mirroring the existing
 * `sonic-ext copp-ifout bind` debug command's role for that node.
 */
VLIB_CLI_COMMAND (sonic_ext_copp_ttl_punt_bind_command, static) = {
  .path = "sonic-ext copp-ttl-punt bind",
  .short_help = "sonic-ext copp-ttl-punt bind [del]",
  .function = sonic_ext_copp_ttl_punt_bind_command_fn,
};

static clib_error_t *
sonic_ext_copp_ifout_bind_command_fn (vlib_main_t *vm,
				      unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  u32 ethertype = 0;
  u8 *policer_name = 0;
  int is_bind = 1;
  int match_ip4_ttl_expiring = 0;
  clib_error_t *error = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "ethertype 0x%x", &ethertype))
	;
      else if (unformat (input, "ethertype %d", &ethertype))
	;
      else if (unformat (input, "policer %s", &policer_name))
	;
      else if (unformat (input, "match-ip4-ttl-expiring"))
	match_ip4_ttl_expiring = 1;
      else if (unformat (input, "del"))
	is_bind = 0;
      else
	{
	  error = clib_error_return (0, "unknown input `%U'",
				    format_unformat_error, input);
	  goto done;
	}
    }

  if (ethertype == 0 || (is_bind && !policer_name))
    {
      error = clib_error_return (0, "usage: sonic-ext copp-ifout bind "
				    "ethertype <0xNNNN> policer <name> "
				    "[match-ip4-ttl-expiring] [del]");
      goto done;
    }

  {
    int rv = sonic_ext_copp_ifout_bind (
      (u16) ethertype, policer_name ? (char *) policer_name : "", is_bind,
      match_ip4_ttl_expiring);
    if (rv)
      error = clib_error_return (0, "bind failed: rv %d", rv);
  }

done:
  vec_free (policer_name);
  return error;
}

VLIB_CLI_COMMAND (sonic_ext_copp_ifout_bind_command, static) = {
  .path = "sonic-ext copp-ifout bind",
  .short_help = "sonic-ext copp-ifout bind ethertype <0xNNNN> policer <name> "
		"[match-ip4-ttl-expiring] [del]",
  .function = sonic_ext_copp_ifout_bind_command_fn,
};

static clib_error_t *
sonic_ext_copp_neighbor_miss_bind_command_fn (vlib_main_t *vm,
					      unformat_input_t *input,
					      vlib_cli_command_t *cmd)
{
  u8 *policer_name = 0;
  int is_bind = 1;
  clib_error_t *error = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "policer %s", &policer_name))
	;
      else if (unformat (input, "del"))
	is_bind = 0;
      else
	{
	  error = clib_error_return (0, "unknown input `%U'",
				    format_unformat_error, input);
	  goto done;
	}
    }

  if (is_bind && !policer_name)
    {
      error = clib_error_return (
	0, "usage: sonic-ext copp-neighbor-miss bind policer <name> [del]");
      goto done;
    }

  {
    int rv = sonic_ext_copp_neighbor_miss_bind (
      policer_name ? (char *) policer_name : "", is_bind);
    if (rv)
      error = clib_error_return (0, "bind failed: rv %d", rv);
  }

done:
  vec_free (policer_name);
  return error;
}

VLIB_CLI_COMMAND (sonic_ext_copp_neighbor_miss_bind_command, static) = {
  .path = "sonic-ext copp-neighbor-miss bind",
  .short_help = "sonic-ext copp-neighbor-miss bind policer <name> [del]",
  .function = sonic_ext_copp_neighbor_miss_bind_command_fn,
};

static clib_error_t *
show_sonic_ext_copp_ifout_command_fn (vlib_main_t *vm,
				      unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  vlib_cli_output (vm, "%-14s %-40s %-12s %10s %10s %10s %s",
		   "key", "policer-name", "vpp-idx", "conform", "exceed",
		   "violate", "match");
  for (u32 i = 0; i < sem->copp_ifout_n_entries; i++)
    {
      if (!sem->copp_ifout_entries[i].in_use)
	continue;
      if (sem->copp_ifout_entries[i].match_neighbor_miss)
	vlib_cli_output (vm, "%-14s %-40s %-12d %10llu %10llu %10llu %s",
			 "neighbor-miss", sem->copp_ifout_entries[i].name,
			 (i32) sem->copp_ifout_entries[i].policer_index,
			 sem->copp_ifout_conform_packets[i],
			 sem->copp_ifout_exceed_packets[i],
			 sem->copp_ifout_violate_packets[i], "neighbor-miss");
      else
	vlib_cli_output (vm,
			 "0x%04x         %-40s %-12d %10llu %10llu %10llu %s",
			 sem->copp_ifout_entries[i].ethertype,
			 sem->copp_ifout_entries[i].name,
			 (i32) sem->copp_ifout_entries[i].policer_index,
			 sem->copp_ifout_conform_packets[i],
			 sem->copp_ifout_exceed_packets[i],
			 sem->copp_ifout_violate_packets[i],
			 sem->copp_ifout_entries[i].match_ip4_ttl_expiring ?
			   "ip4-ttl<=1" :
			 sem->copp_ifout_entries[i].match_dhcp4 ?
			   "dhcp4-udp/67,68" :
			 sem->copp_ifout_entries[i].match_dhcp6 ?
			   "dhcp6-udp/546,547" :
			   "-");
    }

  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_copp_ifout_command, static) = {
  .path = "show sonic-ext copp-ifout",
  .short_help = "show sonic-ext copp-ifout",
  .function = show_sonic_ext_copp_ifout_command_fn,
};

static clib_error_t *
show_sonic_ext_copp_ip2me_command_fn (vlib_main_t *vm, unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  sonic_ext_main_t *sem = &sonic_ext_main;

  vlib_cli_output (vm, "%-30s %-8s %-7s %-9s %10s %10s %10s", "policer",
		   "vpp-idx", "kind", "match", "conform", "exceed", "violate");
  for (u32 i = 0; i < sem->copp_ip2me_n_policers; i++)
    {
      sonic_ext_copp_ip2me_policer_t *pol = &sem->copp_ip2me_policers[i];

      if (!pol->in_use)
	continue;

      if (pol->match_kind == SONIC_EXT_COPP_IP2ME_MATCH_ADDR)
	vlib_cli_output (vm, "%-30s %-8d %-7s %-9s %10llu %10llu %10llu",
			 pol->name, (i32) pol->policer_index, "addr", "-",
			 pol->conform_packets, pol->exceed_packets,
			 pol->violate_packets);
      else
	vlib_cli_output (vm, "%-30s %-8d %-7s tcp/%-5d %10llu %10llu %10llu",
			 pol->name, (i32) pol->policer_index, "tcp-port",
			 pol->match_tcp_port, pol->conform_packets,
			 pol->exceed_packets, pol->violate_packets);
    }

  vlib_cli_output (vm, "%-8s addresses (legacy shared IP2ME/SNMP/SSH slot "
		   "only):", "count");
  vlib_cli_output (vm, "%u", sem->copp_ip2me_n_addrs);
  for (u32 i = 0; i < sem->copp_ip2me_n_addrs; i++)
    {
      if (!sem->copp_ip2me_addrs[i].in_use)
	continue;
      vlib_cli_output (vm, "  %U", format_ip4_address,
		       &sem->copp_ip2me_addrs[i].addr);
    }

  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_copp_ip2me_command, static) = {
  .path = "show sonic-ext copp-ip2me",
  .short_help = "show sonic-ext copp-ip2me",
  .function = show_sonic_ext_copp_ip2me_command_fn,
};

static clib_error_t *
show_sonic_ext_command_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  vlib_cli_output (vm, "sonic-ext state:");
#define _(symbol, field, name, default_enabled, owner)                        \
  if (SONIC_EXT_OWNER_##owner == SONIC_EXT_OWNER_VPP)                         \
    vlib_cli_output (vm, "  %-17s : %s", name, sem->field ? "on" : "off");
  foreach_sonic_ext_feature
#undef _
  /* Derived from the cookie consumers above, so report the latch. */
  vlib_cli_output (vm, "  capture (derived) : %s",
		   sem->capture_enabled ? "on" : "off");
  /* Stored for saivpp, which wires these; arc membership does not reflect them. */
  vlib_cli_output (vm, "  -- saivpp-wired --");
#define _(symbol, field, name, default_enabled, owner)                        \
  if (SONIC_EXT_OWNER_##owner == SONIC_EXT_OWNER_SAIVPP)                      \
    vlib_cli_output (vm, "  %-17s : %s", name, sem->field ? "on" : "off");
  foreach_sonic_ext_feature
#undef _
  vlib_cli_output (vm, "  -- counters --");
  vlib_cli_output (vm, "  captures          : %llu", sem->captures);
  vlib_cli_output (vm, "  aggr-tap redir    : %llu", sem->aggr_tap_redirects);
  vlib_cli_output (vm, "  glean redirect    : %llu", sem->glean_redirects);
  vlib_cli_output (vm, "  host-xc direct    : %llu", sem->host_xc_direct);
  vlib_cli_output (vm, "  l2 trap fixups    : %llu", sem->l2_trap_fixups);
  vlib_cli_output (vm, "  l2 trap learns    : %llu", sem->l2_trap_learns);
  vlib_cli_output (vm, "  ip2me hits        : %llu", sem->ip2me_hits);
  vlib_cli_output (vm, "  ttl-punt enabled  : %s",
		   sem->copp_ttl_punt_enabled ? "on" : "off");
  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_command, static) = {
  .path = "show sonic-ext",
  .short_help = "show sonic-ext",
  .function = show_sonic_ext_command_fn,
};

static clib_error_t *
show_sonic_ext_mirror_encap_command_fn (vlib_main_t *vm,
					unformat_input_t *input,
					vlib_cli_command_t *cmd)
{
  sonic_ext_main_t *sem = &sonic_ext_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 i;

  vlib_cli_output (vm, "sonic-ext mirror-encap fixups: %llu",
		   sem->mirror_encap_fixups);
  vlib_cli_output (vm, "sonic-ext mirror-encap sampled-drops: %llu",
		   sem->mirror_encap_sampled_drops);
  vlib_cli_output (vm, "sonic-ext mirror-encap truncates: %llu",
		   sem->mirror_encap_truncates);
  for (i = 0; i < vec_len (sem->mirror_encap_cfg); i++)
    {
      sonic_ext_mirror_encap_cfg_t *c =
	vec_elt_at_index (sem->mirror_encap_cfg, i);
      if (!c->enabled)
	continue;
      vlib_cli_output (vm,
		       "  %U: gre-protocol 0x%04x ttl %u sample-rate %u "
		       "truncate-size %u",
		       format_vnet_sw_if_index_name, vnm, i, c->gre_protocol,
		       c->ttl, c->sample_rate, c->truncate_size);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_mirror_encap_command, static) = {
  .path = "show sonic-ext mirror-encap",
  .short_help = "show sonic-ext mirror-encap",
  .function = show_sonic_ext_mirror_encap_command_fn,
};

static clib_error_t *
sonic_ext_subnet_decap_command_fn (vlib_main_t *vm, unformat_input_t *input,
				   vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  tunnel_encap_decap_flags_t flags = TUNNEL_ENCAP_DECAP_FLAG_NONE;
  ip_prefix_t dst_ip, src_ip;
  fib_prefix_t dst, src;
  u32 table_id = 0, sw_if_index = ~0;
  int is_add = 1, have_dst = 0, have_src = 0, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "add"))
	is_add = 1;
      else if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "table %u", &table_id))
	;
      else if (unformat (input, "dst %U", unformat_ip_prefix, &dst_ip))
	have_dst = 1;
      else if (unformat (input, "src %U", unformat_ip_prefix, &src_ip))
	have_src = 1;
      else if (unformat (input, "via %U", unformat_vnet_sw_interface, vnm,
			 &sw_if_index))
	;
      else if (unformat (input, "%U", unformat_tunnel_encap_decap_flags,
			 &flags))
	;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!have_dst || !have_src)
    return clib_error_return (0, "dst and src prefixes required");
  if (is_add && sw_if_index == ~0)
    return clib_error_return (0, "decap tunnel interface (via) required");

  ip_prefix_to_fib_prefix (&dst_ip, &dst);
  ip_prefix_to_fib_prefix (&src_ip, &src);
  rv = sonic_ext_subnet_decap_add_del (table_id, &dst, &src, sw_if_index,
				       flags, is_add);
  if (rv)
    return clib_error_return (0, "subnet decap %s failed: %d",
			      is_add ? "add" : "del", rv);
  return 0;
}

VLIB_CLI_COMMAND (sonic_ext_subnet_decap_command, static) = {
  .path = "sonic-ext subnet-decap",
  .short_help = "sonic-ext subnet-decap [add|del] [table <id>] "
		"dst <prefix> src <prefix> [via <tunnel-interface>] "
		"[decap-copy-ecn]",
  .function = sonic_ext_subnet_decap_command_fn,
};

static clib_error_t *
show_sonic_ext_subnet_decap_command_fn (vlib_main_t *vm,
					unformat_input_t *input,
					vlib_cli_command_t *cmd)
{
  sonic_ext_subnet_decap_main_t *sdm = &sonic_ext_subnet_decap_main;
  vnet_main_t *vnm = vnet_get_main ();
  sonic_ext_subnet_decap_entry_t *e;
  fib_protocol_t fproto;

  vlib_cli_output (vm, "sonic-ext subnet-decap: %s, nodes %s",
		   sonic_ext_main.subnet_decap ? "on" : "off",
		   sdm->arc_enabled ? "enabled" : "disabled");
  for (fproto = FIB_PROTOCOL_IP4; fproto < FIB_PROTOCOL_IP_MAX; fproto++)
    {
      ip46_type_t type = fib_proto_to_ip46 (fproto);

      vec_foreach (e, sdm->entries[fproto])
	vlib_cli_output (vm, "  table %u dst %U/%u src %U/%u via %U flags %U",
			 e->table_id, format_ip46_address, &e->dst, type,
			 e->dst_len, format_ip46_address, &e->src, type,
			 e->src_len, format_vnet_sw_if_index_name, vnm,
			 e->sw_if_index, format_tunnel_encap_decap_flags,
			 e->flags);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_subnet_decap_command, static) = {
  .path = "show sonic-ext subnet-decap",
  .short_help = "show sonic-ext subnet-decap",
  .function = show_sonic_ext_subnet_decap_command_fn,
};

static clib_error_t *
show_sonic_ext_pbh_command_fn (vlib_main_t *vm, unformat_input_t *input,
			       vlib_cli_command_t *cmd)
{
  sonic_ext_pbh_main_t *pm = &sonic_ext_pbh_main;
  sonic_ext_pbh_profile_t *p;
  sonic_ext_pbh_table_t *t;
  vnet_main_t *vnm = vnet_get_main ();
  int show_all = 1, profiles = 0, tables = 0, interfaces = 0;
  u32 i;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "profiles"))
	profiles = 1, show_all = 0;
      else if (unformat (input, "tables"))
	tables = 1, show_all = 0;
      else if (unformat (input, "interfaces"))
	interfaces = 1, show_all = 0;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!sonic_ext_main.pbh)
    {
      vlib_cli_output (vm, "pbh is disabled in startup.conf");
      return 0;
    }

  if (show_all || profiles)
    {
      vlib_cli_output (vm, "hash profiles:");
      pool_foreach (p, pm->profiles)
	vlib_cli_output (vm, "  [%u] %U", p - pm->profiles,
			 format_sonic_ext_pbh_profile, p);
    }

  if (show_all || tables)
    {
      vlib_cli_output (vm, "tables:");
      pool_foreach (t, pm->tables)
	{
	  u32 ti = t - pm->tables;
	  sonic_ext_pbh_rule_t *r;

	  vlib_cli_output (vm, "  [%u] %v  (%u rule%s, %u interface%s)", ti,
			   t->name, vec_len (t->rules),
			   vec_len (t->rules) == 1 ? "" : "s",
			   vec_len (t->sw_if_indices),
			   vec_len (t->sw_if_indices) == 1 ? "" : "s");

	  vec_foreach (r, t->rules)
	    {
	      vlib_counter_t c;

	      vlib_get_combined_counter (&t->counters, r - t->rules, &c);
	      vlib_cli_output (vm, "    %U\n      matches %llu, %llu bytes",
			       format_sonic_ext_pbh_rule, r, c.packets,
			       c.bytes);
	    }
	}
    }

  if (show_all || interfaces)
    {
      vlib_cli_output (vm, "interfaces:");
      for (i = 0; i < vec_len (pm->table_index_by_sw_if_index); i++)
	{
	  u32 refs = i < vec_len (pm->bvi_refcount_by_sw_if_index)
		       ? pm->bvi_refcount_by_sw_if_index[i]
		       : 0;

	  if (pm->table_index_by_sw_if_index[i] == ~0)
	    continue;

	  if (refs)
	    vlib_cli_output (
	      vm, "  %U: table %u (bridge domain shadow, %u member%s)",
	      format_vnet_sw_if_index_name, vnm, i,
	      pm->table_index_by_sw_if_index[i], refs, refs == 1 ? "" : "s");
	  else
	    vlib_cli_output (vm, "  %U: table %u",
			     format_vnet_sw_if_index_name, vnm, i,
			     pm->table_index_by_sw_if_index[i]);
	}
    }

  if (show_all)
    vlib_cli_output (vm, "hits %llu, misses %llu", pm->hits, pm->misses);

  return 0;
}

VLIB_CLI_COMMAND (show_sonic_ext_pbh_command, static) = {
  .path = "show sonic-ext pbh",
  .short_help = "show sonic-ext pbh [profiles|tables|interfaces]",
  .function = show_sonic_ext_pbh_command_fn,
};
