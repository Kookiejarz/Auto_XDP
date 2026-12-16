#pragma once
#include "exposure.h"
#include "port_dispatch.h"
#include "rate_limit.h"
#include "trust_acl.h"

/* Use the same admission and byte accounting for a complete UDP packet
 * and each piece of a fragmented one. Callers handle replies and bogons
 * before this point. Zero requests normal port dispatch, CNT_UDP_PASS
 * is a policy exemption, and every other reason denies the packet. */
static __always_inline __u8 udp_service_policy(
    struct xdp_md *ctx, struct flow_key *key, __u64 now, __u32 pkt_bytes,
    bool fragment)
{
    __u32 port = bpf_ntohs(key->dport);
    if (!endpoint_scope_allowed(ctx, key->family, IPPROTO_UDP, key->daddr, port) ||
        !udp_exposure_allowed(ctx, port))
        return CNT_PORT_NOT_AUTHORIZED;

    if (fragment) {
        struct handler_route_key route = { .kind = HANDLER_ROUTE_UDP, .target = port };
        if (bpf_map_lookup_elem(&frag_handlers, &route))
            return CNT_FRAG_PROTECTED;
    }
    if (key->family == CT_FAMILY_IPV4) {
        if (is_trusted_v4(key->saddr[0]))
            return CNT_UDP_PASS;
        if (abuseipdb_active() && is_abuseipdb_v4(key->saddr[0]))
            return CNT_ABUSEIPDB_DROP;
    } else if (is_trusted_v6((const struct in6_addr *)key->saddr)) {
        return CNT_UDP_PASS;
    }

    __u32 zero = 0;
    struct udp_percpu_local *local = bpf_map_lookup_elem(&udp_percpu_acc, &zero);
    if (local && udp_global_block_fast_path(local, now) == XDP_DROP)
        return CNT_UDP_GLOBAL_RATE_DROP;

    /* Handler validation belongs to whole datagrams only. */
    if (key->family == CT_FAMILY_IPV4) {
        if (!fragment) {
            struct udp_validation_key_v4 validation;
            fill_udp_validation_key_v4(&validation, key);
            __u64 *until = bpf_map_lookup_elem(&udp_hv4, &validation);
            if (until && now < *until)
                return CNT_UDP_PASS;
        }
        struct trusted_v4_key tk = { .prefixlen = 32, .addr = key->saddr[0] };
        struct acl_val *acl = bpf_map_lookup_elem(&udp_acl_v4, &tk);
        if (acl && acl_port_match(acl, port))
            return CNT_UDP_PASS;
    } else {
        if (!fragment) {
            struct udp_validation_key_v6 validation;
            fill_udp_validation_key_v6(&validation, key);
            __u64 *until = bpf_map_lookup_elem(&udp_hv6, &validation);
            if (until && now < *until)
                return CNT_UDP_PASS;
        }
        struct trusted_v6_key tk = { .prefixlen = 128 };
        __builtin_memcpy(tk.addr, key->saddr, 16);
        struct acl_val *acl = bpf_map_lookup_elem(&udp_acl_v6, &tk);
        if (acl && acl_port_match(acl, port))
            return CNT_UDP_PASS;
    }

    if (is_handler_blocked(key))
        return CNT_HANDLER_BLOCK_DROP;
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    struct udp_port_policy_cfg *policy = bpf_map_lookup_elem(&udp_port_policies, &port);
    if (policy && udp_rate_check(key, now, port, policy->rate_max,
                                policy->source_prefix_v4, policy->source_prefix_v6, cfg) == XDP_DROP)
        return CNT_UDP_RATE_DROP;
    if (policy && udp_agg_rate_check(key, now, port, pkt_bytes, policy->agg_rate_max,
                                    policy->source_prefix_v4, policy->source_prefix_v6, cfg) == XDP_DROP)
        return CNT_UDP_AGG_RATE_DROP;
    if (udp_global_rate_check(now, pkt_bytes, cfg) == XDP_DROP)
        return CNT_UDP_GLOBAL_RATE_DROP;
    return 0;
}
