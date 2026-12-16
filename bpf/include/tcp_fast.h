/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

#include "exposure.h"
#include "port_dispatch.h"
#include "rate_limit.h"

/* Cache the resolved address/interface scope of established ingress flows.
 * Never cache a conntrack REPLY exemption, a port grant, or a handler verdict.
 * A hit can skip conntrack only if ORIGINAL, REPLY and MISS would all pass.
 * For example, a pure ACK during a cookie window still needs classification.
 */
struct tcp_fast_entry {
    __u64 epoch;
    struct flow_key flow;
    __u32 ifindex;
    /* Per-slot activity survives collisions. Only the controller reads it. */
    __u32 activity;
};
_Static_assert(sizeof(struct tcp_fast_entry) == 56, "TCP scope cache ABI");
_Static_assert(__builtin_offsetof(struct tcp_fast_entry, activity) == 52, "TCP activity ABI");

/* Fixed-size inner arrays keep every index within the verifier's template
 * bounds. The controller adds or removes pages as the capacity changes. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 16);
    __type(key, __u32);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
        __uint(max_entries, 256);
        __uint(key_size, sizeof(__u32));
        __uint(value_size, sizeof(struct tcp_fast_entry));
    });
} tcp_fast SEC(".maps");

/* One shared byte per port. A stale hint only adds a cache probe.
 * A missing hint falls through to Linux rather than granting admission. */
struct tcp_fast_port_hints {
    __u8 seen[65536];
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tcp_fast_port_hints);
} tcp_fast_ports SEC(".maps");

static __always_inline __u8 *tcp_fast_hint(__u16 port)
{
    __u32 zero = 0;
    struct tcp_fast_port_hints *ports = bpf_map_lookup_elem(&tcp_fast_ports, &zero);
    /* Some verifiers lose the port's 16-bit bound across BPF_END. */
    __u32 index = port;
    barrier_var(index);
    return ports ? &ports->seen[index & 0xffffU] : NULL;
}

static __always_inline bool tcp_fast_possible(__u16 port)
{
    const __u8 *hint = tcp_fast_hint(port);
    return hint && *hint;
}

/* Zero on load and throughout a scope change. The controller publishes a
 * fresh nonzero generation only after successful policy readback. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} tcp_scope_epoch SEC(".maps");

static __always_inline __u64 tcp_scope_generation(void)
{
    __u32 zero = 0;
    const __u64 *epoch = bpf_map_lookup_elem(&tcp_scope_epoch, &zero);
    return epoch ? *(const volatile __u64 *)epoch : 0;
}

static __always_inline struct tcp_fast_entry *tcp_fast_slot(
    const struct flow_key *key, __u32 flags)
{
    /* Index collisions replace one slot. A hit always requires the full key. */
    __u32 hash = ((__u32)key->sport << 16) ^ key->dport;
#pragma unroll
    for (int i = 0; i < (key->family == CT_FAMILY_IPV4 ? 1 : 4); ++i)
        hash ^= key->saddr[i] ^ key->daddr[i];
    /* The flags can change before the pages. Missing pages always miss. */
    __u32 order = (flags >> XDP_CFG_TCP_CACHE_ORDER_SHIFT) & 7U;
    __u32 index = (hash * 2654435761U) >> (24U - order);
    __u32 page = index >> 8;
    __u32 slot = index & 255U;
    void *cache = bpf_map_lookup_elem(&tcp_fast, &page);
    return cache ? bpf_map_lookup_elem(cache, &slot) : NULL;
}

static __always_inline bool tcp_fast_hit(struct xdp_md *ctx, const struct flow_key *key,
                                        bool pure_ack, __u32 flags)
{
    struct tcp_fast_entry *entry = tcp_fast_slot(key, flags);
    if (!entry || entry->flow.dport != key->dport || entry->ifindex != ctx->ingress_ifindex ||
        entry->flow.family != key->family || entry->flow.sport != key->sport)
        return false;
    /* Clang can lower memcmp to dozens of byte loads on BPF. */
    __u32 diff = 0;
#pragma unroll
    for (int i = 0; i < (key->family == CT_FAMILY_IPV4 ? 1 : 4); ++i)
        diff |= (entry->flow.saddr[i] ^ key->saddr[i]) |
                (entry->flow.daddr[i] ^ key->daddr[i]);
    if (diff || !entry->epoch || entry->epoch != tcp_scope_generation())
        return false;

    __u32 port = bpf_ntohs(key->dport);
    struct tcp_endpoint_policy policy = {};
    if (!tcp_endpoint_policy_lookup(ctx, port, &policy) || policy.profile_id ||
        port_handler_present(HANDLER_ROUTE_TCP, port))
        return false;
    if (pure_ack && syncookie_ack_enabled(port))
        return false;
    if (flags & XDP_CFG_FLAG_TCP_CACHE_AUTO)
        entry->activity++;
    return true;
}

static __always_inline void tcp_fast_store(struct xdp_md *ctx, const struct flow_key *key,
                                           __u64 epoch, __u32 flags)
{
    struct tcp_fast_entry *entry = tcp_fast_slot(key, flags);
    if (!entry)
        return;
    /* Use the generation sampled BEFORE resolving scope. A concurrent policy
     * replacement never associates the old decision with the new generation. */
    entry->flow = *key;
    entry->ifindex = ctx->ingress_ifindex;
    entry->epoch = epoch;
    if (flags & XDP_CFG_FLAG_TCP_CACHE_AUTO)
        entry->activity++;
    if (flags & XDP_CFG_FLAG_TCP_CACHE_NO_HINTS)
        return;
    __u32 port = bpf_ntohs(key->dport);
    __u8 *hint = tcp_fast_hint(port);
    if (hint && !*hint)
        *hint = 1;
}
