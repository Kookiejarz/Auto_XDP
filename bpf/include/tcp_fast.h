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
/* The installed ABI uses 256 entries. Isolated test builds can vary the size. */
#ifndef TCP_FAST_SLOTS
#define TCP_FAST_SLOTS 256U
#endif
_Static_assert(TCP_FAST_SLOTS >= 2 && TCP_FAST_SLOTS <= 65536 &&
               !(TCP_FAST_SLOTS & (TCP_FAST_SLOTS - 1)), "power-of-two TCP cache capacity");
struct tcp_fast_entry {
    __u64 epoch;
    struct flow_key flow;
    __u32 ifindex;
    __u32 pad;
};
_Static_assert(sizeof(struct tcp_fast_entry) == 56, "TCP scope cache ABI");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, TCP_FAST_SLOTS);
    __type(key, __u32);
    __type(value, struct tcp_fast_entry);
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
    const struct xdp_runtime_cfg *cfg = runtime_cfg();
    if (!cfg || !(cfg->cfg_flags & XDP_CFG_FLAG_ENDPOINT_POLICY))
        return 0;
    const __u64 *epoch = bpf_map_lookup_elem(&tcp_scope_epoch, &zero);
    return epoch ? *(const volatile __u64 *)epoch : 0;
}

static __always_inline struct tcp_fast_entry *tcp_fast_slot(const struct flow_key *key)
{
    /* Index collisions replace one slot. A hit always requires the full key. */
    __u32 hash = ((__u32)key->sport << 16) ^ key->dport;
#pragma unroll
    for (int i = 0; i < 4; ++i)
        hash ^= key->saddr[i] ^ key->daddr[i];
    __u32 slot = (hash * 2654435761U) >> (32 - __builtin_ctz(TCP_FAST_SLOTS));
    return bpf_map_lookup_elem(&tcp_fast, &slot);
}

static __always_inline bool tcp_fast_hit(struct xdp_md *ctx, const struct flow_key *key,
                                        bool pure_ack)
{
    const struct tcp_fast_entry *entry = tcp_fast_slot(key);
    if (!entry || entry->flow.dport != key->dport || entry->ifindex != ctx->ingress_ifindex ||
        entry->flow.family != key->family || entry->flow.sport != key->sport)
        return false;
    /* Clang can lower memcmp to dozens of byte loads on BPF. */
    __u32 diff = 0;
#pragma unroll
    for (int i = 0; i < 4; ++i)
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
    return true;
}

static __always_inline void tcp_fast_store(struct xdp_md *ctx, const struct flow_key *key,
                                           __u64 epoch)
{
    struct tcp_fast_entry *entry = tcp_fast_slot(key);
    if (!entry)
        return;
    /* Use the generation sampled BEFORE resolving scope. A concurrent policy
     * replacement never associates the old decision with the new generation. */
    entry->flow = *key;
    entry->ifindex = ctx->ingress_ifindex;
    entry->epoch = epoch;
    __u32 port = bpf_ntohs(key->dport);
    __u8 *hint = tcp_fast_hint(port);
    if (hint && !*hint)
        *hint = 1;
}
