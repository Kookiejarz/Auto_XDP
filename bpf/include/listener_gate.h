/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/*
 * One writer per field. Hooks advance serial before reporting invalidation.
 * The controller publishes only the last serial proved by discovery +
 * backend readback. New observers charge two units per TCP departure.
 * One unit can only be spent by a verified pair in its original serial.
 * Unproven joins and other changes jump beyond the entire allowance.
 */
#define LISTENER_CHANGE (1ULL << 16)
#define TCP_DEPARTURE 2
struct listener_generation {
    __u64 serial;
    __u64 approved_through;
    /* Zero for ordinary sockets. Only runtime publications have a lease. */
    __u64 expires_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_MMAPABLE);
    __type(key, __u32);
    __type(value, struct listener_generation);
} listen_gate SEC(".maps");

static __always_inline int listener_current(__u32 index)
{
    volatile struct listener_generation *slot = bpf_map_lookup_elem(&listen_gate, &index);
    if (!slot)
        return 0;
    __u64 limit = slot->approved_through;
    __u64 expires = slot->expires_ns;
    return slot->serial <= limit && (!expires || bpf_ktime_get_ns() < expires);
}
