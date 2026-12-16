#pragma once

/* Shared by the guard, XDP responder and TC listener handoff. The first
 * two fields are monotonic. Only the window owner updates the rest. */
struct syncookie_feedback {
    __u64 sent, handoffs;
    __u64 prev_sent, prev_handoffs;
    __u32 ewma, samples;
    __u32 base, _pad;
};
_Static_assert(sizeof(struct syncookie_feedback) == 48, "SYN feedback ABI");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct syncookie_feedback);
} sync_feedback SEC(".maps");

#ifndef AUTO_XDP_VMLINUX_H
#include "syncookie_shared.h"

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct syncookie_tuple_v4);
    __type(value, struct axdp_tcp_req_attrs);
} sync_handoff4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct syncookie_tuple_v6);
    __type(value, struct axdp_tcp_req_attrs);
} sync_handoff6 SEC(".maps");
#endif
