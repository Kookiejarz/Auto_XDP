#pragma once
#include "keys.h"
#include "map_sizes.h"
#include "syncookie_feedback.h"

/* The main XDP program and the Minecraft profile share these pins. */
/* Publish source rates and cookie settings in a single hash replacement.
 * Allow every port to use cookies even without a source limit. Only active
 * entries need values. A distinct pin prevents reuse by split-map daemons. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 65536);
    __type(key, __u32);  // dest port (host byte order)
    __type(value, struct tcp_port_policy_cfg);
} tcp_port_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct syncookie_runtime_cfg);
} sync_run_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct syncookie_port_rate_val);
} sync_port_rate SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct syncookie_port_state);
} sync_port_state SEC(".maps");

/* Per-port rate-limit isolation: outer array indexed directly by dport.
 * Each occupied slot holds a per-port LRU created by userspace with metadata
 * matching the compiled template; BPF_F_INNER_MAP is not valid for LRU_HASH.
 * NULL slot = no rate limit configured for that port. */
#define RATE_MAP_DEFAULT_ENTRIES_V4 16384
#define RATE_MAP_DEFAULT_ENTRIES_V6 4096

/* Inner defs use __uint(key_size/value_size), not __type(): the inner map is a
 * type-only template (never instantiated as a map), so clang's BTF pruning
 * emits only a FWD for structs referenced solely through its pointer fields
 * and libbpf then fails at object open with "can't determine value size". */
#define DEFINE_RATE_OUTER_V4(name)                                  \
    struct {                                                        \
        __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);                   \
        __uint(max_entries, 65536);                                 \
        __type(key, __u32);                                         \
        __array(values, struct {                                    \
            __uint(type, BPF_MAP_TYPE_LRU_HASH);                    \
            __uint(max_entries, RATE_MAP_DEFAULT_ENTRIES_V4);       \
            __uint(key_size, sizeof(struct syn_rate_key_v4));       \
            __uint(value_size, sizeof(struct syn_rate_val));        \
        });                                                         \
    } name SEC(".maps")

#define DEFINE_RATE_OUTER_V6(name)                                  \
    struct {                                                        \
        __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);                   \
        __uint(max_entries, 65536);                                 \
        __type(key, __u32);                                         \
        __array(values, struct {                                    \
            __uint(type, BPF_MAP_TYPE_LRU_HASH);                    \
            __uint(max_entries, RATE_MAP_DEFAULT_ENTRIES_V6);       \
            __uint(key_size, sizeof(struct syn_rate_key_v6));       \
            __uint(value_size, sizeof(struct syn_rate_val));        \
        });                                                         \
    } name SEC(".maps")

/* Per-source SYN rate state, one inner LRU per rate-limited port. */
DEFINE_RATE_OUTER_V4(syn4);
DEFINE_RATE_OUTER_V6(syn6);

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V4);
    __type(key, struct prefix_rate_key_v4);
    __type(value, struct prefix_rate_val);
} synag4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V6);
    __type(key, struct prefix_rate_key_v6);
    __type(value, struct prefix_rate_val);
} synag6 SEC(".maps");
