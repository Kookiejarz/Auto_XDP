#pragma once
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* The MC source check and the ordinary TCP path enter the same responder. */
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} syncookie_prog_array SEC(".maps");
