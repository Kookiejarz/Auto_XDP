#pragma once
#ifndef AUTO_XDP_VMLINUX_H
#include <linux/bpf.h>
#include <linux/types.h>
#endif
#include <stdbool.h>
#include <bpf/bpf_helpers.h>

/* Shared append-only packet counter ABI. */
enum xdp_counter_idx {
    CNT_TCP_NEW_ALLOW   = 0,
    CNT_TCP_PASS        = 1,
    CNT_TCP_DROP        = 2,
    CNT_UDP_PASS        = 3,
    CNT_UDP_DROP        = 4,
    CNT_IPV4_OTHER      = 5,
    CNT_IPV6_OTHER      = 6,
    CNT_FRAG_DROP       = 7,
    CNT_NON_IP          = 8,
    CNT_TCP_RESERVED    = 9,
    CNT_ICMP_DROP       = 10,
    CNT_SYN_RATE_DROP   = 11,
    CNT_UDP_RATE_DROP        = 12,
    CNT_UDP_GLOBAL_RATE_DROP = 13,
    CNT_TCP_MALFORM_NULL     = 14,
    CNT_TCP_MALFORM_XMAS     = 15,
    CNT_TCP_MALFORM_SYN_FIN  = 16,
    CNT_TCP_MALFORM_SYN_RST  = 17,
    CNT_TCP_MALFORM_RST_FIN  = 18,
    CNT_TCP_MALFORM_DOFF     = 19,
    CNT_TCP_MALFORM_PORT0    = 20,
    CNT_VLAN_DROP            = 21,
    CNT_SLOT_CALL            = 22,
    CNT_SLOT_PASS            = 23,
    CNT_SLOT_DROP            = 24,
    CNT_UDP_MALFORM_PORT0    = 25,
    CNT_UDP_MALFORM_LEN      = 26,
    CNT_BOGON_DROP           = 27,
    CNT_RESERVED_28          = 28,
    CNT_SYN_AGG_RATE_DROP    = 29,
    CNT_UDP_AGG_RATE_DROP    = 30,
    CNT_HANDLER_BLOCK_DROP   = 31,
    CNT_RESERVED_32          = 32,
    CNT_RESERVED_33          = 33,
    CNT_ABUSEIPDB_DROP           = 34,
    CNT_PROFILE_UNAVAILABLE_DROP = 35,
    CNT_PROFILE_ALLOW            = 36,
    CNT_PROFILE_DROP             = 37,
    CNT_SYN_COOKIE_CHALLENGE     = 38,
    CNT_SYN_COOKIE_SENT          = 39,
    CNT_SYN_COOKIE_VALID         = 40,
    CNT_SYN_COOKIE_INVALID       = 41,
    CNT_SYN_COOKIE_BUDGET_DROP   = 42,
    CNT_SYN_COOKIE_HELPER_ERROR  = 43,
    CNT_SYN_COOKIE_TAILCALL_MISS = 44,
    CNT_SYN_GUARD_SHED_ENTER     = 45,
    CNT_PORT_NOT_AUTHORIZED          = 46,
    CNT_SYN_COOKIE_PORT_BUDGET_DROP  = 47,
    CNT_SYN_COOKIE_ACK_BUDGET_DROP   = 48,
    CNT_PACKET_TRUNCATED             = 49,
    CNT_IP_HEADER_INVALID            = 50,
    CNT_IPV6_EXTENSION_INVALID       = 51,
    CNT_SYN_COOKIE_PACKET_INVALID    = 52,
    CNT_SYN_COOKIE_ADJUST_ERROR      = 53,
    CNT_SYN_COOKIE_STATE_STORE_ERROR = 54,
    CNT_TUNNEL_ENDPOINT_NOT_AUTHORIZED = 55,
    CNT_EVENT_EMITTED                = 56,
    CNT_EVENT_LOST                   = 57,
    CNT_EVENT_SUPPRESSED             = 58,
    CNT_SYN_COOKIE_HANDOFF_ATTEMPT   = 59,
    CNT_SYN_COOKIE_HANDOFF_SUCCESS   = 60,
    CNT_SYN_COOKIE_HANDOFF_NO_LISTENER = 61,
    CNT_SYN_COOKIE_HANDOFF_ERROR     = 62,
    CNT_GRE_VERSION_INVALID          = 63,
    CNT_ESP_SPI_RESERVED             = 64,
    CNT_SCTP_PORT_NOT_AUTHORIZED      = 65,
    CNT_ICMP_REPLY_UNTRACKED          = 66,
    CNT_EVENT_RATE_LIMITED           = 67,
    CNT_EVENT_ALLOW_RATE_LIMITED     = 68,
    CNT_FRAG_FIRST                   = 69,
    CNT_FRAG_MIDDLE                  = 70,
    CNT_FRAG_LAST                    = 71,
    CNT_FRAG_ATOMIC                  = 72,
    CNT_FRAG_PASS                    = 73,
    CNT_FRAG_INVALID                 = 74,
    CNT_FRAG_STATE_MISS              = 75,
    CNT_FRAG_PROTECTED               = 76,
    CNT_MAX                          = 77,
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, CNT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} pkt_counters SEC(".maps");

static __always_inline void count(enum xdp_counter_idx idx)
{
    __u32 key = (__u32)idx;
    __u64 *value = bpf_map_lookup_elem(&pkt_counters, &key);
    if (value)
        (*value)++;
}

/* One current-CPU record per packet. Readers aggregate CPUs without resetting
 * live values; the four fields are cumulative, not an atomic snapshot. */
struct xdp_traffic_totals {
    __u64 total_bytes;
    __u64 drop_bytes;
    __u64 total_pkts;
    __u64 drop_pkts;
};

_Static_assert(sizeof(struct xdp_traffic_totals) == 32, "traffic totals map ABI");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_traffic_totals);
} byte_counters SEC(".maps");

static __always_inline void count_bytes(bool is_drop, __u32 pkt_len)
{
    __u32 key = 0;
    struct xdp_traffic_totals *totals = bpf_map_lookup_elem(&byte_counters, &key);
    if (!totals)
        return;
    totals->total_bytes += pkt_len;
    totals->total_pkts++;
    if (is_drop) {
        totals->drop_bytes += pkt_len;
        totals->drop_pkts++;
    }
}
