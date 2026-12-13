/* Native checks execute the production event/counter helpers with fake maps. */
#include <assert.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

static void *lookup(void *map, const void *key);
static void *reserve(void *map, __u64 size, __u64 flags);
static void submit(void *record, __u64 flags);
static __u64 precise_clock(void);
static __u64 coarse_clock(void);
static __u64 tick_clock(void);
/* Substitute calls after libbpf declares its immutable helper pointers. */
#define bpf_map_lookup_elem lookup
#define bpf_ringbuf_reserve reserve
#define bpf_ringbuf_submit submit
#define bpf_ktime_get_ns precise_clock
#define bpf_ktime_get_coarse_ns coarse_clock
#define bpf_jiffies64 tick_clock
#include "bpf/include/common.h"

static __u64 counts[CNT_MAX];
static struct xdp_traffic_totals totals;
static struct xdp_runtime_cfg config;
static struct pkt_event event;
static struct event_budget budget;
static bool full, no_budget;
static unsigned int reservations, precise_reads, coarse_reads;
static __u64 clock_ns, tick = 1000;

static void *lookup(void *map, const void *key)
{
    __u32 idx = *(const __u32 *)key;
    if (map == &xdp_runtime_cfg)
        return idx == 0 ? &config : NULL;
    if (map == &pkt_counters)
        return idx < CNT_MAX ? &counts[idx] : NULL;
    if (map == &byte_counters)
        return idx == 0 ? &totals : NULL;
    if (map == &evt_budget)
        return idx == 0 && !no_budget ? &budget : NULL;
    return NULL;
}

/* The precise clock runs a little ahead of the tick-granular one. */
static __u64 precise_clock(void)
{
    precise_reads++;
    return clock_ns + 7;
}

static __u64 coarse_clock(void)
{
    coarse_reads++;
    return clock_ns;
}

static __u64 tick_clock(void)
{
    return tick;
}

static void *reserve(void *map, __u64 size, __u64 flags)
{
    assert(map == &pkt_ringbuf && size == sizeof(event) && flags == 0);
    reservations++;
    memset(&event, 0xff, sizeof(event));
    return full ? NULL : &event;
}

static void submit(void *record, __u64 flags)
{
    assert(record == &event && flags == 0);
}

int main(void)
{
    struct xdp_md ctx = { .data = 1000, .data_end = 1064, .ingress_ifindex = 7 };
    __u32 src[4] = { 1, 2, 3, 4 }, dst[4] = { 5, 6, 7, 8 };
    emit_drop(&ctx, IPPROTO_TCP, 10, src, dst, 123, 456,
              CNT_PORT_NOT_AUTHORIZED, 9000);
    assert(event.version == 2 && event.ifindex == 7 && event.pkt_len == 64);
    assert(event.ts_ns == 9000 && event.family == 10 && event.proto == IPPROTO_TCP);
    assert(event.verdict == 1 && event.reason == CNT_PORT_NOT_AUTHORIZED);
    assert(event.src_port == 123 && event.dst_port == 456);
    assert(memcmp(event.src_ip, src, sizeof(src)) == 0);
    assert(memcmp(event.dst_ip, dst, sizeof(dst)) == 0);
    for (unsigned int i = 0; i < sizeof(event.reserved); i++)
        assert(event.reserved[i] == 0);
    assert(counts[CNT_EVENT_EMITTED] == 1 && reservations == 1);

    config.cfg_flags = XDP_CFG_FLAG_DROP_EVENTS_DISABLED;
    emit_allow(&ctx, 6, 2, src, dst, 0, 0, CNT_TCP_NEW_ALLOW, 9001);
    assert(counts[CNT_EVENT_SUPPRESSED] == 1 && reservations == 1);
    config.cfg_flags = 0;
    full = true;
    emit_drop(&ctx, 0, 0, src, dst, 0, 0, CNT_PACKET_TRUNCATED, 9002);
    assert(counts[CNT_EVENT_LOST] == 1 && counts[CNT_EVENT_EMITTED] == 1);
    full = false;
    emit_packet_event(&ctx, 128, 0, 99, src, dst, 123, 456, 2, CNT_SYN_COOKIE_VALID, 9003);
    assert(event.family == 0 && event.pkt_len == 128 && event.verdict == 2);
    assert(event.src_port == 0 && event.dst_port == 0);
    for (unsigned int i = 0; i < 4; i++)
        assert(event.src_ip[i] == 0 && event.dst_ip[i] == 0);
    assert(counts[CNT_EVENT_EMITTED] == 2);

    /* A caller that passes its own clock value causes no clocksource read; the
     * budget window runs on the coarse clock, read once per decision. */
    assert(precise_reads == 0 && coarse_reads == 3);
    assert(budget.used == 2 && budget.used_allow == 1);

    /* Lazy emitters read the precise clock only for a record that is written. */
    clock_ns = 5 * NS_PER_SEC;
    emit_drop_lazy(&ctx, IPPROTO_UDP, 2, src, dst, 1, 2, CNT_FRAG_DROP);
    assert(event.ts_ns == clock_ns + 7 && event.reason == CNT_FRAG_DROP && event.verdict == 1);
    assert(coarse_reads == 4 && precise_reads == 1 && counts[CNT_EVENT_EMITTED] == 3);
    assert(budget.window_start_ns == clock_ns && budget.used == 1 && budget.used_allow == 0);
    config.cfg_flags = XDP_CFG_FLAG_DROP_EVENTS_DISABLED;
    assert(drop_unclassified(&ctx, CNT_PACKET_TRUNCATED) == XDP_DROP);
    assert(counts[CNT_EVENT_SUPPRESSED] == 2 && counts[CNT_PACKET_TRUNCATED] == 1);
    assert(coarse_reads == 4 && precise_reads == 1 && budget.used == 1);
    config.cfg_flags = 0;
    full = true;
    emit_packet_event_lazy(&ctx, 64, 6, 2, src, dst, 1, 2, 1, CNT_PROFILE_DROP);
    assert(counts[CNT_EVENT_LOST] == 2 && coarse_reads == 5 && precise_reads == 1);
    full = false;

    /* The budget: the first EVENT_BUDGET_PER_WINDOW drop events of a window
     * are written and the rest are only counted. The caller's `now` is the
     * record's timestamp and nothing more: a value far from the window clock
     * neither opens nor moves the window. */
    unsigned int before;
    __u64 emitted = counts[CNT_EVENT_EMITTED];
    __u64 elsewhere = clock_ns + 3600ULL * NS_PER_SEC;
    for (unsigned int i = budget.used; i < EVENT_BUDGET_PER_WINDOW; i++)
        emit_drop(&ctx, 6, 2, src, dst, 1, 2, CNT_PORT_NOT_AUTHORIZED, elsewhere + i);
    assert(counts[CNT_EVENT_EMITTED] - emitted == EVENT_BUDGET_PER_WINDOW - 2);
    assert(event.ts_ns == elsewhere + EVENT_BUDGET_PER_WINDOW - 1);
    assert(budget.used == EVENT_BUDGET_PER_WINDOW && counts[CNT_EVENT_RATE_LIMITED] == 0);
    assert(budget.window_start_ns == clock_ns);
    before = reservations;
    precise_reads = coarse_reads = 0;
    emit_drop(&ctx, 6, 2, src, dst, 1, 2, CNT_PORT_NOT_AUTHORIZED, elsewhere);
    assert(counts[CNT_EVENT_RATE_LIMITED] == 1 && budget.checked_tick == tick && coarse_reads == 1);
    /* Within one tick a spent allowance reads no clock at all, whoever asks. */
    emit_drop_lazy(&ctx, 6, 2, src, dst, 1, 2, CNT_FRAG_DROP);
    assert(drop_unclassified(&ctx, CNT_PACKET_TRUNCATED) == XDP_DROP);
    assert(counts[CNT_EVENT_RATE_LIMITED] == 3 && reservations == before);
    assert(coarse_reads == 1 && precise_reads == 0 && counts[CNT_PACKET_TRUNCATED] == 2);

    /* Allow events have their own allowance: a spent drop budget does not
     * hide them, and what they exceed is counted apart from the drops. */
    for (unsigned int i = 0; i < EVENT_BUDGET_ALLOW_PER_WINDOW; i++)
        emit_allow(&ctx, 6, 2, src, dst, 1, 2, CNT_TCP_NEW_ALLOW, clock_ns + i);
    assert(reservations == before + EVENT_BUDGET_ALLOW_PER_WINDOW && event.verdict == 2);
    assert(budget.used_allow == EVENT_BUDGET_ALLOW_PER_WINDOW && counts[CNT_EVENT_ALLOW_RATE_LIMITED] == 0);
    before = reservations;
    coarse_reads = 0;
    emit_allow(&ctx, 6, 2, src, dst, 1, 2, CNT_TCP_NEW_ALLOW, clock_ns);
    emit_packet_event_lazy(&ctx, 64, 6, 2, src, dst, 1, 2, 2, CNT_SYN_COOKIE_VALID);
    assert(counts[CNT_EVENT_ALLOW_RATE_LIMITED] == 2 && counts[CNT_EVENT_RATE_LIMITED] == 3);
    assert(reservations == before && coarse_reads == 0 && precise_reads == 0);
    assert(budget.used == EVENT_BUDGET_PER_WINDOW && budget.window_start_ns == 5 * NS_PER_SEC);

    /* A new tick rechecks the window on the coarse clock; a reading inside
     * the window does not reopen it. */
    tick++;
    emit_drop_lazy(&ctx, 6, 2, src, dst, 1, 2, CNT_FRAG_DROP);
    assert(coarse_reads == 1 && precise_reads == 0 && counts[CNT_EVENT_RATE_LIMITED] == 4);
    assert(budget.window_start_ns == 5 * NS_PER_SEC && reservations == before);

    /* A new window reopens both allowances on the first tick that sees it. */
    clock_ns += EVENT_BUDGET_WINDOW_NS;
    emit_drop_lazy(&ctx, 6, 2, src, dst, 1, 2, CNT_FRAG_DROP);
    assert(counts[CNT_EVENT_RATE_LIMITED] == 5 && reservations == before);
    tick++;
    emit_drop_lazy(&ctx, 6, 2, src, dst, 1, 2, CNT_FRAG_DROP);
    assert(reservations == before + 1 && budget.window_start_ns == clock_ns);
    assert(budget.used == 1 && budget.used_allow == 0 && event.ts_ns == clock_ns + 7);
    /* Allow events in turn leave the drop budget alone. */
    for (unsigned int i = 0; i < EVENT_BUDGET_ALLOW_PER_WINDOW + 3; i++)
        emit_allow(&ctx, 6, 2, src, dst, 1, 2, CNT_TCP_NEW_ALLOW, clock_ns + i);
    assert(reservations == before + 1 + EVENT_BUDGET_ALLOW_PER_WINDOW);
    assert(counts[CNT_EVENT_ALLOW_RATE_LIMITED] == 5 && budget.used == 1);
    emit_drop(&ctx, 6, 2, src, dst, 1, 2, CNT_PORT_NOT_AUTHORIZED, clock_ns + 9);
    assert(budget.used == 2 && event.verdict == 1 && event.ts_ns == clock_ns + 9);
    assert(counts[CNT_EVENT_RATE_LIMITED] == 5);

    /* A window start ahead of the clock heals on the next check instead of
     * silencing this CPU until the clock catches up. */
    before = reservations;
    budget.window_start_ns = clock_ns + 3600ULL * NS_PER_SEC;
    budget.used = EVENT_BUDGET_PER_WINDOW;
    tick++;
    emit_drop(&ctx, 6, 2, src, dst, 1, 2, CNT_PORT_NOT_AUTHORIZED, clock_ns);
    assert(reservations == before + 1 && budget.window_start_ns == clock_ns && budget.used == 1);

    /* Without its budget slot an emitter still writes: events fail open. */
    budget.used = EVENT_BUDGET_PER_WINDOW;
    no_budget = true;
    emit_drop_lazy(&ctx, 6, 2, src, dst, 1, 2, CNT_FRAG_DROP);
    no_budget = false;
    assert(reservations == before + 2 && budget.used == EVENT_BUDGET_PER_WINDOW);
    assert(counts[CNT_EVENT_RATE_LIMITED] == 5 && counts[CNT_EVENT_ALLOW_RATE_LIMITED] == 5);

    /* Every eligible event was accounted exactly once. */
    assert(counts[CNT_EVENT_EMITTED] + counts[CNT_EVENT_LOST] + counts[CNT_EVENT_SUPPRESSED] +
           counts[CNT_EVENT_RATE_LIMITED] + counts[CNT_EVENT_ALLOW_RATE_LIMITED] ==
           EVENT_BUDGET_PER_WINDOW + 2 * EVENT_BUDGET_ALLOW_PER_WINDOW + 19);

    count_bytes(false, 100);
    count_bytes(true, 200);
    assert(totals.total_bytes == 300 && totals.drop_bytes == 200);
    assert(totals.total_pkts == 2 && totals.drop_pkts == 1);
    return 0;
}
