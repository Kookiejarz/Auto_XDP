#pragma once
/* Included by common.h after runtime configuration and counters. */

static __always_inline __u32 packet_length(const struct xdp_md *ctx)
{
    __u64 length = (char *)(long)ctx->data_end - (char *)(long)ctx->data;
    /* Finish the pointer subtraction before narrowing: LLVM can otherwise
     * spill a packet pointer as u32, which the BPF verifier rejects. */
    barrier_var(length);
    return (__u32)length;
}

struct pkt_event {
    __u64 ts_ns;
    __u32 src_ip[4];   // v4: [0] only; v6: all 4 (network byte order)
    __u32 dst_ip[4];
    __u16 src_port;    // network byte order
    __u16 dst_port;
    __u8  proto;       // IPPROTO_TCP / UDP / ICMP / ICMPV6 …
    __u8  family;      // IPv4=2 / IPv6=10 / unknown=0
    __u8  verdict;     // 1=DROP, 2=ALLOW
    __u8  reason;      // xdp_counter_idx value
    __u32 ifindex;     // ingress interface
    __u32 pkt_len;     // original inbound Ethernet frame bytes
    __u8  version;
    __u8  reserved[7];
};

_Static_assert(sizeof(struct pkt_event) == 64, "packet event ABI size");
_Static_assert(__builtin_offsetof(struct pkt_event, ifindex) == 48, "v1 prefix");
_Static_assert(__builtin_offsetof(struct pkt_event, version) == 56, "v2 version");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); // 4 MiB
} pkt_ringbuf SEC(".maps");

/* Event budget. All CPUs write packet events through one ring buffer lock and
 * one userspace consumer reads them, so a flood must not turn every packet
 * into a record. In each window of EVENT_BUDGET_WINDOW_NS a CPU writes its
 * first EVENT_BUDGET_PER_WINDOW drop events and its first
 * EVENT_BUDGET_ALLOW_PER_WINDOW allow events, and only counts the rest under
 * CNT_EVENT_RATE_LIMITED and CNT_EVENT_ALLOW_RATE_LIMITED. Verdicts and every
 * other counter are unaffected.
 *
 * The two kinds have separate allowances. A busy server admits new
 * connections all day, and those records must not use up the ones that
 * explain a drop; a drop flood in turn must not hide every connection that
 * was admitted during it.
 *
 * 256 drops a second per CPU keeps single probes, pings and port checks
 * complete; 64 admitted connections a second is a sample by design. The bound
 * is per CPU, not per host: N busy CPUs can write 320 x N events a second.
 * Eight stay near 2,500, about what the relay and TUI keep up with. A host
 * with dozens of cores under a flood spread over all of them exceeds that:
 * the relay then sheds its queue, and if the reader stalls the 4 MiB ring
 * (about 58,000 records of 64 bytes plus an 8-byte header) fills in a few
 * seconds and further reservations are counted as CNT_EVENT_LOST. Still
 * bounded and fully accounted. Not configurable on purpose; change it here. */
#define EVENT_BUDGET_PER_WINDOW       256U
#define EVENT_BUDGET_ALLOW_PER_WINDOW 64U
#define EVENT_BUDGET_WINDOW_NS        NS_PER_SEC

struct event_budget {
    __u64 window_start_ns; // bpf_ktime_get_coarse_ns() when the window opened
    __u64 checked_tick;    // jiffies at the last window check made while spent
    __u32 used;            // drop events written in this window
    __u32 used_allow;      // allow events written in this window
};

_Static_assert(sizeof(struct event_budget) == 24, "event budget map ABI");

/* Shared by every program that emits events (main, SYN cookie, handlers): the
 * budget belongs to the CPU, not to one program. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event_budget);
} evt_budget SEC(".maps");

static __always_inline bool drop_events_enabled(void)
{
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    return !cfg || !(cfg->cfg_flags & XDP_CFG_FLAG_DROP_EVENTS_DISABLED);
}

/* True when this CPU may write one more event of this kind.
 *
 * A spent allowance is the flood case and must cost next to nothing: it looks
 * at the window again only when the tick counter has moved, and
 * bpf_jiffies64() is a plain memory load once JITed. A new window can
 * therefore open up to one tick late. Ticks only say that time has passed;
 * their length depends on CONFIG_HZ, which a BPF program cannot see, so the
 * window itself is in ns.
 *
 * The window runs on the tick-granular monotonic clock, read here and nowhere
 * else, never on a time the caller supplies: one emitter passing a different
 * clock would otherwise move the window start for every program on this CPU.
 * The unsigned difference also reopens a window whose start is somehow ahead
 * of the clock, instead of waiting for the clock to catch up.
 *
 * Both helpers (5.6, 5.11) are older than the conntrack lookup ABI this data
 * plane cannot load without, so there is no fallback path. A missing slot
 * fails open: events are diagnostics and the ring has its own bound. */
static __always_inline bool event_budget_take(bool allow)
{
    __u32 key = 0;
    struct event_budget *budget = bpf_map_lookup_elem(&evt_budget, &key);
    if (!budget)
        return true;
    __u32 *used = allow ? &budget->used_allow : &budget->used;
    __u32 limit = allow ? EVENT_BUDGET_ALLOW_PER_WINDOW : EVENT_BUDGET_PER_WINDOW;
    if (*used >= limit) {
        __u64 tick = bpf_jiffies64();
        if (tick == budget->checked_tick)
            return false;
        budget->checked_tick = tick;
    }
    __u64 clock = bpf_ktime_get_coarse_ns();
    if (clock - budget->window_start_ns >= EVENT_BUDGET_WINDOW_NS) {
        budget->window_start_ns = clock;
        budget->used = 0;
        budget->used_allow = 0;
    }
    if (*used >= limit)
        return false;
    (*used)++;
    return true;
}

/* An eligible event ends in exactly one of CNT_EVENT_SUPPRESSED (events
 * switched off), CNT_EVENT_RATE_LIMITED or CNT_EVENT_ALLOW_RATE_LIMITED (this
 * CPU's allowance for a drop or an allow event is spent), CNT_EVENT_LOST
 * (ring full) or CNT_EVENT_EMITTED. `now` is only the record's timestamp;
 * with have_now false the precise clock is read only for a record that is
 * actually written. */
static __always_inline void write_packet_event(
    struct xdp_md *ctx, __u32 pkt_len,
    __u8 proto, __u8 family,
    const __u32 *src_ip, const __u32 *dst_ip,
    __be16 sport, __be16 dport,
    __u8 verdict,
    __u8 reason,
    __u64 now, bool have_now)
{
    if (!drop_events_enabled()) {
        count(CNT_EVENT_SUPPRESSED);
        return;
    }
    bool allow = verdict == 2;
    if (!event_budget_take(allow)) {
        count(allow ? CNT_EVENT_ALLOW_RATE_LIMITED : CNT_EVENT_RATE_LIMITED);
        return;
    }
    struct pkt_event *e = bpf_ringbuf_reserve(&pkt_ringbuf, sizeof(*e), 0);
    if (!e) {
        count(CNT_EVENT_LOST);
        return;
    }
    e->ifindex  = ctx->ingress_ifindex;
    e->pkt_len  = pkt_len;
    e->version  = 2;
    __builtin_memset(e->reserved, 0, sizeof(e->reserved));
    e->ts_ns    = have_now ? now : bpf_ktime_get_ns();
    e->proto    = proto;
    e->family   = family == 2 || family == 10 ? family : 0;
    e->verdict  = verdict;
    e->reason   = reason;
    e->src_port = e->family ? sport : 0;
    e->dst_port = e->family ? dport : 0;
    if (e->family) {
        __builtin_memcpy(e->src_ip, src_ip, 16);
        __builtin_memcpy(e->dst_ip, dst_ip, 16);
    } else {
        __builtin_memset(e->src_ip, 0, sizeof(e->src_ip));
        __builtin_memset(e->dst_ip, 0, sizeof(e->dst_ip));
    }
    bpf_ringbuf_submit(e, 0);
    count(CNT_EVENT_EMITTED);
}

/* Two forms of each emitter. Pass `now` when the caller already read
 * bpf_ktime_get_ns() for its own decision; use the _lazy form otherwise, so a
 * packet whose event is not written costs no clocksource read. `now` becomes
 * the record's ts_ns and nothing else, so it must be a bpf_ktime_get_ns()
 * reading for userspace to order records from different emitters.
 *
 * The emitters are inlined, and the verifier walks one copy per call site and
 * per state that reaches it. A program with many emitting exits should call
 * the emitter from a single non-inlined global function, as
 * handlers/minecraft_handler.c does, to stay under the instruction limit. */
static __always_inline void emit_packet_event(
    struct xdp_md *ctx, __u32 pkt_len,
    __u8 proto, __u8 family,
    const __u32 *src_ip, const __u32 *dst_ip,
    __be16 sport, __be16 dport,
    __u8 verdict,
    __u8 reason,
    __u64 now)
{
    write_packet_event(ctx, pkt_len, proto, family, src_ip, dst_ip, sport, dport,
                       verdict, reason, now, true);
}

static __always_inline void emit_packet_event_lazy(
    struct xdp_md *ctx, __u32 pkt_len,
    __u8 proto, __u8 family,
    const __u32 *src_ip, const __u32 *dst_ip,
    __be16 sport, __be16 dport,
    __u8 verdict,
    __u8 reason)
{
    write_packet_event(ctx, pkt_len, proto, family, src_ip, dst_ip, sport, dport,
                       verdict, reason, 0, false);
}

static __always_inline void emit_drop(
    struct xdp_md *ctx,
    __u8 proto, __u8 family,
    const __u32 *src_ip, const __u32 *dst_ip,
    __be16 sport, __be16 dport,
    __u8 reason,
    __u64 now)
{
    emit_packet_event(ctx, packet_length(ctx), proto, family, src_ip, dst_ip, sport, dport, 1, reason, now);
}

static __always_inline void emit_drop_lazy(
    struct xdp_md *ctx,
    __u8 proto, __u8 family,
    const __u32 *src_ip, const __u32 *dst_ip,
    __be16 sport, __be16 dport,
    __u8 reason)
{
    emit_packet_event_lazy(ctx, packet_length(ctx), proto, family, src_ip, dst_ip, sport, dport, 1, reason);
}

static __always_inline void emit_allow(
    struct xdp_md *ctx,
    __u8 proto, __u8 family,
    const __u32 *src_ip, const __u32 *dst_ip,
    __be16 sport, __be16 dport,
    __u8 reason,
    __u64 now)
{
    emit_packet_event(ctx, packet_length(ctx), proto, family, src_ip, dst_ip, sport, dport, 2, reason, now);
}

/* Parsing failed before a trustworthy address/port tuple was available. */
static __always_inline int drop_unclassified(struct xdp_md *ctx, __u8 reason)
{
    __u32 zero[4] = {};
    count(reason);
    emit_drop_lazy(ctx, 0, 0, zero, zero, 0, 0, reason);
    return XDP_DROP;
}
