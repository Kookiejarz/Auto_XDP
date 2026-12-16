#pragma once
#include "linux_conntrack.h"
#include "parse.h"
#include "udp_policy.h"

#define FRAG_TTL_NS (2ULL * NS_PER_SEC)
#define FRAG_MAX_PIECES 128U

struct ipv6_fragment {
    __u8 proto, reserved;
    __be16 offset_flags;
    __be32 id;
};

/* Options are excluded. Check the fixed IPv4 header before using its ID
 * or advancing a cursor that the Linux stack may never see. */
static __always_inline bool fragment_v4_checksum(const struct iphdr *ip)
{
    const __u16 *words = (const __u16 *)ip;
    __u32 sum = 0;
    #pragma unroll
    for (int i = 0; i < sizeof(*ip) / 2; i++)
        sum += words[i];
    sum = (sum & 0xffff) + (sum >> 16);
    return ((sum & 0xffff) + (sum >> 16)) == 0xffff;
}

/* Include every visible TPID and TCI in the association. The main parser
 * already validated this stack. Recheck bounds for the BPF verifier. */
static __always_inline bool fragment_tags(
    struct xdp_md *ctx, void *ip, struct fragment_key *key)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    __u32 l3 = (__u32)(ip - data);
    #pragma unroll
    for (int i = 0; i < VLAN_MAX_DEPTH; i++) {
        if (l3 <= sizeof(struct ethhdr) + i * 4)
            break;
        void *tag = data + 12 + i * 4;
        if (tag + 4 > end)
            return false;
        __builtin_memcpy(&key->tags[i], tag, 4);
    }
    return true;
}

/* Re-evaluate the live tuple on every piece. A cache hit recovers only
 * ports and framing, never a previous permit or a handler decision. */
static __always_inline __u8 fragment_policy(
    struct xdp_md *ctx, struct flow_key *flow, __u8 proto, __u32 pkt_bytes, __u64 now)
{
    __u32 filter = bogon_filter_bit();
    bool v4 = flow->family == CT_FAMILY_IPV4;
    const struct in6_addr *src6 = (const struct in6_addr *)flow->saddr;
    if (filter & (v4 ? martian_bit_v4(flow->saddr[0]) : martian_bit_v6(src6)))
        return CNT_BOGON_DROP;
    enum linux_ct_class ct = linux_ct_classify(ctx, flow, proto, proto == IPPROTO_TCP);
    if (ct == LINUX_CT_REPLY)
        return 0;
    if ((filter & (v4 ? private_bogon_bit_v4(flow->saddr[0]) : private_bogon_bit_v6(src6))) &&
        !(v4 ? is_trusted_v4(flow->saddr[0]) : is_trusted_v6(src6)))
        return CNT_BOGON_DROP;
    if (proto == IPPROTO_UDP) {
        __u8 reason = udp_service_policy(ctx, flow, now, pkt_bytes, true);
        return reason == CNT_UDP_PASS ? 0 : reason;
    }

    /* No fragmented handshakes, cookie processing or L7 dispatch. */
    if (ct != LINUX_CT_ORIGINAL)
        return CNT_FRAG_STATE_MISS;
    __u32 port = bpf_ntohs(flow->dport);
    struct tcp_endpoint_policy endpoint = {};
    if (!endpoint_scope_allowed(ctx, flow->family, IPPROTO_TCP, flow->daddr, port) ||
        !tcp_endpoint_policy_lookup(ctx, port, &endpoint))
        return CNT_PORT_NOT_AUTHORIZED;
    struct handler_route_key route = { .kind = HANDLER_ROUTE_TCP, .target = port };
    if (endpoint.profile_id || bpf_map_lookup_elem(&frag_handlers, &route))
        return CNT_FRAG_PROTECTED;
    return 0;
}

static __always_inline __u8 track_fragment(
    struct xdp_md *ctx, struct fragment_key *key, struct flow_key *flow,
    void *payload, void *data_end, __u32 offset, __u32 len, bool more, __u64 now)
{
    bool v4 = key->family == CT_FAMILY_IPV4;
    __u32 limit = v4 ? 65535U - sizeof(struct iphdr) : 65535U;
    __u32 end = offset + len;
    if (!len || (more && (len & 7)) || end > limit || (more && end == limit) ||
        (key->proto != IPPROTO_TCP && key->proto != IPPROTO_UDP))
        return CNT_FRAG_INVALID;

    __u32 cursor = 0, udp_len = 0;
    struct fragment_state *state = NULL;
    if (!offset) {
        if (key->proto == IPPROTO_UDP) {
            struct udphdr *udp = payload;
            if (len < sizeof(*udp) || (void *)(udp + 1) > data_end ||
                !udp->source || !udp->dest || (!v4 && !udp->check))
                return CNT_FRAG_INVALID;
            udp_len = bpf_ntohs(udp->len);
            if (udp_len > limit)
                return CNT_FRAG_INVALID;
            flow->sport = udp->source;
            flow->dport = udp->dest;
        } else {
            struct tcphdr *tcp = payload;
            if (len < sizeof(*tcp) || (void *)(tcp + 1) > data_end ||
                tcp_malformed_reason(tcp, data_end, len) || !tcp->ack || tcp->syn || tcp->rst)
                return CNT_FRAG_INVALID;
            flow->sport = tcp->source;
            flow->dport = tcp->dest;
        }
    } else {
        state = bpf_map_lookup_elem(&frag_cache, key);
        if (!state || now >= state->expires_ns)
            return CNT_FRAG_STATE_MISS;
        cursor = state->cursor;
        if ((cursor & 0xffffU) != offset || (cursor >> 16) >= FRAG_MAX_PIECES ||
            (more && (cursor >> 16) == FRAG_MAX_PIECES - 1))
            return CNT_FRAG_STATE_MISS;
        flow->sport = state->sport;
        flow->dport = state->dport;
        udp_len = state->udp_len;
    }

    /* UDP length describes the reassembled datagram. Never relax the
     * ordinary UDP parser's packet-local bounds to accommodate fragments. */
    if (key->proto == IPPROTO_UDP && (more ? end >= udp_len : end != udp_len))
        return CNT_FRAG_INVALID;
    __u32 bytes = len + (v4 ? sizeof(struct iphdr) :
                         sizeof(struct ipv6hdr) + sizeof(struct ipv6_fragment));
    __u8 reason = fragment_policy(ctx, flow, key->proto, bytes, now);
    if (reason)
        return reason;

    if (state) {
        /* Concurrent duplicates cannot both claim the same byte range.
         * A zero cursor closes the association until the original expiry. */
        __u32 next = more ? ((cursor & 0xffff0000U) + 0x10000U) | end : 0;
        if (__sync_val_compare_and_swap(&state->cursor, cursor, next) != cursor)
            return CNT_FRAG_STATE_MISS;
    } else if (more) {
        struct fragment_state *old = bpf_map_lookup_elem(&frag_cache, key);
        if (old) {
            /* A single CPU claims retirement. A second first fragment
             * racing the replacement must not delete the new entry. */
            __u64 expires = old->expires_ns;
            if (!expires || now < expires ||
                __sync_val_compare_and_swap(&old->expires_ns, expires, 0) != expires)
                return CNT_FRAG_STATE_MISS;
            if (bpf_map_delete_elem(&frag_cache, key))
                return CNT_FRAG_STATE_MISS;
        }
        struct fragment_state initial = {
            .expires_ns = now + FRAG_TTL_NS, .cursor = 0x10000U | end,
            .udp_len = udp_len, .sport = flow->sport, .dport = flow->dport,
        };
        if (bpf_map_update_elem(&frag_cache, key, &initial, BPF_NOEXIST))
            return CNT_FRAG_STATE_MISS;
    }
    /* An IPv6 atomic fragment neither creates nor consumes state. */
    return 0;
}

static __always_inline int check_fragment(
    struct xdp_md *ctx, void *ip, struct fragment_key *key, void *payload,
    void *data_end, __u32 offset, __u32 len, bool more, bool supported)
{
    count(offset ? (more ? CNT_FRAG_MIDDLE : CNT_FRAG_LAST) :
                   (more ? CNT_FRAG_FIRST : CNT_FRAG_ATOMIC));
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    if (!cfg || !(cfg->cfg_flags & XDP_CFG_FLAG_TRACKED_FRAGMENTS)) {
        count(CNT_FRAG_DROP);
        emit_drop_lazy(ctx, key->proto, key->family, key->saddr, key->daddr,
                       0, 0, CNT_FRAG_DROP);
        return XDP_DROP;
    }
    struct flow_key flow = { .family = key->family };
    __builtin_memcpy(flow.saddr, key->saddr, 16);
    __builtin_memcpy(flow.daddr, key->daddr, 16);
    __u64 now = bpf_ktime_get_ns();
    __u8 reason = CNT_FRAG_INVALID;
    if (supported && (key->family != CT_FAMILY_IPV4 || fragment_v4_checksum(ip)) &&
        fragment_tags(ctx, ip, key))
        reason = track_fragment(ctx, key, &flow, payload, data_end, offset, len, more, now);
    if (reason) {
        count(CNT_FRAG_DROP);
        count(reason);
        if (key->proto == IPPROTO_UDP)
            count(CNT_UDP_DROP);
        else if (key->proto == IPPROTO_TCP)
            count(CNT_TCP_DROP);
        emit_drop(ctx, key->proto, key->family, flow.saddr, flow.daddr,
                  flow.sport, flow.dport, reason, now);
        return XDP_DROP;
    }
    count(CNT_FRAG_PASS);
    count(key->proto == IPPROTO_TCP ? CNT_TCP_PASS : CNT_UDP_PASS);
    return XDP_PASS;
}

static __always_inline int check_fragment_v4(
    struct xdp_md *ctx, struct iphdr *ip, void *data_end, __u32 hlen, __u32 len)
{
    __u32 flags = bpf_ntohs(ip->frag_off);
    struct fragment_key key = {
        .saddr = { ip->saddr }, .daddr = { ip->daddr }, .ifindex = ctx->ingress_ifindex,
        .id = ip->id, .family = CT_FAMILY_IPV4, .proto = ip->protocol,
    };
    /* Options and the reserved/DF bits are outside the tracked format. */
    return check_fragment(ctx, ip, &key, ip + 1, data_end, (flags & IP_OFFSET) * 8,
                          len, flags & IP_MF, hlen == sizeof(*ip) && !(flags & 0xc000));
}

static __always_inline int check_fragment_v6(
    struct xdp_md *ctx, struct ipv6hdr *ip, void *trans_data, void *data_end, __u32 len)
{
    struct ipv6_fragment *frag = trans_data;
    if (len < sizeof(*frag) || (void *)(frag + 1) > data_end)
        return drop_unclassified(ctx, CNT_IPV6_EXTENSION_INVALID);
    __u32 flags = bpf_ntohs(frag->offset_flags);
    struct fragment_key key = {
        .ifindex = ctx->ingress_ifindex, .id = frag->id,
        .family = CT_FAMILY_IPV6, .proto = frag->proto,
    };
    __builtin_memcpy(key.saddr, &ip->saddr, 16);
    __builtin_memcpy(key.daddr, &ip->daddr, 16);
    /* Accept only a direct IPv6 -> Fragment -> TCP/UDP chain. */
    return check_fragment(ctx, ip, &key, frag + 1, data_end, flags & 0xfff8U,
                          len - sizeof(*frag), flags & 1,
                          ip->nexthdr == IPPROTO_FRAGMENT && !frag->reserved && !(flags & 6));
}
