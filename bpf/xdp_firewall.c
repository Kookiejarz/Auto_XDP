/* bpf/xdp_firewall.c — XDP entry point.
 * All helpers live under bpf/include/ as one translation unit. */

#include "include/common.h"
#include "include/keys.h"
#include "include/maps.h"
#include "include/trust_acl.h"
#include "include/rate_limit.h"
#include "include/port_dispatch.h"
#include "include/exposure.h"
#include "include/parse.h"
#include "include/slots.h"
#include "include/linux_conntrack.h"

/* --- Protocol dispatch functions --- */

static __always_inline bool icmp_reply_required(void)
{
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    return cfg && (cfg->cfg_flags & XDP_CFG_FLAG_ICMP_REPLY);
}

/* A private or reserved source is refused only after the conntrack reply
 * check: a reply to a connection this host opened itself (a VPC resolver, a
 * metadata service, a private NTP server) is not an unsolicited packet from a
 * reserved range. The dispatch has already dropped the sources that are never
 * valid on the wire and exempted IPv6 NDP; the caller has just found this
 * source untrusted. */
static __always_inline int drop_bogon_source(
    struct xdp_md *ctx, const struct flow_key *key, __u8 l4proto)
{
    count(CNT_BOGON_DROP);
    emit_drop_lazy(ctx, l4proto, key->family, key->saddr, key->daddr,
                   key->sport, key->dport, (__u8)CNT_BOGON_DROP);
    return XDP_DROP;
}

/* TCP and UDP receive bogon_source as an unknown 0/1 scalar (trust_acl.h):
 * set for a private or reserved source while the filter is on, trust not yet
 * consulted. They test it once, after the reply check, and look trust up only
 * then. */
static __always_inline bool flow_source_trusted(const struct flow_key *key)
{
    return key->family == CT_FAMILY_IPV4
        ? is_trusted_v4((__be32)key->saddr[0])
        : is_trusted_v6((const struct in6_addr *)key->saddr);
}

static __always_inline int check_tcp_policy(
    struct xdp_md *ctx, struct flow_key *key, __u8 tcp_flags,
    bool pure_ack, __u32 dest_port, __u16 l3_off, __u16 inner_off,
    __u32 bogon_source)
{
    struct tcp_endpoint_policy endpoint_policy = {};
    enum linux_ct_class ct_class = linux_ct_classify(ctx, key, IPPROTO_TCP);

    if (ct_class == LINUX_CT_REPLY) {
        count(CNT_TCP_PASS);
        return XDP_PASS;
    }
    if (bogon_source && !flow_source_trusted(key))
        return drop_bogon_source(ctx, key, IPPROTO_TCP);

    if (!endpoint_scope_allowed(ctx, key->family, IPPROTO_TCP, key->daddr, dest_port) ||
        !tcp_endpoint_policy_lookup(ctx, dest_port, &endpoint_policy)) {
        count(CNT_PORT_NOT_AUTHORIZED);
        count(CNT_TCP_DROP);
        emit_drop_lazy(ctx, IPPROTO_TCP, key->family, key->saddr, key->daddr,
                       key->sport, key->dport, CNT_PORT_NOT_AUTHORIZED);
        return XDP_DROP;
    }

    /* Ordinary established traffic needs neither a timestamp nor SYN config. */
    __u8 reason;
    __u64 now;
    if ((tcp_flags & TCP_FLAG_SYN) && !(tcp_flags & TCP_FLAG_ACK)) {
        now = bpf_ktime_get_ns();
        struct xdp_runtime_cfg *cfg = runtime_cfg();
        bool bypass_rate = flow_source_trusted(key) ||
                           tcp_acl_allowed(key, dest_port);
        if (!bypass_rate && abuseipdb_active() && key->family == CT_FAMILY_IPV4 &&
            is_abuseipdb_v4((__be32)key->saddr[0])) {
            reason = CNT_ABUSEIPDB_DROP;
            goto drop;
        }
        if (is_handler_blocked(key)) {
            reason = CNT_HANDLER_BLOCK_DROP;
            goto drop;
        }
        if (!bypass_rate) {
            enum syncookie_guard_verdict cookie =
                syncookie_guard_check(now, dest_port, cfg);
            if (cookie == SYN_GUARD_COOKIE)
                try_dispatch_syncookie(ctx, key, l3_off, inner_off);
            if (cookie == SYN_GUARD_DROP) {
                count(CNT_SYN_COOKIE_BUDGET_DROP);
                reason = CNT_SYN_COOKIE_PORT_BUDGET_DROP;
                goto drop;
            }
        }
        if (precheck_new_tcp_syn(ctx, key, dest_port, bypass_rate, now, cfg) == XDP_DROP)
            return XDP_DROP;
        if (endpoint_policy.profile_id)
            return dispatch_tcp_profile(
                ctx, key, l3_off, inner_off, &endpoint_policy);
        try_tcp_port_dispatch(ctx, key, l3_off, inner_off, dest_port, endpoint_policy.policy_generation);
        count(CNT_TCP_NEW_ALLOW);
        emit_allow(ctx, IPPROTO_TCP, key->family, key->saddr, key->daddr,
                   key->sport, key->dport, (__u8)CNT_TCP_NEW_ALLOW, now);
        return XDP_PASS;
    }

    /* Flows conntrack already knows, in any TCP state, never reach the cookie
     * validator: pure ACKs of half-closed and closing flows and of handshakes
     * Linux answered itself must pass. A cookie answer on a reused tuple with a
     * stale ORIGINAL entry also skips it; the TC handoff validates that cookie. */
    if (pure_ack && ct_class != LINUX_CT_ORIGINAL &&
        syncookie_ack_enabled(dest_port, bpf_ktime_get_ns()))
        try_dispatch_syncookie(ctx, key, l3_off, inner_off);

    if (endpoint_policy.profile_id)
        return dispatch_tcp_profile(
            ctx, key, l3_off, inner_off, &endpoint_policy);
    try_tcp_port_dispatch(ctx, key, l3_off, inner_off, dest_port, endpoint_policy.policy_generation);
    count(CNT_TCP_PASS);
    return XDP_PASS;

drop:
    count(reason);
    count(CNT_TCP_DROP);
    emit_drop(ctx, IPPROTO_TCP, key->family, key->saddr, key->daddr,
              key->sport, key->dport, reason, now);
    return XDP_DROP;
}

static __always_inline int check_tcp_ipv4(
    struct xdp_md *ctx,
    struct iphdr *ip, void *trans_data, void *data_end,
    __u16 l3_off, __u16 inner_off, __u32 l4_len, __u32 bogon_source)
{
    struct tcphdr *tcp = trans_data;
    struct flow_key key;

    if (l4_len < sizeof(*tcp) || (void *)(tcp + 1) > data_end)
        return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

    __u8 malform = tcp_malformed_reason(tcp, data_end, l4_len);
    if (malform) {
        count(malform);
        count(CNT_TCP_DROP);
        __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
        __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
        emit_drop_lazy(ctx, IPPROTO_TCP, CT_FAMILY_IPV4, s, d,
                       tcp->source, tcp->dest, malform);
        return XDP_DROP;
    }

    __u8  tcp_flags = ((__u8 *)tcp)[13];
    __u32 dest_port = (__u32)bpf_ntohs(tcp->dest);
    bool pure_ack = tcp_pure_ack(tcp_flags, l4_len, tcp->doff);
    fill_flow_key_v4(&key, ip->saddr, ip->daddr, tcp->source, tcp->dest);

    // Malformed-packet check already ran above; fragments dropped before we arrive.
    if ((tcp_flags & TCP_FLAG_SYN) && !(tcp_flags & TCP_FLAG_ACK)) {
        // Trust and ACLs can bypass mitigation, but never create exposure.
        // The shared TCP path below remains the authorization boundary.
    }

    return check_tcp_policy(ctx, &key, tcp_flags, pure_ack,
                            dest_port, l3_off, inner_off, bogon_source);
}

static __always_inline int check_tcp_ipv6(
    struct xdp_md *ctx,
    struct ipv6hdr *ipv6, void *trans_data, void *data_end,
    __u16 l3_off, __u16 inner_off, __u32 l4_len, __u32 bogon_source)
{
    struct tcphdr *tcp = trans_data;
    struct flow_key key;

    if (l4_len < sizeof(*tcp) || (void *)(tcp + 1) > data_end)
        return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

    __u8 malform = tcp_malformed_reason(tcp, data_end, l4_len);
    if (malform) {
        count(malform);
        count(CNT_TCP_DROP);
        __u32 s[4], d[4];
        __builtin_memcpy(s, &ipv6->saddr, 16);
        __builtin_memcpy(d, &ipv6->daddr, 16);
        emit_drop_lazy(ctx, IPPROTO_TCP, CT_FAMILY_IPV6, s, d,
                       tcp->source, tcp->dest, malform);
        return XDP_DROP;
    }

    __u8 tcp_flags = ((__u8 *)tcp)[13];
    __u32 dest_port = (__u32)bpf_ntohs(tcp->dest);
    bool pure_ack = tcp_pure_ack(tcp_flags, l4_len, tcp->doff);
    fill_flow_key_v6(&key, &ipv6->saddr, &ipv6->daddr, tcp->source, tcp->dest);

    // Malformed-packet check already ran above; fragments dropped before we arrive.
    if ((tcp_flags & TCP_FLAG_SYN) && !(tcp_flags & TCP_FLAG_ACK)) {
        // Trust and ACLs can bypass mitigation, but never create exposure.
        // The shared TCP path below remains the authorization boundary.
    }

    return check_tcp_policy(ctx, &key, tcp_flags, pure_ack,
                            dest_port, l3_off, inner_off, bogon_source);
}

static __always_inline int check_udp_ipv4(
    struct xdp_md *ctx,
    struct iphdr *ip, void *trans_data, void *data_end,
    __u16 l3_off, __u16 inner_off, __u32 l4_len, __u32 bogon_source)
{
    struct udphdr *udp = trans_data;
    struct flow_key key;
    struct udp_validation_key_v4 validation_key;

    if (l4_len < sizeof(*udp) || (void *)(udp + 1) > data_end)
        return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

    __u8 malform = udp_malformed_reason(udp, l4_len);
    if (malform) {
        count(malform);
        count(CNT_UDP_DROP);
        __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
        __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
        emit_drop_lazy(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, s, d,
                       udp->source, udp->dest, malform);
        return XDP_DROP;
    }

    __u32 dest_port = (__u32)bpf_ntohs(udp->dest);
    __u64 pkt_bytes = (__u64)bpf_ntohs(ip->tot_len);
    struct udp_port_policy_cfg *policy;

    fill_flow_key_v4(&key, ip->saddr, ip->daddr, udp->source, udp->dest);
    if (linux_ct_reply(ctx, &key, IPPROTO_UDP)) {
        count(CNT_UDP_PASS);
        return XDP_PASS;
    }
    if (bogon_source && !is_trusted_v4(ip->saddr))
        return drop_bogon_source(ctx, &key, IPPROTO_UDP);
    __u64 now = bpf_ktime_get_ns();
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    fill_udp_validation_key_v4(&validation_key, &key);

    if (!endpoint_scope_allowed(ctx, key.family, IPPROTO_UDP, key.daddr, dest_port) ||
        !udp_exposure_allowed(ctx, dest_port)) {
        count(CNT_PORT_NOT_AUTHORIZED);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_PORT_NOT_AUTHORIZED, now);
        return XDP_DROP;
    }

    // Trusted sources bypass the threat-intel blocklist and all rate limits at
    // all times — mirrors the TCP path, where a trusted SYN returns before the
    // AbuseIPDB/handler-block checks ever run.
    if (is_trusted_v4(ip->saddr)) {
        count(CNT_UDP_PASS);
        return XDP_PASS;
    }

    if (abuseipdb_active() && is_abuseipdb_v4(ip->saddr)) {
        count(CNT_ABUSEIPDB_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_ABUSEIPDB_DROP, now);
        return XDP_DROP;
    }

    {
        // Reached only by untrusted sources (trusted returned above), so the
        // global UDP rate block applies unconditionally here.
        __u32 rl_key = 0;
        struct udp_percpu_local *local_pre = bpf_map_lookup_elem(&udp_percpu_acc, &rl_key);
        if (local_pre && udp_global_block_fast_path(local_pre, now) == XDP_DROP) {
            count(CNT_UDP_GLOBAL_RATE_DROP);
            count(CNT_UDP_DROP);
            emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                      key.sport, key.dport, (__u8)CNT_UDP_GLOBAL_RATE_DROP, now);
            return XDP_DROP;
        }
    }

    {
        __u64 *valid_until = bpf_map_lookup_elem(&udp_hv4, &validation_key);
        if (valid_until && now < *valid_until) {
            count(CNT_UDP_PASS);
            return XDP_PASS;
        }
    }

    {
        struct trusted_v4_key tk = { .prefixlen = 32, .addr = ip->saddr };
        struct acl_val *av = bpf_map_lookup_elem(&udp_acl_v4, &tk);
        if (av && acl_port_match(av, dest_port)) {
            count(CNT_UDP_PASS);
            return XDP_PASS;
        }
    }

    if (is_handler_blocked(&key)) {
        count(CNT_HANDLER_BLOCK_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_HANDLER_BLOCK_DROP, now);
        return XDP_DROP;
    }
    policy = bpf_map_lookup_elem(&udp_port_policies, &dest_port);
    if (udp_rate_check(
            &key, now, dest_port,
            policy ? policy->rate_max : 0,
            policy ? policy->source_prefix_v4 : 32,
            policy ? policy->source_prefix_v6 : 128,
            cfg) == XDP_DROP) {
        count(CNT_UDP_RATE_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_UDP_RATE_DROP, now);
        return XDP_DROP;
    }
    if (udp_agg_rate_check(
            &key, now, dest_port, pkt_bytes,
            policy ? policy->agg_rate_max : 0,
            policy ? policy->source_prefix_v4 : 32,
            policy ? policy->source_prefix_v6 : 128,
            cfg) == XDP_DROP) {
        count(CNT_UDP_AGG_RATE_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_UDP_AGG_RATE_DROP, now);
        return XDP_DROP;
    }
    if (udp_global_rate_check(now, pkt_bytes, cfg) == XDP_DROP) {
        count(CNT_UDP_GLOBAL_RATE_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV4, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_UDP_GLOBAL_RATE_DROP, now);
        return XDP_DROP;
    }
    try_udp_port_dispatch(ctx, &key, l3_off, inner_off, dest_port);
    count(CNT_UDP_PASS);
    return XDP_PASS;
}

static __always_inline int check_udp_ipv6(
    struct xdp_md *ctx,
    struct ipv6hdr *ipv6, void *trans_data, void *data_end,
    __u16 l3_off, __u16 inner_off, __u32 l4_len, __u32 bogon_source)
{
    struct udphdr *udp = trans_data;
    struct flow_key key;
    struct udp_validation_key_v6 validation_key;
    struct udp_port_policy_cfg *policy;

    if (l4_len < sizeof(*udp) || (void *)(udp + 1) > data_end)
        return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

    __u8 malform = udp_malformed_reason(udp, l4_len);
    if (malform) {
        count(malform);
        count(CNT_UDP_DROP);
        __u32 s[4], d[4];
        __builtin_memcpy(s, &ipv6->saddr, 16);
        __builtin_memcpy(d, &ipv6->daddr, 16);
        emit_drop_lazy(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, s, d,
                       udp->source, udp->dest, malform);
        return XDP_DROP;
    }

    __u32 dest_port = (__u32)bpf_ntohs(udp->dest);
    __u64 pkt_bytes = (__u64)sizeof(*ipv6) + (__u64)bpf_ntohs(ipv6->payload_len);

    fill_flow_key_v6(&key, &ipv6->saddr, &ipv6->daddr, udp->source, udp->dest);
    if (linux_ct_reply(ctx, &key, IPPROTO_UDP)) {
        count(CNT_UDP_PASS);
        return XDP_PASS;
    }
    if (bogon_source && !is_trusted_v6(&ipv6->saddr))
        return drop_bogon_source(ctx, &key, IPPROTO_UDP);
    __u64 now = bpf_ktime_get_ns();
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    fill_udp_validation_key_v6(&validation_key, &key);


    if (!endpoint_scope_allowed(ctx, key.family, IPPROTO_UDP, key.daddr, dest_port) ||
        !udp_exposure_allowed(ctx, dest_port)) {
        count(CNT_PORT_NOT_AUTHORIZED);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_PORT_NOT_AUTHORIZED, now);
        return XDP_DROP;
    }

    // Trusted sources bypass all rate limits at all times (parallel to the IPv4
    // path; the AbuseIPDB blocklist is IPv4-only, so there is nothing else to
    // skip here).
    if (is_trusted_v6(&ipv6->saddr)) {
        count(CNT_UDP_PASS);
        return XDP_PASS;
    }

    {
        // Reached only by untrusted sources (trusted returned above), so the
        // global UDP rate block applies unconditionally here.
        __u32 rl_key = 0;
        struct udp_percpu_local *local_pre = bpf_map_lookup_elem(&udp_percpu_acc, &rl_key);
        if (local_pre && udp_global_block_fast_path(local_pre, now) == XDP_DROP) {
            count(CNT_UDP_GLOBAL_RATE_DROP);
            count(CNT_UDP_DROP);
            emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, key.saddr, key.daddr,
                      key.sport, key.dport, (__u8)CNT_UDP_GLOBAL_RATE_DROP, now);
            return XDP_DROP;
        }
    }

    {
        __u64 *valid_until = bpf_map_lookup_elem(&udp_hv6, &validation_key);
        if (valid_until && now < *valid_until) {
            count(CNT_UDP_PASS);
            return XDP_PASS;
        }
    }

    {
        struct trusted_v6_key tk;
        tk.prefixlen = 128;
        __builtin_memcpy(tk.addr, &ipv6->saddr, 16);
        struct acl_val *av = bpf_map_lookup_elem(&udp_acl_v6, &tk);
        if (av && acl_port_match(av, dest_port)) {
            count(CNT_UDP_PASS);
            return XDP_PASS;
        }
    }

    if (is_handler_blocked(&key)) {
        count(CNT_HANDLER_BLOCK_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_HANDLER_BLOCK_DROP, now);
        return XDP_DROP;
    }
    policy = bpf_map_lookup_elem(&udp_port_policies, &dest_port);
    if (udp_rate_check(
            &key, now, dest_port,
            policy ? policy->rate_max : 0,
            policy ? policy->source_prefix_v4 : 32,
            policy ? policy->source_prefix_v6 : 128,
            cfg) == XDP_DROP) {
        count(CNT_UDP_RATE_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_UDP_RATE_DROP, now);
        return XDP_DROP;
    }
    if (udp_agg_rate_check(
            &key, now, dest_port, pkt_bytes,
            policy ? policy->agg_rate_max : 0,
            policy ? policy->source_prefix_v4 : 32,
            policy ? policy->source_prefix_v6 : 128,
            cfg) == XDP_DROP) {
        count(CNT_UDP_AGG_RATE_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_UDP_AGG_RATE_DROP, now);
        return XDP_DROP;
    }
    if (udp_global_rate_check(now, pkt_bytes, cfg) == XDP_DROP) {
        count(CNT_UDP_GLOBAL_RATE_DROP);
        count(CNT_UDP_DROP);
        emit_drop(ctx, IPPROTO_UDP, CT_FAMILY_IPV6, key.saddr, key.daddr,
                  key.sport, key.dport, (__u8)CNT_UDP_GLOBAL_RATE_DROP, now);
        return XDP_DROP;
    }
    try_udp_port_dispatch(ctx, &key, l3_off, inner_off, dest_port);
    count(CNT_UDP_PASS);
    return XDP_PASS;
}

/* ICMP token-bucket rate limiter: returns XDP_PASS or XDP_DROP for a packet
 * stamped `now`. Tokens refill at (1e9/cfg->icmp_ns_per_token) per second up to
 * cfg->icmp_token_max.
 *
 * A flood finds the bucket empty almost every time, and the lock would then
 * serialise all CPUs just to say "drop". A CPU that sees the bucket empty
 * under the lock therefore records the earliest time a token can exist and
 * the bucket's refill stamp, and drops later packets on its own while both
 * still hold. That is the verdict the locked path would give:
 *  - last_refill_ns changes whenever tokens are added (refill or first use),
 *    and only then. While it equals the recorded stamp the bucket is exactly
 *    as this CPU left it: empty, with the same refill clock. Another CPU's
 *    refill, a reset bucket, or a slot left over from another bucket all
 *    change the stamp and send the packet back to the lock.
 *  - An empty bucket gains its next token at last_refill_ns + ns_per_token, so
 *    before that time the locked path computes zero new tokens and drops. This
 *    CPU's clock is not behind the stamp either: it was already at or past it
 *    when it found the bucket empty.
 *  - ns_per_token is the one input not re-read here. A lower value (a higher
 *    configured rate) would let the locked path pass earlier, so the deadline
 *    is capped ICMP_DENY_RECHECK_NS ahead: a new rate applies within 100 ms.
 * A missing slot only disables the shortcut; a missing bucket still passes. */
#define ICMP_DENY_RECHECK_NS (100ULL * 1000000ULL)

static __always_inline int icmp_rate_limit(__u64 now)
{
    __u32 key = 0;
    struct icmp_token_bucket *tb = bpf_map_lookup_elem(&icmp_tb, &key);
    if (!tb)
        return XDP_PASS; // fail-open: never block because of a map miss

    struct icmp_deny_state *deny = bpf_map_lookup_elem(&icmp_deny, &key);
    if (deny && now < deny->until_ns && tb->last_refill_ns == deny->refill_ns)
        return XDP_DROP;

    struct xdp_runtime_cfg *cfg = runtime_cfg();
    __u64 token_max = (cfg && cfg->icmp_token_max) ? cfg->icmp_token_max : 100ULL;
    __u64 ns_per_token = (cfg && cfg->icmp_ns_per_token)
                       ? cfg->icmp_ns_per_token
                       : NS_PER_SEC / 100ULL;
    __u64 refill_ns;
    int ret;

    bpf_spin_lock(&tb->lock);

    if (tb->last_refill_ns == 0) {
        // First ICMP packet ever: start with a full bucket.
        tb->tokens = token_max;
        tb->last_refill_ns = now;
    } else {
        // Add whole tokens for elapsed time; advance the refill clock by the
        // consumed intervals only (prevents credit accumulation across idle gaps).
        __u64 elapsed = now - tb->last_refill_ns;
        __u64 new_tokens = elapsed / ns_per_token;
        if (new_tokens > 0) {
            tb->tokens += new_tokens;
            if (tb->tokens > token_max)
                tb->tokens = token_max;
            tb->last_refill_ns += new_tokens * ns_per_token;
        }
    }

    if (tb->tokens > 0) {
        tb->tokens--;
        ret = XDP_PASS;
    } else {
        ret = XDP_DROP;
    }
    refill_ns = tb->last_refill_ns;

    bpf_spin_unlock(&tb->lock);

    if (ret == XDP_DROP && deny) {
        __u64 until_ns = refill_ns + ns_per_token;
        if (until_ns > now + ICMP_DENY_RECHECK_NS)
            until_ns = now + ICMP_DENY_RECHECK_NS;
        deny->until_ns = until_ns;
        deny->refill_ns = refill_ns;
    }
    return ret;
}

static __always_inline int _xdp_fw(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;
    /* Slot packets and ICMP outside the rate limiter need no timestamp. TCP
     * and UDP obtain their own only after the conntrack reply fast path. */

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

    // Strip 802.1Q / QinQ VLAN tags so firewall rules apply to the inner
    // EtherType.  Without this, VLAN-tagged IP packets arrive with
    // h_proto=0x8100 and bypass all port/policy checks via CNT_NON_IP.
    __be16 eth_proto = eth->h_proto;
    void  *l3_data   = (void *)(eth + 1);

    if (!strip_vlan_tags(&eth_proto, &l3_data, data_end))
        return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

    // Drop packets with more VLAN layers than VLAN_MAX_DEPTH — no legitimate
    // traffic uses such deep nesting; deeper tags are a known bypass technique.
    if (eth_proto == bpf_htons(ETH_P_8021Q) ||
        eth_proto == bpf_htons(ETH_P_8021AD)) {
        count(CNT_VLAN_DROP);
        { __u32 z[4]; __builtin_memset(z, 0, 16);
          emit_drop_lazy(ctx, 0, 0, z, z, 0, 0, (__u8)CNT_VLAN_DROP); }
        return XDP_DROP;
    }

    if (eth_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = l3_data;
        if ((void *)(ip + 1) > data_end)
            return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

        // Validate ihl before reading frag_off
        __u32 ip_hlen = ip->ihl * 4;
        if (ip_hlen < sizeof(*ip) || (void *)ip + ip_hlen > data_end)
            return drop_unclassified(ctx, CNT_IP_HEADER_INVALID);

        /* IP length excludes Ethernet padding. Validate the complete datagram
         * before policy/cookie dispatch, then bound all transport parsing by
         * its declared payload as well as the verifier's physical data_end. */
        __u32 ip_len = bpf_ntohs(ip->tot_len);
        /* Some vendor verifiers lose scalar bounds at BPF_END. Keep an
         * explicit 16-bit bound before packet-pointer arithmetic; the
         * compiler barrier prevents LLVM from removing this redundant mask. */
        barrier_var(ip_len);
        ip_len &= 0xffffU;
        if (ip->version != 4 || ip_len < ip_hlen)
            return drop_unclassified(ctx, CNT_IP_HEADER_INVALID);
        if ((void *)ip + ip_len > data_end)
            return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);
        __u32 l4_len = ip_len - ip_hlen;

        // Drop IPv4 fragmented packets (rarely needed on personal servers, and fragments can bypass port filtering)
        if (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET)) {
            count(CNT_FRAG_DROP);
            { __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
              __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
              emit_drop_lazy(ctx, ip->protocol, CT_FAMILY_IPV4, s, d, 0, 0, (__u8)CNT_FRAG_DROP); }
            return XDP_DROP;
        }

        void *trans_data = (void *)ip + ip_hlen;

        /* Bogon policy. A source that is never valid on the wire (loopback,
         * multicast, reserved) is dropped here for every protocol. A private
         * or otherwise reserved source is exempt when the operator trusts it,
         * so a management or VPC network can be named in [trusted_ips]
         * without turning the filter off; trust is looked up only for such a
         * source and still never opens an unauthorized port. TCP and UDP
         * consult it after their conntrack reply check, so replies to this
         * host's own connections still arrive.
         *
         * Both classes stay unknown 0/1 scalars (see trust_acl.h) and TCP and
         * UDP leave before the private-source test, so the verifier walks
         * each handler once rather than once per bogon outcome. */
        __u32 bogon_filter = bogon_filter_bit();
        __u32 martian_source = bogon_filter & martian_bit_v4(ip->saddr);
        __u32 bogon_source = bogon_filter & private_bogon_bit_v4(ip->saddr);

        __u16 l3_off    = (__u16)((void *)ip - data);
        __u16 inner_off = (__u16)(trans_data - data);

        if (!martian_source) {
            if (ip->protocol == IPPROTO_TCP)
                return check_tcp_ipv4(ctx, ip, trans_data, data_end, l3_off, inner_off, l4_len, bogon_source);
            if (ip->protocol == IPPROTO_UDP)
                return check_udp_ipv4(ctx, ip, trans_data, data_end, l3_off, inner_off, l4_len, bogon_source);
        }
        if (martian_source || (bogon_source && !is_trusted_v4(ip->saddr))) {
            count(CNT_BOGON_DROP);
            { __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
              __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
              emit_drop_lazy(ctx, ip->protocol, CT_FAMILY_IPV4, s, d, 0, 0, (__u8)CNT_BOGON_DROP); }
            return XDP_DROP;
        }

        switch (ip->protocol) {
        case IPPROTO_ICMP: {
            struct icmphdr *icmp = trans_data;
            if (l4_len < sizeof(*icmp) || (void *)(icmp + 1) > data_end) {
                count(CNT_IPV4_OTHER);
                return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);
            }
            __u8 icmp_type = icmp->type;
            if (icmp_type == ICMP_ECHOREPLY && icmp_reply_required()) {
                __u32 src[4] = { ip->saddr }, dst[4] = { ip->daddr };
                return dispatch_to_slot(ctx, CT_FAMILY_IPV4, IPPROTO_ICMP,
                                        l3_off, inner_off, src, dst);
            }
            // Control-plane messages required for PMTU discovery, traceroute,
            // and error feedback — never rate-limit these.
            if (icmp_type == ICMP_DEST_UNREACH  ||
                icmp_type == ICMP_TIME_EXCEEDED  ||
                icmp_type == ICMP_PARAMETERPROB) {
                count(CNT_IPV4_OTHER);
                return XDP_PASS;
            }
            // Echo request from untrusted source: token-bucket rate limit.
            if (icmp_type == ICMP_ECHO && !is_trusted_v4(ip->saddr)) {
                __u64 now = bpf_ktime_get_ns();
                if (icmp_rate_limit(now) == XDP_DROP) {
                    count(CNT_ICMP_DROP);
                    { __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
                      __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
                      emit_drop(ctx, IPPROTO_ICMP, CT_FAMILY_IPV4, s, d, 0, 0, (__u8)CNT_ICMP_DROP, now); }
                    return XDP_DROP;
                }
            }
            count(CNT_IPV4_OTHER);
            return XDP_PASS;
        }
        case IPPROTO_IPV6: {
            /* 6in4 tunnel (RFC 4213, proto 41): only pass packets whose outer
             * source IP is an explicitly configured tunnel endpoint.  Dropping
             * everything else at XDP speed prevents attackers from forging
             * proto-41 packets to exhaust kernel SIT-decapsulation CPU. */
            __be32 sit_key = ip->saddr;
            __u32 *sit_allow = bpf_map_lookup_elem(&sit4_endpoints, &sit_key);
            if (sit_allow && *sit_allow) {
                count(CNT_IPV4_OTHER);
                return XDP_PASS;
            }
            count(CNT_SLOT_DROP);
            count(CNT_TUNNEL_ENDPOINT_NOT_AUTHORIZED);
            { __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
              __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
              emit_drop_lazy(ctx, IPPROTO_IPV6, CT_FAMILY_IPV4, s, d, 0, 0, (__u8)CNT_TUNNEL_ENDPOINT_NOT_AUTHORIZED); }
            return XDP_DROP;
        }
        case IPPROTO_SCTP: {
            struct udphdr *ports = trans_data;
            if (l4_len < sizeof(*ports) || (void *)(ports + 1) > data_end)
                return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);
            __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
            if (!endpoint_scope_allowed(ctx, CT_FAMILY_IPV4, IPPROTO_SCTP,
                                        d, bpf_ntohs(ports->dest)))
                return drop_unclassified(ctx, CNT_SLOT_DROP);
        }
        /* fall through to the SCTP protocol slot */
        default: {
            __u32 s[4] = { (__u32)ip->saddr, 0, 0, 0 };
            __u32 d[4] = { (__u32)ip->daddr, 0, 0, 0 };
            return dispatch_to_slot(ctx, CT_FAMILY_IPV4, ip->protocol,
                                    l3_off, inner_off, s, d);
        }
        }
    }

    if (eth_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ipv6 = l3_data;
        if ((void *)(ipv6 + 1) > data_end)
            return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);
        if (ipv6->version != 6)
            return drop_unclassified(ctx, CNT_IP_HEADER_INVALID);

        void *trans_data = (void *)(ipv6 + 1);
        __u32 payload_len = bpf_ntohs(ipv6->payload_len);
        barrier_var(payload_len);
        payload_len &= 0xffffU;
        if (trans_data + payload_len > data_end)
            return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);

        __u8 nexthdr = skip_ipv6_exthdr(
            &trans_data, data_end, ipv6->nexthdr, payload_len);
        // 0xFF is our dedicated sentinel for every IPv6 fragment.
        if (nexthdr == IPV6_FRAG_DROP_SENTINEL) {
            count(CNT_FRAG_DROP);
            { __u32 s[4], d[4];
              __builtin_memcpy(s, &ipv6->saddr, 16);
              __builtin_memcpy(d, &ipv6->daddr, 16);
              emit_drop_lazy(ctx, 0, CT_FAMILY_IPV6, s, d, 0, 0, (__u8)CNT_FRAG_DROP); }
            return XDP_DROP;
        }
        if (nexthdr == IPV6_EXTHDR_MALFORMED_SENTINEL)
            return drop_unclassified(ctx, CNT_IPV6_EXTENSION_INVALID);
        if (nexthdr == IPPROTO_NONE)
            return XDP_PASS;

        __u32 l4_len = payload_len -
            (__u32)(trans_data - (void *)(ipv6 + 1));
        __u16 l3_off    = (__u16)((void *)ipv6 - data);
        __u16 inner_off = (__u16)(trans_data - data);

        /* Bogon policy as for IPv4: never-valid sources drop here, trusted
         * private ones are exempt, and TCP and UDP decide after their reply
         * check. The barriers keep the classification above the NDP test,
         * which forks the verifier's state: placed below it, the classifier
         * would be walked once per fork instead of once per parse path. */
        __u32 bogon_filter = bogon_filter_bit();
        __u32 martian_source = bogon_filter & martian_bit_v6(&ipv6->saddr);
        __u32 bogon_source = bogon_filter & private_bogon_bit_v6(&ipv6->saddr);
        barrier_var(martian_source);
        barrier_var(bogon_source);

        bool ndp_control = false;
        if (nexthdr == IPPROTO_ICMPV6 &&
            l4_len >= sizeof(struct icmp6hdr) &&
            (void *)((struct icmp6hdr *)trans_data + 1) <= data_end) {
            __u8 icmp6_type = ((struct icmp6hdr *)trans_data)->icmp6_type;
            ndp_control = icmp6_type >= 133 && icmp6_type <= 137;
        }

        /* NDP, including DAD (NS from ::), is link-local control traffic and
         * must be admitted before the public-source bogon policy. */
        if (!ndp_control) {
            if (!martian_source) {
                if (nexthdr == IPPROTO_TCP)
                    return check_tcp_ipv6(ctx, ipv6, trans_data, data_end, l3_off, inner_off, l4_len, bogon_source);
                if (nexthdr == IPPROTO_UDP)
                    return check_udp_ipv6(ctx, ipv6, trans_data, data_end, l3_off, inner_off, l4_len, bogon_source);
            }
            if (martian_source || (bogon_source && !is_trusted_v6(&ipv6->saddr))) {
                count(CNT_BOGON_DROP);
                { __u32 s[4], d[4];
                  __builtin_memcpy(s, &ipv6->saddr, 16);
                  __builtin_memcpy(d, &ipv6->daddr, 16);
                  emit_drop_lazy(ctx, nexthdr, CT_FAMILY_IPV6, s, d, 0, 0, (__u8)CNT_BOGON_DROP); }
                return XDP_DROP;
            }
        }

        switch (nexthdr) {
        case IPPROTO_ICMPV6: {
            // NDP (RS/RA/NS/NA/Redirect, types 133-137) must always pass —
            // dropping them breaks IPv6 neighbour discovery and routing.
            // Only echo requests (type 128) go through the shared token bucket.
            struct icmp6hdr *icmp6 = trans_data;
            if (l4_len < sizeof(*icmp6) || (void *)(icmp6 + 1) > data_end) {
                count(CNT_IPV6_OTHER);
                return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);
            }
            if (icmp6->icmp6_type == ICMPV6_ECHO_REPLY && icmp_reply_required()) {
                __u32 src[4], dst[4];
                __builtin_memcpy(src, &ipv6->saddr, sizeof(src));
                __builtin_memcpy(dst, &ipv6->daddr, sizeof(dst));
                return dispatch_to_slot(ctx, CT_FAMILY_IPV6, IPPROTO_ICMPV6,
                                        l3_off, inner_off, src, dst);
            }
            if (icmp6->icmp6_type == ICMPV6_ECHO_REQUEST &&
                !is_trusted_v6(&ipv6->saddr)) {
                __u64 now = bpf_ktime_get_ns();
                if (icmp_rate_limit(now) == XDP_DROP) {
                    count(CNT_ICMP_DROP);
                    { __u32 s[4], d[4];
                      __builtin_memcpy(s, &ipv6->saddr, 16);
                      __builtin_memcpy(d, &ipv6->daddr, 16);
                      emit_drop(ctx, IPPROTO_ICMPV6, CT_FAMILY_IPV6, s, d, 0, 0, (__u8)CNT_ICMP_DROP, now); }
                    return XDP_DROP;
                }
            }
            count(CNT_IPV6_OTHER);
            return XDP_PASS;
        }
        case IPPROTO_SCTP: {
            struct udphdr *ports = trans_data;
            if (l4_len < sizeof(*ports) || (void *)(ports + 1) > data_end)
                return drop_unclassified(ctx, CNT_PACKET_TRUNCATED);
            __u32 d[4] = {0};
            __builtin_memcpy(d, &ipv6->daddr, 16);
            if (!endpoint_scope_allowed(ctx, CT_FAMILY_IPV6, IPPROTO_SCTP,
                                        d, bpf_ntohs(ports->dest)))
                return drop_unclassified(ctx, CNT_SLOT_DROP);
        }
        /* fall through to the SCTP protocol slot */
        default: {
            __u32 s[4], d[4];
            __builtin_memcpy(s, &ipv6->saddr, 16);
            __builtin_memcpy(d, &ipv6->daddr, 16);
            return dispatch_to_slot(ctx, CT_FAMILY_IPV6, nexthdr,
                                    l3_off, inner_off, s, d);
        }
        }
    }

    count(CNT_NON_IP);
    return XDP_PASS;
}

SEC("xdp")
int xdp_port_whitelist(struct xdp_md *ctx) {
    int verdict = _xdp_fw(ctx);
    __u32 pkt_len = (__u32)((char *)(long)ctx->data_end - (char *)(long)ctx->data);
    count_bytes(verdict == XDP_DROP, pkt_len);
    return verdict;
}

char _license[] SEC("license") = "GPL";
