#pragma once
#include "maps.h"

/* Bogon classification is deliberately branch-free. The verifier forks its
 * state at every comparison, and the IPv6 dispatch is already walked once per
 * VLAN depth and extension-header chain: a classifier written as a chain of
 * early returns multiplies those walks, and a flag the verifier knows as a
 * constant makes it walk each TCP/UDP handler once per value. These helpers
 * return an unknown 0/1 scalar instead, so the only fork is at the one test
 * that consumes it. */

/* 1 unless the operator turned the bogon filter off; a missing runtime
 * configuration leaves it on. XDP_CFG_FLAG_BOGON_DISABLED is bit 0. */
static __always_inline __u32 runtime_flags(void)
{
    const struct xdp_runtime_cfg *cfg = runtime_cfg();
    return cfg ? cfg->cfg_flags : 0;
}

static __always_inline __u32 bogon_filter_bit(void)
{
    return ~runtime_flags() & XDP_CFG_FLAG_BOGON_DISABLED;
}

_Static_assert(XDP_CFG_FLAG_BOGON_DISABLED == 1U, "bogon_filter_bit reads bit 0");

/* Sources that can never be a legitimate peer on the wire (this network,
 * loopback, multicast, reserved, IPv4-mapped). They are refused for every
 * protocol; neither trust nor a conntrack entry can vouch for them. */
static __always_inline __u32 martian_bit_v4(__be32 addr)
{
    __u32 a = bpf_ntohl(addr);
    __u64 hit = zero_top(a >> 24)                          // 0.0.0.0/8
              | zero_top((a >> 24) ^ 127)                  // 127.0.0.0/8
              | zero_top((a >> 29) ^ 7);                   // 224.0.0.0/3  multicast, reserved
    return (__u32)(hit >> 63);
}

/* Private and otherwise reserved sources: bogons unless the operator trusts
 * them or conntrack shows this host opened the connection. Disjoint from the
 * martian set; the two together are the full bogon list. */
static __always_inline __u32 private_bogon_bit_v4(__be32 addr)
{
    __u32 a = bpf_ntohl(addr);
    __u64 hit = zero_top((a >> 24) ^ 10)                   // 10.0.0.0/8
              | zero_top((a & 0xFFC00000) ^ 0x64400000)    // 100.64.0.0/10  CGNAT
              | zero_top((a & 0xFFFF0000) ^ 0xA9FE0000)    // 169.254.0.0/16 link-local
              | zero_top((a & 0xFFF00000) ^ 0xAC100000)    // 172.16.0.0/12
              | zero_top((a & 0xFFFF0000) ^ 0xC0A80000);   // 192.168.0.0/16
    return (__u32)(hit >> 63);
}

static __always_inline __u32 martian_bit_v6(const struct in6_addr *addr)
{
    __u32 w0 = bpf_ntohl(addr->in6_u.u6_addr32[0]);
    __u32 w1 = bpf_ntohl(addr->in6_u.u6_addr32[1]);
    __u32 w2 = bpf_ntohl(addr->in6_u.u6_addr32[2]);
    __u32 w3 = bpf_ntohl(addr->in6_u.u6_addr32[3]);
    __u64 low = zero_top(w0 | w1) &
                (zero_top(w2 ^ 0x0000FFFF)                 // ::ffff:0:0/96 IPv4-mapped
                 | zero_top(w2 | (w3 >> 1)));              // :: and ::1
    __u64 hit = zero_top((w0 >> 24) ^ 0xFF) | low;         // ff00::/8      multicast
    return (__u32)(hit >> 63);
}

static __always_inline __u32 private_bogon_bit_v6(const struct in6_addr *addr)
{
    __u32 w0 = bpf_ntohl(addr->in6_u.u6_addr32[0]);
    __u64 hit = zero_top((w0 & 0xFE000000) ^ 0xFC000000)   // fc00::/7      unique-local
              | zero_top((w0 & 0xFFC00000) ^ 0xFE800000);  // fe80::/10     link-local
    return (__u32)(hit >> 63);
}

static __always_inline bool is_trusted_v4(__be32 saddr)
{
    struct trusted_v4_key tk = { .prefixlen = 32, .addr = saddr };
    __u32 *v = bpf_map_lookup_elem(&trusted_ipv4, &tk);
    return v && *v;
}

static __always_inline bool is_trusted_v6(const struct in6_addr *saddr)
{
    struct trusted_v6_key tk;
    tk.prefixlen = 128;
    __builtin_memcpy(tk.addr, saddr, 16);
    __u32 *v = bpf_map_lookup_elem(&trusted_ipv6, &tk);
    return v && *v;
}

static __always_inline bool acl_port_match(struct acl_val *v, __u32 port)
{
    __u16 p = (__u16)port;
    __u32 n = v->count < ACL_MAX_PORTS ? v->count : ACL_MAX_PORTS;
    for (__u32 i = 0; i < ACL_MAX_PORTS; i++) {
        if (i >= n) break;
        if (v->ports[i] == p) return true;
    }
    return false;
}

static __always_inline bool tcp_acl_allowed(const struct flow_key *key, __u32 port)
{
    if (key->family == CT_FAMILY_IPV4) {
        struct trusted_v4_key tk = {
            .prefixlen = 32,
            .addr = (__be32)key->saddr[0],
        };
        struct acl_val *av = bpf_map_lookup_elem(&tcp_acl_v4, &tk);
        return av && acl_port_match(av, port);
    }

    struct trusted_v6_key tk;
    tk.prefixlen = 128;
    __builtin_memcpy(tk.addr, key->saddr, 16);
    struct acl_val *av = bpf_map_lookup_elem(&tcp_acl_v6, &tk);
    return av && acl_port_match(av, port);
}

static __always_inline bool abuseipdb_active(void)
{
    struct xdp_runtime_cfg *cfg = runtime_cfg();
    return cfg && (cfg->cfg_flags & XDP_CFG_FLAG_ABUSEIPDB_ENABLED);
}

static __always_inline bool is_abuseipdb_v4(__be32 addr)
{
    struct trusted_v4_key k = { .prefixlen = 32, .addr = addr };
    __u32 *v = bpf_map_lookup_elem(&abuseipdb_v4, &k);
    return v && *v;
}
