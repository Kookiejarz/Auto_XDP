#pragma once
#include "keys.h"
#include "map_sizes.h"
#include "endpoint_maps.h"
#include "handler_routing.h"
#include "syncookie_maps.h"
#include "syn_maps.h"

/* Note: pkt_counters (PERCPU_ARRAY) and pkt_ringbuf (RINGBUF) are declared
 * in counters.h and telemetry.h alongside the helpers that use them.
 * All other SEC(".maps") map definitions are below. */

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 256);
    __type(key, struct trusted_v4_key);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} trusted_ipv4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 256);
    __type(key, struct trusted_v6_key);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} trusted_ipv6 SEC(".maps");

/* All CPUs can receive pieces of the same datagram. Only an admitted
 * first fragment may allocate an entry, and eviction fails closed. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct fragment_key);
    __type(value, struct fragment_state);
} frag_cache SEC(".maps");

/* Ingress-only handlers also require a complete transport packet. A
 * PROG_ARRAY cannot be queried from XDP, so the loader publishes this
 * companion before installing the program and clears it after removal. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct handler_route_key);
    __type(value, __u32);
} frag_handlers SEC(".maps");

// Shared SCTP whitelist map for the optional stateless slot handler.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
    AXDP_PORT_ARRAY_FLAGS
} sctp_whitelist SEC(".maps");

// Global ICMP token-bucket state (single entry, protected by spin lock)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct icmp_token_bucket);
} icmp_tb SEC(".maps");

// Per-CPU shortcut past the icmp_tb lock while the bucket is known to be empty.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct icmp_deny_state);
} icmp_deny SEC(".maps");

// Global UDP rate limiter: single shared entry, spinlock-protected.
// All CPUs write to this after flushing their per-CPU local accumulator.
// Must be BPF_MAP_TYPE_ARRAY (not PERCPU) so the spinlock is truly shared.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct udp_global_state);
} udp_global_rl SEC(".maps");

// Per-CPU local byte accumulator for the two-level UDP global rate limiter.
// Each CPU accumulates here without locking; flushes to udp_global_rl in batches.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct udp_percpu_local);
} udp_percpu_acc SEC(".maps");

// Per-port UDP policy config, populated at runtime by xdp_port_sync.
// Key: dest port (host byte order). Value: packet-rate and aggregate-byte-rate controls.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);  // dest port (host byte order)
    __type(value, struct udp_port_policy_cfg);
} udp_port_policies SEC(".maps");

/* Per-source UDP rate state, one inner LRU per rate-limited port. */
DEFINE_RATE_OUTER_V4(udprt4);
DEFINE_RATE_OUTER_V6(udprt6);

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V4);
    __type(key, struct prefix_rate_key_v4);
    __type(value, struct prefix_rate_val);
} udpag4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V6);
    __type(key, struct prefix_rate_key_v6);
    __type(value, struct prefix_rate_val);
} udpag6 SEC(".maps");

// Per-CIDR port ACL: source CIDR → list of allowed destination ports.
// ACL entries bypass rate limiting and take priority over the port whitelist.
// TCP and UDP are configured independently via separate maps.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct trusted_v4_key);
    __type(value, struct acl_val);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} tcp_acl_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct trusted_v6_key);
    __type(value, struct acl_val);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} tcp_acl_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct trusted_v4_key);
    __type(value, struct acl_val);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} udp_acl_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __type(key, struct trusted_v6_key);
    __type(value, struct acl_val);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} udp_acl_v6 SEC(".maps");

// Allowed outer IPv4 source addresses for 6in4 tunnels (RFC 4213, proto 41).
// Key: outer source IPv4 in network byte order. Value: 1 = allow.
// XDP passes proto-41 packets only from IPs present here; all others are
// dropped at line rate before the kernel spends CPU on SIT decapsulation.
// Populated at runtime from config.toml [tunnel].sit4_endpoints.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __be32);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} sit4_endpoints SEC(".maps");

// 256-entry prog_array: index = final IP protocol number (post ext-hdr traversal).
// Userspace loads handler .o files and updates this map to enable per-protocol
// inspection without modifying the main program.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} proto_handlers SEC(".maps");

// Protection-profile dispatch is keyed by stable profile identity, not port.
// Entry zero is reserved for the generic/per-port path.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} tcp_profile_handlers SEC(".maps");

// Per-port TCP/UDP handler prog arrays (key = dest port, host byte order).
// Userspace loads a handler .o and updates the fd at the port's index to enable
// per-service deep inspection without modifying or reloading the main program.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
} tcp_port_handlers SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
} udp_port_handlers SEC(".maps");

#include "syncookie_dispatch.h"

// Handler-blocked source IPs: src → blocked_until_ns (ktime).
// Port handlers write here on DROP verdict; the main program checks this after
// whitelist confirms the port is open, before dispatching to the handler again.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V4);
    __type(key, struct syn_rate_key_v4);
    __type(value, __u64);  // blocked_until_ns
} hblk4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V6);
    __type(key, struct syn_rate_key_v6);
    __type(value, __u64);  // blocked_until_ns
} hblk6 SEC(".maps");

// Handler-validated UDP sessions: 5-tuple → validated_until_ns.
// UDP port handlers write here on PASS to create a fast path for subsequent
// packets from the same 5-tuple, bypassing the handler until TTL expires.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V4);
    __type(key, struct udp_validation_key_v4);
    __type(value, __u64);  // validated_until_ns
} udp_hv4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RATE_MAP_MAX_ENTRIES_V6);
    __type(key, struct udp_validation_key_v6);
    __type(value, __u64);  // validated_until_ns
} udp_hv6 SEC(".maps");

// AbuseIPDB threat-intel blocklist (IPv4 only — upstream does not publish
// IPv6 lists). Populated by Python syncer from borestad/blocklist-abuseipdb.
// max_entries is a ceiling, not a preallocation: BPF_F_NO_PREALLOC means
// memory only grows with actual inserts, by about 140 bytes of kernel
// memory per address (x86_64, kernel 6.12). The syncer writes a new list
// before it removes the old one, so the map has to hold both for a moment.
// The ceiling leaves room for that with the largest list upstream publishes,
// s100-120d (about 360,000 addresses on 2026-12-02), even when old and new
// have no address in common, and for that list to grow to 2.9 times its
// size. The syncer refuses a list that cannot fit and leaves the map as it
// was rather than partly loaded.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1048576);
    __type(key, struct trusted_v4_key);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} abuseipdb_v4 SEC(".maps");
