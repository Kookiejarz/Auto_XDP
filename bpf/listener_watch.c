// SPDX-License-Identifier: GPL-2.0
/* Netns-local socket lifecycle. No policy decision depends on ring delivery. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "include/listener_gate.h"

/* CO-RE descriptions of just the fields read on the target kernel. */
#define CORE __attribute__((preserve_access_index))
struct net { struct { __u32 inum; } ns; } CORE;
struct sock_common {
    struct { struct net *net; } skc_net;
    __u16 skc_num;
    __u16 skc_family;
    __u8 skc_state;
    struct { long counter; } skc_cookie;
} CORE;
struct sock { struct sock_common __sk_common; __u16 sk_protocol; } CORE;
struct inet_sock { struct sock sk; __be16 inet_sport; } CORE;
struct socket { struct sock *sk; } CORE;
struct inode { __u16 i_mode; } CORE;
struct file { struct inode *f_inode; void *private_data; } CORE;

enum { TCP = 6, UDP = 17, LISTEN = 10 };
enum { OPEN = 1, CLOSE = 2, CHANGE = 3, TRANSFER = 4, PREPARE = 5 };

struct listener_config {
    __u32 netns;
    __u32 version;
    __u64 lost;
};
struct listener_event {
    __u64 cookie;
    __u64 timestamp;
    __u32 netns;
    __u16 port;
    __u8 protocol;
    __u8 action;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct listener_config);
} ls_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} ls_events SEC(".maps");

/* Best-effort copy for the dashboard. No second reader on ls_events. */
struct monitor_event {
    __u64 timestamp;
    __u16 port;
    __u8 protocol;
    __u8 action;
    __u8 family;
    __u8 scoped;
    __u16 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
} ls_monitor SEC(".maps");

/* Cross-check a dump that started inside a close hook, before unhash. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u32);
} ls_retired SEC(".maps");

static __always_inline int report(struct sock *sk, __u8 proto, __u8 action)
{
    __u32 zero = 0;
    struct listener_config *config = bpf_map_lookup_elem(&ls_config, &zero);
    if (!config || !config->netns || !sk ||
        BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) != config->netns ||
        BPF_CORE_READ(sk, sk_protocol) != proto)
        return 0;
    __u16 port = BPF_CORE_READ(sk, __sk_common.skc_num);
    /* tcp_set_state can run after releasing an automatically allocated port. */
    if (!port && proto == TCP && action == CLOSE)
        port = bpf_ntohs(BPF_CORE_READ((struct inet_sock *)sk, inet_sport));
    if (!port)
        return 0;

    __u32 index = port + (proto == UDP ? 65536 : 0);
    struct listener_generation *slot = bpf_map_lookup_elem(&listen_gate, &index);
    if (!slot)
        return 0;
    /* File hooks follow a private_data pointer. Only a cookie already
     * allocated by the kernel can identify a previously granted socket. */
    __u64 cookie = action == TRANSFER ?
        BPF_CORE_READ(sk, __sk_common.skc_cookie.counter) : bpf_get_socket_cookie(sk);
    if (action == CLOSE) {
        bpf_map_update_elem(&ls_retired, &cookie, &index, BPF_ANY);
        __sync_fetch_and_add(&slot->serial, 1);
    } else {
        __sync_fetch_and_add(&slot->serial, LISTENER_CHANGE);
        if (action != TRANSFER)
            bpf_map_delete_elem(&ls_retired, &cookie);
    }
    if (action == PREPARE)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    struct listener_event *event = bpf_ringbuf_reserve(&ls_events, sizeof(*event), 0);
    if (!event) {
        __sync_fetch_and_add(&config->lost, 1);
        return 0;
    }
    event->cookie = cookie;
    event->timestamp = now;
    event->netns = config->netns;
    event->port = port;
    event->protocol = proto;
    event->action = action;
    bpf_ringbuf_submit(event, 0);

    if (action == OPEN || action == CLOSE || action == CHANGE) {
        struct monitor_event copy = {
            .timestamp = now,
            .port = port,
            .protocol = proto,
            .action = action == CLOSE ? 0 : action,
            .family = BPF_CORE_READ(sk, __sk_common.skc_family),
            .scoped = 1,
        };
        bpf_ringbuf_output(&ls_monitor, &copy, sizeof(copy), 0);
    }
    return 0;
}

/* Invalidate before a bound socket joins an existing group. Do not count
 * accepted child transitions (LISTEN -> SYN_RECV) as a departing listener. */
SEC("tp_btf/inet_sock_set_state")
int ls_tcp_state(__u64 *ctx)
{
    if (ctx[1] == LISTEN && ctx[2] == 7)
        return report((void *)ctx[0], TCP, CLOSE);
    if (ctx[2] == LISTEN && ctx[1] != LISTEN)
        return report((void *)ctx[0], TCP, PREPARE);
    return 0;
}

/* A listen without an explicit bind still has port zero at the tracepoint.
 * The successful return also fences a discovery racing the initial insert. */
SEC("fexit/inet_csk_listen_start")
int ls_listen(__u64 *ctx)
{
    if ((int)ctx[1])
        return 0;
    return report((void *)ctx[0], TCP, OPEN);
}

SEC("fexit/udp_lib_get_port")
int ls_udp_bind(__u64 *ctx)
{
    if ((int)ctx[3])
        return 0;
    return report((void *)ctx[0], UDP, OPEN);
}

SEC("fentry/udp_lib_unhash")
int ls_udp_close(__u64 *ctx)
{
    return report((void *)ctx[0], UDP, CLOSE);
}

SEC("fexit/inet_dgram_connect")
int ls_udp_peer(__u64 *ctx)
{
    struct socket *sock = (void *)ctx[0];
    if ((int)ctx[4] || !sock)
        return 0;
    return report(sock->sk, UDP, CHANGE);
}

/* An FD transfer can add an owner without changing the socket or its
 * inode. Invalidate before installation and fence the completed handoff. */
static __always_inline int file_received(struct file *file)
{
    if (!file || (BPF_CORE_READ(file, f_inode, i_mode) & 0170000) != 0140000)
        return 0;
    struct socket *sock = BPF_CORE_READ(file, private_data);
    if (!sock)
        return 0;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != 2 && family != 10)
        return 0;
    __u16 proto = BPF_CORE_READ(sk, sk_protocol);
    if (proto == TCP && BPF_CORE_READ(sk, __sk_common.skc_state) == LISTEN)
        return report(sk, TCP, TRANSFER);
    if (proto == UDP)
        return report(sk, UDP, TRANSFER);
    return 0;
}

SEC("fentry/security_file_receive")
int ls_fd_start(__u64 *ctx)
{
    return file_received((void *)ctx[0]);
}

SEC("fexit/receive_fd")
int ls_fd_done(__u64 *ctx)
{
    if ((int)ctx[3] < 0)
        return 0;
    return file_received((void *)ctx[0]);
}

char LICENSE[] SEC("license") = "GPL";
