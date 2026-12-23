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
    __u32 skc_rcv_saddr;
    struct { __u32 addr[4]; } skc_v6_rcv_saddr;
    int skc_bound_dev_if;
    unsigned char skc_reuseport:1;
    unsigned char skc_ipv6only:1;
} CORE;
struct sock { struct sock_common __sk_common; __u16 sk_protocol; struct socket *sk_socket; } CORE;
struct inet_sock { struct sock sk; __be16 inet_sport; } CORE;
struct list_head { struct list_head *next, *prev; } CORE;
struct wait_queue_head { struct list_head head; } CORE;
struct wait_queue_entry { void *private; struct list_head entry; } CORE;
struct poll_table_entry {
    struct file *filp;
    struct wait_queue_entry wait;
    struct wait_queue_head *wait_address;
} CORE;
struct poll_wqueues {
    struct task_struct *polling_task;
    int inline_index;
    struct poll_table_entry inline_entries[1];
} CORE;
struct socket_wq { struct wait_queue_head wait; } CORE;
struct socket { struct sock *sk; struct file *file; struct socket_wq wq; } CORE;
struct inode { __u16 i_mode; } CORE;
struct file {
    struct inode *f_inode;
    void *private_data;
    const struct cred *f_cred;
    struct { long counter; } f_count;
    struct { struct { long counter; } refcnt; } f_ref;
} CORE;
struct fdtable { unsigned int max_fds; struct file **fd; } CORE;
struct files_struct { struct { int counter; } count; struct fdtable *fdt; } CORE;
struct mm_struct { struct file *exe_file; } CORE;
struct pid_namespace { struct { __u32 inum; } ns; } CORE;
struct upid { int nr; struct pid_namespace *ns; } CORE;
struct pid { unsigned int level; struct upid numbers[0]; } CORE;
struct kernfs_node { __u64 id; } CORE;
struct cgroup { struct kernfs_node *kn; } CORE;
struct css_set { struct cgroup *dfl_cgrp; } CORE;
struct cred {
    struct { __u32 val; } uid, gid, suid, sgid, euid, egid, fsuid, fsgid;
    unsigned int securebits;
    struct user_namespace *user_ns;
    struct group_info *group_info;
    struct { __u64 val; } cap_inheritable, cap_permitted, cap_effective, cap_bset, cap_ambient;
} CORE;
struct task_struct {
    struct files_struct *files;
    const struct cred *cred;
    __u64 start_boottime;
    struct task_struct *real_parent;
    struct mm_struct *mm;
    struct css_set *cgroups;
    struct pid *thread_pid;
    __u64 self_exec_id, parent_exec_id;
    int pid;
    char comm[16];
} CORE;

extern struct task_struct *bpf_task_from_pid(__s32 pid) __ksym __weak;
extern struct task_struct *bpf_task_from_vpid(__s32 pid) __ksym __weak;
extern void bpf_task_release(struct task_struct *task) __ksym __weak;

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

/* Immutable, controller-published evidence for an already admitted TCP
 * socket. Only the listener hooks consult this optional optimization. */
struct join_proof {
    __u64 serial, cookie, cgroup, pidns_dev, pidns_ino, start_ticks;
    __u32 pid, fd;
    __u64 comm[2];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct join_proof);
} ls_join SEC(".maps");

/* Only a successful listen can record a pair. Eviction loses continuity
 * but cannot extend admission. Neither the ring nor userspace creates it. */
struct listener_pair {
    __u64 serial, anchor, peer;
    __u64 peer_start;
    __u32 owner_pid, peer_pid, peer_fd, pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_RDONLY);
    __type(key, __u32);
    __type(value, struct listener_pair);
} ls_pair SEC(".maps");

/* select/poll takes a temporary file reference in __pollwait. Only discount
 * the sole waiter if its inline entry, file, queue and owner all agree. */
static __always_inline int polling_owner(struct file *file, struct task_struct *owner)
{
    if (!bpf_core_type_exists(struct poll_wqueues) || !bpf_core_type_exists(struct poll_table_entry))
        return 0;
    struct socket *sock = BPF_CORE_READ(file, private_data);
    if (!sock || BPF_CORE_READ(sock, file) != file)
        return 0;
    struct list_head *node = BPF_CORE_READ(sock, wq.wait.head.next);
    if (!node || node != BPF_CORE_READ(sock, wq.wait.head.prev) || node == &sock->wq.wait.head)
        return 0;
    struct poll_table_entry *item = (void *)node -
        bpf_core_field_offset(struct poll_table_entry, wait.entry);
    struct poll_wqueues *pw = BPF_CORE_READ(item, wait.private);
    if (!pw || BPF_CORE_READ(pw, polling_task) != owner)
        return 0;
    __u64 offset = (__u64)item - (__u64)&pw->inline_entries[0];
    __u32 size = bpf_core_type_size(struct poll_table_entry);
    int count = BPF_CORE_READ(pw, inline_index);
    if (!size || count <= 0 || offset >= bpf_core_field_size(pw->inline_entries) ||
        offset % size || offset / size >= count)
        return 0;
    return BPF_CORE_READ(item, filp) == file &&
           BPF_CORE_READ(item, wait_address) == &sock->wq.wait &&
           BPF_CORE_READ(node, next) == &sock->wq.wait.head &&
           BPF_CORE_READ(node, prev) == &sock->wq.wait.head;
}

static __always_inline int exclusive(struct file *file, const struct cred *cred,
                                      struct task_struct *waiter)
{
    long refs;
    if (!file || BPF_CORE_READ(file, f_cred) != cred)
        return 0;
    /* Newer file_ref_t counts additional references. Never interpret a
     * failed read as the zero which means a single reference. */
    if (bpf_core_field_exists(file->f_ref.refcnt.counter)) {
        if (bpf_core_read(&refs, sizeof(refs), &file->f_ref.refcnt.counter))
            return 0;
    } else if (bpf_core_field_exists(file->f_count.counter)) {
        if (bpf_core_read(&refs, sizeof(refs), &file->f_count.counter) || refs < 1)
            return 0;
        refs--;
    } else {
        return 0;
    }
    return refs == 0 || (waiter && refs == 1 && polling_owner(file, waiter));
}

static __always_inline int same_bind(struct sock_common *a, struct sock_common *b)
{
    __u16 family = BPF_CORE_READ(a, skc_family);
    int dev;
    if (family != BPF_CORE_READ(b, skc_family) ||
        bpf_core_read(&dev, sizeof(dev), &a->skc_bound_dev_if) || dev ||
        bpf_core_read(&dev, sizeof(dev), &b->skc_bound_dev_if) || dev ||
        !BPF_CORE_READ_BITFIELD_PROBED(a, skc_reuseport) ||
        !BPF_CORE_READ_BITFIELD_PROBED(b, skc_reuseport))
        return 0;
    if (family == 2) {
        __u32 x, y;
        return !bpf_core_read(&x, sizeof(x), &a->skc_rcv_saddr) &&
               !bpf_core_read(&y, sizeof(y), &b->skc_rcv_saddr) && x == y;
    }
    if (family == 10 && bpf_core_field_exists(a->skc_v6_rcv_saddr) &&
        bpf_core_field_exists(a->skc_ipv6only)) {
        __u64 x[2], y[2], flags_a = 0, flags_b = 0;
        /* Compare the entire storage unit containing IPV6_V6ONLY. */
        return !__CORE_BITFIELD_PROBE_READ(&flags_a, a, skc_ipv6only) &&
               !__CORE_BITFIELD_PROBE_READ(&flags_b, b, skc_ipv6only) && flags_a == flags_b &&
               !bpf_core_read(x, sizeof(x), &a->skc_v6_rcv_saddr) &&
               !bpf_core_read(y, sizeof(y), &b->skc_v6_rcv_saddr) && x[0] == y[0] && x[1] == y[1];
    }
    return 0;
}

/* Require the new socket in this caller's private FD table as well.
 * Bound the work on the listen path and let discovery handle high FDs. */
static __always_inline int find_file(struct file **fds, __u32 size, struct file *file)
{
    struct file *found;
#pragma clang loop unroll(disable)
    for (__u32 i = 0; i < 256 && i < size; i++) {
        if (bpf_probe_read_kernel(&found, sizeof(found), &fds[i]))
            return -1;
        if (found == file)
            return i;
    }
    return -1;
}

/* A fork copies credentials, so compare their contents across processes.
 * An exec (even of the same path), a new user namespace or changed groups
 * must go back through discovery. */
static __always_inline int fork_identity(struct task_struct *task, struct task_struct *owner,
                                         const struct join_proof *p)
{
    if (!owner || !owner->mm || !task->mm || !task->mm->exe_file ||
        task->mm->exe_file != owner->mm->exe_file ||
        task->self_exec_id != owner->self_exec_id ||
        !task->cgroups || task->cgroups != owner->cgroups || !owner->thread_pid)
        return 0;
    __u64 comm[2];
    if (bpf_core_read(comm, sizeof(comm), &owner->comm) ||
        comm[0] != p->comm[0] || comm[1] != p->comm[1])
        return 0;
    if (task->real_parent == owner) {
        if (task->parent_exec_id != owner->self_exec_id)
            return 0;
    } else if (!task->real_parent || task->real_parent != owner->real_parent ||
               task->parent_exec_id != owner->parent_exec_id) {
        return 0;
    }
    struct pid *pid = owner->thread_pid;
    __u32 level = pid->level;
    struct upid id;
    if (level > 32 || bpf_core_read(&id, sizeof(id), &pid->numbers[level]) ||
        id.nr != p->pid || BPF_CORE_READ(id.ns, ns.inum) != p->pidns_ino)
        return 0;
    const struct cred *a = task->cred, *b = owner->cred;
    if (!a || !b || !a->user_ns || a->user_ns != b->user_ns ||
        !a->group_info || a->group_info != b->group_info || a->securebits != b->securebits ||
        a->uid.val != b->uid.val || a->euid.val != b->euid.val ||
        a->gid.val != b->gid.val || a->egid.val != b->egid.val ||
        a->suid.val != b->suid.val || a->sgid.val != b->sgid.val ||
        a->fsuid.val != b->fsuid.val || a->fsgid.val != b->fsgid.val)
        return 0;
    if (!bpf_core_field_exists(a->cap_effective.val))
        return 0;
    return a->cap_inheritable.val == b->cap_inheritable.val &&
           a->cap_permitted.val == b->cap_permitted.val &&
           a->cap_effective.val == b->cap_effective.val &&
           a->cap_bset.val == b->cap_bset.val && a->cap_ambient.val == b->cap_ambient.val;
}

static __always_inline int check_join(struct sock *sk, __u32 port, __u64 cookie,
                                      volatile struct listener_generation *slot, int opened,
                                      struct task_struct *task, struct task_struct *owner,
                                      const struct join_proof *p)
{
    if (task != owner && !fork_identity(task, owner, p))
        return 0;
    /* Both files must be exclusive. In particular, the child must have
     * dropped the inherited listener before opening its own. */
    struct files_struct *files = task->files;
    if (owner->start_boottime / 10000000 != p->start_ticks ||
        !files || files->count.counter != 1 || !owner->files || owner->files->count.counter != 1)
        return 0;
    struct fdtable *table = owner->files->fdt, *caller = files->fdt;
    if (!table || !caller || p->fd >= table->max_fds)
        return 0;
    struct file **fds = table->fd;
    struct file *old;
    struct file *added = BPF_CORE_READ(sk, sk_socket, file);
    if (!fds || !owner->cred || !task->cred || bpf_probe_read_kernel(&old, sizeof(old), &fds[p->fd]) ||
        (BPF_CORE_READ(old, f_inode, i_mode) & 0170000) != 0140000 ||
        !exclusive(old, owner->cred, owner) || !exclusive(added, task->cred, 0))
        return 0;
    int fd = find_file(caller->fd, caller->max_fds, added);
    if (fd < 0)
        return 0;
    struct socket *sock = BPF_CORE_READ(old, private_data);
    struct sock *anchor = BPF_CORE_READ(sock, sk);
    if (!anchor || BPF_CORE_READ(anchor, __sk_common.skc_cookie.counter) != p->cookie ||
        BPF_CORE_READ(anchor, __sk_common.skc_state) != LISTEN ||
        BPF_CORE_READ(anchor, __sk_common.skc_num) != port ||
        !same_bind(&anchor->__sk_common, &sk->__sk_common))
        return 0;
    __u64 serial = slot->serial;
    if (serial != p->serial) {
        /* The peer rolled back while the original FD stayed live. It can
         * still prove a join, but cannot spend a second close before review. */
        if (serial != p->serial + 1 || slot->approved_through != serial || slot->expires_ns)
            return 0;
        struct listener_pair *pair = bpf_map_lookup_elem(&ls_pair, &port);
        if (!pair || pair->serial != p->serial || pair->anchor != p->cookie)
            return 0;
        return bpf_map_lookup_elem(&ls_retired, &pair->peer) != 0;
    }
    if (opened && slot->approved_through == p->serial + 1 && !slot->expires_ns) {
        struct listener_pair pair = {
            .serial = p->serial, .anchor = p->cookie, .peer = cookie,
            .owner_pid = owner->pid, .peer_pid = task->pid,
            .peer_fd = fd, .peer_start = task->start_boottime,
        };
        bpf_map_update_elem(&ls_pair, &port, &pair, BPF_ANY);
    }
    return 1;
}

static __noinline int equivalent_join(struct sock *sk, __u32 port, __u64 cookie,
                                      volatile struct listener_generation *slot, int opened)
{
    struct join_proof *p = bpf_map_lookup_elem(&ls_join, &port);
    if (!p || !p->cookie || !cookie || cookie == p->cookie || slot->expires_ns ||
        slot->serial > slot->approved_through || p->serial > slot->approved_through)
        return 0;
    struct bpf_pidns_info ids = {};
    struct task_struct *task = bpf_get_current_task_btf();
    __u64 comm[2];
    if (bpf_get_ns_current_pid_tgid(p->pidns_dev, p->pidns_ino, &ids, sizeof(ids)) ||
        ids.pid != ids.tgid || bpf_get_current_cgroup_id() != p->cgroup ||
        bpf_get_current_comm(comm, sizeof(comm)) || comm[0] != p->comm[0] || comm[1] != p->comm[1])
        return 0;
    struct task_struct *ref = 0, *owner = task;
    if (ids.pid != p->pid) {
        if (bpf_ksym_exists(bpf_task_from_vpid) && bpf_ksym_exists(bpf_task_release))
            ref = bpf_task_from_vpid(p->pid);
        owner = ref ? ref : task->real_parent;
    }
    int ok = owner && check_join(sk, port, cookie, slot, opened, task, owner, p);
    if (ref)
        bpf_task_release(ref);
    return ok;
}

static __always_inline int survivor_live(struct task_struct *task, const struct join_proof *p,
                                        const struct listener_pair *pair, int peer)
{
    __u64 comm[2];
    if (!task || !task->cred || !task->files || task->files->count.counter != 1 ||
        !task->cgroups || task->cgroups->dfl_cgrp->kn->id != p->cgroup ||
        bpf_core_read(comm, sizeof(comm), &task->comm) ||
        comm[0] != p->comm[0] || comm[1] != p->comm[1])
        return 0;
    if (peer ? task->start_boottime != pair->peer_start :
               task->start_boottime / 10000000 != p->start_ticks)
        return 0;
    __u32 fd = peer ? pair->peer_fd : p->fd;
    struct fdtable *table = task->files->fdt;
    struct file *file;
    if (!table || fd >= table->max_fds ||
        bpf_probe_read_kernel(&file, sizeof(file), &table->fd[fd]) ||
        (BPF_CORE_READ(file, f_inode, i_mode) & 0170000) != 0140000 ||
        !exclusive(file, task->cred, task))
        return 0;
    struct socket *sock = BPF_CORE_READ(file, private_data);
    struct sock *sk = BPF_CORE_READ(sock, sk);
    return sk && BPF_CORE_READ(sk, __sk_common.skc_state) == LISTEN &&
           BPF_CORE_READ(sk, __sk_common.skc_cookie.counter) == (peer ? pair->peer : pair->anchor);
}

static __always_inline int pair_live(__u32 port, const struct listener_pair *pair, int peer)
{
    struct join_proof *p = bpf_map_lookup_elem(&ls_join, &port);
    if (!p || p->serial != pair->serial || p->cookie != pair->anchor)
        return 0;
    __u32 pid = peer ? pair->peer_pid : pair->owner_pid;
    struct task_struct *task = bpf_get_current_task_btf(), *ref = 0;
    if (task->pid != pid) {
        if (!bpf_ksym_exists(bpf_task_from_pid) || !bpf_ksym_exists(bpf_task_release))
            return 0;
        ref = bpf_task_from_pid(pid);
        task = ref;
    }
    int ok = survivor_live(task, p, pair, peer);
    if (ref)
        bpf_task_release(ref);
    return ok;
}

static __noinline void tcp_departure(struct listener_generation *slot, __u32 port, __u64 cookie)
{
    struct listener_pair *pair = bpf_map_lookup_elem(&ls_pair, &port);
    if (pair && cookie && (cookie == pair->anchor || cookie == pair->peer)) {
        __u64 serial = pair->serial;
        /* Consume this exact pair once, even on simultaneous close. A
         * racing controller can never add the pair to a full close credit. */
        if (slot->serial == serial && !slot->expires_ns && slot->approved_through == serial + 1 &&
            pair_live(port, pair, cookie == pair->anchor) &&
            __sync_val_compare_and_swap(&slot->serial, serial, serial + 1) == serial)
            return;
    }
    __sync_fetch_and_add(&slot->serial, TCP_DEPARTURE);
}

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
    int equivalent = proto == TCP && (action == PREPARE || action == OPEN) &&
                     equivalent_join(sk, index, cookie, slot, action == OPEN);
    if (action == CLOSE) {
        bpf_map_update_elem(&ls_retired, &cookie, &index, BPF_ANY);
        if (proto == TCP)
            tcp_departure(slot, index, cookie);
        else
            __sync_fetch_and_add(&slot->serial, 1);
    } else {
        if (!equivalent)
            __sync_fetch_and_add(&slot->serial, LISTENER_CHANGE);
        if (action != TRANSFER)
            bpf_map_delete_elem(&ls_retired, &cookie);
    }
    if (action == PREPARE)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    struct listener_event *event = bpf_ringbuf_reserve(&ls_events, sizeof(*event), 0);
    if (!event) {
        if (equivalent)
            __sync_fetch_and_add(&slot->serial, LISTENER_CHANGE);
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

/* Check before a bound socket joins an existing group. Do not count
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
