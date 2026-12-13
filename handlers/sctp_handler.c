// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common.h"
#include "handler_state.h"

AXDP_STATE_SCHEMA("sctp-stateless-v1", "[]");

struct sctp_hdr {
    __be16 sport;
    __be16 dport;
    __be32 vtag;
    __be32 checksum;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
    AXDP_PORT_ARRAY_FLAGS
} sctp_whitelist SEC(".maps");

static __always_inline int check_sctp(struct xdp_md *ctx)
{
    struct xdp_slot_ctx *sc = get_slot_ctx(ctx);
    if (!sc)
        return XDP_PASS;

    __u16 inner_off = sc->inner_offset;
    if (inner_off > 256)
        return XDP_PASS;

    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct sctp_hdr *sctp = data + inner_off;

    if ((void *)(sctp + 1) > data_end)
        return XDP_PASS;

    // SCTP slots are stateless: only an explicit destination-port grant passes.
    __u32 dport = bpf_ntohs(sctp->dport);
    __u32 *allowed = bpf_map_lookup_elem(&sctp_whitelist, &dport);
    if (allowed && *allowed == 1)
        return XDP_PASS;

    count(CNT_SCTP_PORT_NOT_AUTHORIZED);
    emit_drop_lazy(ctx, IPPROTO_SCTP, sc->family, sc->saddr, sc->daddr,
                   sctp->sport, sctp->dport, CNT_SCTP_PORT_NOT_AUTHORIZED);
    return XDP_DROP;
}

SEC("xdp")
int xdp_sctp_handler(struct xdp_md *ctx)
{
    __u32 pkt_len = packet_length(ctx);
    int action = check_sctp(ctx);
    count(action == XDP_DROP ? CNT_SLOT_DROP : CNT_SLOT_PASS);
    count_bytes(action == XDP_DROP, pkt_len);
    return action;
}

char _license[] SEC("license") = "GPL";
