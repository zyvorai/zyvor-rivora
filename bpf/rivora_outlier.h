// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
//
// Passive outlier detection: count, per backend, the TCP connection attempts that failed, so
// rivorad can eject a backend that refuses or does not answer real connections. Included by
// both xdp_ingress.c and tc_nat.c; the loader shares these maps between the two by name.
#ifndef RIVORA_OUTLIER_H
#define RIVORA_OUTLIER_H

#include "rivora_common.h"

/* One handshake in progress. seq is the SYN's sequence number, which tells a retransmission
 * (same number) from a new connection on the same 5-tuple. done stops a handshake being
 * counted twice, or at all once the backend has answered. */
struct syn_track {
    __u32 seq;
    __u32 backend_id;
    __u8  done;
    __u8  pad[3];
};
_Static_assert(sizeof(struct syn_track) == 12, "syn_track ABI");

/* Monotonic counters; rivorad works on the differences. unanswered: a SYN the client had to
 * send again (seen in every mode). refused: the backend answered a SYN with a reset (seen
 * only in full-NAT, where replies pass back through this node). */
struct outlier_stats {
    __u64 attempts;
    __u64 unanswered;
    __u64 refused;
};
_Static_assert(sizeof(struct outlier_stats) == 24, "outlier_stats ABI");

#define RIVORA_SYN_TRACK_SIZE 16384

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32); /* non-zero: count */
} outlier_config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8192); /* bpfmaps.MaxBackends */
    __type(key, __u32); /* backend_id */
    __type(value, struct outlier_stats);
} outlier_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RIVORA_SYN_TRACK_SIZE);
    __type(key, struct conn_key);
    __type(value, struct syn_track);
} syn_track_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, RIVORA_SYN_TRACK_SIZE);
    __type(key, struct conn_key6);
    __type(value, struct syn_track);
} syn_track_map6 SEC(".maps");

static __always_inline int outlier_enabled(void)
{
    __u32 zero = 0;
    __u32 *on = bpf_map_lookup_elem(&outlier_config_map, &zero);
    return on && *on;
}

/* A client's SYN on its way to backend_id. map is syn_track_map or syn_track_map6. */
static __always_inline void outlier_syn(void *map, const void *key, __u32 seq, __u32 backend_id)
{
    struct outlier_stats *s = bpf_map_lookup_elem(&outlier_stats_map, &backend_id);
    if (!s)
        return;
    struct syn_track *t = bpf_map_lookup_elem(map, key);
    if (t && t->seq == seq && t->backend_id == backend_id) {
        if (!t->done) {
            t->done = 1;
            s->unanswered += 1;
        }
        return;
    }
    struct syn_track nt = {.seq = seq, .backend_id = backend_id};
    bpf_map_update_elem(map, key, &nt, BPF_ANY);
    s->attempts += 1;
}

/* The backend's reply to a tracked handshake: a SYN-ACK settles it, and a reset with sequence
 * number 0 is the kernel refusing the SYN (a reset of an established connection carries its
 * real sequence number). */
static __always_inline void outlier_reply(void *map, const void *key, int syn, int ack, int rst, __u32 seq)
{
    int refused = rst && ack && seq == 0;
    if (!refused && !(syn && ack))
        return;
    struct syn_track *t = bpf_map_lookup_elem(map, key);
    if (!t)
        return;
    if (refused && !t->done) {
        __u32 backend_id = t->backend_id;
        struct outlier_stats *s = bpf_map_lookup_elem(&outlier_stats_map, &backend_id);
        if (s)
            s->refused += 1;
    }
    t->done = 1;
}

#endif /* RIVORA_OUTLIER_H */
