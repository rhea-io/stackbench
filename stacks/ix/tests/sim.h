#pragma once

/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED harness shared by the dataplane side (sim_dp.c, sim_api.c,
 * sim_syscall.c, sim_timer.c), the socket side (sim_kern.c) and the test.
 * There is no NIC, no EAL and no hugepage: segments IX transmits go to a
 * scripted peer, the peer's segments enter the real tcp_input() once per
 * kern_sys_bpoll(), and the timer wheel runs on a manual clock that each
 * poll advances by one step.
 */

#include <stddef.h>
#include <stdint.h>

#define SIM_IX_IP 0x0a000001u   /* 10.0.0.1, host order */
#define SIM_PEER_IP 0x0a000002u /* 10.0.0.2 */
#define SIM_MSS 1460
#define SIM_SND_BUF 8192           /* the socket send ring and lwIP snd_buf */
#define SIM_RCV_WND (4 * SIM_MSS)  /* IX's receive window (TCP_WND) */
#define SIM_RX_MAX (2u << 20)

enum sim_peer_listen {
    SIM_PEER_CLOSED = 0, /* the peer opens the connection */
    SIM_PEER_ACCEPT,     /* answers IX's SYN with SYN-ACK */
    SIM_PEER_REFUSE,     /* answers IX's SYN with RST */
};

struct sim_peer {
    uint16_t port;    /* the peer's own port */
    uint16_t ix_port; /* IX's port of the connection */
    int listen;       /* enum sim_peer_listen */

    /* The network to IX loses only what lose_next says. */
    uint32_t iss, snd_nxt, snd_una, rcv_nxt;
    uint32_t right_edge; /* of IX's receive window */
    uint32_t adv_edge;   /* of the window the peer advertised */
    uint32_t ix_ack, ix_edge; /* the highest ACK, and edge (ACK + window), that
                                 IX has received */
    int ix_edge_known;
    uint32_t wnd;        /* window the peer advertises, in bytes */
    int stalled;         /* its application stopped reading: the window's
                            right edge stays put, as on Linux */
    int exact_edge;      /* offers up to adv_edge, which the test moves, rounded
                            down; takes nothing beyond it and keeps what arrives
                            out of order, as ntcp does */
    int frames;          /* exact_edge: segments it takes in before the test
                            looks again; the others wait */
    int ack_due;         /* something arrived that needs an ACK (auto_ack off) */
    int wscale;          /* window scale shift its SYN offers (0: no option) */
    int scaled;          /* both SYNs offered window scaling */
    int ix_wscale;       /* the shift IX's SYN offered */
    uint16_t ix_syn_wnd; /* Window field of IX's SYN or SYN-ACK */
    uint16_t ix_wnd;     /* that of IX's latest other ACK, unscaled */
    int timestamps;      /* its SYN offers timestamps; its SYN-ACK only
                            accepts IX's offer */
    int ts_ok;           /* both SYNs carried them: every segment must
                            (RFC 7323), and the peer drops IX's segments
                            without them, as FreeBSD does */
    uint32_t ts_recent;    /* IX's latest TSval, which the peer echoes */
    uint32_t ts_delivered; /* TSval of the peer's latest segment IX got */
    int auto_ack;        /* ACK every IX segment with data or FIN, and probes */
    int drop_fin;        /* lose this many of IX's FIN segments */
    unsigned drop_data_skip;  /* let this many data segments pass before dropping */
    unsigned drop_data_count; /* drop this many subsequent data segments */
    int blackhole;       /* lose every IX segment */

    unsigned char *tx; /* queued data, sent as IX's window allows */
    size_t tx_len, tx_off;
    int fin_queued, fin_sent;
    unsigned lose_next; /* lose the lose_next-th data segment from now on; */
    uint32_t lost_seq;  /* sim_peer_resend() sends it again, with the ACK and */
    size_t lost_off, lost_len; /* the window of that moment */

    unsigned char *rx; /* in-order bytes received from IX */
    size_t rx_len;
    int rx_discard;    /* count rx_len without copying into rx[] */
    unsigned char *rx_have; /* exact_edge: which bytes of rx[] have arrived,
                               2 for the last one of a segment */
    unsigned rx_segs;       /* exact_edge: segments that brought new bytes */
    unsigned rx_wrong;      /* exact_edge: bytes sent again with another value,
                               but for those from before ix_ack */

    int established, wnd_known, got_fin, got_rst, refused;
    uint32_t fin_seq;
    uint32_t rst_seq; /* of IX's latest reset */
    unsigned rsts;
    /* Counted where IX emits them. */
    unsigned data_segs, fin_segs, fin_data_segs, fin_early_segs;
    unsigned max_data_seg; /* bytes of IX's largest data segment */
    unsigned fins_dropped;
    unsigned beyond_window; /* data segments that end beyond ix_edge, those the
                               network loses, too; not a probe of one byte */
    uint32_t beyond_by;     /* and how far at most */
    unsigned byte_probes; /* exact_edge: segments of one byte at rcv_nxt */
    unsigned dropped; /* SYN, FIN or data segments the blackhole lost */
    unsigned wnd_updates; /* pure ACKs from IX that opened its window */
    unsigned wnd_shrinks; /* ACKs from IX that moved its right edge backward */
    uint32_t max_wnd_shrink;
    unsigned acks;        /* IX segments with no data and only ACK set */
    /* Zero-window probes: IX segments without data one below snd_una, and
     * those the peer answered with an ACK, as every TCP does. */
    unsigned probes, probes_answered;
    /* Probes whose timestamps are IX's clock as it sent them and an echo
     * of ts_delivered; IX segments dropped for lack of timestamps. */
    unsigned probes_ts, ts_missing;
};

/* lwIP's retransmission limits (opt.h). */
extern const int sim_tcp_maxrtx, sim_tcp_synmaxrtx;
/* lwIP's LAST_ACK limit, 2*TCP_MSL, in tcp_slowtmr() ticks (tcp_impl.h). */
extern const uint32_t sim_tcp_last_ack_ticks;

/* The program then fails at its end if IX has sent a client data beyond the
 * window it had offered. */
void sim_dp_init(void);
/* 2 MB pages of batched events syscall_init_cpu() took last. */
extern unsigned sim_event_pages;
void sim_socket_init(void);
uint64_t sim_now(void);
void sim_advance_us(uint64_t us);
void sim_set_step_us(uint64_t us);
/* Whether IX's SYNs offer timestamps (its "timestamp" setting). */
void sim_set_timestamps(int on);
/* IX receives each of the peer's segments by @rx on flow group @fg, with
 * the addresses in network order, instead of in a PBUF_RAM copy into
 * tcp_input(); NULL restores the copy. */
struct eth_fg;
typedef void (*sim_rx_fn)(struct eth_fg *fg, uint32_t src, uint32_t dst, const void *seg,
                          size_t len);
void sim_set_rx(sim_rx_fn rx);

void sim_peer_init(struct sim_peer *p, uint16_t port);
void sim_peer_fini(struct sim_peer *p);
void sim_peer_connect(struct sim_peer *p, uint16_t ix_port);
void sim_peer_send(struct sim_peer *p, const void *data, size_t len);
void sim_peer_resend(struct sim_peer *p);
void sim_peer_fin(struct sim_peer *p);
void sim_peer_rst(struct sim_peer *p);
void sim_peer_ack(struct sim_peer *p);
/* One data segment at the peer's snd_nxt + @off, outside its send queue:
 * snd_nxt stays put. */
void sim_peer_emit_at(struct sim_peer *p, int32_t off, const void *data, size_t len);
/* The same with a FIN after the data. */
void sim_peer_emit_fin_at(struct sim_peer *p, int32_t off, const void *data, size_t len);
/* A pure ACK of @ack rather than of rcv_nxt, the window counted from it. */
void sim_peer_ack_at(struct sim_peer *p, uint32_t ack);

/* lwIP state of the peer's connection, "NONE" once IX freed its PCB. */
const char *sim_pcb_state(const struct sim_peer *p);
/* Its send window in bytes, or -1 without a PCB. */
long sim_pcb_snd_wnd(const struct sim_peer *p);
/* Its congestion window in bytes, or -1 without a PCB. */
long sim_pcb_cwnd(const struct sim_peer *p);
/* Its available send buffer space in bytes, or -1 without a PCB. */
long sim_pcb_snd_buf(const struct sim_peer *p);
/* Total payload bytes currently on pcb->unacked, or -1 without a PCB. */
long sim_pcb_unacked_bytes(const struct sim_peer *p);
/* 1 if pcb->unsent_tail matches the actual tail of pcb->unsent (or orig). */
int sim_pcb_unsent_tail_ok(const struct sim_peer *p);
/* Its ooseq queue, at most @max segments: each one's seqno relative to the
 * peer's snd_nxt, length and FIN. *@tail is the index of the PCB's
 * ooseq_tail hint, -1 if NULL, -2 if not on the queue. Returns the count,
 * or -1 without a PCB. */
int sim_pcb_ooseq(const struct sim_peer *p, int32_t *off, uint16_t *len, int *fin, int max,
                  int *tail);
/* Its unacked queue, at most @max segments: each one's seqno and length.
 * *@tail is the index of the PCB's unacked_tail hint, -1 if NULL, -2 if not
 * on the queue. Returns the count, or -1 without a PCB. */
int sim_pcb_unacked(const struct sim_peer *p, uint32_t *seq, uint16_t *len, int max, int *tail);
/* Bytes on its unsent and unacked queues; *@queuelen is its snd_queuelen
 * (pbufs) and *@mss its MSS. Returns -1 without a PCB. */
long sim_pcb_queued(const struct sim_peer *p, int *queuelen, int *mss);
/* Its lwIP nrtx: retransmissions (fast or by timeout) since an ACK of new
 * data, or -1 without a PCB. */
int sim_pcb_nrtx(const struct sim_peer *p);
/* Its lwIP rto in tcp_slowtmr() ticks, or -1 without a PCB. */
int sim_pcb_rto(const struct sim_peer *p);
/* Whether its persist timer is armed. */
int sim_pcb_persist(const struct sim_peer *p);
/* Call lwIP's tcp_send_fin() on the peer's PCB, or -1 without a PCB. */
int sim_pcb_send_fin(const struct sim_peer *p);
/* Microseconds from the start of a persist timer to its @n-th expiry. */
uint64_t sim_persist_us(int n);
/* PCBs on every flow group, or on @fg. */
struct eth_fg;
int sim_pcbs(void);
int sim_fg_pcbs(struct eth_fg *fg);
/* The first sequence number of IX's next connection. */
void sim_set_iss(uint32_t iss);
/* tcp_slowtmr() passes so far (the flow group's tcp_ticks). */
uint32_t sim_tcp_ticks(void);

struct sim_allocs {
    long tcp_pcb, tcp_pcb_listen, tcp_seg, pbuf, pbuf_payload, api, id;
    long sockets; /* every socket-layer pool object */
};
void sim_dp_allocs(struct sim_allocs *a);
long sim_socket_allocs(void);
/* The arguments of ix_enable()'s send_buf datastore and the rings taken. */
struct sim_datastore {
    int created, nr_elems;
    size_t elem_len;
    int chunk_size;
};
void sim_send_rings(struct sim_datastore *ds, long *taken);
/* Fail the next @n payload-pbuf allocations (a FIN's header pbuf). */
void sim_fail_payload_allocs(int n);
/* Steps of bsys_tcp_connect() that can fail, each a failure exit of its
 * own. Production's tcp_alloc() panics instead of letting tcp_new() fail,
 * and its tcp_bind() cannot fail on a new PCB and an allocated port; the
 * harness fails both as their caller sees them. */
enum sim_connect_step {
    SIM_CONNECT_ID,      /* allocating the ID tuple */
    SIM_CONNECT_COPY,    /* copying the caller's tuple */
    SIM_CONNECT_TCP_NEW, /* tcp_new() */
    SIM_CONNECT_API,     /* allocating the API object */
    SIM_CONNECT_BIND,    /* tcp_bind() */
    SIM_CONNECT_STEPS
};
/* Fail @step the next time a connect reaches it. SIM_CONNECT_ID and
 * SIM_CONNECT_API empty the ID and API pools for their next allocation,
 * whoever makes it (bsys_tcp_listen(), on_accept() too). */
void sim_fail_connect_step(int step);
/* Failures armed by sim_fail_connect_step() or sim_fail_payload_allocs()
 * that nothing has met yet. */
int sim_failures_pending(void);

/* RSS hashes tcp_api.c computed so far. */
unsigned long sim_rss_hashes(void);
/* Source ports allocated on any CPU (tcp_api.c's port bitmap). */
long sim_ports_held(void);
/* The next API object allocated is the free one at @index. */
void sim_api_next(unsigned index);
/* This CPU's next search for an outbound port starts at @port. */
void sim_port_cursor(int port);
/* The handle of the API object a PCB's callback argument @arg is, or -1. */
long sim_api_handle(const void *arg);
