/*
 * ntcp_mux_record.h - the latency recorder's part of the shim's C ABI, in a
 * build with the Cargo feature "latency-record" only (src/record.rs).
 *
 * The recorder keeps, for one window of time, what the server's CPU did: the
 * frames with data ntcp accepted (F), the requests the application served (S),
 * the rounds that received (R) and rare events (X). The entries' bits are those
 * of deps/latency-record. The owner's thread writes them into rings that a
 * thread on a CPU of its own empties; that thread writes the file once the
 * window has closed. The owner never looks whether there is room: the thread
 * sees an overrun by the index, and then there is no file.
 *
 * It is switched on by the configuration's key "latency_record". Without it
 * nothing here is ever nonzero, and every call but ntcp_mux_record_finish does
 * nothing.
 *
 * The application writes S itself, in line, and tells the port the rest. Every
 * field but `wanted` belongs to the one owner's thread; the recorder's thread
 * reads the positions. An entry is what stands in registers and memory anyway:
 * the marks convert, compare and count nothing.
 */
#ifndef NTCP_MUX_RECORD_H
#define NTCP_MUX_RECORD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ntcp_mux_record {
    uint64_t on;           /* 0 off, 1 open, 2 ntcp floor second half (add S metadata) */
    uint64_t read_clock;   /* the TSC at which this turn's first read call began, or at which a round inside a read
                              ended; 0: this turn has read nothing. A round's start and the entry for the turn clear it */
    const uint64_t *bursts; /* ntcp's counts: [0] bursts to the driver, [8] those of them that it refused whole */
    uint64_t *s;           /* NTCP_MUX_RECORD_S words */
    uint64_t s_at;         /* words of S stored, raised after each entry */
    uint64_t *r;           /* the port's, as are the next three */
    uint64_t received;
    uint64_t r_at, x_at;
    uint64_t requests;     /* served so far, handshakes not counted, as of the owner's last loop pass */
    uint64_t s_last;       /* on Linux: the full TSC of the last S entry */
    uint16_t *s_fd, *s_flushes, *s_end, *s_left; /* B only, indexed and published with s */
    uint64_t f_at;         /* raw frames published by the owner's RX bursts */
    /* The recorder's thread asks for the window here: `on` follows at the owner's next loop pass. */
    uint64_t wanted __attribute__((aligned(128)));
} __attribute__((aligned(128)));

#define NTCP_MUX_RECORD_S (1u << 17) /* words of S's ring, a power of two; one word per entry in the floor build */

extern struct ntcp_mux_record ntcp_mux_record;

/* A rare entry (X) whose first word is `what`; the port adds the entries written before it. */
void ntcp_mux_record_rare(uint64_t what, uint64_t tsc, uint64_t a);

/* Connection `fd` was accepted, or is about to be closed after the application took `served` octets out of its buffer
 * as requests. Called whether the window is open or not. */
void ntcp_mux_record_opened(int fd);
void ntcp_mux_record_closed(int fd, uint64_t served);

/* `wanted` differs from `on`: opens or closes the window, between two rounds. `requests` have been served so far,
 * handshakes not counted.
 * One ntcp_mux_record_row for each open connection follows, except at the floor midpoint. */
void ntcp_mux_record_switch(uint64_t requests);
void ntcp_mux_record_row(int fd, uint64_t served);

/* After every owner's ntcp_mux_thread_fini: 0 if the recorder is off or its file is complete, else -1 (told on
 * stderr). */
int ntcp_mux_record_finish(void);

#ifdef __cplusplus
}
#endif

#endif /* NTCP_MUX_RECORD_H */
