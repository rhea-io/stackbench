/*
 * latency_record.h - the file a server's latency recorder leaves for one Run, read by stackbench_latency_split.c.
 *
 * Little-endian; one header, then sections of fixed-size entries, each aligned to 64 bytes. The hot entries (F, S, R)
 * are single 8-byte words; bit 0 is the lowest. Times are TSC cycles unless a field says "card". The low 32 bits of a
 * time are enough because a SBL_X_TIME entry precedes every entry that comes 2^31 cycles or more after the last of its
 * own stream.
 */
#ifndef STACKBENCH_LATENCY_RECORD_H
#define STACKBENCH_LATENCY_RECORD_H

#include <stdint.h>

#define SBL_MAGIC "SBLATREC"
#define SBL_VERSION 1u
#define SBL_HEADER_BYTES 4096u
#define SBL_ALIGN 64u

/* sbl_header.flags */
#define SBL_TAKEN_RECORDED 1u /* section T holds every interval in which something else had the server's CPU */

enum sbl_section_id {
    SBL_F,          /* words: frames with data and held answers, as ntcp's arrival log writes them */
    SBL_S,          /* requests served */
    SBL_R,          /* rounds that received */
    SBL_X,          /* struct sbl_x */
    SBL_CONN_START, /* struct sbl_conn, every connection open at the window's start */
    SBL_CONN_END,   /* the same at its end */
    SBL_PAIRS,      /* struct sbl_pair */
    SBL_STOPS,      /* struct sbl_stop: the whole machine stood still */
    SBL_TAKEN,      /* struct sbl_taken: the server's CPU alone was taken */
    SBL_SECTIONS
};

/* sbl_header.counters */
enum sbl_counter_id {
    SBL_DATA_FRAMES, /* ntcp's arrival_counts() */
    SBL_DROPPED,
    SBL_UNSTAMPED,
    SBL_RECEIVED,    /* frames all drives received, ACKs included */
    SBL_REQUESTS,    /* requests the application served */
    SBL_FLUSHES,     /* times at least one staged frame went to the driver */
    SBL_COUNTERS
};

/* sbl_header.lost */
enum sbl_lost_id { SBL_LOST_F, SBL_LOST_S, SBL_LOST_R, SBL_LOST_X, SBL_LOST_PAIRS, SBL_LOST_STOPS, SBL_LOST_TAKEN, SBL_LOSTS };

struct sbl_counter { uint64_t start, end; };
struct sbl_section { uint64_t offset, count; uint32_t entry_bytes, zero; };

struct sbl_header {
    char magic[8];
    uint32_t version, header_bytes;
    uint64_t tsc_hz, card_hz;
    uint64_t window_start, window_end; /* both the start of a round; the first is the first R entry's */
    uint32_t flags;
    uint32_t max_frame_data;           /* most octets of data one frame can carry */
    uint64_t stop_threshold;           /* shortest stop the clock watcher writes */
    uint64_t f_place_start, f_place_end; /* words ntcp had written */
    struct sbl_counter counters[SBL_COUNTERS];
    uint64_t lost[SBL_LOSTS];
    uint8_t zero[24];
    struct sbl_section sections[SBL_SECTIONS];
};

_Static_assert(sizeof(struct sbl_section) == 24, "section row");
_Static_assert(__builtin_offsetof(struct sbl_header, counters) == 80, "counters' place");
_Static_assert(__builtin_offsetof(struct sbl_header, lost) == 176, "lost entries' place");
_Static_assert(__builtin_offsetof(struct sbl_header, sections) == 256, "sections' place");
_Static_assert(sizeof(struct sbl_header) <= SBL_HEADER_BYTES, "header's size");

/*
 * F. A short entry is one word: the card's stamp (low 32 bits), the connection's slot, the low 16 bits of the sequence
 * number after the last octet. A long one has three words and SBL_F_LONG in place of the slot.
 */
#define SBL_F_LONG 0xFFFFu
#define SBL_F_LONG_WORDS 3u
#define SBL_F_STAMP(w) ((uint32_t)(w))
#define SBL_F_SLOT(w) ((uint32_t)((w) >> 32) & 0xFFFFu)
#define SBL_F_END(w) ((uint16_t)((w) >> 48))
#define SBL_F_LONG_OCTETS(w0) ((uint32_t)((w0) >> 48))
#define SBL_F_LONG_SEQ(w1) ((uint32_t)(w1))
#define SBL_F_LONG_SLOT(w1) ((uint32_t)((w1) >> 32) & 0xFFFFu)
#define SBL_F_LONG_IN_ORDER(w1) (((w1) >> 48) & 1u)
#define SBL_F_LONG_NEXT(w2) ((uint32_t)(w2))
/*
 * PROVISIONAL, the only place that knows it: an answer ntcp accepted and held back (autocorking). A long entry without
 * a stamp whose second word has bit 49; its sequence number is the first held octet's, its third word is 0.
 */
#define SBL_F_LONG_HELD(w1) (((w1) >> 49) & 1u)
#define SBL_F_LONG_RESERVED(w1) ((w1) >> 50)

/* S: start of the request's own work, fd, "kept", "flushed", low 16 bits of the request's end in the stream. */
#define SBL_S_TSC(w) ((uint32_t)(w))
#define SBL_S_FD(w) ((uint32_t)((w) >> 32) & 0x3FFFu)
#define SBL_S_KEPT(w) (((w) >> 46) & 1u)    /* its turn wrote nothing: the answer leaves with a later one */
#define SBL_S_FLUSHED(w) (((w) >> 47) & 1u) /* staged answers went to the driver since the S, R or SBL_X_EMPTY_TURN before */
#define SBL_S_END(w) ((uint16_t)((w) >> 48))
#define SBL_FDS 0x4000u

/* R: start of the round, F's place before it (low 16 bits), frames received, "inside a call", "flushed". */
#define SBL_R_TSC(w) ((uint32_t)(w))
#define SBL_R_PLACE(w) ((uint16_t)((w) >> 32))
#define SBL_R_FRAMES(w) ((uint32_t)((w) >> 48) & 0x3FFFu)
#define SBL_R_INSIDE(w) (((w) >> 62) & 1u)
#define SBL_R_FLUSHED(w) (((w) >> 63) & 1u)

enum sbl_x_kind {
    SBL_X_TIME = 1,       /* tsc = the time of the S or R entry that follows */
    SBL_X_ROUND_END = 2,  /* tsc = end of the last round, which ran inside a call; arg = enum sbl_call */
    SBL_X_FREEING = 3,    /* tsc = begin, a = end of a freeing of old values */
    SBL_X_EMPTY_TURN = 4, /* tsc = begin of work for a connection that served no request, up to the next entry: reads
                             that gave no whole request, or a write of kept answers before a read. arg = fd and the
                             bits below; like S and R it tells of a flush, and is written before its own write */
    SBL_X_OPENED = 5,     /* arg = fd | slot << 16, a = first | next << 32, b = read, c = served */
    SBL_X_CLOSED = 6      /* the same */
};
enum sbl_call { SBL_CALL_READ = 1, SBL_CALL_WRITE = 2 };
#define SBL_X_WROTE_KEPT (1u << 16)
#define SBL_X_FLUSHED (1u << 17)

struct sbl_x {
    uint32_t kind, arg;
    uint64_t tsc;
    uint64_t place, served, rounds; /* F words (as f_place_start counts), S and R entries written before it */
    uint64_t a, b, c;
};

/* first, next, read: ntcp's ArrivalBase. served: octets the application has taken out of its buffer as requests. */
struct sbl_conn { uint32_t fd, slot, first, next; uint64_t read, served; };
struct sbl_pair { uint64_t before, card, after; };
struct sbl_stop { uint64_t begin, end; };
enum sbl_taken_source { SBL_TAKEN_INTERRUPT = 1, SBL_TAKEN_THREAD = 2 };
struct sbl_taken { uint64_t begin, end; uint32_t source, zero; };

_Static_assert(sizeof(struct sbl_x) == 64 && sizeof(struct sbl_conn) == 32 && sizeof(struct sbl_pair) == 24
                   && sizeof(struct sbl_stop) == 16 && sizeof(struct sbl_taken) == 24,
               "entries' sizes");

#endif
