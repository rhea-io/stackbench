/*
 * stackbench_latency_split.c - where every request's time in the server went, from the file its recorder left
 * (latency_record.h).
 *
 * A request's time runs from the arrival of its last octet at the card to the hand-over of its answer to the card's
 * driver. Every moment of it has one name:
 *   execution   the round's share for its own frame (a round that takes K frames is divided by K), and its own turn
 *   queueing    the CPU works for others: earlier requests, by arrival; later ones, by interrupt (never here: ntcp
 *               polls) or by batching, which is work for later requests before the answer is written, and any work
 *               between the write and the moment the answer leaves; frames without data, whose arrival isn't known;
 *               or the system (freeing old values, empty rounds and turns)
 *   waiting     for a condition: the poll that finds the frame, octets missing in front of it, an idle CPU while the
 *               answer is held
 *   preemption  something else has the server's CPU; and the stops of the whole machine
 * A file that fails a check gives a reason and no table.
 *
 * One pass over the entries lays the CPU's time out in pieces without gaps and matches requests to frames by their
 * place in the connection's stream. A second one walks the pieces: where an answer is written the request's parts are
 * the differences of running sums, the work for later requests is read from a Fenwick tree over the order of arrival,
 * and what is left is the work for earlier ones. A third one does the same for the requests around p50 and p99.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "latency_record.h"

#define EXIT_FAILED 2  /* the program couldn't do its work */
#define EXIT_INVALID 3 /* the file must not be used */

#define NONE UINT32_MAX
#define HALF_TURN (UINT64_C(1) << 31)
#define FRACTION 10               /* shares of a round are kept in 1/1024 cycle */
#define COUNTER_PER_MILLE 1       /* how far a count may be from its counter, the steps from the window */
#define PAIR_MAX_WIDTH_S 10e-6    /* a clock pair wider than this says too little */
#define PAIR_MAX_GAP_S 1.0
#define PAIR_SLACK_S 50e-9        /* beside the pairs' own widths, before the card's clock counts as having jumped */
#define CLOCK_MAX_DEVIATION 500e-6 /* of the card's clock from its nominal rate */
#define CUT_EDGE_CYCLES 500       /* how far a stop's edges may reach over a clock read of the server */

static void fail_with(int status, const char *kind, const char *fmt, va_list ap) {
    fputs("stackbench-latency-split: ", stderr);
    fputs(kind, stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    exit(status);
}

__attribute__((noreturn, format(printf, 1, 2))) static void refuse(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fail_with(EXIT_INVALID, "INVALID FILE: ", fmt, ap);
    abort();
}

__attribute__((noreturn, format(printf, 1, 2))) static void fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fail_with(EXIT_FAILED, "", fmt, ap);
    abort();
}

static void *allocate(uint64_t count, size_t size) {
    void *p = calloc(count ? count : 1, size);
    if (!p) fail("no memory for %" PRIu64 " x %zu bytes", count, size);
    return p;
}

static void *grow(void *old, uint32_t *capacity, size_t size) {
    *capacity = *capacity ? *capacity * 2 : 8;
    void *p = realloc(old, (size_t)*capacity * size);
    if (!p) fail("no memory for %" PRIu32 " x %zu bytes", *capacity, size);
    return p;
}

/* ---- The file ---- */

static struct {
    const struct sbl_header *h;
    const uint64_t *f, *s, *r;
    const struct sbl_x *x;
    const struct sbl_conn *conn_start, *conn_end;
    const struct sbl_pair *pairs;
    const struct sbl_stop *stops;
    const struct sbl_taken *taken;
    uint32_t nf_words, ns, nr, nx, nconn_start, nconn_end, npairs, nstops, ntaken;
    uint64_t start;  /* the window's, full TSC: every other time is relative to it */
    int64_t length;  /* the window's */
} file;

static const char *const SECTION_NAMES[SBL_SECTIONS] = {
    "F (frames)", "S (requests)", "R (rounds)", "X (rare entries)", "connections at the start",
    "connections at the end", "clock pairs", "stops", "CPU taken"};

static uint64_t counted(enum sbl_counter_id id) { return file.h->counters[id].end - file.h->counters[id].start; }

static void open_file(const char *path) {
    static const uint32_t ENTRY_BYTES[SBL_SECTIONS] = {
        8, 8, 8, sizeof(struct sbl_x), sizeof(struct sbl_conn), sizeof(struct sbl_conn), sizeof(struct sbl_pair),
        sizeof(struct sbl_stop), sizeof(struct sbl_taken)};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) fail("%s: %s", path, strerror(errno));
    const uint64_t size = (uint64_t)st.st_size;
    if (size < SBL_HEADER_BYTES) refuse("%" PRIu64 " bytes are less than a header", size);
    const unsigned char *base = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) fail("%s: %s", path, strerror(errno));
    close(fd);

    const struct sbl_header *h = (const void *)base;
    if (memcmp(h->magic, SBL_MAGIC, sizeof(h->magic)) != 0) refuse("it doesn't start with " SBL_MAGIC);
    if (h->version != SBL_VERSION || h->header_bytes != SBL_HEADER_BYTES)
        refuse("version %" PRIu32 " with a header of %" PRIu32 " bytes, this program reads version %u with %u",
               h->version, h->header_bytes, SBL_VERSION, SBL_HEADER_BYTES);
    if (h->flags & ~SBL_TAKEN_RECORDED) refuse("unknown flags %#" PRIx32, h->flags);

    /* In the order of their offsets the sections follow each other with at most the padding between them. */
    const void *at[SBL_SECTIONS];
    uint32_t count[SBL_SECTIONS];
    bool seen[SBL_SECTIONS] = {false};
    uint64_t end = SBL_HEADER_BYTES;
    for (int i = 0; i < SBL_SECTIONS; i++) {
        int next = -1;
        for (int j = 0; j < SBL_SECTIONS; j++)
            if (!seen[j] && (next < 0 || h->sections[j].offset < h->sections[next].offset
                             || (h->sections[j].offset == h->sections[next].offset
                                 && h->sections[j].count < h->sections[next].count)))
                next = j;
        const struct sbl_section *sec = &h->sections[next];
        seen[next] = true;
        if (sec->entry_bytes != ENTRY_BYTES[next] || sec->zero != 0)
            refuse("section %s has entries of %" PRIu32 " bytes, not %" PRIu32, SECTION_NAMES[next], sec->entry_bytes,
                   ENTRY_BYTES[next]);
        const uint64_t aligned = (end + SBL_ALIGN - 1) / SBL_ALIGN * SBL_ALIGN;
        if (sec->offset != aligned)
            refuse("section %s starts at byte %" PRIu64 ", not at %" PRIu64, SECTION_NAMES[next], sec->offset, aligned);
        /* Indices are 32 bits wide, with one bit to spare. */
        if (sec->count >= UINT32_C(1) << 28)
            refuse("section %s has %" PRIu64 " entries, more than this program takes", SECTION_NAMES[next], sec->count);
        end = sec->offset + sec->count * sec->entry_bytes;
        if (end > size)
            refuse("the file is cut off: section %s ends at byte %" PRIu64 " of %" PRIu64, SECTION_NAMES[next], end, size);
        at[next] = base + sec->offset;
        count[next] = (uint32_t)sec->count;
    }
    if (size - end >= SBL_ALIGN) refuse("%" PRIu64 " bytes follow the last section", size - end);

    file.h = h;
    file.f = at[SBL_F], file.nf_words = count[SBL_F];
    file.s = at[SBL_S], file.ns = count[SBL_S];
    file.r = at[SBL_R], file.nr = count[SBL_R];
    file.x = at[SBL_X], file.nx = count[SBL_X];
    file.conn_start = at[SBL_CONN_START], file.nconn_start = count[SBL_CONN_START];
    file.conn_end = at[SBL_CONN_END], file.nconn_end = count[SBL_CONN_END];
    file.pairs = at[SBL_PAIRS], file.npairs = count[SBL_PAIRS];
    file.stops = at[SBL_STOPS], file.nstops = count[SBL_STOPS];
    file.taken = at[SBL_TAKEN], file.ntaken = count[SBL_TAKEN];
    file.start = h->window_start;
    file.length = (int64_t)(h->window_end - h->window_start);
}

static void check_counter(const char *what, uint64_t entries, enum sbl_counter_id id) {
    const uint64_t n = counted(id), off = entries > n ? entries - n : n - entries;
    if (off * 1000 > n * COUNTER_PER_MILLE)
        refuse("%" PRIu64 " %s in the file, but the counter says %" PRIu64 " (more than 0.1 %% off)", entries, what, n);
}

static void check_header(void) {
    static const char *const LOST[SBL_LOSTS] = {"F", "S", "R", "X", "clock pair", "stop", "CPU taken"};
    const struct sbl_header *h = file.h;
    if (h->tsc_hz < 100000000 || h->tsc_hz > UINT64_C(10000000000)) refuse("a TSC of %" PRIu64 " Hz", h->tsc_hz);
    if (h->card_hz < 1000000 || h->card_hz > UINT64_C(10000000000)) refuse("a card's clock of %" PRIu64 " Hz", h->card_hz);
    if (h->window_end <= h->window_start || h->window_end - h->window_start > UINT64_C(1) << 50)
        refuse("the window runs from %" PRIu64 " to %" PRIu64, h->window_start, h->window_end);
    if (h->max_frame_data == 0 || h->max_frame_data >= 0x8000)
        refuse("frames of up to %" PRIu32 " octets of data", h->max_frame_data);
    for (int i = 0; i < SBL_LOSTS; i++)
        if (h->lost[i]) refuse("the recorder lost %" PRIu64 " %s entries", h->lost[i], LOST[i]);
    if (counted(SBL_DROPPED)) refuse("ntcp dropped %" PRIu64 " entries of its arrival log", counted(SBL_DROPPED));
    if (counted(SBL_UNSTAMPED)) refuse("%" PRIu64 " frames had no stamp of the card", counted(SBL_UNSTAMPED));
    if (h->f_place_end - h->f_place_start != file.nf_words)
        refuse("F has %" PRIu32 " words, but ntcp wrote %" PRIu64, file.nf_words, h->f_place_end - h->f_place_start);
    if (!(h->flags & SBL_TAKEN_RECORDED) && file.ntaken) refuse("section T has entries, but its flag isn't set");
    if (file.ns == 0 || file.nr == 0) refuse("no requests or no rounds");
}

/* ---- The card's clock ---- */

static struct {
    double *tsc, *card; /* of each pair: cycles from the window's start, ticks from the first pair */
    uint64_t card0;
    double tolerance;     /* cycles: the widest pair's half */
    double residual;      /* cycles: the largest distance of a pair from the line through its neighbours */
    double deviation;     /* of the whole window's rate from the nominal one */
} clocks;

static void check_pairs(void) {
    const uint32_t n = file.npairs;
    const double hz = (double)file.h->tsc_hz;
    if (n < 3) refuse("%" PRIu32 " clock pairs, at least 3 are needed", n);
    clocks.tsc = allocate(n, sizeof(double));
    clocks.card = allocate(n, sizeof(double));
    clocks.card0 = file.pairs[0].card;
    for (uint32_t i = 0; i < n; i++) {
        const struct sbl_pair *p = &file.pairs[i];
        const double width = (double)(int64_t)(p->after - p->before);
        clocks.tsc[i] = (double)(int64_t)(p->before - file.start) + width / 2;
        clocks.card[i] = (double)(int64_t)(p->card - clocks.card0);
        if (width < 0 || width > PAIR_MAX_WIDTH_S * hz)
            refuse("clock pair %" PRIu32 " is %.0f ns wide", i, width / hz * 1e9);
        if (width / 2 > clocks.tolerance) clocks.tolerance = width / 2;
        if (i && (clocks.tsc[i] <= clocks.tsc[i - 1] || clocks.card[i] <= clocks.card[i - 1]))
            refuse("clock pair %" PRIu32 " isn't later than the one before it", i);
        if (i && clocks.tsc[i] - clocks.tsc[i - 1] > PAIR_MAX_GAP_S * hz)
            refuse("%.2f s without a clock pair before pair %" PRIu32, (clocks.tsc[i] - clocks.tsc[i - 1]) / hz, i);
    }
    if (clocks.tsc[0] > 0 || clocks.tsc[n - 1] < (double)file.length)
        refuse("the clock pairs don't cover the window");
    for (uint32_t i = 1; i + 1 < n; i++) {
        const double before = clocks.tsc[i] - clocks.tsc[i - 1], after = clocks.tsc[i + 1] - clocks.tsc[i];
        const double rate = (clocks.card[i + 1] - clocks.card[i - 1]) / (before + after);
        const double off = fabs(clocks.card[i] - clocks.card[i - 1] - before * rate) / rate;
        const double nearer = after / (before + after);
        const double width = (double)(file.pairs[i].after - file.pairs[i].before)
                             + nearer * (double)(file.pairs[i - 1].after - file.pairs[i - 1].before)
                             + (1 - nearer) * (double)(file.pairs[i + 1].after - file.pairs[i + 1].before);
        if (off > clocks.residual) clocks.residual = off;
        if (off > width / 2 + PAIR_SLACK_S * hz)
            refuse("the card's clock jumps at clock pair %" PRIu32 ": %.0f ns off the line through its neighbours", i,
                   off / hz * 1e9);
    }
    const double rate = clocks.card[n - 1] / (clocks.tsc[n - 1] - clocks.tsc[0]) * hz;
    clocks.deviation = rate / (double)file.h->card_hz - 1;
    if (fabs(clocks.deviation) > CLOCK_MAX_DEVIATION)
        refuse("the card's clock runs at %.0f Hz, the header says %" PRIu64, rate, file.h->card_hz);
}

/* The value at `x` of the line through the pairs around it; `hint` is where the last search ended. */
static double interpolate(const double *xs, const double *ys, double x, uint32_t *hint) {
    uint32_t i = *hint;
    while (i > 0 && xs[i] > x) i--;
    while (i + 2 < file.npairs && xs[i + 1] <= x) i++;
    *hint = i;
    return ys[i] + (x - xs[i]) * (ys[i + 1] - ys[i]) / (xs[i + 1] - xs[i]);
}

/* ---- The server's time, in pieces ---- */

enum piece_type {
    P_STOP,  /* the machine stood still */
    P_TAKEN, /* something else had the CPU */
    P_FREE,  /* freeing of old values */
    P_SYS,   /* a turn that served nobody */
    P_TURN,  /* a request's turn; owner = request */
    P_EMPTY, /* a round that found nothing, with the application's work behind it */
    P_IDLE,  /* polling until a round finds something */
    P_ROUND, /* owner = round */
    P_TYPES
};
#define TYPE_SHIFT 29
#define PIECE_LAST (UINT32_C(1) << 28) /* the round's last piece */
#define OWNER_MASK (PIECE_LAST - 1)

static int64_t *piece_start; /* npieces + 1: the last one is the window's end */
static uint32_t *piece_ref;  /* type, PIECE_LAST, owner */
static uint32_t npieces, piece_capacity;

static enum piece_type piece_type(uint32_t p) { return piece_ref[p] >> TYPE_SHIFT; }
static uint32_t piece_owner(uint32_t p) { return piece_ref[p] & OWNER_MASK; }
static int64_t piece_length(uint32_t p) { return piece_start[p + 1] - piece_start[p]; }

/* Rounds: first frame and first piece, time without stops. */
static uint32_t *round_frame, *round_piece, *round_net;
/* Frames with data: arrival, round. */
static int64_t *frame_arrival;
static uint32_t *frame_round, nframes;
/* Requests: frame whose arrival is theirs (or SPECIAL and the place in specials, or NONE), own turn without stops. */
#define SPECIAL (UINT32_C(1) << 31)
#define SHARES_FRAME (UINT32_C(1) << 30) /* its frame has octets of another request too */
#define FRAME_MASK (SHARES_FRAME - 1)
static uint32_t *request_frame, *request_net;
/* The requests in the order in which their answers were written, the piece that begins where the write ends, and the one
 * that begins when the answer left for the driver (NONE: not in the window). */
static uint32_t *written_request, *written_piece, *handed_piece, nwritten;

/* A request with more than one own frame, or with octets missing in front of it when it arrived. */
struct special {
    uint32_t frame, taken;  /* its arrival's frame; the frame after which the application could have it */
    uint32_t own, nown;     /* its frames, in own_frames */
    int64_t complete;       /* arrival of the last octet up to its end */
    bool before_window;     /* it has octets of frames before the window too */
};
static struct special *specials;
static uint32_t nspecials, special_capacity, *own_frames, nown_frames, own_capacity;

/* For --requests only. */
struct detail { uint32_t fd; uint64_t end; int64_t work_start, work_end; };
static struct detail *details;

/* Stretches in which the server's CPU didn't run its program, disjoint and in order. */
struct cut { int64_t begin, end; enum piece_type type; };
static struct cut *cuts;
static uint32_t ncuts, cut_capacity, cut_at;

static void add_cut(int64_t begin, int64_t end, enum piece_type type) {
    if (begin < 0) begin = 0;
    if (end > file.length) end = file.length;
    if (begin >= end) return;
    if (ncuts == cut_capacity) cuts = grow(cuts, &cut_capacity, sizeof(*cuts));
    cuts[ncuts++] = (struct cut){begin, end, type};
}

/* Stops and taken time, the stop first where both claim a moment. */
static void lay_out_cuts(void) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < file.nstops; i++) {
        const struct sbl_stop *stop = &file.stops[i];
        if (stop->end <= stop->begin || (i && stop->begin < file.stops[i - 1].end))
            refuse("stop %" PRIu32 " of the machine ends before it begins or overlaps the one before it", i);
        if (stop->end - stop->begin < file.h->stop_threshold)
            refuse("stop %" PRIu32 " is shorter than the watcher's threshold", i);
    }
    for (uint32_t i = 0; i < file.ntaken; i++) {
        const struct sbl_taken *t = &file.taken[i];
        if (t->end <= t->begin || (i && t->begin < file.taken[i - 1].end))
            refuse("entry %" PRIu32 " of T ends before it begins or overlaps the one before it", i);
        if ((t->source != SBL_TAKEN_INTERRUPT && t->source != SBL_TAKEN_THREAD) || t->zero)
            refuse("entry %" PRIu32 " of T has the unknown source %" PRIu32, i, t->source);
        int64_t from = (int64_t)(t->begin - file.start);
        const int64_t to = (int64_t)(t->end - file.start);
        while (s < file.nstops && (int64_t)(file.stops[s].begin - file.start) < to) {
            const int64_t begin = (int64_t)(file.stops[s].begin - file.start);
            const int64_t end = (int64_t)(file.stops[s].end - file.start);
            if (from < begin) add_cut(from, begin, P_TAKEN);
            if (end > to) { /* it goes on behind this entry: the next one meets it again */
                from = to;
                break;
            }
            add_cut(begin, end, P_STOP);
            if (from < end) from = end;
            s++;
        }
        if (from < to) add_cut(from, to, P_TAKEN);
    }
    for (; s < file.nstops; s++)
        add_cut((int64_t)(file.stops[s].begin - file.start), (int64_t)(file.stops[s].end - file.start), P_STOP);
}

static void add_piece(enum piece_type type, uint32_t owner, int64_t start) {
    if (npieces == piece_capacity) fail("internal: more pieces than entries can make");
    piece_start[npieces] = start;
    piece_ref[npieces++] = (uint32_t)type << TYPE_SHIFT | owner;
}

/* What the CPU did from `begin` to `end`, stops taken out. Returns the time that is left. */
static int64_t emit(enum piece_type type, uint32_t owner, int64_t begin, int64_t end) {
    int64_t net = 0;
    if (end < begin) refuse("two entries overlap at %+" PRId64 " cycles from the window's start", begin);
    while (begin < end) {
        while (cut_at < ncuts && cuts[cut_at].end <= begin) cut_at++;
        const struct cut *cut = cut_at < ncuts && cuts[cut_at].begin < end ? &cuts[cut_at] : NULL;
        if (cut && cut->begin <= begin) {
            const int64_t to = cut->end < end ? cut->end : end;
            add_piece(cut->type, 0, begin);
            begin = to;
            continue;
        }
        const int64_t to = cut ? cut->begin : end;
        add_piece(type, owner, begin);
        net += to - begin;
        begin = to;
    }
    return net;
}

/* The server read its clock at `t`, so it ran. */
static void check_running(int64_t t) {
    static uint32_t at;
    while (at < ncuts && cuts[at].end <= t) at++;
    if (at < ncuts && cuts[at].begin + CUT_EDGE_CYCLES < t && t + CUT_EDGE_CYCLES < cuts[at].end)
        refuse("the server read its clock %" PRId64 " cycles into a stretch of %" PRId64 " in which %s", t - cuts[at].begin,
               cuts[at].end - cuts[at].begin,
               cuts[at].type == P_STOP ? "the whole machine is said to have stood still" : "its CPU is said to be taken");
}

/* ---- Connections ---- */

/* Octets of the stream up to `end` came with `frame`, and could be read once `taken` was in. */
struct segment { uint64_t end; uint32_t frame, taken; };
struct early { uint64_t begin, end; uint32_t frame; };
struct connection {
    uint32_t fd, slot, first;
    uint64_t accepted0;          /* octets accepted before its first entry here */
    uint64_t accepted, served;   /* full positions so far */
    int64_t newest;              /* latest arrival among the octets looked at */
    bool fin;
    bool inside_frame;           /* the last request ended before its frame did */
    struct segment *segments;    /* not yet served, a ring */
    uint32_t segment_capacity, head, nsegments;
    struct early *early;
    uint32_t early_capacity, nearly;
    uint32_t *kept, kept_capacity, nkept; /* requests whose answers wait in the application's buffer */
    uint32_t held, held_after, held_writes; /* held answers after that round, writes since */
};
static struct connection *connections;
static uint32_t nconnections;
static uint32_t *by_fd, *by_slot;

static uint64_t accepted_position(uint32_t first, uint32_t next, uint64_t read) {
    return read + (uint64_t)(int64_t)(int32_t)(next - (first + (uint32_t)read));
}

static void set_up_connection(struct connection *c, uint32_t fd, uint32_t slot, uint32_t first, uint32_t next,
                              uint64_t read, uint64_t served) {
    c->fd = fd, c->slot = slot, c->first = first;
    c->accepted0 = c->accepted = accepted_position(first, next, read);
    c->served = served;
    c->newest = INT64_MIN;
    c->held_after = NONE;
    if (fd >= SBL_FDS || slot >= SBL_F_LONG) refuse("connection fd %" PRIu32 ", slot %" PRIu32 " doesn't fit the entries", fd, slot);
    if (served > read || read > c->accepted)
        refuse("connection fd %" PRIu32 " served %" PRIu64 " octets, read %" PRIu64 ", accepted %" PRIu64, fd, served, read,
               c->accepted);
}

static void set_up_connections(void) {
    uint32_t opened = 0;
    for (uint32_t i = 0; i < file.nx; i++) opened += file.x[i].kind == SBL_X_OPENED;
    connections = allocate((uint64_t)file.nconn_start + opened, sizeof(*connections));
    by_fd = malloc(SBL_FDS * sizeof(*by_fd));
    by_slot = malloc((SBL_F_LONG + 1) * sizeof(*by_slot));
    if (!by_fd || !by_slot) fail("no memory");
    memset(by_fd, 0xFF, SBL_FDS * sizeof(*by_fd));
    memset(by_slot, 0xFF, (SBL_F_LONG + 1) * sizeof(*by_slot));
    for (uint32_t i = 0; i < file.nconn_start; i++) {
        const struct sbl_conn *row = &file.conn_start[i];
        set_up_connection(&connections[i], row->fd, row->slot, row->first, row->next, row->read, row->served);
        if (by_fd[row->fd] != NONE || by_slot[row->slot] != NONE)
            refuse("fd %" PRIu32 " or slot %" PRIu32 " is twice in the table of connections", row->fd, row->slot);
        by_fd[row->fd] = by_slot[row->slot] = i;
    }
    nconnections = file.nconn_start;
    for (uint32_t i = 0; i < file.nx; i++) {
        const struct sbl_x *x = &file.x[i];
        if (x->kind == SBL_X_OPENED)
            set_up_connection(&connections[nconnections++], x->arg & 0xFFFF, x->arg >> 16, (uint32_t)x->a,
                              (uint32_t)(x->a >> 32), x->b, x->c);
    }
}

/* Openings and closings before a place of F, or before a request: each stream has its own view of the connections. */
struct openings { uint32_t x, next; bool requests; };
static struct openings openings_f = {0, 0, false}, openings_s = {0, 0, true};

static void follow_openings(struct openings *o, uint64_t before) {
    uint32_t *map = o->requests ? by_fd : by_slot;
    for (; o->x < file.nx; o->x++) {
        const struct sbl_x *x = &file.x[o->x];
        if ((o->requests ? x->served : x->place) > before) return;
        if (x->kind != SBL_X_OPENED && x->kind != SBL_X_CLOSED) continue;
        const uint32_t key = o->requests ? x->arg & 0xFFFF : x->arg >> 16;
        if (x->kind == SBL_X_OPENED) {
            if (map[key] != NONE) refuse("fd %" PRIu32 " or its slot was opened while in use", x->arg & 0xFFFF);
            map[key] = file.nconn_start + o->next++;
            continue;
        }
        if (key >= (o->requests ? SBL_FDS : SBL_F_LONG) || map[key] == NONE)
            refuse("fd %" PRIu32 " was closed, but isn't open", x->arg & 0xFFFF);
        const struct connection *c = &connections[map[key]];
        const uint64_t accepted = accepted_position((uint32_t)x->a, (uint32_t)(x->a >> 32), x->b);
        if (o->requests ? c->served != x->c : c->accepted != accepted)
            refuse("positions of fd %" PRIu32 " differ at its closing: %s", c->fd, o->requests ? "requests" : "frames");
        map[key] = NONE;
    }
}

static void add_segment(struct connection *c, uint64_t end, uint32_t frame, uint32_t taken) {
    if (c->nsegments == c->segment_capacity) {
        const uint32_t old = c->segment_capacity;
        c->segments = grow(c->segments, &c->segment_capacity, sizeof(*c->segments));
        for (uint32_t i = 0; i < c->head; i++) c->segments[old + i] = c->segments[i]; /* capacity doubled */
    }
    c->segments[(c->head + c->nsegments++) & (c->segment_capacity - 1)] = (struct segment){end, frame, taken};
}

static struct segment *segment_at(struct connection *c, uint32_t i) {
    return &c->segments[(c->head + i) & (c->segment_capacity - 1)];
}

/* `frame` holds [begin, end) of the stream, and after it ntcp expects `next`. */
static void accept_octets(struct connection *c, uint32_t frame, uint64_t begin, uint64_t end, uint64_t next) {
    if (c->fin) refuse("fd %" PRIu32 " got data after the end of its stream", c->fd);
    uint64_t at = c->accepted;
    if (begin <= at && end > at) {
        at = end < next ? end : next;
        add_segment(c, at, frame, frame);
    }
    while (at < next) {
        const struct early *found = NULL;
        for (uint32_t i = 0; i < c->nearly && !found; i++)
            if (c->early[i].begin <= at && c->early[i].end > at) found = &c->early[i];
        if (!found) {
            if (at + 1 != next) /* one number without an octet is the FIN's */
                refuse("fd %" PRIu32 ": ntcp went from %" PRIu64 " to %" PRIu64 " over octets that no frame brought: entries are missing, or a "
                       "gap was open when the window began", c->fd, at, next);
            c->fin = true;
            break;
        }
        at = found->end < next ? found->end : next;
        add_segment(c, at, found->frame, frame);
    }
    c->accepted = next;
    uint32_t left = 0;
    for (uint32_t i = 0; i < c->nearly; i++)
        if (c->early[i].end > next) c->early[left++] = c->early[i];
    c->nearly = left;
}

static uint32_t held_open, late_frames;

/* F's words from `from` to `to`, logged after round `round` began; the round ended at `end`. */
static void take_frames(uint32_t round, uint32_t from, uint32_t to, int64_t end) {
    static uint32_t hint_card, hint_tsc;
    const double card_end = interpolate(clocks.tsc, clocks.card, (double)end, &hint_tsc);
    const uint64_t ticks_end = clocks.card0 + (uint64_t)(int64_t)llround(card_end);
    const double ticks_per_cycle = (double)file.h->card_hz / (double)file.h->tsc_hz;
    const int32_t early_limit = (int32_t)(clocks.tolerance * ticks_per_cycle) + 2;

    round_frame[round] = nframes;
    for (uint32_t at = from; at < to;) {
        const uint64_t w = file.f[at];
        const uint64_t place = file.h->f_place_start + at;
        const bool is_long = SBL_F_SLOT(w) == SBL_F_LONG;
        const uint64_t w1 = is_long && to - at >= SBL_F_LONG_WORDS ? file.f[at + 1] : 0;
        const uint64_t w2 = is_long && to - at >= SBL_F_LONG_WORDS ? file.f[at + 2] : 0;
        if (is_long && to - at < SBL_F_LONG_WORDS) refuse("a long entry of F at %" PRIu32 " is cut by the next round", at);
        follow_openings(&openings_f, place);
        const uint32_t slot = is_long ? SBL_F_LONG_SLOT(w1) : SBL_F_SLOT(w);
        if (by_slot[slot] == NONE) refuse("F's entry at %" PRIu32 " names slot %" PRIu32 ", which isn't open", at, slot);
        struct connection *c = &connections[by_slot[slot]];
        const uint32_t expected = c->first + (uint32_t)c->accepted;
        if (is_long && (SBL_F_LONG_RESERVED(w1) || w2 >> 32 || SBL_F_LONG_OCTETS(w) == 0))
            refuse("F's long entry at %" PRIu32 " has unknown bits or no octets", at);
        at += is_long ? SBL_F_LONG_WORDS : 1;
        if (is_long && SBL_F_LONG_HELD(w1)) {
            if (SBL_F_STAMP(w) || SBL_F_LONG_IN_ORDER(w1) || w2) refuse("a held answer of fd %" PRIu32 " with a frame's fields", c->fd);
            if (c->held_after != round) c->held_after = round, c->held = 0, c->held_writes = 0;
            c->held++, held_open++;
            continue;
        }

        if (SBL_F_STAMP(w) == 0) refuse("a frame of fd %" PRIu32 " has no stamp of the card", c->fd);
        const int32_t since_end = (int32_t)(SBL_F_STAMP(w) - (uint32_t)ticks_end);
        if (since_end > early_limit)
            refuse("a frame of fd %" PRIu32 " arrived %.0f ns after the end of the round that took it", c->fd,
                   since_end / (double)file.h->card_hz * 1e9);
        const uint64_t ticks = ticks_end + (uint64_t)(int64_t)since_end;
        int64_t arrival = llround(interpolate(clocks.card, clocks.tsc, (double)(int64_t)(ticks - clocks.card0), &hint_card));
        if (arrival > end) arrival = end, late_frames++; /* within the clock pairs' own error */
        const uint32_t frame = nframes++;
        frame_arrival[frame] = arrival;
        frame_round[frame] = round;

        if (!is_long) {
            const uint16_t octets = (uint16_t)(SBL_F_END(w) - (uint16_t)expected);
            if (octets == 0 || octets > file.h->max_frame_data)
                refuse("fd %" PRIu32 " after %" PRIu64 " octets: a frame in order ends %u octets on; the same octets were accepted "
                       "twice in order, or entries are missing", c->fd, c->accepted, octets);
            accept_octets(c, frame, c->accepted, c->accepted + octets, c->accepted + octets);
            continue;
        }
        const uint32_t octets = SBL_F_LONG_OCTETS(w);
        const int32_t offset = (int32_t)(SBL_F_LONG_SEQ(w1) - expected), step = (int32_t)(SBL_F_LONG_NEXT(w2) - expected);
        const uint64_t begin = c->accepted + (uint64_t)(int64_t)offset;
        if (octets > file.h->max_frame_data) refuse("a frame of fd %" PRIu32 " with %" PRIu32 " octets", c->fd, octets);
        if (step < 0) refuse("fd %" PRIu32 ": the next expected octet went back by %" PRId32, c->fd, -step);
        if (SBL_F_LONG_IN_ORDER(w1) && offset < 0)
            refuse("fd %" PRIu32 " after %" PRIu64 " octets: the same octets were accepted twice in order", c->fd, c->accepted);
        if (SBL_F_LONG_IN_ORDER(w1) ? offset != 0 : offset == 0)
            refuse("fd %" PRIu32 " after %" PRIu64 " octets: a long entry's order doesn't fit, entries are missing", c->fd, c->accepted);
        if (step > 0) {
            accept_octets(c, frame, begin, begin + octets, c->accepted + (uint64_t)step);
        } else if (offset > 0) {
            if (c->nearly == c->early_capacity) c->early = grow(c->early, &c->early_capacity, sizeof(*c->early));
            c->early[c->nearly++] = (struct early){begin, begin + octets, frame};
        } /* else ntcp didn't take it: it comes again */
    }
    if (nframes - round_frame[round] > SBL_R_FRAMES(file.r[round]))
        refuse("round %" PRIu32 " received %" PRIu32 " frames, but F has %" PRIu32 " with data for it", round,
               SBL_R_FRAMES(file.r[round]), nframes - round_frame[round]);
}

/* ---- Matching requests ---- */

static uint32_t unaligned, unknown_arrival;

static struct connection *serve(uint32_t request) {
    const uint64_t w = file.s[request];
    follow_openings(&openings_s, request);
    if (by_fd[SBL_S_FD(w)] == NONE) refuse("request %" PRIu32 " is of fd %u, which isn't open", request, SBL_S_FD(w));
    struct connection *c = &connections[by_fd[SBL_S_FD(w)]];
    const uint16_t octets = (uint16_t)(SBL_S_END(w) - (uint16_t)c->served);
    if (octets == 0) refuse("request %" PRIu32 " of fd %" PRIu32 " has no octets", request, c->fd);
    const uint64_t begin = c->served, end = c->served + octets;
    c->served = end;
    if (end > c->accepted)
        refuse("a request of fd %" PRIu32 " ends at octet %" PRIu64 ", but frames brought only %" PRIu64, c->fd, end, c->accepted);

    while (c->nsegments && segment_at(c, 0)->end <= begin) c->head = (c->head + 1) & (c->segment_capacity - 1), c->nsegments--;
    request_frame[request] = NONE;
    if (end <= c->accepted0) { /* it came before the window */
        unknown_arrival++;
        return c;
    }
    uint32_t n = 0, last_in = NONE;
    const struct segment *seg;
    do {
        if (n == c->nsegments) fail("internal: accepted octets without a segment");
        seg = segment_at(c, n++);
        if (frame_arrival[seg->frame] > c->newest) c->newest = frame_arrival[seg->frame];
        if (last_in == NONE || frame_arrival[seg->frame] >= frame_arrival[last_in]) last_in = seg->frame;
    } while (seg->end < end);
    const uint32_t shares = c->inside_frame || seg->end != end ? SHARES_FRAME : 0;
    c->inside_frame = seg->end != end;
    unaligned += c->inside_frame;
    request_frame[request] = last_in | shares;
    const bool before_window = begin < c->accepted0; /* a part of it, not the last one to come */
    if (n == 1 && seg->taken == seg->frame && c->newest <= frame_arrival[last_in] && !before_window) return c;

    if (nspecials == special_capacity) specials = grow(specials, &special_capacity, sizeof(*specials));
    struct special *s = &specials[nspecials];
    *s = (struct special){last_in, seg->taken, nown_frames, 0, c->newest, before_window};
    request_frame[request] = nspecials++ | SPECIAL | shares;
    for (uint32_t i = 0; i < n; i++) {
        const uint32_t frame = segment_at(c, i)->frame;
        bool known = false;
        for (uint32_t j = 0; j < s->nown; j++) known |= own_frames[s->own + j] == frame;
        if (known) continue;
        if (nown_frames == own_capacity) own_frames = grow(own_frames, &own_capacity, sizeof(*own_frames));
        own_frames[nown_frames++] = frame;
        s->nown++;
    }
    return c;
}

/* ---- First pass: entries to pieces ---- */

/* Written answers that haven't left, by their place in written_request. Any flush takes the staged ones; a held one is
 * only staged by a later round. */
struct answers { uint32_t *at, count, capacity; };
static struct answers staged, held;
static uint32_t flush_bits, held_answers, last_round = NONE;

static void write_answer(uint32_t request, struct answers *to) {
    if (request_frame[request] == NONE) return; /* it isn't counted: its arrival is unknown */
    if (to->count == to->capacity) to->at = grow(to->at, &to->capacity, sizeof(*to->at));
    to->at[to->count++] = nwritten;
    written_request[nwritten] = request;
    written_piece[nwritten] = npieces;
    handed_piece[nwritten++] = NONE;
}

/* The connection's kept answers left the application in one write, its last piece is laid out. */
static void write_answers(struct connection *c) {
    bool is_held = false;
    if (c->held && c->held_after == last_round) {
        if (++c->held_writes > c->held) refuse("fd %" PRIu32 " wrote twice between two rounds, and one answer was held: which?", c->fd);
        is_held = true;
        held_open--;
    }
    for (uint32_t i = 0; i < c->nkept; i++) write_answer(c->kept[i], is_held ? &held : &staged);
    if (is_held) held_answers += c->nkept;
    c->nkept = 0;
}

/* The turn of `request` is over. */
static void end_turn(struct connection *c, uint32_t request, int64_t at) {
    if (details) details[request].work_end = at;
    if (c->nkept == c->kept_capacity) c->kept = grow(c->kept, &c->kept_capacity, sizeof(*c->kept));
    c->kept[c->nkept++] = request;
    if (!SBL_S_KEPT(file.s[request])) write_answers(c);
}

/* These left before the next piece begins. */
static void hand_over(struct answers *answers) {
    for (uint32_t i = 0; i < answers->count; i++) handed_piece[answers->at[i]] = npieces;
    answers->count = 0;
}

/* One stream's times, unwrapped by themselves and by the full times that rare entries give. */
struct unwrapped { const uint64_t *words; const char *name; uint32_t count, next, x; int64_t time; bool requests; };

static void unwrap(struct unwrapped *u) {
    if (u->next == u->count) return;
    int64_t base = u->time;
    for (; u->x < file.nx; u->x++) {
        const struct sbl_x *x = &file.x[u->x];
        if ((u->requests ? x->served : x->rounds) > u->next) break;
        const int64_t t = (int64_t)(x->tsc - file.start);
        if (t < base)
            refuse("rare entry %" PRIu32 " is %" PRId64 " cycles older than the entry of %s it follows", u->x, base - t, u->name);
        base = t;
    }
    const uint32_t gap = (uint32_t)u->words[u->next] - (uint32_t)(file.start + (uint64_t)base);
    if (gap >= HALF_TURN)
        refuse("entry %" PRIu32 " of %s comes %" PRIu32 " cycles after the last known time: a full time is missing, or the times "
               "aren't in order", u->next, u->name, gap);
    u->time = base + gap;
}

static void check_rare_entries(void) {
    const struct sbl_x *last = NULL;
    for (uint32_t i = 0; i < file.nx; i++) {
        const struct sbl_x *x = &file.x[i];
        if (x->kind < SBL_X_TIME || x->kind > SBL_X_CLOSED) refuse("rare entry %" PRIu32 " has the unknown kind %" PRIu32, i, x->kind);
        if (x->tsc < file.start || x->tsc > file.h->window_end) refuse("rare entry %" PRIu32 " is outside the window", i);
        if (x->served > file.ns || x->rounds > file.nr || x->place < file.h->f_place_start || x->place > file.h->f_place_end)
            refuse("rare entry %" PRIu32 " counts more entries than there are", i);
        if (last && (x->served < last->served || x->rounds < last->rounds || x->place < last->place || x->tsc < last->tsc))
            refuse("rare entries %" PRIu32 " and %" PRIu32 " aren't in order", i - 1, i);
        if (x->kind == SBL_X_FREEING && (x->a <= x->tsc || x->a > file.h->window_end))
            refuse("the freeing at rare entry %" PRIu32 " doesn't end after it begins", i);
        if (x->kind == SBL_X_EMPTY_TURN && x->arg >> 18) refuse("the turn at rare entry %" PRIu32 " has unknown bits", i);
        if (x->kind == SBL_X_ROUND_END && x->arg != SBL_CALL_READ && x->arg != SBL_CALL_WRITE)
            refuse("the round at rare entry %" PRIu32 " ran in neither a read nor a write", i);
        last = x;
    }
}

static const struct sbl_x *next_timed(uint32_t *at) {
    while (*at < file.nx && file.x[*at].kind != SBL_X_FREEING && file.x[*at].kind != SBL_X_EMPTY_TURN) ++*at;
    return *at < file.nx ? &file.x[*at] : NULL;
}

enum activity { A_START, A_ROUND, A_POLL, A_TURN, A_SYS, A_BEHIND_READ };

static void lay_out(void) {
    struct unwrapped s = {file.s, "S", file.ns, 0, 0, 0, true}, r = {file.r, "R", file.nr, 0, 0, 0, false};
    uint32_t x_timed = 0, x_end = 0, owner = 0, at_word = 0, round_words = 0;
    struct connection *turn = NULL;
    enum activity doing = A_START;
    int64_t since = 0, began = 0;
    int64_t net = 0; /* of the turn or round under way */

    unwrap(&s);
    unwrap(&r);
    if (r.time != 0 || (uint32_t)file.r[0] != (uint32_t)file.start || SBL_R_INSIDE(file.r[0]))
        refuse("the window doesn't begin with the start of a round");
    for (;;) {
        const struct sbl_x *x = next_timed(&x_timed);
        const int64_t ts = s.next < s.count ? s.time : INT64_MAX, tr = r.next < r.count ? r.time : INT64_MAX;
        const int64_t tx = x ? (int64_t)(x->tsc - file.start) : INT64_MAX;
        const bool over = ts == INT64_MAX && tr == INT64_MAX && tx == INT64_MAX;
        const int64_t t = over ? file.length : ts < tr ? (ts < tx ? ts : tx) : (tr < tx ? tr : tx);
        if (ts != INT64_MAX && ts == tr)
            refuse("request %" PRIu32 " begins on the clock read of round %" PRIu32 ": its mark took the round's time, not its own",
                   s.next, r.next);
        if (tx != INT64_MAX && (tx == ts || tx == tr))
            refuse("two entries begin at the same cycle, %+" PRId64 " from the window's start", t);
        if (t > file.length) refuse("an entry %" PRId64 " cycles after the window's end", t - file.length);
        const bool is_round = !over && t == tr, is_request = !over && t == ts, is_free = !over && t == tx && x->kind == SBL_X_FREEING;
        const uint64_t rw = is_round ? file.r[r.next] : 0;
        const struct sbl_x *end = NULL;
        if (is_round && SBL_R_INSIDE(rw)) {
            while (x_end < file.nx && file.x[x_end].kind != SBL_X_ROUND_END) x_end++;
            end = x_end < file.nx ? &file.x[x_end++] : NULL;
            if (!end || end->rounds != r.next + 1 || (int64_t)(end->tsc - file.start) <= t)
                refuse("round %" PRIu32 " ran inside a call, but its end isn't recorded", r.next);
        }
        const bool interrupts = is_free || (end && end->arg == SBL_CALL_WRITE); /* the turn goes on behind it */
        if (!over) check_running(t);

        /* What went on until now. */
        const uint32_t before = npieces;
        switch (doing) {
        case A_START: break;
        case A_BEHIND_READ:
            if (t != since) refuse("%" PRId64 " cycles behind a round inside a read belong to no turn", t - since);
            break;
        case A_ROUND:
            net += emit(P_ROUND, owner, since, t);
            break;
        case A_POLL:
            emit(is_round && !end ? P_IDLE : over ? P_IDLE : P_EMPTY, 0, since, t);
            break;
        case A_TURN: net += emit(P_TURN, owner, since, t); break;
        case A_SYS: emit(P_SYS, 0, since, t); break;
        }
        if (interrupts && doing != A_TURN && doing != A_SYS)
            refuse("%s at %+" PRId64 " cycles from the window's start is in no turn", is_free ? "a freeing" : "a round inside a write", t);
        if (net > UINT32_MAX) refuse("a turn or round of %" PRId64 " cycles", net);
        if (over && doing != A_POLL && (t - began) * 1000 > file.length * COUNTER_PER_MILLE)
            refuse("the last step runs %" PRId64 " cycles until the window's end and isn't idle: the steps don't add up to the window",
                   t - began);
        if (doing == A_ROUND || doing == A_POLL) {
            for (uint32_t p = npieces; p > before; p--)
                if (piece_type(p - 1) == P_ROUND) { piece_ref[p - 1] |= PIECE_LAST; break; }
            round_net[last_round] = (uint32_t)net;
            take_frames(last_round, at_word, at_word + round_words, t);
            at_word += round_words;
        }
        if (doing == A_TURN) {
            request_net[owner] = (uint32_t)net;
            if (!interrupts) end_turn(turn, owner, t);
        }
        if (doing == A_SYS && turn && !interrupts) write_answers(turn);
        if (over) break;

        since = t;
        if (is_free) {
            const int64_t until = (int64_t)(x->a - file.start);
            emit(P_FREE, 0, t, until);
            since = until;
            x_timed++;
            continue;
        }
        if (is_request) {
            if (SBL_S_FLUSHED(file.s[s.next])) flush_bits++, hand_over(&staged);
            doing = A_TURN, owner = s.next, net = 0, began = t;
            turn = serve(owner);
            if (details) details[owner] = (struct detail){turn->fd, turn->served, t, 0};
            s.next++;
            unwrap(&s);
            continue;
        }
        if (!is_round) {
            if (x->arg & SBL_X_FLUSHED) flush_bits++, hand_over(&staged);
            doing = A_SYS, net = 0, began = t;
            turn = NULL;
            if (x->arg & SBL_X_WROTE_KEPT) {
                follow_openings(&openings_s, s.next);
                const uint32_t fd = x->arg & 0xFFFF;
                turn = fd < SBL_FDS && by_fd[fd] != NONE ? &connections[by_fd[fd]] : NULL;
                if (!turn || !turn->nkept) refuse("rare entry %" PRIu32 " wrote kept answers of fd %" PRIu32 ", which has none", x_timed, fd);
            }
            x_timed++;
            continue;
        }

        const uint32_t round = r.next++;
        if (held_open) refuse("%" PRIu32 " held answers fit no write before round %" PRIu32, held_open, round);
        if (SBL_R_FLUSHED(rw)) flush_bits++, hand_over(&staged), hand_over(&held);
        const uint16_t place = SBL_R_PLACE(rw);
        if (place != (uint16_t)(file.h->f_place_start + at_word))
            refuse("round %" PRIu32 " begins at another place of F than the round before it left", round);
        round_words = r.next < r.count ? (uint16_t)(SBL_R_PLACE(file.r[r.next]) - place) : file.nf_words - at_word;
        if (round_words > file.nf_words - at_word) refuse("round %" PRIu32 " reaches beyond the end of F", round);
        round_piece[round] = npieces;
        last_round = round;
        unwrap(&r);
        if (!end) {
            doing = SBL_R_FRAMES(rw) ? A_ROUND : A_POLL;
            owner = round, net = 0, began = t;
            if (doing == A_POLL && round_words && SBL_F_SLOT(file.f[at_word]) != SBL_F_LONG)
                refuse("round %" PRIu32 " received nothing, but F has frames for it", round);
            continue;
        }
        const int64_t until = (int64_t)(end->tsc - file.start);
        const uint32_t first = npieces;
        round_net[round] = SBL_R_FRAMES(rw) ? (uint32_t)emit(P_ROUND, round, t, until) : 0;
        if (!SBL_R_FRAMES(rw)) emit(P_EMPTY, 0, t, until);
        for (uint32_t p = npieces; p > first; p--)
            if (piece_type(p - 1) == P_ROUND) { piece_ref[p - 1] |= PIECE_LAST; break; }
        take_frames(round, at_word, at_word + round_words, until);
        at_word += round_words;
        since = until;
        if (end->arg == SBL_CALL_READ) doing = A_BEHIND_READ, began = until;
    }
    piece_start[npieces] = file.length;
    round_frame[file.nr] = nframes;
    if (held_open) refuse("%" PRIu32 " held answers fit no write before the window's end", held_open);
    if (at_word != file.nf_words) refuse("%" PRIu32 " words of F belong to no round", file.nf_words - at_word);
}

static void check_positions(void) {
    follow_openings(&openings_f, file.h->f_place_end);
    follow_openings(&openings_s, file.ns);
    uint32_t open = 0;
    for (uint32_t fd = 0; fd < SBL_FDS; fd++) open += by_fd[fd] != NONE;
    if (open != file.nconn_end) refuse("%" PRIu32 " connections are open at the window's end, its table has %" PRIu32, open, file.nconn_end);
    for (uint32_t i = 0; i < file.nconn_end; i++) {
        const struct sbl_conn *row = &file.conn_end[i];
        const uint32_t id = row->fd < SBL_FDS ? by_fd[row->fd] : NONE;
        if (id == NONE || row->slot >= SBL_F_LONG || by_slot[row->slot] != id || connections[id].first != row->first)
            refuse("fd %" PRIu32 " of the table at the window's end isn't an open connection", row->fd);
        by_fd[row->fd] = NONE; /* so that a second row for it is refused */
        const uint64_t accepted = accepted_position(row->first, row->next, row->read);
        if (accepted != connections[id].accepted)
            refuse("fd %" PRIu32 ": frames lead to octet %" PRIu64 " at the window's end, ntcp says %" PRIu64, row->fd,
                   connections[id].accepted, accepted);
        if (row->served != connections[id].served)
            refuse("fd %" PRIu32 ": requests lead to octet %" PRIu64 " at the window's end, the application says %" PRIu64, row->fd,
                   connections[id].served, row->served);
    }
}

static uint64_t received_frames;

static void check_counts(int64_t expected_unaligned) {
    for (uint32_t i = 0; i < file.nr; i++) received_frames += SBL_R_FRAMES(file.r[i]);
    check_counter("frames with data", nframes, SBL_DATA_FRAMES);
    check_counter("frames received by rounds", received_frames, SBL_RECEIVED);
    check_counter("requests", file.ns, SBL_REQUESTS);
    if (flush_bits > counted(SBL_FLUSHES) || (flush_bits == 0 && counted(SBL_FLUSHES)))
        refuse("%" PRIu32 " entries say that answers left, but ntcp counts %" PRIu64 " flushes", flush_bits, counted(SBL_FLUSHES));
    if (llabs((int64_t)unaligned - expected_unaligned) * 1000 > (int64_t)file.ns * COUNTER_PER_MILLE)
        refuse("%" PRIu32 " requests don't end where a frame ends, %" PRId64 " are expected (more than 0.1 %% of the requests off)",
               unaligned, expected_unaligned);
    if ((uint64_t)late_frames * 1000 > (uint64_t)nframes * COUNTER_PER_MILLE)
        refuse("%" PRIu32 " frames arrived after their round's end by the clock pairs", late_frames);
}

/* ---- The order of arrival ---- */

/* Places in that order: each frame, then the requests whose arrival is the frame's. From 1; requests that came before
 * the window are first. */
static uint32_t *frame_order, *request_order, norder;

static int by_arrival(const void *a, const void *b) {
    const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    if (frame_arrival[x] != frame_arrival[y]) return frame_arrival[x] < frame_arrival[y] ? -1 : 1;
    return x < y ? -1 : x > y;
}

static uint32_t own_frame(uint32_t request) {
    const uint32_t f = request_frame[request];
    return f == NONE ? NONE : f & SPECIAL ? specials[f & FRAME_MASK].frame : f & FRAME_MASK;
}

static void order_arrivals(void) {
    uint32_t *sorted = allocate(nframes, sizeof(*sorted)), *seen = allocate(nframes, sizeof(*seen));
    for (uint32_t i = 0; i < nframes; i++) sorted[i] = i;
    /* One receive queue: out of order only here and there. Sort just those stretches. */
    for (uint32_t i = 1; i < nframes; i++) {
        if (frame_arrival[i] >= frame_arrival[sorted[i - 1]]) continue;
        uint32_t from = i, to = i + 1;
        int64_t most = frame_arrival[sorted[i - 1]], least = frame_arrival[i];
        while (to < nframes && (frame_arrival[to] < most || to == i)) {
            if (frame_arrival[to] < least) least = frame_arrival[to];
            to++;
        }
        while (from > 0 && frame_arrival[sorted[from - 1]] > least) from--;
        qsort(sorted + from, to - from, sizeof(*sorted), by_arrival);
        i = to - 1;
    }
    frame_order = allocate(nframes, sizeof(*frame_order));
    request_order = allocate(file.ns, sizeof(*request_order));
    for (uint32_t i = 0; i < file.ns; i++) {
        if (request_frame[i] == NONE) request_order[i] = ++norder;
        else seen[own_frame(i)]++;
    }
    for (uint32_t i = 0; i < nframes; i++) {
        if (i && by_arrival(&sorted[i - 1], &sorted[i]) >= 0) fail("internal: arrivals aren't in order");
        frame_order[sorted[i]] = ++norder;
        norder += seen[sorted[i]];
        seen[sorted[i]] = 0;
    }
    for (uint32_t i = 0; i < file.ns; i++)
        if (request_frame[i] != NONE) request_order[i] = frame_order[own_frame(i)] + ++seen[own_frame(i)];
    free(sorted);
    free(seen);
}

/* Work done so far, by the place of the frame or request it was for. */
static uint64_t *tree, tree_sum;

static void add_work(uint32_t at, uint64_t work) {
    tree_sum += work;
    for (uint32_t i = at; i <= norder; i += i & -i) tree[i] += work;
}

static uint64_t work_behind(uint32_t at) {
    uint64_t sum = tree_sum;
    for (uint32_t i = at; i; i &= i - 1) sum -= tree[i];
    return sum;
}

/* ---- Second and third pass: each request's parts ---- */

enum part {
    EXEC_RECEIVE, EXEC_OWN, QUEUE_EARLIER, BATCH_LATER, BATCH_ANSWER, QUEUE_NO_DATA, SYSTEM_FREEING, SYSTEM_OTHER, WAIT_POLL,
    WAIT_MISSING, WAIT_ANSWER, PREEMPTION, STOP, PARTS
};
static const char *const PART_NAMES[PARTS] = {
    "execution.receive", "execution.own_turn", "queueing.earlier_requests", "queueing.batching.later_requests",
    "queueing.batching.answer_waits", "queueing.frames_without_data", "queueing.system.freeing", "queueing.system.other",
    "waiting.poll", "waiting.missing_octets", "waiting.answer_held_while_idle", "preemption", "machine_stopped"};

/* Time by type up to a moment, and the shares of frames without data in the rounds that ended by then. */
struct sums { int64_t by[P_TYPES]; uint64_t no_data; };
#define MARK_EVERY 64
static struct sums *marks; /* before every 64th piece */

static uint32_t frames_of(uint32_t round) { return SBL_R_FRAMES(file.r[round]); }
static uint32_t data_frames_of(uint32_t round) { return round_frame[round + 1] - round_frame[round]; }
static uint64_t share_of(uint32_t round) {
    const uint32_t k = frames_of(round);
    return k ? ((uint64_t)round_net[round] << FRACTION) / k : 0;
}

static void add_piece_to(struct sums *sums, uint32_t p) {
    sums->by[piece_type(p)] += piece_length(p);
    if (piece_ref[p] & PIECE_LAST) {
        const uint32_t round = piece_owner(p);
        sums->no_data += share_of(round) * (frames_of(round) - data_frames_of(round));
    }
}

static void mark_sums(void) {
    struct sums now = {0};
    marks = allocate((uint64_t)npieces / MARK_EVERY + 1, sizeof(*marks));
    for (uint32_t p = 0; p < npieces; p++) {
        if (p % MARK_EVERY == 0) marks[p / MARK_EVERY] = now;
        add_piece_to(&now, p);
    }
    if (npieces % MARK_EVERY == 0) marks[npieces / MARK_EVERY] = now;
}

/* Everything before `t`, which lies in piece `p`. */
static struct sums sums_at(uint32_t p, int64_t t) {
    struct sums sums = marks[p / MARK_EVERY];
    for (uint32_t i = p / MARK_EVERY * MARK_EVERY; i < p; i++) add_piece_to(&sums, i);
    if (p < npieces) sums.by[piece_type(p)] += t - piece_start[p];
    return sums;
}

/* The piece that `t` lies in, looked for from `near`. */
static uint32_t find_piece(int64_t t, uint32_t near) {
    uint32_t step = 1, low = near, high = near;
    while (piece_start[low] > t) {
        high = low;
        low = low > step ? low - step : 0;
        step *= 2;
    }
    if (low == high) {
        while (high < npieces && piece_start[high + 1] <= t) high++;
        return high;
    }
    while (high - low > 1) {
        const uint32_t middle = low + (high - low) / 2;
        if (piece_start[middle] <= t) low = middle;
        else high = middle;
    }
    return low;
}

/* The round under way at `t` in piece `p`, stops inside it included, or NONE. */
static uint32_t round_at(uint32_t p) {
    uint32_t q = p;
    while (q < npieces && (piece_type(q) == P_STOP || piece_type(q) == P_TAKEN)) q++;
    if (q == npieces || piece_type(q) != P_ROUND) return NONE;
    return round_piece[piece_owner(q)] <= p ? piece_owner(q) : NONE;
}

struct life {
    int64_t arrival, complete, end;
    uint32_t taken; /* the round after which the application could have it */
    bool during_round, over_frames, shares_frame, waited; /* cut a round; several own frames; waited behind its write */
    int64_t total;
    uint64_t parts[PARTS]; /* 1/1024 cycles */
};

static bool is_own(const uint32_t *own, uint32_t nown, uint32_t frame) {
    for (uint32_t i = 0; i < nown; i++)
        if (own[i] == frame) return true;
    return false;
}

/* Work for later requests that was done from `from` until `to` (in piece `last`). */
static uint64_t later_work_between(uint32_t order, int64_t from, int64_t to, uint32_t last) {
    uint64_t sum = 0;
    for (uint32_t p = find_piece(from, last); p <= last && p < npieces; p++) {
        if (piece_type(p) == P_TURN && request_order[piece_owner(p)] > order) {
            const int64_t begin = piece_start[p] > from ? piece_start[p] : from;
            const int64_t end = piece_start[p + 1] < to ? piece_start[p + 1] : to;
            if (end > begin) sum += (uint64_t)(end - begin) << FRACTION;
        }
        if ((piece_ref[p] & PIECE_LAST) && piece_start[p + 1] <= to) {
            const uint32_t round = piece_owner(p);
            for (uint32_t f = round_frame[round]; f < round_frame[round + 1]; f++)
                if (frame_order[f] > order) sum += share_of(round);
        }
    }
    return sum;
}

/* Takes `amount` off four parts in proportion to their sizes, as far as they go; returns what is left. */
static int64_t take_off(int64_t amount, const int64_t parts[4], int64_t taken[4]) {
    const int64_t sum = parts[0] + parts[1] + parts[2] + parts[3];
    int64_t size = sum, left = amount < sum ? amount : sum;
    const int64_t rest = amount - left;
    for (int i = 0; i < 4 && size > 0; i++) {
        const int64_t part = (int64_t)((__int128)left * parts[i] / size);
        taken[i] += part, left -= part, size -= parts[i];
    }
    return rest;
}

/* The parts of `request`, whose answer was written where the pieces summed up in `now` end, before piece `written`, and
 * left before piece `handed`. */
static void split(uint32_t request, uint32_t written, uint32_t handed, const struct sums *now, struct life *life) {
    const int64_t end = piece_start[written];
    uint32_t frame = request_frame[request] & FRAME_MASK, taken = frame, nown = 1;
    const uint32_t *own = &frame;
    const struct special *special = NULL;
    if (request_frame[request] & SPECIAL) {
        special = &specials[frame];
        frame = special->frame, taken = special->taken;
        own = own_frames + special->own, nown = special->nown;
    }
    const uint32_t order = request_order[request], round = frame_round[taken];
    *life = (struct life){.arrival = frame_arrival[frame], .taken = round, .end = piece_start[handed],
                          .over_frames = nown > 1 || (special && special->before_window), .shares_frame = (request_frame[request] & SHARES_FRAME) != 0,
                          .waited = handed != written};
    life->complete = special ? special->complete : life->arrival;
    if (life->complete < life->arrival || life->complete > end) fail("internal: request %" PRIu32 " lives backwards", request);

    /* From here on it can go on. */
    const int64_t from = life->complete;
    const uint32_t p = find_piece(from, round_piece[round]);
    const struct sums then = sums_at(p, from);
    int64_t by[P_TYPES];
    for (int i = 0; i < P_TYPES; i++) by[i] = now->by[i] - then.by[i];

    int64_t later = (int64_t)work_behind(order);
    if (from > life->arrival) later -= (int64_t)later_work_between(order, life->arrival, from, p);
    int64_t no_data = (int64_t)(now->no_data - then.no_data);
    int64_t receive = 0;
    const uint32_t under_way = round_at(p);
    for (uint32_t i = 0; i < nown; i++)
        if (frame_round[own[i]] == under_way || round_piece[frame_round[own[i]]] > p) receive += (int64_t)share_of(frame_round[own[i]]);
    const int64_t own_turn = (int64_t)request_net[request] << FRACTION;
    int64_t earlier = ((by[P_TURN] + by[P_ROUND]) << FRACTION) - own_turn - receive - no_data - later;

    if (under_way != NONE) {
        life->during_round = true;
        /* It came while this round ran, and what the round had done by then isn't in its life. That was work for the
         * frames that were there already, those without data among them; only if the division by K makes these too
         * small for it, for the others as well. */
        int64_t gone = 0;
        for (uint32_t q = round_piece[under_way]; q <= p; q++)
            if (piece_type(q) == P_ROUND) gone += (q == p ? from : piece_start[q + 1]) - piece_start[q];
        gone <<= FRACTION;
        const int64_t share = (int64_t)share_of(under_way);
        int64_t there[4] = {0}, coming[4] = {0}; /* for earlier, later, no data, own: in the order of `taken_off` */
        for (uint32_t f = round_frame[under_way]; f < round_frame[under_way + 1]; f++) {
            const int whose = is_own(own, nown, f) ? 3 : frame_order[f] > order ? 1 : 0;
            (frame_arrival[f] < from ? there : coming)[whose] += share;
        }
        there[2] = share * (frames_of(under_way) - data_frames_of(under_way));
        /* What the division by K leaves over is counted with the earlier ones. */
        there[0] += ((int64_t)round_net[under_way] << FRACTION) - share * frames_of(under_way);
        int64_t taken_off[4] = {0};
        const int64_t rest = take_off(gone, there, taken_off);
        if (take_off(rest, coming, taken_off) != 0) fail("internal: round %" PRIu32 " did more than it did", under_way);
        earlier += gone - taken_off[0];
        later -= taken_off[1];
        no_data -= taken_off[2];
        receive -= taken_off[3];
    }
    if (earlier < 0 || later < 0 || no_data < 0 || receive < 0)
        fail("internal: request %" PRIu32 " has a part below zero (earlier %" PRId64 ", later %" PRId64 ", without data %" PRId64
             ", receive %" PRId64 ")", request, earlier, later, no_data, receive);

    int64_t poll = by[P_IDLE], system = by[P_SYS] + by[P_EMPTY];
    if (by[P_EMPTY] && round_piece[round] > p) { /* before the round that took it, an empty round saw nothing */
        const int64_t missed = sums_at(round_piece[round], piece_start[round_piece[round]]).by[P_EMPTY] - then.by[P_EMPTY];
        poll += missed;
        system -= missed;
    }
    /* From the write until the answer leaves, whoever the CPU works for: its answer waits for a batch. */
    int64_t batch = 0, idle = 0;
    if (handed != written) {
        const struct sums left = sums_at(handed, life->end);
        for (int i = 0; i < P_TYPES; i++) {
            const int64_t cycles = left.by[i] - now->by[i];
            if (i == P_STOP || i == P_TAKEN) by[i] += cycles;
            else if (i == P_IDLE || i == P_EMPTY) idle += cycles;
            else batch += cycles;
        }
    }
    uint64_t *parts = life->parts;
    parts[EXEC_RECEIVE] = (uint64_t)receive;
    parts[EXEC_OWN] = (uint64_t)own_turn;
    parts[QUEUE_EARLIER] = (uint64_t)earlier;
    parts[BATCH_LATER] = (uint64_t)later;
    parts[BATCH_ANSWER] = (uint64_t)batch << FRACTION;
    parts[QUEUE_NO_DATA] = (uint64_t)no_data;
    parts[SYSTEM_FREEING] = (uint64_t)by[P_FREE] << FRACTION;
    parts[SYSTEM_OTHER] = (uint64_t)system << FRACTION;
    parts[WAIT_POLL] = (uint64_t)poll << FRACTION;
    parts[WAIT_MISSING] = (uint64_t)(from - life->arrival) << FRACTION;
    parts[WAIT_ANSWER] = (uint64_t)idle << FRACTION;
    parts[PREEMPTION] = (uint64_t)by[P_TAKEN] << FRACTION;
    parts[STOP] = (uint64_t)by[P_STOP] << FRACTION;
    life->total = life->end - life->arrival;
    uint64_t sum = 0;
    for (int i = 0; i < PARTS; i++) sum += parts[i];
    if (sum != (uint64_t)life->total << FRACTION) fail("internal: the parts of request %" PRIu32 " don't add up", request);
}

struct group { uint64_t low, high, count; unsigned __int128 total, parts[PARTS]; };
static uint64_t *totals, ntotals;
static uint32_t came_before, left_after, during_round, over_frames, shares_frame, waited, missing_octets;

/* All requests into `groups`, each into those that take its total. The first walk also keeps the totals. */
static void walk(struct group *groups, int ngroups, bool first, FILE *requests) {
    struct sums now = {0};
    struct life life;
    uint32_t p = 0;
    memset(tree, 0, ((size_t)norder + 1) * sizeof(*tree));
    tree_sum = 0;
    for (uint32_t i = 0; i < nwritten; i++) {
        for (; p < written_piece[i]; p++) {
            add_piece_to(&now, p);
            if (piece_type(p) == P_TURN) add_work(request_order[piece_owner(p)], (uint64_t)piece_length(p) << FRACTION);
            if (piece_ref[p] & PIECE_LAST) {
                const uint32_t round = piece_owner(p);
                const uint64_t share = share_of(round);
                for (uint32_t f = round_frame[round]; f < round_frame[round + 1]; f++) add_work(frame_order[f], share);
            }
        }
        const uint32_t request = written_request[i];
        if (frame_arrival[own_frame(request)] < 0) {
            came_before += first;
            continue;
        }
        if (handed_piece[i] == NONE) {
            left_after += first;
            continue;
        }
        split(request, p, handed_piece[i], &now, &life);
        if (first) {
            totals[ntotals++] = (uint64_t)life.total;
            during_round += life.during_round, over_frames += life.over_frames, shares_frame += life.shares_frame;
            waited += life.waited, missing_octets += life.complete > life.arrival;
        }
        for (int g = 0; g < ngroups; g++) {
            if ((uint64_t)life.total < groups[g].low || (uint64_t)life.total > groups[g].high) continue;
            groups[g].count++;
            groups[g].total += (uint64_t)life.total;
            for (int j = 0; j < PARTS; j++) groups[g].parts[j] += life.parts[j];
        }
        if (requests) {
            const struct detail *d = &details[request];
            fprintf(requests, "%" PRIu32 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64, d->fd, d->end,
                    file.start + (uint64_t)life.arrival, file.start + (uint64_t)piece_start[round_piece[life.taken]],
                    file.start + (uint64_t)d->work_start, file.start + (uint64_t)d->work_end, file.start + (uint64_t)life.end);
            for (int j = 0; j < PARTS; j++) fprintf(requests, ",%.3f", (double)life.parts[j] / (1 << FRACTION));
            fputc('\n', requests);
        }
    }
}

/* ---- The table ---- */

static void sift_down(uint64_t *a, uint64_t root, uint64_t n) {
    for (uint64_t child; (child = 2 * root + 1) < n; root = child) {
        if (child + 1 < n && a[child] < a[child + 1]) child++;
        if (a[root] >= a[child]) return;
        const uint64_t t = a[root];
        a[root] = a[child], a[child] = t;
    }
}

/* Puts the k-th smallest of a[low, high) at its place, smaller ones before it and larger ones behind it. */
static uint64_t select_kth(uint64_t *a, uint64_t low, uint64_t high, uint64_t k) {
    for (int depth = 0; high - low > 1; depth++) {
        if (depth == 200) { /* pivots that don't help: sort what is left */
            const uint64_t n = high - low;
            for (uint64_t i = n / 2; i--;) sift_down(a + low, i, n);
            for (uint64_t i = n; i-- > 1;) {
                const uint64_t t = a[low];
                a[low] = a[low + i], a[low + i] = t;
                sift_down(a + low, 0, i);
            }
            break;
        }
        const uint64_t x = a[low], y = a[low + (high - low) / 2], z = a[high - 1];
        const uint64_t pivot = x < y ? (y < z ? y : x < z ? z : x) : (x < z ? x : y < z ? z : y);
        uint64_t less = low, at = low, more = high;
        while (at < more) {
            const uint64_t v = a[at];
            if (v < pivot) a[at++] = a[less], a[less++] = v;
            else if (v > pivot) a[at] = a[--more], a[more] = v;
            else at++;
        }
        if (k < less) high = less;
        else if (k >= more) low = more;
        else break;
    }
    return a[k];
}

/* The smallest total that at least `per_million` of all requests don't exceed. */
static uint64_t quantile(uint64_t per_million) {
    uint64_t rank = (ntotals * per_million + 999999) / 1000000;
    if (rank == 0) rank = 1;
    return select_kth(totals, 0, ntotals, rank - 1);
}

static double share(const struct group *g, enum part from, enum part to) {
    unsigned __int128 sum = 0;
    for (enum part i = from; i <= to; i++) sum += g->parts[i];
    return (double)sum / (double)(1 << FRACTION) / (double)g->total;
}

static void write_row(FILE *out, const char *name, const struct group *groups, enum part from, enum part to) {
    fputs(name, out);
    for (int g = 0; g < 3; g++) {
        if (from == PREEMPTION && to == PREEMPTION && !(file.h->flags & SBL_TAKEN_RECORDED)) fputs(",not_recorded", out);
        else fprintf(out, ",%.6f", share(&groups[g], from, to));
    }
    fputc('\n', out);
}

static void write_table(FILE *out, const struct group *groups, const uint64_t *quantiles, int64_t expected_unaligned) {
    const double ns = 1e9 / (double)file.h->tsc_hz;
    fputs("name,all,around_p50,around_p99\n", out);
    fprintf(out, "requests,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", groups[0].count, groups[1].count, groups[2].count);
    fputs("mean_ns", out);
    for (int g = 0; g < 3; g++) fprintf(out, ",%.3f", (double)groups[g].total / (double)groups[g].count * ns);
    fprintf(out, "\np50_ns,%.3f,,\np99_ns,%.3f,,\np99.9_ns,%.3f,,\n", (double)quantiles[0] * ns, (double)quantiles[1] * ns,
            (double)quantiles[2] * ns);
    write_row(out, "share.execution", groups, EXEC_RECEIVE, EXEC_OWN);
    write_row(out, "share.queueing", groups, QUEUE_EARLIER, SYSTEM_OTHER);
    write_row(out, "share.waiting", groups, WAIT_POLL, WAIT_ANSWER);
    write_row(out, "share.preemption", groups, PREEMPTION, PREEMPTION);
    write_row(out, "share.machine_stopped", groups, STOP, STOP);
    write_row(out, "share.queueing.batching", groups, BATCH_LATER, BATCH_ANSWER);
    write_row(out, "share.queueing.system", groups, SYSTEM_FREEING, SYSTEM_OTHER);
    /* ntcp polls its card: no interrupt works for a request. A stack with interrupts needs entries of its own. */
    fputs("share.queueing.interrupt,0,0,0\n", out);
    for (enum part i = 0; i < PREEMPTION; i++) {
        char name[64];
        snprintf(name, sizeof(name), "share.%s", PART_NAMES[i]);
        write_row(out, name, groups, i, i);
    }
    const struct { const char *name; double value; } checks[] = {
        {"window_s", (double)file.length * ns / 1e9},
        {"requests_served", file.ns},
        {"requests_left_out_arrived_before_window", (double)unknown_arrival + came_before},
        {"requests_left_out_answered_after_window", (double)left_after + (file.ns - unknown_arrival - nwritten)},
        {"requests_off_counter", (double)file.ns - (double)counted(SBL_REQUESTS)},
        {"data_frames", nframes},
        {"data_frames_off_counter", (double)nframes - (double)counted(SBL_DATA_FRAMES)},
        {"frames_received", (double)received_frames},
        {"frames_received_off_counter", (double)received_frames - (double)counted(SBL_RECEIVED)},
        {"rounds", file.nr},
        {"requests_not_ending_with_a_frame", unaligned},
        {"requests_not_ending_with_a_frame_expected", (double)expected_unaligned},
        {"requests_over_several_frames", over_frames},
        {"requests_sharing_a_frame", shares_frame},
        {"requests_that_arrived_during_a_round", during_round},
        {"requests_with_octets_missing_in_front", missing_octets},
        {"requests_whose_answer_waited_after_its_write", waited},
        {"answers_held", held_answers},
        {"entries_with_a_flush", flush_bits},
        {"flushes_counted", (double)counted(SBL_FLUSHES)},
        {"machine_stops", file.nstops},
        {"machine_stop_threshold_ns", (double)file.h->stop_threshold * ns},
        {"clock_pairs", file.npairs},
        {"clock_pair_half_width_max_ns", clocks.tolerance * ns},
        {"clock_pair_off_its_neighbours_max_ns", clocks.residual * ns},
        {"card_clock_off_nominal_ppm", clocks.deviation * 1e6},
        {"frames_after_their_round_within_clock_error", late_frames},
    };
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) fprintf(out, "check.%s,%.12g,,\n", checks[i].name, checks[i].value);
}

/* A new file, so that no table of another recording is left under its name. */
static FILE *create(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    FILE *out = fd < 0 ? NULL : fdopen(fd, "w");
    if (!out) fail("%s: %s", path, strerror(errno));
    return out;
}

static void finish(FILE *out, const char *path) {
    const bool bad = ferror(out) != 0;
    if (fclose(out) != 0 || bad) {
        unlink(path);
        fail("%s: couldn't be written", path);
    }
}

/* Whatever ends the program early takes the requests written so far with it. */
static const char *unfinished;

static void remove_unfinished(void) {
    if (unfinished) unlink(unfinished);
}

static const char USAGE[] =
    "usage: stackbench-latency-split --unaligned N [--requests REQUESTS.csv] RECORD TABLE.csv\n"
    "  --unaligned N  requests that the client sent in one frame with a later one, so that they don't end where\n"
    "                 their frame ends: the check against missing frames needs it\n"
    "  --requests     every request with its times (TSC) and parts (cycles) too\n"
    "Exit status: 0 the table is written, 2 the program failed, 3 the record must not be used.\n";

int main(int argc, char **argv) {
    static const struct option OPTIONS[] = {
        {"unaligned", required_argument, NULL, 'u'}, {"requests", required_argument, NULL, 'r'}, {"help", no_argument, NULL, 'h'}, {0}};
    const char *requests_path = NULL;
    int64_t expected_unaligned = -1;
    for (int c; (c = getopt_long(argc, argv, "", OPTIONS, NULL)) != -1;) {
        char *rest;
        switch (c) {
        case 'u':
            errno = 0;
            expected_unaligned = strtoll(optarg, &rest, 10);
            if (errno || *rest || rest == optarg || expected_unaligned < 0) fail("--unaligned %s: not a count", optarg);
            break;
        case 'r': requests_path = optarg; break;
        case 'h': fputs(USAGE, stdout); return 0;
        default: fputs(USAGE, stderr); return EXIT_FAILED;
        }
    }
    if (argc - optind != 2 || expected_unaligned < 0) {
        fputs(USAGE, stderr);
        return EXIT_FAILED;
    }
    const char *table_path = argv[optind + 1];
    if (access(table_path, F_OK) == 0) fail("%s exists already", table_path);

    open_file(argv[optind]);
    check_header();
    check_rare_entries();
    check_pairs();
    lay_out_cuts();
    set_up_connections();

    piece_capacity = file.ns + file.nr + 3 * file.nx + 3 * ncuts + 16;
    piece_start = allocate((uint64_t)piece_capacity + 1, sizeof(*piece_start));
    piece_ref = allocate(piece_capacity, sizeof(*piece_ref));
    round_frame = allocate((uint64_t)file.nr + 1, sizeof(*round_frame));
    round_piece = allocate(file.nr, sizeof(*round_piece));
    round_net = allocate(file.nr, sizeof(*round_net));
    frame_arrival = allocate(file.nf_words, sizeof(*frame_arrival));
    frame_round = allocate(file.nf_words, sizeof(*frame_round));
    request_frame = allocate(file.ns, sizeof(*request_frame));
    request_net = allocate(file.ns, sizeof(*request_net));
    written_request = allocate(file.ns, sizeof(*written_request));
    written_piece = allocate(file.ns, sizeof(*written_piece));
    handed_piece = allocate(file.ns, sizeof(*handed_piece));
    if (requests_path) details = allocate(file.ns, sizeof(*details));

    lay_out();
    check_positions();
    check_counts(expected_unaligned);

    order_arrivals();
    tree = allocate((uint64_t)norder + 1, sizeof(*tree));
    mark_sums();
    totals = allocate(nwritten, sizeof(*totals));

    FILE *requests = requests_path ? create(requests_path) : NULL;
    if (requests) {
        unfinished = requests_path;
        if (atexit(remove_unfinished) != 0) fail("atexit");
        fputs("fd,end,arrival,round,work_start,work_end,handed_over", requests);
        for (int i = 0; i < PARTS; i++) fprintf(requests, ",%s", PART_NAMES[i]);
        fputc('\n', requests);
    }
    struct group groups[3] = {{.low = 0, .high = UINT64_MAX}};
    walk(groups, 1, true, requests);
    if (requests) finish(requests, requests_path);
    if (ntotals == 0) refuse("no request both arrived and was answered in the window");
    const uint64_t quantiles[3] = {quantile(500000), quantile(990000), quantile(999000)};
    groups[1].low = quantile(495000), groups[1].high = quantile(505000);
    groups[2].low = quantile(989000), groups[2].high = quantile(991000);
    walk(groups + 1, 2, false, NULL);

    FILE *table = create(table_path);
    write_table(table, groups, quantiles, expected_unaligned);
    finish(table, table_path);
    unfinished = NULL;
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    fprintf(stderr, "stackbench-latency-split: %" PRIu64 " requests, %.1f s of CPU time, %.2f GB of memory at most\n", ntotals,
            (double)(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + (double)(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6,
            (double)usage.ru_maxrss * 1024 / 1e9);
    return 0;
}
