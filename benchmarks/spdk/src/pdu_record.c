/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* The memory and the file of the PDU records (spdk/pdu_record.h). SB_PDUS names the file, or /dev/null to record and
 * discard. Without it nothing is recorded. The file is the eight bytes "SBPDUS", the number of records and the records.
 * Any error at the start ends the process. */
#include "spdk/pdu_record.h"

#define GUARD 4096
#define BYTES ((size_t)1 << 30) /* 44 M records: 11 M writes with R2T */

void pdu_record_start(unsigned owners);
int pdu_record_finish(void);

static struct spdk_pdu_record *records;
static const char *path;

static void require(int ok, const char *what)
{
    if (ok) return;
    fprintf(stderr, "pdu_record: %s, SB_PDUS=%s: %s\n", what, path, strerror(errno));
    _exit(1); /* exit handlers could wait for stack threads that still run */
}

/* Before the reactors start. Records come from one of them alone, so the target must have one owner. */
void pdu_record_start(unsigned owners)
{
    path = getenv("SB_PDUS");
    if (!path) return;
    errno = EINVAL;
    require(owners == 1, "recording needs --owners 1");
    /* Prefault exactly the records' pages. The last page stays inaccessible: a full buffer faults there. */
    void *map = mmap(NULL, BYTES + GUARD, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(map != MAP_FAILED, "mmap");
    require(!mprotect(map, BYTES, PROT_READ | PROT_WRITE), "mprotect");
    require(!madvise(map, BYTES, MADV_POPULATE_WRITE), "prefault");
    records = g_spdk_pdu_record = map;
}

/* After the reactors stopped. 0, or -1 with the reason on stderr. */
int pdu_record_finish(void)
{
    if (!records) return 0;
    const uint64_t count = g_spdk_pdu_record - records;
    g_spdk_pdu_record = NULL;
    FILE *out = fopen(path, "we");
    int failed = !out || fwrite("SBPDUS\0", 8, 1, out) != 1 || fwrite(&count, sizeof count, 1, out) != 1
        || fwrite(records, sizeof *records, count, out) != count;
    if (out && fclose(out)) failed = 1;
    fprintf(stderr, "pdu_record: valid=%s records=%" PRIu64 " SB_PDUS=%s%s%s\n", failed ? "false" : "true", count, path,
            failed ? ": " : "", failed ? strerror(errno) : "");
    return failed ? -1 : 0;
}
