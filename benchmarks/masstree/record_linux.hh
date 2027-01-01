// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
//
// What mtd's marks (record.hh) and the Linux recorder (record_linux.cc) share. The entries' bits are those of
// deps/latency-record. The loader (launch/record/linux_record.c) maps the struct and reads it by offset.
#pragma once

#include <stdint.h>

// Every field but `wanted` belongs to the one owner's thread; the loader reads the positions.
struct ntcp_mux_record {
    uint64_t on;         // the window is open
    uint64_t read_clock; // the TSC at which this turn's first read call began; 0: this turn has read nothing.
                         // A round's start and the entry for the turn clear it
    uint64_t reserved;
    uint64_t* s;         // NTCP_MUX_RECORD_S words, one per entry
    uint64_t s_at;       // words of S stored, raised after each entry
    uint64_t reserved2[2];
    uint64_t r_at, x_at; // as s_at, for the rounds (R) and the rare events (X)
    uint64_t requests;   // served so far, handshakes not counted, as of the owner's last loop pass
    uint64_t s_last;     // the full TSC of the last S entry
    // The loader asks for the window here: `on` follows at the owner's next loop pass.
    uint64_t wanted __attribute__((aligned(128)));
} __attribute__((aligned(128)));

#define NTCP_MUX_RECORD_S (1u << 16) // words of S's ring, a power of two

extern "C" {
extern struct ntcp_mux_record ntcp_mux_record;

// A rare entry (X) whose first word is `what`; the recorder adds the entries written before it.
void ntcp_mux_record_rare(uint64_t what, uint64_t tsc, uint64_t a);

// Connection `fd` was accepted, or is about to be closed after mtd took `served` octets out of its buffer as requests.
// Called whether the window is open or not.
void ntcp_mux_record_opened(int fd);
void ntcp_mux_record_closed(int fd, uint64_t served);

// `wanted` differs from `on`: opens or closes the window, between two rounds.
void ntcp_mux_record_switch();

// 0 if the recorder is off or its file is complete, else nonzero (told on stderr).
int ntcp_mux_record_finish();
}
