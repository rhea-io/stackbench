// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT

//go:build !fixed

package main

import (
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

func TestOriginalIgnoresSettings(t *testing.T) {
	if packetBufSize != 4<<20 {
		t.Fatalf("packetBufSize = %d, want %d", packetBufSize, 4<<20)
	}
	if !useFIFOQDisc {
		t.Fatal("useFIFOQDisc = false, want true")
	}
	t.Setenv("SB_SET_QDISC", "bogus")
	t.Setenv("SB_SET_PACKET_BUF_SIZE", "bogus")

	stderr := captureStderr(t, func() {
		loadSettings()
	})
	if stderr != "" {
		t.Fatalf("loadSettings printed %q on original build, want empty", stderr)
	}

	link := channel.New(0, 1500, "")
	defer link.Close()
	qdisc, tx := newQDisc(link)
	if qdisc == nil || tx == nil {
		t.Fatalf("newQDisc returned (%v, %v), want non-nil FIFO qdisc and tx", qdisc, tx)
	}
	defer qdisc.Close()

	var got, n int
	stderr = captureStderr(t, func() {
		got, n = checkPacketBufSizes(8<<20, 4<<20)
	})
	if got != 0 || n != 0 || stderr != "" {
		t.Fatalf("checkPacketBufSizes = (%d, %d) stderr %q, want (0, 0) and empty", got, n, stderr)
	}

	stderr = captureStderr(t, func() {
		n = reportSettings(qdisc, 4<<20)
	})
	if n != 0 || stderr != "" {
		t.Fatalf("reportSettings = %d stderr %q, want 0 and empty", n, stderr)
	}
}

func TestOriginalOnVethPrintsNoSettings(t *testing.T) {
	if !onVeth(t) {
		return
	}
	t.Setenv("SB_SET_QDISC", "bogus")
	t.Setenv("SB_SET_PACKET_BUF_SIZE", "bogus")
	got := startOnVeth(t)
	if n := fini(); n != 0 {
		t.Fatalf("fini = %d", n)
	}
	if strings.Contains(got, "sb: setting ") {
		t.Fatalf("original build printed settings: %q", got)
	}
}
