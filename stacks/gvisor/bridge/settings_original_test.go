// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT

//go:build !fixed

package main

import "testing"

func TestOriginalPrintsNoSettings(t *testing.T) {
	t.Setenv("SB_SET_QDISC", "bogus")
	t.Setenv("SB_SET_PACKET_BUF_SIZE", "bogus")
	if got := captureStderr(t, func() {
		loadSettings()
		reportSettings(nil, 4<<20)
	}); got != "" {
		t.Fatalf("original build printed %q", got)
	}
}
