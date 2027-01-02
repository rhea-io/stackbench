// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT

//go:build fixed

package main

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type failLink struct {
	*channel.Endpoint
	err tcpip.Error
}

func (l *failLink) WritePackets(stack.PacketBufferList) (int, tcpip.Error) { return 0, l.err }

func TestQDiscNoneCountsFailedWrites(t *testing.T) {
	t.Cleanup(func() { useFIFOQDisc, packetBufSize = true, stockPacketBufSize })
	t.Setenv(envQDisc, "none")
	loadSettings()
	link := &failLink{Endpoint: channel.New(0, 1500, "")}
	s, n := newStack(nil)
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		s.Destroy()
		t.Fatal(n)
	}
	register(s, tx, -1)
	for _, err := range []tcpip.Error{&tcpip.ErrWouldBlock{}, &tcpip.ErrNoBufferSpace{}} {
		link.err = err
		if got := sendIPv4(s); got == nil || got.String() != err.String() {
			t.Fatalf("sendIPv4 = %v, want %v", got, err)
		}
	}
	if got, want := finiTXFields(t), "qdisc_full_dropped=0 tx_write_eagain=1 tx_write_errors=1 tx_write_dropped=2"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}

func TestLoadSettingsExitsOnRefusal(t *testing.T) {
	if os.Getenv("SB_TEST_EXIT_HELPER") != "" {
		loadSettings()
		return
	}
	for _, tc := range []struct{ key, val string }{{envQDisc, "bogus"}, {envPacketBufSize, "4M"}} {
		t.Run(tc.key, func(t *testing.T) {
			cmd := exec.Command("/proc/self/exe", "-test.run=^TestLoadSettingsExitsOnRefusal$")
			cmd.Env = append(os.Environ(), "SB_TEST_EXIT_HELPER=1", tc.key+"="+tc.val)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			var exitErr *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(stderr.String(), tc.key) {
				t.Fatalf("%s=%q: err=%v stderr=%q", tc.key, tc.val, err, stderr.String())
			}
		})
	}
}

func TestSettingsArriveAndPrint(t *testing.T) {
	if !onVeth(t) {
		return
	}
	debug.SetGCPercent(200)
	got := startOnVeth(t)
	fini()
	// The kernel may grant less than the default size here.
	for _, want := range []string{"sb: setting qdisc=fifo\n", "sb: setting packet_buf_size=", "sb: setting gogc=200\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("stderr %q missing %q", got, want)
		}
	}
	t.Setenv(envQDisc, "none")
	t.Setenv(envPacketBufSize, "65536")
	got = startOnVeth(t)
	fini()
	if want := "sb: setting qdisc=none\nsb: setting packet_buf_size=65536\nsb: setting gogc=200\n"; !strings.Contains(got, want) {
		t.Fatalf("stderr %q missing %q", got, want)
	}
}
