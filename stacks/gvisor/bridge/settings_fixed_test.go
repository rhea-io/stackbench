// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT

//go:build fixed

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func mapLookup(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func envWithout(keys ...string) []string {
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(keys, name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func TestSettingsDefaults(t *testing.T) {
	if !useFIFOQDisc {
		t.Fatal("initial useFIFOQDisc = false, want true")
	}
	if packetBufSize != stockPacketBufSize {
		t.Fatalf("initial packetBufSize = %d, want %d", packetBufSize, stockPacketBufSize)
	}
	if packetBufSet {
		t.Fatal("initial packetBufSet = true, want false")
	}
	cfg, err := parseSettings(mapLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.fifoQDisc || cfg.packetBufSize != 4194304 || cfg.packetBufSet {
		t.Fatalf("defaults %+v, want {fifoQDisc:true packetBufSize:4194304 packetBufSet:false}", cfg)
	}
}

func TestSettingsValidValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want bridgeSettings
	}{
		{"qdisc_fifo", map[string]string{envQDisc: "fifo"}, bridgeSettings{fifoQDisc: true, packetBufSize: 4194304, packetBufSet: false}},
		{"qdisc_none", map[string]string{envQDisc: "none"}, bridgeSettings{fifoQDisc: false, packetBufSize: 4194304, packetBufSet: false}},
		{"buf_min", map[string]string{envPacketBufSize: "2097152"}, bridgeSettings{fifoQDisc: true, packetBufSize: 2097152, packetBufSet: true}},
		{"buf_default", map[string]string{envPacketBufSize: "4194304"}, bridgeSettings{fifoQDisc: true, packetBufSize: 4194304, packetBufSet: true}},
		{"buf_max", map[string]string{envPacketBufSize: "8388608"}, bridgeSettings{fifoQDisc: true, packetBufSize: 8388608, packetBufSet: true}},
		{"buf_mid", map[string]string{envPacketBufSize: "3145728"}, bridgeSettings{fifoQDisc: true, packetBufSize: 3145728, packetBufSet: true}},
		{"both", map[string]string{envQDisc: "none", envPacketBufSize: "8388608"}, bridgeSettings{fifoQDisc: false, packetBufSize: 8388608, packetBufSet: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseSettings(mapLookup(tc.env))
			if err != nil {
				t.Fatalf("parseSettings(%v): %v", tc.env, err)
			}
			if got != tc.want {
				t.Fatalf("parseSettings(%v) = %+v, want %+v", tc.env, got, tc.want)
			}
		})
	}
}

func TestSettingsRefusals(t *testing.T) {
	for _, val := range []string{"", "FIFO", "NONE", "None", " fifo", "fifo ", "none\n", "off", "on", "0", "1", "fq"} {
		_, err := parseSettings(mapLookup(map[string]string{envQDisc: val}))
		if err == nil {
			t.Fatalf("%s=%q accepted, want refusal", envQDisc, val)
		}
		msg := err.Error()
		if !strings.Contains(msg, envQDisc) || !strings.Contains(msg, fmt.Sprintf("%q", val)) {
			t.Fatalf("%s=%q error %q does not name variable and value", envQDisc, val, msg)
		}
	}
	for _, val := range []string{
		"", "0", "1", "2097151", "8388609", "16777216",
		"4M", "4MiB", "-4194304", "+4194304", " 4194304", "4194304 ",
		"0x400000", "4e6", "4_194_304", "4194304.0", "4294967296", "99999999999999999999",
	} {
		_, err := parseSettings(mapLookup(map[string]string{envPacketBufSize: val}))
		if err == nil {
			t.Fatalf("%s=%q accepted, want refusal", envPacketBufSize, val)
		}
		msg := err.Error()
		if !strings.Contains(msg, envPacketBufSize) || !strings.Contains(msg, fmt.Sprintf("%q", val)) {
			t.Fatalf("%s=%q error %q does not name variable and value", envPacketBufSize, val, msg)
		}
	}
}

func TestLoadSettingsExitsOnRefusal(t *testing.T) {
	if os.Getenv("SB_TEST_EXIT_HELPER") != "" {
		initDevice("nonexistent0", "10.0.0.1/24", "")
		return
	}
	for _, tc := range []struct {
		name, key, val string
	}{
		{"qdisc_empty", envQDisc, ""},
		{"qdisc_bad", envQDisc, "bogus"},
		{"qdisc_case", envQDisc, "FIFO"},
		{"buf_empty", envPacketBufSize, ""},
		{"buf_low", envPacketBufSize, "2097151"},
		{"buf_high", envPacketBufSize, "8388609"},
		{"buf_suffix", envPacketBufSize, "4M"},
		{"buf_negative", envPacketBufSize, "-4194304"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/proc/self/exe", "-test.run=^TestLoadSettingsExitsOnRefusal$")
			cmd.Env = append(envWithout(envQDisc, envPacketBufSize),
				"SB_TEST_EXIT_HELPER=1",
				tc.key+"="+tc.val,
			)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("%s=%q: err=%v stderr=%q, want exit status 1", tc.key, tc.val, err, stderr.String())
			}
			text := stderr.String()
			if !strings.Contains(text, tc.key) || !strings.Contains(text, fmt.Sprintf("%q", tc.val)) {
				t.Fatalf("%s=%q: stderr %q does not name variable and value", tc.key, tc.val, text)
			}
		})
	}
}

type scriptedFailLink struct {
	*blockingLink
	err tcpip.Error
}

func (l *scriptedFailLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if l.err != nil {
		return 0, l.err
	}
	return l.blockingLink.WritePackets(pkts)
}

func TestQDiscNoneWritesInlineAndReportsDrops(t *testing.T) {
	t.Cleanup(func() { useFIFOQDisc, packetBufSize, packetBufSet = true, stockPacketBufSize, false })
	t.Setenv(envQDisc, "none")
	t.Setenv(envPacketBufSize, "")
	os.Unsetenv(envPacketBufSize)
	loadSettings()

	blocking := &blockingLink{Endpoint: channel.New(0, 1500, ""), entered: make(chan int, 1), release: make(chan struct{})}
	link := &scriptedFailLink{blockingLink: blocking}
	var releaseOnce sync.Once
	releaseLink := func() {
		releaseOnce.Do(func() {
			blocking.armed.Store(false)
			close(blocking.release)
		})
	}
	defer releaseLink()

	s, n := newStack(nil)
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, tx := newQDisc(link)
	if _, ok := qdisc.(*directQDisc); !ok {
		if qdisc != nil {
			qdisc.Close()
		}
		t.Fatalf("newQDisc with qdisc=none returned %T, want *directQDisc", qdisc)
	}
	if tx == nil {
		t.Fatal("newQDisc with qdisc=none returned nil tx")
	}
	if n := configure(s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		s.Destroy()
		t.Fatal(n)
	}
	register(s, tx, -1)
	t.Cleanup(func() {
		releaseLink()
		registry.Lock()
		initialized := registry.s != nil
		registry.Unlock()
		if initialized {
			fini()
		}
	})

	nicQDisc := reflect.ValueOf(s).Elem().FieldByName("nics").MapIndex(reflect.ValueOf(tcpip.NICID(1))).Elem().FieldByName("qDisc").Elem()
	if got := nicQDisc.Type().String(); got != "*main.directQDisc" {
		t.Fatalf("NIC qdisc %s, want *main.directQDisc", got)
	}

	blocking.armed.Store(true)
	done := make(chan tcpip.Error, 1)
	go func() { done <- sendIPv4(s) }()
	if got := <-blocking.entered; got != 1 {
		t.Fatalf("the link got a batch of %d, want 1", got)
	}
	select {
	case err := <-done:
		t.Fatalf("write returned before the link finished (%v): qdisc was not bypassed", err)
	case <-time.After(50 * time.Millisecond):
	}
	releaseLink()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Failed link writes must still go through txWriter and show up in fini's report.
	link.err = &tcpip.ErrWouldBlock{}
	for i := 0; i < 2; i++ {
		err := sendIPv4(s)
		if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
			t.Fatalf("sendIPv4 %d = %v, want *tcpip.ErrWouldBlock", i, err)
		}
	}
	link.err = &tcpip.ErrClosedForSend{}
	for i := 0; i < 3; i++ {
		err := sendIPv4(s)
		if _, ok := err.(*tcpip.ErrClosedForSend); !ok {
			t.Fatalf("sendIPv4 %d = %v, want *tcpip.ErrClosedForSend", i, err)
		}
	}
	// The NIC counts this one as a full qdisc's, but there is none.
	link.err = &tcpip.ErrNoBufferSpace{}
	if err := sendIPv4(s); err == nil {
		t.Fatal("sendIPv4 succeeded, want *tcpip.ErrNoBufferSpace")
	}

	if got, want := finiTXFields(t), "qdisc_full_dropped=0 tx_write_eagain=2 tx_write_errors=4 tx_write_dropped=6"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}

func probeSocketBufSizes(t *testing.T, req int) (rcv, snd int, forced bool) {
	t.Helper()
	probe, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(probe[0])
	defer unix.Close(probe[1])
	forced = unix.SetsockoptInt(probe[1], unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1) == nil
	var want [2]int
	for i, opt := range []int{unix.SO_RCVBUF, unix.SO_SNDBUF} {
		if forced {
			want[i] = 2 * req
			continue
		}
		if err := unix.SetsockoptInt(probe[0], unix.SOL_SOCKET, opt, req); err != nil {
			t.Fatal(err)
		}
		if want[i], err = unix.GetsockoptInt(probe[0], unix.SOL_SOCKET, opt); err != nil {
			t.Fatal(err)
		}
	}
	return want[0], want[1], forced
}

func TestPacketBufSizeSettingAndCheck(t *testing.T) {
	t.Run("check", func(t *testing.T) {
		t.Cleanup(func() { packetBufSet = false })

		// With SB_SET_PACKET_BUF_SIZE unset, whatever the kernel granted is
		// accepted and the smaller direction, halved, is reported.
		packetBufSet = false
		for _, tc := range []struct {
			rcv, snd, want int
		}{
			{2 * minPacketBufSize, 2 * minPacketBufSize, minPacketBufSize},
			{2 * stockPacketBufSize, 2 * stockPacketBufSize, stockPacketBufSize},
			{2 * maxPacketBufSize, 2 * maxPacketBufSize, maxPacketBufSize},
			{8 << 20, 4 << 20, 2 << 20},
			{4 << 20, 8 << 20, 2 << 20},
			{8 << 20, (8 << 20) + 1, 4 << 20},
			{(8 << 20) + 1, (8 << 20) + 1, 4 << 20},
			{0, 0, 0},
		} {
			var got, n int
			stderr := captureStderr(t, func() { got, n = checkPacketBufSizes(tc.rcv, tc.snd) })
			if n != 0 || got != tc.want || stderr != "" {
				t.Fatalf("unset checkPacketBufSizes(%d, %d) = (%d, %d) stderr %q, want (%d, 0) and empty stderr",
					tc.rcv, tc.snd, got, n, stderr, tc.want)
			}
		}

		// Only with SB_SET_PACKET_BUF_SIZE set are unequal, non-positive or
		// odd sizes an error.
		packetBufSet = true
		for _, want := range []int{minPacketBufSize, stockPacketBufSize, maxPacketBufSize} {
			var got, n int
			stderr := captureStderr(t, func() { got, n = checkPacketBufSizes(2*want, 2*want) })
			if n != 0 || got != want || stderr != "" {
				t.Fatalf("set checkPacketBufSizes(%d, %d) = (%d, %d) stderr %q, want (%d, 0) and empty stderr",
					2*want, 2*want, got, n, stderr, want)
			}
		}
		for _, tc := range []struct {
			rcv, snd int
		}{
			{8 << 20, 4 << 20},
			{4 << 20, 8 << 20},
			{8 << 20, (8 << 20) + 1},
			{0, 0},
			{-2, -2},
			{(8 << 20) + 1, (8 << 20) + 1},
		} {
			var got, n int
			stderr := captureStderr(t, func() { got, n = checkPacketBufSizes(tc.rcv, tc.snd) })
			if n >= 0 || got != 0 || stderr == "" {
				t.Fatalf("set checkPacketBufSizes(%d, %d) = (%d, %d) stderr %q, want failure with message",
					tc.rcv, tc.snd, got, n, stderr)
			}
		}
	})

	t.Run("socketpair", func(t *testing.T) {
		t.Cleanup(func() { useFIFOQDisc, packetBufSize, packetBufSet = true, stockPacketBufSize, false })
		for _, tc := range []struct {
			name   string
			req    int
			setEnv bool
		}{
			{"unset", stockPacketBufSize, false},
			{strconv.Itoa(minPacketBufSize), minPacketBufSize, true},
			{strconv.Itoa(stockPacketBufSize), stockPacketBufSize, true},
			{strconv.Itoa(maxPacketBufSize), maxPacketBufSize, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv(envQDisc, "fifo")
				if tc.setEnv {
					t.Setenv(envPacketBufSize, strconv.Itoa(tc.req))
				} else {
					t.Setenv(envPacketBufSize, "")
					os.Unsetenv(envPacketBufSize)
				}
				loadSettings()
				if packetBufSize != tc.req || packetBufSet != tc.setEnv {
					t.Fatalf("packetBufSize=%d packetBufSet=%v, want (%d, %v)", packetBufSize, packetBufSet, tc.req, tc.setEnv)
				}
				fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fds[0])
				defer unix.Close(fds[1])
				wantRcv, wantSnd, forced := probeSocketBufSizes(t, tc.req)
				var rcv, snd, n int
				captureStderr(t, func() { rcv, snd, n = sizePacketBuffers(fds[0], "test0") })
				if n != 0 {
					t.Fatalf("sizePacketBuffers = %d", n)
				}
				if rcv != wantRcv || snd != wantSnd {
					t.Fatalf("getsockopt (%d, %d), want (%d, %d) (forced %v)", rcv, snd, wantRcv, wantSnd, forced)
				}
				inForce, errNo := checkPacketBufSizes(rcv, snd)
				if !tc.setEnv || wantRcv == wantSnd {
					want := min(wantRcv, wantSnd) / 2
					if errNo != 0 || inForce != want {
						t.Fatalf("checkPacketBufSizes(%d, %d) = (%d, %d), want (%d, 0)", rcv, snd, inForce, errNo, want)
					}
				} else if errNo >= 0 {
					t.Fatalf("checkPacketBufSizes(%d, %d) = (%d, %d), want failure", rcv, snd, inForce, errNo)
				}
			})
		}
	})
}

func TestReportSettingsFormatAndGOGC(t *testing.T) {
	t.Cleanup(func() { useFIFOQDisc = true })
	link := channel.New(0, 1500, "")
	defer link.Close()
	useFIFOQDisc = true
	fifoQDisc, _ := newQDisc(link)
	if fifoQDisc == nil {
		t.Fatal("default newQDisc returned nil")
	}
	defer fifoQDisc.Close()
	useFIFOQDisc = false
	noneQDisc, _ := newQDisc(link)
	useFIFOQDisc = true
	if _, ok := noneQDisc.(*directQDisc); !ok {
		t.Fatalf("none newQDisc returned %T, want *directQDisc", noneQDisc)
	}
	defer noneQDisc.Close()

	prev := debug.SetGCPercent(100)
	defer debug.SetGCPercent(prev)

	for _, tc := range []struct {
		name      string
		qdisc     stack.QueueingDiscipline
		wantQDisc string
		bufSize   int
		gogc      int
	}{
		{"defaults", fifoQDisc, "fifo", stockPacketBufSize, 100},
		{"none_2m_200", noneQDisc, "none", minPacketBufSize, 200},
		{"fifo_8m_400", fifoQDisc, "fifo", maxPacketBufSize, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			debug.SetGCPercent(tc.gogc)
			var n int
			got := captureStderr(t, func() { n = reportSettings(tc.qdisc, tc.bufSize) })
			if n != 0 {
				t.Fatalf("reportSettings = %d, stderr %q", n, got)
			}
			want := fmt.Sprintf("sb: setting qdisc=%s\nsb: setting packet_buf_size=%d\nsb: setting gogc=%d\n",
				tc.wantQDisc, tc.bufSize, tc.gogc)
			if got != want {
				t.Fatalf("stderr %q, want %q", got, want)
			}
		})
	}

	var n int
	stderr := captureStderr(t, func() { n = reportSettings(nil, stockPacketBufSize) })
	if n >= 0 || stderr == "" {
		t.Fatalf("reportSettings(nil) = %d stderr %q, want failure with message", n, stderr)
	}
}

func TestSettingsOnVeth(t *testing.T) {
	if !onVeth(t) {
		return
	}
	t.Cleanup(func() { useFIFOQDisc, packetBufSize, packetBufSet = true, stockPacketBufSize, false })
	prev := debug.SetGCPercent(200)
	defer debug.SetGCPercent(prev)

	for _, tc := range []struct {
		name      string
		qdiscEnv  string
		setQDisc  bool
		bufEnv    string
		setBuf    bool
		wantQDisc string
		reqBuf    int
	}{
		{"defaults", "", false, "", false, "fifo", stockPacketBufSize},
		{"none_default_buf", "none", true, "", false, "none", stockPacketBufSize},
		{"none_8m", "none", true, "8388608", true, "none", maxPacketBufSize},
		{"fifo_2m", "fifo", true, "2097152", true, "fifo", minPacketBufSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setQDisc {
				t.Setenv(envQDisc, tc.qdiscEnv)
			} else {
				t.Setenv(envQDisc, "")
				os.Unsetenv(envQDisc)
			}
			if tc.setBuf {
				t.Setenv(envPacketBufSize, tc.bufEnv)
			} else {
				t.Setenv(envPacketBufSize, "")
				os.Unsetenv(envPacketBufSize)
			}
			wantRcv, wantSnd, _ := probeSocketBufSizes(t, tc.reqBuf)
			if tc.setBuf && wantRcv != wantSnd {
				var n int
				stderr := captureStderr(t, func() { n = initDevice("mux0", "10.0.0.1/24", "") })
				if n >= 0 {
					fini()
					t.Fatalf("initDevice succeeded with differing buffers (%d != %d): %q", wantRcv, wantSnd, stderr)
				}
				return
			}
			got := startOnVeth(t)
			for _, want := range []string{
				fmt.Sprintf("sb: setting qdisc=%s\n", tc.wantQDisc),
				fmt.Sprintf("sb: setting packet_buf_size=%d\n", min(wantRcv, wantSnd)/2),
				"sb: setting gogc=200\n",
			} {
				if !strings.Contains(got, want) {
					t.Fatalf("startOnVeth printed %q, want %q in it", got, want)
				}
			}
			var n int
			drops := captureStderr(t, func() { n = fini() })
			if n != 0 {
				t.Fatalf("fini = %d", n)
			}
			if !strings.Contains(drops, "gvisor: drops ") {
				t.Fatalf("fini printed %q, want 'gvisor: drops ' line", drops)
			}
		})
	}
}
