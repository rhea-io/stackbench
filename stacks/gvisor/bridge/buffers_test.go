package main

import (
	"fmt"
	"math"
	"sync"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// A 32 MiB SO_SNDBUF or SO_RCVBUF takes twice that, as on Linux, and the
// receiver advertises half its buffer (endpoint.go:68-71, 1241-1243), so the
// peer may send 32 MiB unacknowledged. An accepted socket keeps the listener's
// receive buffer (accept.go:205); its send buffer, and the receive buffer of a
// socket without SO_RCVBUF, are auto-tuned up to the same maximum.
func TestBuffersCarry32MiB(t *testing.T) {
	const request = 32 << 20
	setup(t)
	// The probe sees each endpoint's state, by local port, after each segment it handles.
	var probeMu sync.Mutex
	probed := map[uint16]stack.TCPEndpointState{}
	registry.s.AddTCPProbe(func(st *stack.TCPEndpointState) {
		probeMu.Lock()
		probed[st.ID.LocalPort] = *st
		probeMu.Unlock()
	})
	sized := func(s *socket) {
		t.Helper()
		for _, name := range []int{syscall.SO_SNDBUF, syscall.SO_RCVBUF} {
			if n := setIntOption(s, syscall.SOL_SOCKET, name, request); n != 0 {
				t.Fatal(name, n)
			}
			if v, n := getIntOption(s, syscall.SOL_SOCKET, name); n != 0 || v != 2*request {
				t.Fatalf("option %d of a %d B request: %d B (%d), want %d B", name, request, v, n, 2*request)
			}
		}
	}
	_, listener := mustSocket(t, false)
	sized(listener)
	if e := listener.ep.Bind(tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 12346}); e != nil {
		t.Fatal(e)
	}
	if e := listener.ep.Listen(16); e != nil {
		t.Fatal(e)
	}
	c, client := mustSocket(t, false)
	sized(client)
	addr, e := listener.ep.GetLocalAddress()
	if e != nil {
		t.Fatal(e)
	}
	if n := connectSocket(client, addr); n != 0 {
		t.Fatal(n)
	}
	s, _ := acceptSocket(listener)
	if s < 0 {
		t.Fatal(s)
	}
	server, _ := getSocket(s)
	if v, n := getIntOption(server, syscall.SOL_SOCKET, syscall.SO_RCVBUF); n != 0 || v != 2*request {
		t.Fatalf("accepted SO_RCVBUF %d (%d), want the listener's %d", v, n, 2*request)
	}

	// One byte each way: each side then has seen the other's scaled window.
	exchange := func(c, s int) {
		t.Helper()
		for _, d := range [][2]int{{c, s}, {s, c}} {
			if n := send(d[0], [][]byte{[]byte("x")}, 0); n != 1 {
				t.Fatal(n)
			}
			if n := receive(d[1], [][]byte{make([]byte, 1)}, 0); n != 1 {
				t.Fatal(n)
			}
		}
	}
	// await returns the state of the endpoint on port once ready holds for it.
	await := func(port uint16, ready func(stack.TCPEndpointState) bool) stack.TCPEndpointState {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			probeMu.Lock()
			st, ok := probed[port]
			probeMu.Unlock()
			if ok && ready(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("port %d (probed %v): window scale %d, peer window %d B", port, ok, st.Receiver.RcvWndScale, st.Sender.SndWnd)
			}
			time.Sleep(time.Millisecond)
		}
	}
	ports := func(c, s *socket) []uint16 {
		t.Helper()
		var p []uint16
		for _, x := range []*socket{c, s} {
			a, e := x.ep.GetLocalAddress()
			if e != nil {
				t.Fatal(e)
			}
			p = append(p, a.Port)
		}
		return p
	}
	exchange(c, s)
	// A window falls short of half the buffer only by what the receiver held
	// when it sent it (one 1 B segment's memory), rounded down to a 2 KiB scale
	// unit; a 32 MiB buffer would advertise at most 16 MiB.
	const window = request - 64<<10
	for _, port := range ports(client, server) {
		await(port, func(st stack.TCPEndpointState) bool { return st.Sender.SndWnd >= window })
	}

	// Without SO_RCVBUF the handshake offers the scale of the maximum buffer
	// (endpoint.go:3053-3063), which auto-tuning may reach (endpoint.go:1317-1321).
	c, cs, s, ss := pair(t)
	exchange(c, s)
	for _, port := range ports(cs, ss) {
		await(port, func(st stack.TCPEndpointState) bool {
			return st.Receiver.RcvWndScale == uint8(tcp.FindWndScale(2*request)) && math.MaxUint16<<st.Receiver.RcvWndScale >= request
		})
	}

	// Only the maximum moves from netstack's own ranges (protocol.go:519-530).
	var sendRange tcpip.TCPSendBufferSizeRangeOption
	var receiveRange tcpip.TCPReceiveBufferSizeRangeOption
	for _, option := range []tcpip.GettableTransportProtocolOption{&sendRange, &receiveRange} {
		if e := registry.s.TransportProtocolOption(tcp.ProtocolNumber, option); e != nil {
			t.Fatal(e)
		}
	}
	if sendRange != (tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: 2 * request}) ||
		receiveRange != (tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: 2 * request}) {
		t.Fatalf("TCP buffer ranges send %+v receive %+v", sendRange, receiveRange)
	}
}

// fillSendBuffer sends on fd until it takes no more, for as long as the peer's
// stack still acknowledges data, and returns the bytes it took.
func fillSendBuffer(t *testing.T, fd int) int {
	t.Helper()
	chunk := make([]byte, 1<<20)
	total := 0
	for last := time.Now(); time.Since(last) < 300*time.Millisecond; {
		n := send(fd, [][]byte{chunk}, syscall.MSG_DONTWAIT)
		if n > 0 {
			total, last = total+int(n), time.Now()
		} else if n != -int64(syscall.EAGAIN) {
			t.Fatal(n)
		} else {
			time.Sleep(time.Millisecond)
		}
	}
	return total
}

// A fixed send buffer starts at its size and stays there: an accepted connection
// has it although its listener asked for another, a request of the same size on the
// connection, which setIntOption doubles, doesn't raise it, and the application can
// hand over exactly that much beyond what the peer's stack took. Without it a
// connection starts at netstack's 1 MiB, grows with the congestion window, whose
// segments are 64 KiB on loopback, and a request of 32 MiB takes 64.
func TestSendBuffer(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name           string
		fixed          string
		start, doubled int
	}{
		{"default", "", 1 * mib, 64 * mib},
		{"32 MiB", "33554432", 32 * mib, 32 * mib},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fixed != "" {
				fixed, n := fixedSendBuffer(tc.fixed)
				if n != 0 {
					t.Fatal(n)
				}
				if n := setSendBuffer(fixed); n != 0 {
					t.Fatal(n)
				}
				t.Cleanup(func() { sendBuffer = tunedSendBuffer })
			}
			setup(t)
			if n := setSendBuffer(tunedSendBuffer); n != -int(syscall.EBUSY) {
				t.Fatalf("setSendBuffer with a stack running: %d, want EBUSY", n)
			}
			size := func(s *socket) int {
				t.Helper()
				v, n := getIntOption(s, syscall.SOL_SOCKET, syscall.SO_SNDBUF)
				if n != 0 {
					t.Fatal(n)
				}
				return v
			}
			_, client, s, server := pair(t)
			if got := size(server); got != tc.start {
				t.Fatalf("accepted SO_SNDBUF %d, want %d", got, tc.start)
			}
			// What the client's stack holds unread is acknowledged and out of the buffer.
			sent := fillSendBuffer(t, s)
			unread, e := client.ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
			if e != nil {
				t.Fatal(e)
			}
			held := sent - unread
			if got := size(server); held != got || (got > tc.start) != (tc.fixed == "") {
				t.Fatalf("the send buffer holds %d B of SO_SNDBUF %d, which started at %d", held, got, tc.start)
			}
			if n := setIntOption(server, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 32*mib); n != 0 {
				t.Fatal(n)
			}
			if got := size(server); got != tc.doubled {
				t.Fatalf("SO_SNDBUF %d after a request of 32 MiB, want %d", got, tc.doubled)
			}
			if more := fillSendBuffer(t, s); more != tc.doubled-held {
				t.Fatalf("%d B more after a request of 32 MiB, want %d", more, tc.doubled-held)
			}
		})
	}
}

// A send buffer that is no number of bytes netstack can give is refused with a message.
func TestMalformedSendBuffer(t *testing.T) {
	for _, text := range []string{"", "32M", "-33554432", "+33554432", " 33554432", "33554432 ", "0x2000000", "1e6", "4095", "67108865", "4294967296", "99999999999999999999"} {
		var n int
		stderr := captureStderr(t, func() { _, n = fixedSendBuffer(text) })
		want := fmt.Sprintf("gvisor: send buffer %q is not a number of bytes from 4096 to 67108864\n", text)
		if n != -int(syscall.EINVAL) || stderr != want {
			t.Fatalf("fixedSendBuffer(%q) = %d, stderr %q; want EINVAL and %q", text, n, stderr, want)
		}
	}
	for _, size := range []int{4096, 67108864} {
		if got, n := fixedSendBuffer(fmt.Sprint(size)); n != 0 || got.Default != size || got.Max != size {
			t.Fatalf("fixedSendBuffer(%d) = %+v, %d", size, got, n)
		}
	}
}

// The bridge prints the receive queue's frames and the stack's buffer ranges.
func TestReportSizes(t *testing.T) {
	fixed, n := fixedSendBuffer("33554432")
	if n != 0 {
		t.Fatal(n)
	}
	t.Cleanup(func() { sendBuffer = tunedSendBuffer })
	for _, tc := range []struct {
		send tcpip.TCPSendBufferSizeRangeOption
		mode fdbased.PacketDispatchMode
		want string
	}{
		{tunedSendBuffer, fdbased.PacketMMap, "gvisor sizes: rx_queue_frames=1024 send_buffer=1048576 send_buffer_max=67108864 receive_buffer=1048576 receive_buffer_max=67108864 receive_window_max=33554432\n"},
		{fixed, fdbased.PacketMMap, "gvisor sizes: rx_queue_frames=1024 send_buffer=33554432 send_buffer_max=33554432 receive_buffer=1048576 receive_buffer_max=67108864 receive_window_max=33554432\n"},
		{tunedSendBuffer, fdbased.RecvMMsg, "gvisor sizes: rx_queue_frames=none send_buffer=1048576 send_buffer_max=67108864 receive_buffer=1048576 receive_buffer_max=67108864 receive_window_max=33554432\n"},
	} {
		if n := setSendBuffer(tc.send); n != 0 {
			t.Fatal(n)
		}
		s, n := newStack()
		if n != 0 {
			t.Fatal(n)
		}
		got := captureStderr(t, func() { n = reportSizes(tc.mode, s) })
		s.Destroy()
		if n != 0 || got != tc.want {
			t.Fatalf("reportSizes = %d, printed %q, want %q", n, got, tc.want)
		}
	}
}
