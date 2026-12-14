package main

import (
	"math"
	"sync"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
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
