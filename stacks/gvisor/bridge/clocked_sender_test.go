//go:build bridge_test

package main

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// stillClock stands still until advance moves it, so no timer of its stack depends on
// how busy the host is.
type stillClock struct {
	mu     sync.Mutex
	now    time.Duration
	tick   time.Duration                 // added at each reading, or segments sent in a row have one time
	timers map[*stillTimer]time.Duration // the running ones, with the time each fires at
}

type stillTimer struct {
	c *stillClock
	f func()
}

func (c *stillClock) read() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stillClock) Now() time.Time { return time.Unix(0, 0).Add(c.read()) }

func (c *stillClock) NowMonotonic() tcpip.MonotonicTime {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += c.tick
	return tcpip.MonotonicTime{}.Add(c.now)
}

func (c *stillClock) AfterFunc(d time.Duration, f func()) tcpip.Timer {
	t := &stillTimer{c: c, f: f}
	t.Reset(d)
	return t
}

func (t *stillTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	_, running := t.c.timers[t]
	delete(t.c.timers, t)
	return running
}

// Reset runs a timer without a delay at once, as any clock does: the neighbor cache
// sends from such timers.
func (t *stillTimer) Reset(d time.Duration) {
	if d <= 0 {
		t.Stop()
		go t.f()
		return
	}
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	t.c.timers[t] = t.c.now + d
}

// advance moves the clock by d and runs the timers due on the way, each at its time and
// in the caller's goroutine: what they send is counted when advance returns.
func (c *stillClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := c.now + d
	for {
		var next *stillTimer
		for t, at := range c.timers {
			if at <= end && (next == nil || at < c.timers[next]) {
				next = t
			}
		}
		if next == nil {
			break
		}
		c.now = max(c.now, c.timers[next])
		delete(c.timers, next)
		c.mu.Unlock()
		next.f()
		c.mu.Lock()
	}
	c.now = end
}

// holdData keeps the data segments, and a FIN, from the link: no socket buffer decides
// which of them are lost.
type holdData struct {
	stack.LinkWriter
	data chan []byte
}

func (h holdData) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for i, pkt := range pkts.AsSlice() {
		view := pkt.ToView()
		frame := bytes.Clone(view.AsSlice())
		view.Release()
		if header.Ethernet(frame).Type() == header.IPv4ProtocolNumber {
			seg := header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload())
			if len(seg.Payload()) > 0 || seg.Flags().Contains(header.TCPFlagFin) {
				h.data <- frame
				continue
			}
		}
		var one stack.PacketBufferList
		one.PushBack(pkt)
		if _, err := h.LinkWriter.WritePackets(one); err != nil {
			return i, err
		}
	}
	return pkts.Len(), nil
}

// fullQueue refuses data segments while full is set, as the send queue does without room.
type fullQueue struct {
	stack.QueueingDiscipline
	full *atomic.Bool
}

func (q fullQueue) WritePacket(pkt *stack.PacketBuffer) tcpip.Error {
	if q.full.Load() && pkt.Data().Size() > 0 {
		return &tcpip.ErrNoBufferSpace{}
	}
	return q.QueueingDiscipline.WritePacket(pkt)
}

// clockedSender is a connection whose sender's stack runs on a stillClock. The sender's
// data segments reach the peer only through deliver, everything else passes at once: a
// segment never delivered is lost.
type clockedSender struct {
	t      *testing.T
	clock  *stillClock
	s      *stack.Stack
	ep     tcpip.Endpoint
	peer   tcpip.Endpoint
	data   chan []byte             // the data segments sent, and a FIN
	states chan tcp.TCPSenderState // after each segment the sender handled
	peerFD int
	full   atomic.Bool        // the send queue refuses data segments
	ownFD  int                // a frame written here reaches the sender
	state  tcp.TCPSenderState // after the last acknowledgement
	excess int                // the most segments transfer saw under way beyond the congestion window
}

func newClockedSender(t *testing.T, mtu int) *clockedSender {
	t.Helper()
	c := &clockedSender{
		t:      t,
		clock:  &stillClock{now: time.Hour, timers: make(map[*stillTimer]time.Duration)},
		data:   make(chan []byte, 4096),
		states: make(chan tcp.TCPSenderState, 4096),
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	// As newStack makes it, but with the clock.
	c.s = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolProbe(func(st *tcp.TCPEndpointState) { c.states <- st.Sender })}, HandleLocal: true, Clock: c.clock})
	link := newPairLink(t, fds[0], mtu, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	qdisc, _ := newQDisc(holdData{link, c.data})
	if n := configure(c.s, link, fullQueue{qdisc, &c.full}, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	a := fdLink{s: c.s, fd: fds[0], peerFD: fds[1]}
	b := newFDLink(t, mtu, net.HardwareAddr{2, 0, 0, 0, 0, 2}, "10.0.0.2/24", nil)
	c.peerFD, c.ownFD = b.peerFD, a.peerFD
	// One acknowledgement per segment, at once.
	delayed := tcpip.TCPDelayedACKEnabled(false)
	if e := b.s.SetTransportProtocolOption(tcp.ProtocolNumber, &delayed); e != nil {
		t.Fatal(e)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	forward := func(from, to int) {
		defer wg.Done()
		buf := make([]byte, 1<<17)
		for {
			n, err := unix.Read(from, buf)
			if n <= 0 || err != nil {
				return
			}
			if _, err := unix.Write(to, buf[:n]); err != nil {
				return
			}
		}
	}
	go forward(a.peerFD, b.peerFD)
	go forward(b.peerFD, a.peerFD)
	t.Cleanup(func() {
		a.close()
		b.close()
		wg.Wait()
		unix.Close(a.peerFD)
		unix.Close(b.peerFD)
	})

	var lq, cq waiter.Queue
	listener, e := b.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &lq)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(listener.Close)
	address := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 12345}
	if e := listener.Bind(address); e != nil {
		t.Fatal(e)
	}
	if e := listener.Listen(16); e != nil {
		t.Fatal(e)
	}
	if c.ep, e = c.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &cq); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.ep.Close)
	if e := c.ep.Connect(address); e != nil {
		if _, ok := e.(*tcpip.ErrConnectStarted); !ok {
			t.Fatal(e)
		}
	}
	waitFor(t, &lq, waiter.ReadableEvents, func() bool {
		conn, _, e := listener.Accept(nil)
		if e == nil {
			c.peer = conn
			t.Cleanup(conn.Close)
		}
		return e == nil
	})
	// Round trips of 20 ms, for a PTO well above the time between the writes below.
	for i := 0; i < 20; i++ {
		c.write(10)
		c.clock.advance(20 * time.Millisecond)
		c.deliver()
	}
	if c.state.SndUna != c.state.SndNxt || c.state.RTTState.SRTT < 10*time.Millisecond || c.state.RTO < 4*c.state.RTTState.SRTT {
		t.Fatalf("after the round trips: una %d nxt %d SRTT %v RTO %v", c.state.SndUna, c.state.SndNxt, c.state.RTTState.SRTT, c.state.RTO)
	}
	return c
}

func (c *clockedSender) write(size int) {
	c.t.Helper()
	if n, e := c.ep.Write(bytes.NewReader(make([]byte, size)), tcpip.WriteOptions{}); e != nil || n != int64(size) {
		c.t.Fatalf("Write of %d bytes: %d, %v", size, n, e)
	}
}

// deliver hands the peer the oldest data segment it hasn't got and waits until the
// sender has handled its acknowledgement.
func (c *clockedSender) deliver() {
	c.t.Helper()
	hung := time.After(10 * time.Second)
	var end seqnum.Value
	select {
	case frame := <-c.data:
		seg := header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload())
		end = seqnum.Value(seg.SequenceNumber()).Add(seqnum.Size(len(seg.Payload())))
		if _, err := unix.Write(c.peerFD, frame); err != nil {
			c.t.Fatal(err)
		}
	case <-hung:
		c.t.Fatal("no data segment in 10 s")
	}
	for c.state.SndUna != end {
		select {
		case c.state = <-c.states:
		case <-hung:
			c.t.Fatal("no acknowledgement in 10 s")
		}
	}
}

func (c *clockedSender) resent() uint64   { return c.s.Stats().TCP.Retransmits.Value() }
func (c *clockedSender) timeouts() uint64 { return c.s.Stats().TCP.Timeouts.Value() }
