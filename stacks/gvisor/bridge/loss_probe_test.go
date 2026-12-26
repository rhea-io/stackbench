//go:build bridge_test

package main

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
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
	return tcpip.MonotonicTime{}.Add(c.read())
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

// clockedSender is a connection whose sender's stack runs on a stillClock. The sender's
// data segments reach the peer only through deliver, everything else passes at once: a
// segment never delivered is lost.
type clockedSender struct {
	t      *testing.T
	clock  *stillClock
	s      *stack.Stack
	ep     tcpip.Endpoint
	data   chan []byte               // the data segments sent
	states chan stack.TCPSenderState // after each segment the sender handled
	peerFD int
	state  stack.TCPSenderState // after the last acknowledgement
}

func newClockedSender(t *testing.T) *clockedSender {
	t.Helper()
	c := &clockedSender{
		t:      t,
		clock:  &stillClock{now: time.Hour, timers: make(map[*stillTimer]time.Duration)},
		data:   make(chan []byte, 4096),
		states: make(chan stack.TCPSenderState, 4096),
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	// As newStack() makes it, but with the clock.
	c.s = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}, HandleLocal: true, Clock: c.clock})
	sack := tcpip.TCPSACKEnabled(true)
	if e := c.s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		t.Fatal(e)
	}
	c.s.AddTCPProbe(func(st *stack.TCPEndpointState) { c.states <- st.Sender })
	link := newPairLink(t, fds[0], 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	qdisc, _ := newQDisc(link)
	if n := configure(c.s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	a := fdLink{s: c.s, link: link, fd: fds[0], peerFD: fds[1]}
	b := newFDLink(t, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 2}, "10.0.0.2/24")
	c.peerFD = b.peerFD

	var wg sync.WaitGroup
	wg.Add(2)
	forward := func(from, to int, hold bool) {
		defer wg.Done()
		buf := make([]byte, 1<<17)
		for {
			n, err := unix.Read(from, buf)
			if n <= 0 || err != nil {
				return
			}
			if frame := buf[:n]; hold && header.Ethernet(frame).Type() == header.IPv4ProtocolNumber &&
				len(header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload()).Payload()) > 0 {
				c.data <- bytes.Clone(frame)
			} else if _, err := unix.Write(to, frame); err != nil {
				return
			}
		}
	}
	go forward(a.peerFD, b.peerFD, true)
	go forward(b.peerFD, a.peerFD, false)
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

// resendsAfter advances the clock by d and checks that one segment is sent again then,
// to the millisecond, and none before.
func (c *clockedSender) resendsAfter(d time.Duration, what string) {
	c.t.Helper()
	before := c.resent()
	c.clock.advance(d - time.Millisecond)
	if n := c.resent() - before; n != 0 {
		c.t.Fatalf("%s: %d segments sent again before %v", what, n, d)
	}
	c.clock.advance(2 * time.Millisecond)
	if n := c.resent() - before; n != 1 {
		c.t.Fatalf("%s: %d segments sent again after %v, want 1", what, n, d)
	}
}

// With the congestion window full of lost segments, the loss probe and then the
// retransmission timeout come at their times although the application goes on writing:
// a write that sends nothing doesn't restart them. Restarted, neither came before the
// writes ended, which with 1,024 requests open on a connection took 10 s.
func TestWritesDoNotPutOffTheLossProbe(t *testing.T) {
	c := newClockedSender(t)
	pto, rto := 2*c.state.RTTState.SRTT, c.state.RTO
	resent, timeouts := c.resent(), c.timeouts()
	c.write(256 << 10)
	sent := c.s.Stats().TCP.SegmentsSent.Value()
	writeFor := func(d time.Duration) {
		for end := c.clock.read() + d; c.clock.read() < end; {
			c.clock.advance(time.Millisecond)
			c.write(10)
		}
	}
	writeFor(pto + time.Millisecond)
	if n := c.resent() - resent; n != 1 {
		t.Fatalf("%d segments sent again within the probe timeout of %v, want the probe", n, pto)
	}
	if n := c.timeouts() - timeouts; n != 0 {
		t.Fatalf("%d retransmission timeouts before the probe", n)
	}
	if n := c.s.Stats().TCP.SegmentsSent.Value() - sent; n != 1 {
		t.Fatalf("%d segments sent by the writes and the probe, want the probe alone: the window wasn't full", n)
	}
	writeFor(rto + time.Millisecond)
	if n := c.timeouts() - timeouts; n != 1 {
		t.Fatalf("%d retransmission timeouts within %v of the probe, want 1", n, rto)
	}
}

// The probe comes one PTO after the last new data was sent or acknowledged.
func TestLossProbeTimes(t *testing.T) {
	t.Run("after the last segment", func(t *testing.T) {
		c := newClockedSender(t)
		timeouts := c.timeouts()
		c.write(4000)
		c.resendsAfter(2*c.state.RTTState.SRTT, "the probe")
		// The probe leaves the resend timer running, not another probe.
		c.resendsAfter(c.state.RTO-time.Millisecond, "the timeout")
		if n := c.timeouts() - timeouts; n != 1 {
			t.Fatalf("%d retransmission timeouts, want 1", n)
		}
	})
	t.Run("restarted by new data", func(t *testing.T) {
		c := newClockedSender(t)
		pto := 2 * c.state.RTTState.SRTT
		c.write(4000)
		c.clock.advance(pto - 5*time.Millisecond)
		c.write(10)
		c.resendsAfter(pto, "the probe")
	})
	t.Run("restarted by an acknowledgement", func(t *testing.T) {
		c := newClockedSender(t)
		c.write(10)
		// Sent later than the first, or RACK takes it for lost once the first is
		// acknowledged.
		c.clock.advance(15 * time.Millisecond)
		c.write(10)
		c.clock.advance(5 * time.Millisecond)
		c.deliver()
		if c.state.Outstanding != 1 {
			t.Fatalf("%d segments in flight, want 1", c.state.Outstanding)
		}
		// With one segment left in flight, the PTO allows for a delayed
		// acknowledgement (rack.go, wcDelayedACKTimeout).
		c.resendsAfter(2*c.state.RTTState.SRTT+200*time.Millisecond, "the probe")
	})
}
