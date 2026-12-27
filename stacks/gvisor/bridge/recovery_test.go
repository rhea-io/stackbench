//go:build bridge_test

package main

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// burstLoss forwards the client's frames. Once armed it drops one burst: of the data
// sent before the first retransmission all but the first keepHead segments and, with
// keepLast, the one that ends at end.
type burstLoss struct {
	mu                      sync.Mutex
	armed                   bool
	highest, end            seqnum.Value
	keepHead                int
	keepLast                bool
	sent, dropped, repeated int
}

// arm makes the next size bytes the burst.
func (b *burstLoss) arm(size int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.armed, b.end = true, b.highest.Add(seqnum.Size(size))
	b.sent, b.dropped, b.repeated = 0, 0, 0
}

// disarm lets everything pass again and returns the burst's counts.
func (b *burstLoss) disarm() (sent, dropped, repeated int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.armed = false
	return b.sent, b.dropped, b.repeated
}

func (b *burstLoss) drop(frame []byte) bool {
	if len(frame) < header.EthernetMinimumSize || header.Ethernet(frame).Type() != header.IPv4ProtocolNumber {
		return false
	}
	seg := header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload())
	b.mu.Lock()
	defer b.mu.Unlock()
	if seg.Flags().Contains(header.TCPFlagSyn) {
		b.highest = seqnum.Value(seg.SequenceNumber()).Add(1)
	}
	n := len(seg.Payload())
	if n == 0 {
		return false
	}
	end := seqnum.Value(seg.SequenceNumber()).Add(seqnum.Size(n))
	if !b.highest.LessThan(end) {
		b.repeated++
		return false
	}
	b.highest = end
	b.sent++
	if !b.armed || b.repeated > 0 || b.sent <= b.keepHead || b.keepLast && end == b.end {
		return false
	}
	b.dropped++
	return true
}

func (b *burstLoss) forward(from, to int, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 1<<17)
	for {
		n, err := unix.Read(from, buf)
		if n <= 0 || err != nil {
			return
		}
		if b.drop(buf[:n]) {
			continue
		}
		if _, err := unix.Write(to, buf[:n]); err != nil {
			return
		}
	}
}

// A burst loss, as a full egress qdisc makes one, is repaired within a few round
// trips of the first timeout: the segments RACK marks lost are not in flight (RFC
// 8985 section 5.2), so they don't hold the congestion window. Counted as in flight
// they let two segments go per retransmission timeout, 200 ms or more each. The
// authors' code does so only in some runs: one timeout is enough as long as RACK ignores
// the round-trip times of what is sent again, because they are below the smallest seen.
func TestBurstLossIsRepairedWithoutATimeoutPerSegment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		keepHead int
		keepLast bool
	}{
		{"everything", 0, false},
		{"tail", 10, false},
		{"middle", 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newFDLink(t, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "10.0.0.1/24", nil)
			b := newFDLink(t, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 2}, "10.0.0.2/24", nil)
			loss := &burstLoss{keepHead: tc.keepHead, keepLast: tc.keepLast}
			r := &relay{trace: make(map[tcpip.LinkAddress]*tcpTrace), t: t}
			var wg sync.WaitGroup
			wg.Add(2)
			go loss.forward(a.peerFD, b.peerFD, &wg)
			go r.forward(b.peerFD, a.peerFD, &wg)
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
			defer listener.Close()
			address := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 12345}
			if e := listener.Bind(address); e != nil {
				t.Fatal(e)
			}
			if e := listener.Listen(16); e != nil {
				t.Fatal(e)
			}
			ep, e := a.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &cq)
			if e != nil {
				t.Fatal(e)
			}
			defer ep.Close()
			if e := ep.Connect(address); e != nil {
				if _, ok := e.(*tcpip.ErrConnectStarted); !ok {
					t.Fatal(e)
				}
			}
			var conn tcpip.Endpoint
			var sq *waiter.Queue
			waitFor(t, &lq, waiter.ReadableEvents, func() bool {
				var e tcpip.Error
				conn, sq, e = listener.Accept(nil)
				return e == nil
			})
			defer conn.Close()

			transfer := func(data []byte) {
				t.Helper()
				rd := bytes.NewReader(data)
				var got bytes.Buffer
				for got.Len() < len(data) {
					if rd.Len() > 0 {
						if _, e := ep.Write(rd, tcpip.WriteOptions{}); e != nil {
							if _, ok := e.(*tcpip.ErrWouldBlock); !ok {
								t.Fatal(e)
							}
						}
					}
					waitFor(t, sq, waiter.ReadableEvents, func() bool {
						_, e := conn.Read(&got, tcpip.ReadOptions{})
						return e == nil
					})
				}
				if !bytes.Equal(got.Bytes(), data) {
					t.Fatal("received bytes differ from sent bytes")
				}
			}
			warmup := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
			burst := bytes.Repeat([]byte("fedcba9876543210"), 1<<13)
			for try := 1; ; try++ {
				// Opens the congestion window for the burst. A host that stops the test
				// for longer than the retransmission timeout closes it again: once more.
				transfer(warmup)
				loss.arm(len(burst))
				before, start := a.s.Stats().TCP.Timeouts.Value(), time.Now()
				transfer(burst)
				timeouts, took := a.s.Stats().TCP.Timeouts.Value()-before, time.Since(start)
				sent, dropped, repeated := loss.disarm()
				t.Logf("%d of %d segments dropped, %d retransmitted, %d timeouts, %v", dropped, sent, repeated, timeouts, took)
				if timeouts > 2 {
					t.Fatalf("%d timeouts to repair %d lost segments, want at most 2", timeouts, dropped)
				}
				if dropped >= 40 {
					break
				}
				if try == 10 {
					t.Fatalf("no burst of 40 segments in %d tries", try)
				}
			}
		})
	}
}

// timers says which of the sender's timers run. netstack exports neither of them.
func (c *clockedSender) timers() (resend, probe bool) {
	snd := reflect.ValueOf(c.ep).Elem().FieldByName("snd").Elem()
	runs := func(name string) bool {
		return snd.FieldByName(name).FieldByName("state").Int() == 2 // timerStateEnabled
	}
	return runs("resendTimer"), runs("probeTimer")
}

// checkTimers fails if data is unacknowledged and neither the resend nor the probe timer
// runs, if both run, or if the probe's runs with nothing to resend.
func (c *clockedSender) checkTimers(after string) (unacked bool) {
	c.t.Helper()
	snd := reflect.ValueOf(c.ep).Elem().FieldByName("snd").Elem()
	una, nxt := snd.FieldByName("SndUna").Uint(), snd.FieldByName("SndNxt").Uint()
	resend, probe := c.timers()
	if una != nxt && !resend && !probe {
		c.t.Fatalf("no timer runs after %s with %d bytes unacknowledged, Outstanding %d", after, uint32(nxt-una), snd.FieldByName("Outstanding").Int())
	}
	if resend && probe {
		c.t.Fatalf("the resend timer and the loss probe's run after %s, want one of them", after)
	}
	if una == nxt && probe {
		c.t.Fatalf("the loss probe's timer runs after %s with everything acknowledged", after)
	}
	return una != nxt
}

// arrive hands the peer a data segment and waits until the sender has handled the answer.
func (c *clockedSender) arrive(frame []byte) {
	c.t.Helper()
	if _, err := unix.Write(c.peerFD, frame); err != nil {
		c.t.Fatal(err)
	}
	select {
	case c.state = <-c.states:
	case <-time.After(10 * time.Second):
		c.t.Fatal("no acknowledgement in 10 s")
	}
	c.checkTimers("an acknowledgement")
}

// transfer writes data, closes the sending side if last, and returns once everything is
// acknowledged. Segments take 10 ms to the peer, its answers no time. The nth segment
// sent from now on, repeats included, is lost if lose(n, flight) says so; flight is the
// number the write sent at once.
func (c *clockedSender) transfer(data []byte, last bool, lose func(n, flight int) bool) (lost int) {
	c.t.Helper()
	sent := c.s.Stats().TCP.SegmentsSent
	before := int(sent.Value())
	if n, e := c.ep.Write(bytes.NewReader(data), tcpip.WriteOptions{}); e != nil || n != int64(len(data)) {
		c.t.Fatalf("Write of %d bytes: %d, %v", len(data), n, e)
	}
	c.checkTimers("the write")
	flight := int(sent.Value()) - before
	if last {
		if e := c.ep.Shutdown(tcpip.ShutdownWrite); e != nil {
			c.t.Fatal(e)
		}
		c.checkTimers("the shutdown")
	}
	for n, end := 0, c.clock.read()+time.Minute; c.checkTimers("the last round"); {
		if c.clock.read() > end {
			c.t.Fatal("not everything acknowledged within a minute")
		}
		var frames [][]byte
		for ; n < int(sent.Value())-before; n++ {
			select {
			case frame := <-c.data:
				if lose(n, flight) {
					lost++
				} else {
					frames = append(frames, frame)
				}
			case <-time.After(10 * time.Second):
				c.t.Fatal("a segment sent didn't reach the link in 10 s")
			}
		}
		for range 10 {
			c.clock.advance(time.Millisecond)
			c.checkTimers("a timer")
		}
		for i, frame := range frames {
			was, window := int(sent.Value()), c.state.SndCwnd
			c.arrive(frame)
			// Under way are the rest of this round and all sent since. When a repair begins,
			// which cuts the window, one segment may exceed it (RFC 6675 section 5, step 4.3).
			if now := int(sent.Value()); now > was+1 || now > was && c.state.SndCwnd >= window {
				c.excess = max(c.excess, len(frames)-i-1+now-before-n-c.state.SndCwnd)
			}
			// SetPipe doesn't count a FIN.
			for _, frame := range frames[i+1:] {
				seg := header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload())
				if len(seg.Payload()) > 0 && !seqnum.Value(seg.SequenceNumber()).LessThan(c.state.SndUna) && c.state.Outstanding == 0 {
					c.t.Fatalf("Outstanding is 0 with segment %d of %d on its way", i+1, len(frames))
				}
			}
		}
	}
	return lost
}

// The first segment of a flight is lost and sent again. It counts as under way once: RFC
// 6675's step (b) counts it already, up to HighRxt. Counted twice, it holds back another.
func TestASegmentSentAgainCountsOnce(t *testing.T) {
	const segments = 9
	c := newClockedSender(t, 1500)
	c.clock.tick = time.Nanosecond
	for range segments {
		c.write(c.state.MaxPayloadSize)
	}
	<-c.data // lost
	c.clock.advance(10 * time.Millisecond)
	resent := c.resent()
	for arrived := 1; arrived < segments; arrived++ {
		c.arrive(<-c.data)
		if c.resent() == resent {
			continue
		}
		if want := segments - arrived; c.state.Outstanding != want {
			t.Fatalf("%d segments count as under way with 1 of %d sent again and %d arrived, want %d", c.state.Outstanding, segments, arrived, want)
		}
	}
	if n := c.resent() - resent; n != 1 {
		t.Fatalf("%d segments sent again for 1 lost", n)
	}
}

// Half a flight is lost, and of what is sent again only the last segment arrives. A segment
// lost a second time isn't under way either. Counted as such, it takes 15 timeouts.
func TestABurstLostTwiceTakesFewTimeouts(t *testing.T) {
	c := newClockedSender(t, 1500)
	c.clock.tick = time.Nanosecond
	// A faster round trip: RACK ignores a segment sent again that is acknowledged sooner
	// than any before (RFC 8985 section 6.2, step 2).
	c.write(10)
	c.clock.advance(5 * time.Millisecond)
	c.arrive(<-c.data)
	data := make([]byte, 100<<10)
	// Opens the congestion window.
	c.transfer(data[:64<<10], false, func(int, int) bool { return false })
	timeouts := c.timeouts()
	lost := c.transfer(data, false, func(n, flight int) bool {
		return n < flight/2 || n >= flight && n < flight+flight/2-1
	})
	if n := c.timeouts() - timeouts; n > 2 {
		t.Fatalf("%d timeouts to repair a burst lost twice, %d segments in all, want at most 2", n, lost)
	}
}

// As long as anything is unacknowledged a timer runs (RFC 6298 section 5), whatever a
// burst takes, and so everything arrives, the FIN included. Outstanding can't decide on
// the timer: it leaves out lost segments and the FIN. It must count what was sent again,
// though, and with that left out was 0 with segments on their way. A whole flight lost
// takes one timeout; with lost segments counted as in flight it took 35.
func TestATimerRunsUntilEverythingIsAcknowledged(t *testing.T) {
	losses := map[string]func(n, flight int) bool{
		"the whole flight": func(n, flight int) bool { return n < flight },
		"two bursts":       func(n, flight int) bool { return n < 4 || n > flight/2 && n < flight },
	}
	for seed := range uint64(20) {
		losses[fmt.Sprintf("seed %d", seed)] = func(n, flight int) bool {
			return n < 3*flight && rand.New(rand.NewPCG(seed, uint64(n))).IntN(3) == 0
		}
	}
	data := bytes.Repeat([]byte("0123456789abcdef"), 24<<10)
	for _, mtu := range []int{1500, 9000} {
		for name, lose := range losses {
			t.Run(fmt.Sprintf("%d/%s", mtu, name), func(t *testing.T) {
				c := newClockedSender(t, mtu)
				// Opens the congestion window.
				c.transfer(data[:64<<10], false, func(int, int) bool { return false })
				lost := c.transfer(data, true, lose)
				t.Logf("%d segments lost, %d sent again, %d timeouts", lost, c.resent(), c.timeouts())
				if name == "the whole flight" && c.timeouts() > 2 {
					t.Fatalf("%d timeouts to repair %d lost segments, want at most 2", c.timeouts(), lost)
				}
				var got bytes.Buffer
				for {
					if _, e := c.peer.Read(&got, tcpip.ReadOptions{}); e != nil {
						if _, ok := e.(*tcpip.ErrClosedForReceive); !ok {
							t.Fatal(e)
						}
						break
					}
				}
				if !bytes.HasSuffix(got.Bytes(), data) {
					t.Fatal("received bytes differ from sent bytes")
				}
			})
		}
	}
}
