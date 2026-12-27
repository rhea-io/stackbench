//go:build bridge_test

package main

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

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
	c := newClockedSender(t, 1500)
	pto, rto := 2*c.state.RTTState.SRTT+2*time.Millisecond, c.state.RTO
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
		c := newClockedSender(t, 1500)
		timeouts := c.timeouts()
		c.write(4000)
		c.resendsAfter(2*c.state.RTTState.SRTT+2*time.Millisecond, "the probe")
		// The probe leaves the resend timer running, not another probe.
		c.resendsAfter(c.state.RTO-time.Millisecond, "the timeout")
		if n := c.timeouts() - timeouts; n != 1 {
			t.Fatalf("%d retransmission timeouts, want 1", n)
		}
	})
	t.Run("restarted by new data", func(t *testing.T) {
		c := newClockedSender(t, 1500)
		pto := 2*c.state.RTTState.SRTT + 2*time.Millisecond
		c.write(4000)
		c.clock.advance(pto - 5*time.Millisecond)
		c.write(10)
		c.resendsAfter(pto, "the probe")
	})
	t.Run("restarted by an acknowledgement", func(t *testing.T) {
		c := newClockedSender(t, 1500)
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

// acknowledge has the sender receive an acknowledgement of everything up to the end of
// frame, one of its data segments, with window in the header. The peer's stack closes its
// window only when its application stops reading, and never opens it by a few bytes.
func (c *clockedSender) acknowledge(frame []byte, window uint16) {
	c.t.Helper()
	size := len(header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload()).Payload())
	answer := bytes.Clone(frame[:len(frame)-size])
	from, to := header.Ethernet(frame).SourceAddress(), header.Ethernet(frame).DestinationAddress()
	header.Ethernet(answer).Encode(&header.EthernetFields{SrcAddr: to, DstAddr: from, Type: header.IPv4ProtocolNumber})
	ip := header.IPv4(answer[header.EthernetMinimumSize:])
	src, dst := ip.SourceAddress(), ip.DestinationAddress()
	ip.SetSourceAddress(dst)
	ip.SetDestinationAddress(src)
	ip.SetTotalLength(uint16(len(ip)))
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	seg := header.TCP(ip.Payload())
	sport, dport, seq, ack := seg.SourcePort(), seg.DestinationPort(), seg.SequenceNumber(), seg.AckNumber()
	seg.SetSourcePort(dport)
	seg.SetDestinationPort(sport)
	seg.SetSequenceNumber(ack)
	seg.SetAckNumber(seq + uint32(size))
	seg.SetFlags(uint8(header.TCPFlagAck))
	seg.SetWindowSize(window)
	// The only option of a data segment without SACK blocks: two NOPs and the timestamps.
	ts := header.ParseTCPOptions(seg.Options())
	header.EncodeTSOption(ts.TSEcr, ts.TSVal, seg.Options()[2:])
	if _, err := unix.Write(c.ownFD, answer); err != nil {
		c.t.Fatal(err)
	}
	select {
	case c.state = <-c.states:
	case <-time.After(10 * time.Second):
		c.t.Fatal("the sender didn't handle the acknowledgement in 10 s")
	}
}

// With data in flight, one timer runs whatever the peer does to its window. Closed, it
// belongs to the window probes. Opened by less than a segment, it lets nothing go out and
// ends the window probes: with no other timer started then, lost segments were never sent
// again.
func TestOneTimerRunsWhateverTheWindow(t *testing.T) {
	c := newClockedSender(t, 1500)
	probes := 2*c.state.RTTState.SRTT + 2*time.Millisecond
	c.write(256 << 10)
	frame := <-c.data
	c.clock.advance(20 * time.Millisecond)
	c.acknowledge(frame, 0)
	if c.state.SndWnd != 0 {
		t.Fatalf("the window is %d, want 0", c.state.SndWnd)
	}
	c.checkTimers("the window closed")
	// Past the time of a loss probe: only the resend timer is left in every version.
	c.clock.advance(probes)
	if resend, _ := c.timers(); !resend {
		t.Fatal("no timer for the window probes")
	}
	c.acknowledge(frame, 1)
	if c.state.SndWnd == 0 || int(c.state.SndWnd) >= c.state.MaxPayloadSize {
		t.Fatalf("the window is %d, want less than a segment of %d", c.state.SndWnd, c.state.MaxPayloadSize)
	}
	if !c.checkTimers("the window opened by less than a segment") {
		t.Fatal("nothing in flight")
	}
	// Nothing in flight and the window closed: a window probe goes out after a timeout.
	for end := c.state.SndUna; end != c.state.SndNxt; {
		frame = <-c.data
		seg := header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload())
		end = seqnum.Value(seg.SequenceNumber()).Add(seqnum.Size(len(seg.Payload())))
	}
	c.acknowledge(frame, 0)
	if c.checkTimers("everything acknowledged") {
		t.Fatal("still something in flight")
	}
	sent := c.s.Stats().TCP.SegmentsSent.Value()
	c.clock.advance(c.state.RTO + time.Millisecond)
	if n := c.s.Stats().TCP.SegmentsSent.Value() - sent; n != 1 {
		t.Fatalf("%d segments sent within %v of the window closing, want a window probe", n, c.state.RTO)
	}
}

// After a timeout the loss probe's timer stays off (RFC 8985 section 7.5.1). An
// acknowledgement that started it would leave it running next to the resend timer when
// the send queue refuses the next segment.
func TestNoLossProbeAfterATimeout(t *testing.T) {
	c := newClockedSender(t, 1500)
	sent := c.s.Stats().TCP.SegmentsSent
	before := sent.Value()
	c.write(16 << 10)
	for timeouts := c.timeouts(); c.timeouts() == timeouts; {
		c.clock.advance(time.Millisecond)
	}
	var again []byte // the last segment sent: the first one, after the timeout
	for range sent.Value() - before {
		again = <-c.data
	}
	refused := c.s.Stats().TCP.SegmentSendErrors
	before = refused.Value()
	c.full.Store(true)
	c.arrive(again)
	if refused.Value() == before {
		t.Fatal("the send queue refused nothing")
	}
}
