//go:build bridge_test

package main

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// A repair sends again what was lost and nothing else, and never has more under way than
// the congestion window allows (RFC 5681 section 3.1). With GSO a segment holds dozens of
// packets, of which the peer has some and lacks others. Taken as a whole, it was sent again
// with the packets the peer had, and those weren't counted as under way.
func TestRepairStaysWithinTheCongestionWindow(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 24<<10)
	for _, every := range []int{6, 8, 10} {
		t.Run(fmt.Sprintf("one in %d lost", every), func(t *testing.T) {
			c := newClockedSender(t, 1500)
			c.clock.tick = time.Nanosecond
			// Opens the congestion window.
			c.transfer(data[:64<<10], false, func(int, int) bool { return false })
			resent := c.resent()
			lost := c.transfer(data, false, func(n, flight int) bool { return n < flight && n%every == 0 })
			again := int(c.resent() - resent)
			t.Logf("%d segments lost, %d sent again", lost, again)
			if again != lost {
				t.Errorf("%d segments sent again for %d lost", again, lost)
			}
			if c.excess > 0 {
				t.Errorf("%d segments under way beyond the congestion window", c.excess)
			}
		})
	}

	// sentNow returns the frames of the segments sent since before.
	sentNow := func(c *clockedSender, before uint64) (frames [][]byte) {
		for range c.s.Stats().TCP.SegmentsSent.Value() - before {
			frames = append(frames, <-c.data)
		}
		return frames
	}
	// arriveBut has every frame arrive but those at lost, and checks that the sender sends
	// none of them again.
	arriveBut := func(t *testing.T, c *clockedSender, frames [][]byte, lost ...int) {
		t.Helper()
		seq := func(frame []byte) uint32 {
			return header.TCP(header.IPv4(frame[header.EthernetMinimumSize:]).Payload()).SequenceNumber()
		}
		before := c.s.Stats().TCP.SegmentsSent.Value()
		arrived := make(map[uint32]bool)
		for i, frame := range frames {
			if !slices.Contains(lost, i) {
				c.arrive(frame)
				arrived[seq(frame)] = true
			}
		}
		again, needless := make(map[uint32]bool), 0
		for _, frame := range sentNow(c, before) {
			again[seq(frame)] = true
			if arrived[seq(frame)] {
				needless++
			}
		}
		if needless > 0 {
			t.Errorf("%d segments sent again that the peer has", needless)
		}
		for _, i := range lost {
			if !again[seq(frames[i])] {
				t.Errorf("lost segment %d wasn't sent again", i)
			}
		}
	}
	// Of each segment of two packets the second is lost. The peer has the first.
	t.Run("half of each segment lost", func(t *testing.T) {
		c := newClockedSender(t, 1500)
		c.clock.tick = time.Nanosecond
		c.transfer(data[:64<<10], false, func(int, int) bool { return false })
		before := c.s.Stats().TCP.SegmentsSent.Value()
		for range 8 {
			c.write(2 * c.state.MaxPayloadSize)
		}
		frames := sentNow(c, before)
		c.clock.advance(10 * time.Millisecond)
		arriveBut(t, c, frames, 1, 3, 5, 7, 9, 11)
	})
	// After a timeout slow start sends two packets again per acknowledgement, as one segment.
	t.Run("lost again after a timeout", func(t *testing.T) {
		c := newClockedSender(t, 1500)
		c.clock.tick = time.Nanosecond
		c.transfer(data[:64<<10], false, func(int, int) bool { return false })
		sent := c.s.Stats().TCP.SegmentsSent
		before := sent.Value()
		c.write(100 << 10)
		for timeouts := c.timeouts(); c.timeouts() == timeouts; {
			c.clock.advance(time.Millisecond)
		}
		frames := sentNow(c, before)
		// All are lost but the last, which is the first one again. RACK ignores round trips
		// below the smallest so far, so slow start goes on.
		for frames = frames[len(frames)-1:]; len(frames) < 8; {
			before = sent.Value()
			c.clock.advance(8 * time.Millisecond)
			for _, frame := range frames {
				c.arrive(frame)
			}
			frames = sentNow(c, before)
		}
		// And it looks at this one.
		c.clock.advance(15 * time.Millisecond)
		arriveBut(t, c, frames, 1, 3, 5)
	})
}
