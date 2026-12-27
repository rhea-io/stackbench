//go:build bridge_test

package main

import (
	"bytes"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// The peer offers less than one segment while one is lost: it rounds its window down to
// what the window scale can express. What fits is sent again, as Linux does. The peer says
// nothing more until something arrives, so without it the connection stood still for good.
func TestALostSegmentIsSentAgainIntoASmallWindow(t *testing.T) {
	c := newClockedSender(t, 1500)
	data := make([]byte, 2*c.state.MaxPayloadSize)
	for i := range data {
		data[i] = byte(1 + i%251)
	}
	sent := c.s.Stats().TCP.SegmentsSent
	before := sent.Value()
	if n, e := c.ep.Write(bytes.NewReader(data), tcpip.WriteOptions{}); e != nil || n != int64(len(data)) {
		t.Fatalf("Write: %d, %v", n, e)
	}
	if n := sent.Value() - before; n != 2 {
		t.Fatalf("%d segments sent, want 2", n)
	}
	first := <-c.data
	<-c.data // lost
	before = sent.Value()
	c.clock.advance(10 * time.Millisecond)
	c.acknowledge(first, 1)
	window := int(c.state.SndWnd)
	if window == 0 || window >= c.state.MaxPayloadSize {
		t.Fatalf("the window is %d, want less than a segment of %d", window, c.state.MaxPayloadSize)
	}
	for start := c.clock.read(); sent.Value() == before; {
		if c.clock.read()-start > time.Minute {
			t.Fatalf("a lost segment wasn't sent again within a minute into a window of %d bytes", window)
		}
		c.clock.advance(time.Millisecond)
	}
	again := <-c.data
	seg := header.TCP(header.IPv4(again[header.EthernetMinimumSize:]).Payload())
	if seg.SequenceNumber() != uint32(c.state.SndUna) || len(seg.Payload()) != window {
		t.Fatalf("%d bytes sent at %d, want the first %d unacknowledged at %d", len(seg.Payload()), seg.SequenceNumber(), window, c.state.SndUna)
	}
	// Now the peer has room again and says so.
	c.arrive(first)
	c.arrive(again)
	before++
	for c.checkTimers("the window opened") {
		for ; before < sent.Value(); before++ {
			c.arrive(<-c.data)
		}
		c.clock.advance(time.Millisecond)
	}
	var got bytes.Buffer
	for {
		if _, e := c.peer.Read(&got, tcpip.ReadOptions{}); e != nil {
			break
		}
	}
	if !bytes.HasSuffix(got.Bytes(), data) {
		t.Fatal("received bytes differ from sent bytes")
	}
}

// New data still waits for room for a whole segment while anything is unacknowledged.
func TestNewDataWaitsForRoomForASegment(t *testing.T) {
	c := newClockedSender(t, 1500)
	c.write(c.state.MaxPayloadSize)
	c.write(100)
	first := <-c.data
	<-c.data // on its way
	c.clock.advance(10 * time.Millisecond)
	c.acknowledge(first, 1)
	room := int(c.state.SndWnd) - 100
	if room <= 0 || room >= c.state.MaxPayloadSize {
		t.Fatalf("room for %d bytes, want less than a segment of %d", room, c.state.MaxPayloadSize)
	}
	sent := c.s.Stats().TCP.SegmentsSent
	before := sent.Value()
	c.write(c.state.MaxPayloadSize)
	if n := sent.Value() - before; n != 0 {
		t.Fatalf("%d segments of new data sent into room for %d bytes", n, room)
	}
}
