//go:build bridge_test

package main

import (
	"bytes"
	"net"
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
// they let two segments go per retransmission timeout, 200 ms or more each.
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
			a := newFDLink(t, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1}, "10.0.0.1/24")
			b := newFDLink(t, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 2}, "10.0.0.2/24")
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
