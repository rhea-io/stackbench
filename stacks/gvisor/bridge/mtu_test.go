package main

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestMTUBounds(t *testing.T) {
	// 128+256+256+512+1024+2048+4096+8192+16384+32768 B of readv buffers hold any 65535 B packet's frame.
	if got := maxMTU(); got != ipv4.MaxTotalSize {
		t.Fatalf("maxMTU %d want %d", got, ipv4.MaxTotalSize)
	}
	for _, tc := range []struct{ mtu, want int }{
		{header.IPv4MinimumMTU - 1, -int(syscall.EINVAL)},
		{header.IPv4MinimumMTU, 0},
		{1500, 0},
		{9000, 0},
		{ipv4.MaxTotalSize, 0},
		{ipv4.MaxTotalSize + 1, -int(syscall.EINVAL)},
	} {
		if got := checkMTU("test0", tc.mtu); got != tc.want {
			t.Fatalf("checkMTU(%d) = %d want %d", tc.mtu, got, tc.want)
		}
	}
}

// tcpTrace is what the relay saw of the TCP segments sent by one side.
type tcpTrace struct {
	synMSS     uint16
	synTS      bool
	maxPayload int
}

// relay forwards whole frames from one link's peer socket to the other's and
// records each side's SYN options and largest TCP payload.
type relay struct {
	mu    sync.Mutex
	trace map[tcpip.LinkAddress]*tcpTrace
	t     *testing.T
}

func (r *relay) forward(from, to int, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 1<<17)
	for {
		n, err := unix.Read(from, buf)
		if n <= 0 || err != nil {
			return
		}
		frame := buf[:n]
		r.record(frame)
		if _, err := unix.Write(to, frame); err != nil {
			return
		}
	}
}

func (r *relay) record(frame []byte) {
	eth := header.Ethernet(frame)
	if len(frame) < header.EthernetMinimumSize || eth.Type() != header.IPv4ProtocolNumber {
		return
	}
	ip := header.IPv4(frame[header.EthernetMinimumSize:])
	if int(ip.TotalLength())+header.EthernetMinimumSize != len(frame) {
		r.t.Errorf("frame of %d B carries an IPv4 packet of %d B", len(frame), ip.TotalLength())
		return
	}
	if ip.TransportProtocol() != tcp.ProtocolNumber {
		return
	}
	seg := header.TCP(ip.Payload())
	r.mu.Lock()
	defer r.mu.Unlock()
	tr := r.trace[eth.SourceAddress()]
	if tr == nil {
		tr = &tcpTrace{}
		r.trace[eth.SourceAddress()] = tr
	}
	if seg.Flags().Contains(header.TCPFlagSyn) {
		opts := header.ParseSynOptions(seg.Options(), seg.Flags().Contains(header.TCPFlagAck))
		tr.synMSS, tr.synTS = opts.MSS, opts.TS
	}
	tr.maxPayload = max(tr.maxPayload, len(seg.Payload()))
}

// fdLink is one stack whose fdbased link reads and writes one end of a socketpair;
// the relay holds the other end.
type fdLink struct {
	s      *stack.Stack
	link   stack.LinkEndpoint
	fd     int
	peerFD int
}

func newFDLink(t *testing.T, mtu int, mac net.HardwareAddr, address string) fdLink {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	link, err := newLink(fds[0], mtu, mac)
	if err != nil {
		t.Fatal(err)
	}
	if got := link.MTU(); got != uint32(mtu) {
		t.Fatalf("fdbased MTU %d want %d", got, mtu)
	}
	s := newStack()
	if n := configure(s, link, netip.MustParsePrefix(address), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	return fdLink{s: s, link: link, fd: fds[0], peerFD: fds[1]}
}

// close stops the dispatcher before removing the NIC: RemoveNIC holds the stack
// lock while it waits for the dispatcher, which takes that lock to answer a late
// segment with a RST. The relay must have shut its end down so the link reads EOF.
func (l fdLink) close() {
	l.link.Wait()
	l.s.Close()
	l.s.RemoveNIC(1)
	l.s.Wait()
	unix.Close(l.fd)
	unix.Close(l.peerFD)
}

func waitFor(t *testing.T, q *waiter.Queue, mask waiter.EventMask, ready func() bool) {
	t.Helper()
	entry, ch := waiter.NewChannelEntry(mask)
	q.EventRegister(&entry)
	defer q.EventUnregister(&entry)
	for !ready() {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Fatal("no progress in 10 s")
		}
	}
}

func transferOverMTU(t *testing.T, mtu int) (client, server tcpTrace) {
	macA, macB := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	a := newFDLink(t, mtu, macA, "10.0.0.1/24")
	b := newFDLink(t, mtu, macB, "10.0.0.2/24")
	r := &relay{trace: make(map[tcpip.LinkAddress]*tcpTrace), t: t}
	var wg sync.WaitGroup
	wg.Add(2)
	go r.forward(a.peerFD, b.peerFD, &wg)
	go r.forward(b.peerFD, a.peerFD, &wg)
	t.Cleanup(func() {
		unix.Shutdown(a.peerFD, unix.SHUT_RDWR)
		unix.Shutdown(b.peerFD, unix.SHUT_RDWR)
		wg.Wait()
		a.close()
		b.close()
	})
	sa, sb := a.s, b.s

	var lq, cq waiter.Queue
	listener, e := sb.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &lq)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	serverAddr := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 12345}
	if e := listener.Bind(serverAddr); e != nil {
		t.Fatal(e)
	}
	if e := listener.Listen(1); e != nil {
		t.Fatal(e)
	}
	ep, e := sa.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &cq)
	if e != nil {
		t.Fatal(e)
	}
	defer ep.Close()
	if e := ep.Connect(serverAddr); e != nil {
		if _, ok := e.(*tcpip.ErrConnectStarted); !ok {
			t.Fatal(e)
		}
	}
	var conn tcpip.Endpoint
	var sq *waiter.Queue
	waitFor(t, &lq, waiter.ReadableEvents, func() bool {
		var e tcpip.Error
		conn, sq, e = listener.Accept(nil)
		if _, ok := e.(*tcpip.ErrWouldBlock); ok {
			return false
		}
		if e != nil {
			t.Fatal(e)
		}
		return true
	})
	defer conn.Close()

	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<15)
	var got bytes.Buffer
	sent := 0
	for sent < len(want) || got.Len() < len(want) {
		if sent < len(want) {
			var rd bytes.Reader
			rd.Reset(want[sent:])
			n, e := ep.Write(&rd, tcpip.WriteOptions{})
			if _, ok := e.(*tcpip.ErrWouldBlock); !ok && e != nil {
				t.Fatal(e)
			}
			sent += int(n)
		}
		waitFor(t, sq, waiter.ReadableEvents, func() bool {
			_, e := conn.Read(&got, tcpip.ReadOptions{})
			if _, ok := e.(*tcpip.ErrWouldBlock); ok {
				return false
			}
			if e != nil {
				t.Fatal(e)
			}
			return true
		})
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("received bytes differ from sent bytes")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.trace[tcpip.LinkAddress(macA)] == nil || r.trace[tcpip.LinkAddress(macB)] == nil {
		t.Fatal("the relay saw TCP from only one side")
	}
	return *r.trace[tcpip.LinkAddress(macA)], *r.trace[tcpip.LinkAddress(macB)]
}

// The link MTU reaches the SYN MSS and the size of full data segments; both
// sides send timestamps, so a data segment carries MSS - 12 B (10 B option, 2 B NOPs).
func TestTCPSegmentsFollowLinkMTU(t *testing.T) {
	for _, tc := range []struct{ mtu, mss, payload int }{
		{1500, 1460, 1448},
		{9000, 8960, 8948},
		{ipv4.MaxTotalSize, 65495, 65483},
	} {
		t.Run(fmt.Sprint(tc.mtu), func(t *testing.T) {
			client, server := transferOverMTU(t, tc.mtu)
			for _, tr := range []tcpTrace{client, server} {
				if int(tr.synMSS) != tc.mss || !tr.synTS {
					t.Fatalf("SYN MSS %d timestamps %v, want %d and true", tr.synMSS, tr.synTS, tc.mss)
				}
			}
			if client.maxPayload != tc.payload {
				t.Fatalf("largest data segment %d B want %d", client.maxPayload, tc.payload)
			}
		})
	}
}
