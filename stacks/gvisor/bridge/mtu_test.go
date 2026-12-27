package main

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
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
	synSACK    bool
	synSeq     seqnum.Value
	maxPayload int
	maxFrame   int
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
		tr.synMSS, tr.synTS, tr.synSACK = opts.MSS, opts.TS, opts.SACKPermitted
		tr.synSeq = seqnum.Value(seg.SequenceNumber())
	}
	tr.maxPayload = max(tr.maxPayload, len(seg.Payload()))
	tr.maxFrame = max(tr.maxFrame, len(frame))
}

// senderState is what a TCP probe saw of the client endpoint.
type senderState struct {
	sackPermitted  bool
	sndUna, sndNxt seqnum.Value
	rack           tcp.TCPRACKState
	gso            stack.GSOType
}

// gsoType reads the GSO type the endpoint took at connect (endpoint.go:3179-3189);
// netstack exports it nowhere else.
func gsoType(t *testing.T, ep tcpip.Endpoint) stack.GSOType {
	t.Helper()
	f := reflect.ValueOf(ep).Elem().FieldByName("gso")
	if !f.IsValid() {
		t.Fatalf("%T has no gso field", ep)
	}
	return stack.GSOType(f.FieldByName("Type").Int())
}

// fdLink is one stack whose fdbased link reads and writes one end of a socketpair;
// the relay holds the other end.
type fdLink struct {
	s      *stack.Stack
	fd     int
	peerFD int
}

func newFDLink(t *testing.T, mtu int, mac net.HardwareAddr, address string, probe tcp.TCPProbeFunc) fdLink {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	link := newPairLink(t, fds[0], mtu, mac)
	if got := link.MTU(); got != uint32(mtu) {
		t.Fatalf("fdbased MTU %d want %d", got, mtu)
	}
	s, n := newStack(probe)
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, _ := newQDisc(link)
	if n := configure(s, link, qdisc, netip.MustParsePrefix(address), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	return fdLink{s: s, fd: fds[0], peerFD: fds[1]}
}

// close stops the stack as fini does, while the relay may still deliver frames.
func (l fdLink) close() {
	l.s.Destroy()
	unix.Close(l.fd)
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

// transferOverMTU sends 512 KiB from a client on one stack to a server on the
// other and returns what the relay saw of each side and the client's TCP state
// once all its data is acknowledged.
func transferOverMTU(t *testing.T, mtu int) (client, server tcpTrace, sender senderState) {
	macA, macB := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	// The probe sees the client endpoint's state after each segment it handles.
	var probeMu sync.Mutex
	var probed senderState
	acked := make(chan struct{}, 1)
	probe := func(st *tcp.TCPEndpointState) {
		probeMu.Lock()
		probed = senderState{sackPermitted: st.SACKPermitted, sndUna: st.Sender.SndUna, sndNxt: st.Sender.SndNxt, rack: st.Sender.RACKState}
		probeMu.Unlock()
		if st.Sender.SndUna == st.Sender.SndNxt {
			select {
			case acked <- struct{}{}:
			default:
			}
		}
	}
	a := newFDLink(t, mtu, macA, "10.0.0.1/24", probe)
	b := newFDLink(t, mtu, macB, "10.0.0.2/24", nil)
	r := &relay{trace: make(map[tcpip.LinkAddress]*tcpTrace), t: t}
	var wg sync.WaitGroup
	wg.Add(2)
	go r.forward(a.peerFD, b.peerFD, &wg)
	go r.forward(b.peerFD, a.peerFD, &wg)
	t.Cleanup(func() {
		a.close()
		b.close()
		wg.Wait()
		unix.Close(a.peerFD)
		unix.Close(b.peerFD)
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
	// A backlog of 1 answers every SYN with a SYN cookie (accept.go:479), which
	// carries neither window scaling nor SACK.
	if e := listener.Listen(16); e != nil {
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
	if r.trace[tcpip.LinkAddress(macA)] == nil {
		r.mu.Unlock()
		t.Fatal("the relay saw no TCP from the client")
	}
	end := r.trace[tcpip.LinkAddress(macA)].synSeq.Add(seqnum.Size(1 + len(want)))
	r.mu.Unlock()
	for {
		probeMu.Lock()
		sender = probed
		probeMu.Unlock()
		if sender.sndUna == end && sender.sndNxt == end {
			break
		}
		select {
		case <-acked:
		case <-time.After(10 * time.Second):
			t.Fatal("the client's data was not all acknowledged in 10 s")
		}
	}
	sender.gso = gsoType(t, ep)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.trace[tcpip.LinkAddress(macA)] == nil || r.trace[tcpip.LinkAddress(macB)] == nil {
		t.Fatal("the relay saw TCP from only one side")
	}
	return *r.trace[tcpip.LinkAddress(macA)], *r.trace[tcpip.LinkAddress(macB)], sender
}

// The link MTU reaches the SYN MSS and the size of full data segments. With
// SACK negotiated, netstack keeps room for timestamps (12 B with NOPs) and three
// SACK blocks (2 B NOPs, 26 B option) in every segment, so one carries MSS - 40 B
// (snd.go:171, maxOptionSize). At MTU 65535 gVisor GSO's own cap is lower: it
// sends at most GSOMaxSize - 160 - 1 B per segment (snd.go:961-962), 65375 B.
func TestTCPSegmentsFollowLinkMTU(t *testing.T) {
	for _, tc := range []struct{ mtu, mss, payload int }{
		{1500, 1460, 1420},
		{9000, 8960, 8920},
		{ipv4.MaxTotalSize, 65495, tcpip.GVisorGSOMaxSize - header.TCPTotalHeaderMaximumSize - 1},
	} {
		t.Run(fmt.Sprint(tc.mtu), func(t *testing.T) {
			client, server, _ := transferOverMTU(t, tc.mtu)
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

// The bridge enables SACK as stock runsc does: the stack option reads back on,
// both SYNs on the wire carry SACK-permitted, the connection negotiates it,
// and so RACK, the protocol's default recovery, is in effect for the sender.
func TestSACKAsStockRunsc(t *testing.T) {
	s, n := newStack(nil)
	if n != 0 {
		t.Fatal(n)
	}
	var sack tcpip.TCPSACKEnabled
	if e := s.TransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		t.Fatal(e)
	}
	var recovery tcpip.TCPRecovery
	if e := s.TransportProtocolOption(tcp.ProtocolNumber, &recovery); e != nil {
		t.Fatal(e)
	}
	s.Destroy()
	if !sack || recovery != tcpip.TCPRACKLossDetection {
		t.Fatalf("stack SACK %v recovery %d, want true and %d", sack, recovery, tcpip.TCPRACKLossDetection)
	}

	client, server, sender := transferOverMTU(t, 1500)
	if !client.synSACK || !server.synSACK {
		t.Fatalf("SACK-permitted in SYN %v SYN-ACK %v, want both", client.synSACK, server.synSACK)
	}
	if !sender.sackPermitted {
		t.Fatal("the client did not negotiate SACK")
	}
	// RACK.fack starts at the ISS (rack.go:74) and moves only in detectReorder,
	// which the sender runs on each segment a cumulative ACK or a SACK
	// block first covers, and only when SACK is negotiated and the endpoint took
	// RACK as its recovery (snd.go:1395, 1428-1429, 1236-1237, 1525-1527;
	// endpoint.go:3105-3107). None of that depends on timing, so once all data
	// is acknowledged it is SND.NXT. RACK's xmit time, end sequence and RTT are
	// not checked: rack.update skips a retransmission that an ACK of its
	// original covers (rack.go:92-100), so a tail loss probe of the last
	// segment leaves them on an earlier one, and the RTT is clock-derived.
	if rack := sender.rack; rack.FACK != sender.sndNxt {
		t.Fatalf("RACK state %+v after all data up to %d was acknowledged", rack, sender.sndNxt)
	}
}

// Without the host's GSO the bridge enables gVisor's, as stock runsc does: the client
// endpoint takes it, and netstack still cuts every segment to the MSS, so no frame on the link
// exceeds the MTU plus the Ethernet header.
func TestGvisorGSOAsStockRunsc(t *testing.T) {
	for _, mtu := range []int{1500, 9000} {
		t.Run(fmt.Sprint(mtu), func(t *testing.T) {
			client, _, sender := transferOverMTU(t, mtu)
			if sender.gso != stack.GSOGvisor {
				t.Fatalf("client GSO type %d want %d (GSOGvisor)", sender.gso, stack.GSOGvisor)
			}
			if limit := mtu + header.EthernetMinimumSize; client.maxFrame > limit {
				t.Fatalf("largest client frame %d B, above %d B", client.maxFrame, limit)
			}
		})
	}
}
