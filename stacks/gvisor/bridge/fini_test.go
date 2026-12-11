package main

import (
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// synFrame is a TCP SYN from 10.0.0.2 to a closed port of 10.0.0.1, which the
// stack answers with a RST and so a route lookup under the stack lock.
func synFrame(dst net.HardwareAddr, port uint16) []byte {
	src, dstIP := tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	frame := make([]byte, header.EthernetMinimumSize+header.IPv4MinimumSize+header.TCPMinimumSize)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: tcpip.LinkAddress(net.HardwareAddr{2, 0, 0, 0, 0, 2}), DstAddr: tcpip.LinkAddress(dst), Type: header.IPv4ProtocolNumber})
	ip := header.IPv4(frame[header.EthernetMinimumSize:])
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(ip)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: src, DstAddr: dstIP})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(ip.Payload())
	tcp.Encode(&header.TCPFields{SrcPort: port, DstPort: 9, SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 65535})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dstIP, uint16(len(tcp)))
	tcp.SetChecksum(^checksum.Checksum(tcp, xsum))
	return frame
}

// setupFDLink registers a stack whose fdbased link reads one end of a socketpair,
// as initDevice does with its packet socket, and returns the other end.
func setupFDLink(t *testing.T, mac net.HardwareAddr) int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	link := newPairLink(t, fds[0], 1500, mac)
	s, n := newStack()
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	register(s, link, tx, fds[0])
	return fds[1]
}

// register makes s on link the bridge's stack, as initDevice does.
func register(s *stack.Stack, link stack.LinkEndpoint, tx *txWriter, fd int) {
	registry.Lock()
	registry.s = s
	registry.sockets = make(map[int]*socket)
	registry.pollers = make(map[int]*poller)
	registry.link = link
	registry.tx = tx
	registry.rawFD = fd
	registry.Unlock()
}

// fini must stop the link while frames keep arriving, without the caller first
// draining or closing the link's peer.
func TestFiniWhileFramesArrive(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for i := 0; i < 200; i++ {
		peer := setupFDLink(t, mac)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { // the stack's RSTs
			defer wg.Done()
			buf := make([]byte, 1<<16)
			for {
				if n, err := unix.Read(peer, buf); n <= 0 || err != nil {
					return
				}
			}
		}()
		sent := make(chan struct{})
		go func() {
			defer wg.Done()
			for port := uint16(1024); ; port++ {
				if _, err := unix.Write(peer, synFrame(mac, port)); err != nil {
					return
				}
				if port == 1024+16 {
					close(sent)
				}
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
		<-sent
		done := make(chan int, 1)
		go func() { done <- fini() }()
		select {
		case n := <-done:
			if n != 0 {
				t.Fatal(n)
			}
		case <-time.After(10 * time.Second):
			pprof.Lookup("goroutine").WriteTo(os.Stderr, 2)
			t.Fatalf("iteration %d: fini blocked while frames arrived", i)
		}
		close(stop)
		unix.Shutdown(peer, unix.SHUT_RDWR)
		wg.Wait()
		unix.Close(peer)
	}
}

// captureStderr returns what f wrote to os.Stderr.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		out <- string(b)
	}()
	saved := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = saved }()
	f()
	os.Stderr = saved
	w.Close()
	s := <-out
	r.Close()
	return s
}

// fini reports the packet socket's counters, read through the
// packetStatistics seam since a socketpair has none, and the netstack's.
func TestFiniReportsDrops(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	read := packetStatistics
	defer func() { packetStatistics = read }()
	var readFD []int
	packetStatistics = func(fd int) (*unix.TpacketStats, error) {
		readFD = append(readFD, fd)
		return &unix.TpacketStats{Packets: 7, Drops: 3}, nil
	}
	peer := setupFDLink(t, mac)
	defer unix.Close(peer)
	registry.Lock()
	s, rawFD := registry.s, registry.rawFD
	registry.Unlock()
	// No frame arrives, so the netstack counters hold exactly these.
	stats := s.Stats()
	stats.DroppedPackets.IncrementBy(5)
	stats.TCP.ValidSegmentsReceived.IncrementBy(11)
	stats.TCP.SegmentsSent.IncrementBy(13)
	var n int
	got := captureStderr(t, func() { n = fini() })
	if n != 0 {
		t.Fatal(n)
	}
	if len(readFD) != 1 || readFD[0] != rawFD {
		t.Fatalf("PACKET_STATISTICS read on %v, want once on %d", readFD, rawFD)
	}
	want := "gvisor: drops packet_socket tp_packets=7 tp_drops=3 netstack_dropped=5 tcp_valid_segments_rx=11 tcp_segments_sent=13 qdisc_full_dropped=0 tx_write_eagain=0 tx_write_errors=0 tx_write_dropped=0\n"
	if got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
}

// A failed PACKET_STATISTICS read is reported in the same line and teardown
// completes; a socketpair has no PACKET_STATISTICS.
func TestFiniReportsPacketStatisticsError(t *testing.T) {
	peer := setupFDLink(t, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	defer unix.Close(peer)
	var n int
	got := captureStderr(t, func() { n = fini() })
	if n != 0 {
		t.Fatal(n)
	}
	line := regexp.MustCompile(`^gvisor: drops packet_socket tp_error="[^"]+" netstack_dropped=[0-9]+ tcp_valid_segments_rx=[0-9]+ tcp_segments_sent=[0-9]+ qdisc_full_dropped=0 tx_write_eagain=0 tx_write_errors=0 tx_write_dropped=0\n$`)
	if !line.MatchString(got) {
		t.Fatalf("stderr %q", got)
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.s != nil || registry.rawFD != -1 {
		t.Fatal("fini left the stack registered")
	}
}

// sendIPv4 has the registered stack send one bare IPv4 header to a fixed MAC,
// through the NIC's qdisc; packets without a hash share queue 0.
func sendIPv4(s *stack.Stack) tcpip.Error {
	return s.WritePacketToRemote(1, "\x02\x00\x00\x00\x00\x02", header.IPv4ProtocolNumber, buffer.MakeWithData(make([]byte, header.IPv4MinimumSize)))
}

// sendFailing sends k packets one at a time, each after the link has failed to
// write the one before, so each is its own failed write. The qdisc takes each
// packet and writes it on its own goroutine, so the sender sees no error.
func sendFailing(t *testing.T, s *stack.Stack, tx *txWriter, k int) {
	t.Helper()
	for i := 1; i <= k; i++ {
		if err := sendIPv4(s); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for tx.eagain.Load()+tx.otherErrors.Load() < uint64(i) {
			if time.Now().After(deadline) {
				t.Fatalf("packet %d: the link's failed write was not counted", i)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// finiTXFields runs fini with PACKET_STATISTICS stubbed and returns the TX
// fields of its drops line.
func finiTXFields(t *testing.T) string {
	t.Helper()
	read := packetStatistics
	defer func() { packetStatistics = read }()
	packetStatistics = func(int) (*unix.TpacketStats, error) { return &unix.TpacketStats{}, nil }
	var n int
	got := captureStderr(t, func() { n = fini() })
	if n != 0 {
		t.Fatal(n)
	}
	m := regexp.MustCompile(`^gvisor: drops packet_socket tp_packets=0 tp_drops=0 netstack_dropped=[0-9]+ tcp_valid_segments_rx=[0-9]+ tcp_segments_sent=[0-9]+ (.*)\n$`).FindStringSubmatch(got)
	if m == nil {
		t.Fatalf("stderr %q", got)
	}
	return m[1]
}

// fini prints the packets the full FIFO qdisc refused, from the NIC's
// TxPacketsDroppedNoBufferSpace: with the link blocked on one write, queue 0
// takes 1000 packets and refuses the next 3.
func TestFiniReportsFullQDiscDrops(t *testing.T) {
	link := &blockingLink{Endpoint: channel.New(0, 1500, ""), entered: make(chan int, 1), release: make(chan struct{})}
	s, n := newStack()
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	register(s, link, tx, -1)
	link.armed.Store(true)
	if err := sendIPv4(s); err != nil {
		t.Fatal(err)
	}
	<-link.entered
	refused := 0
	for i := 0; i < qdiscQueueLen+3; i++ {
		if err := sendIPv4(s); err != nil {
			if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
				t.Fatal(err)
			}
			refused++
		}
	}
	if refused != 3 {
		t.Fatalf("the qdisc refused %d packets, want 3", refused)
	}
	link.armed.Store(false)
	close(link.release)
	if got, want := finiTXFields(t), "qdisc_full_dropped=3 tx_write_eagain=0 tx_write_errors=0 tx_write_dropped=0"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}

// partialLink is a link whose first write waits for release and then succeeds,
// and whose later writes each write 2 packets and fail the rest with EAGAIN, as
// fdbased does when sendmmsg fails partway through a batch.
type partialLink struct {
	*channel.Endpoint
	calls   atomic.Int32
	entered chan int
	release chan struct{}
	batches chan int
}

func (l *partialLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if l.calls.Add(1) == 1 {
		l.entered <- pkts.Len()
		<-l.release
		return pkts.Len(), nil
	}
	l.batches <- pkts.Len()
	if pkts.Len() <= 2 {
		return pkts.Len(), nil
	}
	return 2, &tcpip.ErrWouldBlock{}
}

// fini prints the packets a failed write left unwritten, not the failed writes:
// with the link blocked on one write, 5 packets queue up and go to the link in
// one batch, of which it writes 2.
func TestFiniReportsPartlyFailedWrite(t *testing.T) {
	link := &partialLink{Endpoint: channel.New(0, 1500, ""), entered: make(chan int, 1), release: make(chan struct{}), batches: make(chan int, 8)}
	s, n := newStack()
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	register(s, link, tx, -1)
	if err := sendIPv4(s); err != nil {
		t.Fatal(err)
	}
	<-link.entered
	for i := 0; i < 5; i++ {
		if err := sendIPv4(s); err != nil {
			t.Fatal(err)
		}
	}
	close(link.release)
	select {
	case got := <-link.batches:
		if got != 5 {
			t.Fatalf("the link got a batch of %d, want 5", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the queued packets never reached the link")
	}
	deadline := time.Now().Add(10 * time.Second)
	for tx.eagain.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the link's failed write was not counted")
		}
		time.Sleep(time.Millisecond)
	}
	if got, want := finiTXFields(t), "qdisc_full_dropped=0 tx_write_eagain=1 tx_write_errors=0 tx_write_dropped=3"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}

// noBufferSpaceLink is a link whose every write fails with ErrNoBufferSpace,
// as fdbased reports ENOBUFS from the packet socket.
type noBufferSpaceLink struct {
	*channel.Endpoint
}

func (noBufferSpaceLink) WritePackets(stack.PacketBufferList) (int, tcpip.Error) {
	return 0, &tcpip.ErrNoBufferSpace{}
}

// fini prints the link's ErrNoBufferSpace writes as failed writes of another
// kind than EAGAIN. The FIFO qdisc ignores them, so they don't reach the NIC's
// TxPacketsDroppedNoBufferSpace, which qdisc_full_dropped prints.
func TestFiniReportsLinkNoBufferSpace(t *testing.T) {
	link := noBufferSpaceLink{channel.New(0, 1500, "")}
	s, n := newStack()
	if n != 0 {
		t.Fatal(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	register(s, link, tx, -1)
	sendFailing(t, s, tx, 3)
	if got, want := finiTXFields(t), "qdisc_full_dropped=0 tx_write_eagain=0 tx_write_errors=3 tx_write_dropped=3"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}

// fillSocket writes to fd, a nonblocking socketpair end whose peer doesn't
// read, until a write fails with EAGAIN.
func fillSocket(t *testing.T, fd int) {
	t.Helper()
	frame := make([]byte, 64)
	for i := 0; i < 1<<20; i++ {
		if _, err := unix.Write(fd, frame); err == unix.EAGAIN {
			return
		} else if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("the socket never filled")
}

// fini prints the link writes that failed with EAGAIN under the qdisc: the
// link's socketpair end is full, so each sendmmsg returns EAGAIN.
func TestFiniReportsLinkWriteEAGAIN(t *testing.T) {
	peer := setupFDLink(t, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	defer unix.Close(peer)
	registry.Lock()
	s, tx, fd := registry.s, registry.tx, registry.rawFD
	registry.Unlock()
	fillSocket(t, fd)
	sendFailing(t, s, tx, 3)
	if got, want := finiTXFields(t), "qdisc_full_dropped=0 tx_write_eagain=3 tx_write_errors=0 tx_write_dropped=3"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}

// fini prints the link writes that failed with another error than EAGAIN: the
// link's socketpair end is shut down for writing, so sendmmsg returns EPIPE.
func TestFiniReportsLinkWriteErrors(t *testing.T) {
	peer := setupFDLink(t, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	defer unix.Close(peer)
	registry.Lock()
	s, tx, fd := registry.s, registry.tx, registry.rawFD
	registry.Unlock()
	if err := unix.Shutdown(fd, unix.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	sendFailing(t, s, tx, 2)
	if got, want := finiTXFields(t), "qdisc_full_dropped=0 tx_write_eagain=0 tx_write_errors=2 tx_write_dropped=2"; got != want {
		t.Fatalf("TX fields %q, want %q", got, want)
	}
}
