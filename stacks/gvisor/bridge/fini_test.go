package main

import (
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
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
	link, err := newLink(fds[0], 1500, mac)
	if err != nil {
		t.Fatal(err)
	}
	s, n := newStack()
	if n != 0 {
		t.Fatal(n)
	}
	if n := configure(s, link, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	registry.Lock()
	registry.s = s
	registry.sockets = make(map[int]*socket)
	registry.pollers = make(map[int]*poller)
	registry.link = link
	registry.rawFD = fds[0]
	registry.Unlock()
	return fds[1]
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
	want := "gvisor: drops packet_socket tp_packets=7 tp_drops=3 netstack_dropped=5 tcp_valid_segments_rx=11 tcp_segments_sent=13\n"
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
	line := regexp.MustCompile(`^gvisor: drops packet_socket tp_error="[^"]+" netstack_dropped=[0-9]+ tcp_valid_segments_rx=[0-9]+ tcp_segments_sent=[0-9]+\n$`)
	if !line.MatchString(got) {
		t.Fatalf("stderr %q", got)
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.s != nil || registry.rawFD != -1 {
		t.Fatal("fini left the stack registered")
	}
}
