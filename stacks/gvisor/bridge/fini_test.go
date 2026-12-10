package main

import (
	"net"
	"net/netip"
	"os"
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
	s := newStack()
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
