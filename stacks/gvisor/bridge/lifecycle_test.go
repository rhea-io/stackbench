package main

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestAggregationOffloadGuard(t *testing.T) {
	for _, tc := range []struct {
		value, mask uint32
		want        int
	}{
		{0, ^uint32(0), 0},
		{1, ^uint32(0), -int(syscall.EOPNOTSUPP)},
		{1 << 15, 1 << 15, -int(syscall.EOPNOTSUPP)},
		{1 << 14, 1 << 15, 0},
	} {
		if got := aggregationOffloadError(tc.value, tc.mask); got != tc.want {
			t.Fatalf("value=%#x mask=%#x: %d want %d", tc.value, tc.mask, got, tc.want)
		}
	}
}

// sizeBuffers forces both buffers to 4 MiB with CAP_NET_ADMIN; without it, it
// asks for 4 MiB within rmem_max/wmem_max and warns when it gets less, as stock
// runsc does. Either way it prints what the kernel set. It runs on a socketpair
// because a packet socket needs CAP_NET_RAW; the options are socket-level.
func TestSizeBuffersAsStockRunsc(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	// A second socket shows what a plain 4 MiB request gets on this host and
	// whether forcing is allowed.
	probe, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(probe[0])
	defer unix.Close(probe[1])
	var n int
	got := captureStderr(t, func() { n = sizeBuffers(fds[0], "test0") })
	if n != 0 {
		t.Fatalf("sizeBuffers = %d, stderr %q", n, got)
	}
	forced := unix.SetsockoptInt(probe[1], unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1) == nil
	want := ""
	for _, b := range []struct {
		opt           int
		kind, optName string
	}{
		{unix.SO_RCVBUF, "rcv", "SO_RCVBUF"},
		{unix.SO_SNDBUF, "snd", "SO_SNDBUF"},
	} {
		size := 2 * 4 << 20 // the kernel doubles what it is asked for
		if !forced {
			if err := unix.SetsockoptInt(probe[0], unix.SOL_SOCKET, b.opt, 4<<20); err != nil {
				t.Fatal(err)
			}
			if size, err = unix.GetsockoptInt(probe[0], unix.SOL_SOCKET, b.opt); err != nil {
				t.Fatal(err)
			}
			if size < 4<<20 {
				want += fmt.Sprintf("gvisor: failed to increase %s buffer to 4194304 on SOCK_RAW on test0. Current buffer %d: operation not permitted\n", b.kind, size)
			}
		}
		after, err := unix.GetsockoptInt(fds[0], unix.SOL_SOCKET, b.opt)
		if err != nil {
			t.Fatal(err)
		}
		if after != size {
			t.Fatalf("%s %d, want %d (forced %v)", b.optName, after, size, forced)
		}
		want += fmt.Sprintf("gvisor: packet socket %s=%d\n", b.optName, size)
	}
	if got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
	if !forced {
		t.Log("no CAP_NET_ADMIN: checked the fallback only")
	}
}

// Exercise the production receive path over a socket pair.
func newPairLink(t *testing.T, fd, mtu int, mac net.HardwareAddr) stack.LinkEndpoint {
	t.Helper()
	opts := linkOptions(fd, mtu, mac)
	link, err := fdbased.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// packetSocket opens a packet socket bound to lo, as initDevice opens one on
// the NIC. It skips without CAP_NET_RAW or with lo down, where PACKET_FANOUT
// fails with EINVAL; run it under unshare -rn after ip link set lo up.
func packetSocket(t *testing.T) int {
	t.Helper()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if lo.Flags&net.FlagUp == 0 {
		t.Skip("lo is down")
	}
	protocol := int((uint16(unix.ETH_P_ALL)<<8)&0xff00 | uint16(unix.ETH_P_ALL)>>8)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err == unix.EPERM {
		t.Skip("no CAP_NET_RAW")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(protocol), Ifindex: lo.Index}); err != nil {
		t.Fatal(err)
	}
	return fd
}

func TestPacketSocketWithoutRing(t *testing.T) {
	fd := packetSocket(t)
	link := newPairLink(t, fd, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	defer link.Close()
	if _, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ, unix.MAP_SHARED); err != unix.EINVAL {
		t.Fatalf("mmap on a socket without a ring: %v, want EINVAL", err)
	}
}

func TestDispatchModeAsStockRunsc(t *testing.T) {
	opts := linkOptions(-1, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	if opts.PacketDispatchMode != fdbased.RecvMMsg {
		t.Fatal(opts.PacketDispatchMode)
	}
}

// The link trusts RX checksums and computes TX checksums in netstack, as stock
// runsc does by default.
func TestChecksumOffloadAsStockRunsc(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	// Never attached, so no dispatcher goroutine reads fds[0].
	link := newPairLink(t, fds[0], 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	defer link.Close()
	caps := link.Capabilities()
	if caps&stack.CapabilityRXChecksumOffload == 0 || caps&stack.CapabilityTXChecksumOffload != 0 {
		t.Fatalf("capabilities %#x: want RX checksum offload and not TX", caps)
	}
}

// blockingLink is a link whose writes, once armed, report their batch size and
// wait for release.
type blockingLink struct {
	*channel.Endpoint
	armed   atomic.Bool
	entered chan int
	release chan struct{}
}

func (l *blockingLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if l.armed.Load() {
		l.entered <- pkts.Len()
		<-l.release
	}
	return pkts.Len(), nil
}

// The NIC queues egress through stock runsc's FIFO qdisc: GOMAXPROCS queues of
// 1000 packets, which the qdisc's goroutines write to the link.
func TestFIFOQDiscAsStockRunsc(t *testing.T) {
	link := &blockingLink{Endpoint: channel.New(0, 1500, ""), entered: make(chan int, 1), release: make(chan struct{})}
	s, n := newStack(nil)
	if n != 0 {
		t.Fatal(n)
	}
	q, _ := newQDisc(link)
	if n := configure(s, link, q, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	defer s.Destroy()
	// The NIC's qdisc (stack/nic.go:79), which netstack exports nowhere.
	qdisc := reflect.ValueOf(s).Elem().FieldByName("nics").MapIndex(reflect.ValueOf(tcpip.NICID(1))).Elem().FieldByName("qDisc").Elem()
	if got := qdisc.Type().String(); got != "*fifo.discipline" {
		t.Fatalf("NIC qdisc %s, want *fifo.discipline", got)
	}
	queues := qdisc.Elem().FieldByName("dispatchers")
	if queues.Len() != runtime.GOMAXPROCS(0) {
		t.Fatalf("%d FIFO queues, want GOMAXPROCS %d", queues.Len(), runtime.GOMAXPROCS(0))
	}
	for i := 0; i < queues.Len(); i++ {
		if got := queues.Index(i).FieldByName("queue").FieldByName("pbs").Len(); got != 1000 {
			t.Fatalf("FIFO queue %d holds %d packets, want 1000", i, got)
		}
	}

	// A write returns while the link still writes the one before it, and the
	// queue of hash 0 then takes exactly 1000 packets.
	write := func() tcpip.Error {
		return s.WritePacketToRemote(1, "\x02\x00\x00\x00\x00\x02", header.IPv4ProtocolNumber, buffer.MakeWithData(make([]byte, header.IPv4MinimumSize)))
	}
	link.armed.Store(true)
	defer func() {
		link.armed.Store(false)
		close(link.release)
	}()
	done := make(chan tcpip.Error, 1)
	go func() { done <- write() }()
	if got := <-link.entered; got != 1 {
		t.Fatalf("the link got a batch of %d, want 1", got)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the write waited for the link: no qdisc")
	}
	queued := 0
	for ; queued <= 1000; queued++ {
		if err := write(); err != nil {
			if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
				t.Fatal(err)
			}
			break
		}
	}
	if queued != 1000 {
		t.Fatalf("queued %d packets behind the blocked write, want 1000", queued)
	}
}
