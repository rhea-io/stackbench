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
	"unsafe"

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

// newPairLink builds the bridge's link on one end of a socketpair. A socketpair
// can't hold a PACKET_RX_RING, so the link reads it with the readv dispatcher;
// its other options are linkOptions'.
func newPairLink(t *testing.T, fd, mtu int, mac net.HardwareAddr) stack.LinkEndpoint {
	t.Helper()
	opts, err := linkOptions(fd, mtu, mac)
	if err != nil {
		t.Fatal(err)
	}
	opts.PacketDispatchMode = fdbased.Readv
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
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, protocol)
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

// The link dispatches with PacketMMap on a kernel at least 5.6 and with
// RecvMMsg below it, as stock runsc does.
func TestDispatchModeAsStockRunsc(t *testing.T) {
	for _, tc := range []struct {
		release string
		want    fdbased.PacketDispatchMode
		stderr  string
	}{
		{"6.12.19-vanilla-generic", fdbased.PacketMMap, ""},
		{"5.6.0", fdbased.PacketMMap, ""},
		{"5.10", fdbased.PacketMMap, ""},
		{"10.0.1", fdbased.PacketMMap, ""},
		{"5.5.19", fdbased.RecvMMsg, "gvisor: host kernel version < 5.6, falling back to RecvMMsg dispatch\n"},
		{"4.19.0-26-amd64", fdbased.RecvMMsg, "gvisor: host kernel version < 5.6, falling back to RecvMMsg dispatch\n"},
	} {
		var got fdbased.PacketDispatchMode
		var err error
		stderr := captureStderr(t, func() { got, err = dispatchMode(tc.release) })
		if err != nil || got != tc.want || stderr != tc.stderr {
			t.Fatalf("dispatchMode(%q) = %v, %v, stderr %q; want %v, stderr %q", tc.release, got, err, stderr, tc.want, tc.stderr)
		}
	}
	for _, release := range []string{"", "6", "linux"} {
		if got, err := dispatchMode(release); err == nil {
			t.Fatalf("dispatchMode(%q) = %v, want an error", release, got)
		}
	}
	release, err := hostRelease()
	if err != nil {
		t.Fatal(err)
	}
	want, err := dispatchMode(release)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := linkOptions(-1, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if opts.PacketDispatchMode != want {
		t.Fatalf("link dispatch mode %v on kernel %s, want %v", opts.PacketDispatchMode, release, want)
	}
}

// On a packet socket, the link's options set up and map a PACKET_RX_RING, after
// the PACKET_FANOUT that fdbased.New sets first. A second ring request then
// fails with EBUSY (Linux v6.12 af_packet.c packet_set_ring: :4485-4488 for a
// mapped ring, :4497-4499 for an existing one); without a ring it succeeds.
func TestPacketMMapRingOnPacketSocket(t *testing.T) {
	fd := packetSocket(t)
	release, err := hostRelease()
	if err != nil {
		t.Fatal(err)
	}
	if mode, err := dispatchMode(release); err != nil || mode != fdbased.PacketMMap {
		t.Skipf("dispatch mode %v, %v on kernel %s", mode, err, release)
	}
	opts, err := linkOptions(fd, 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	// Never attached, so no dispatcher goroutine reads the ring.
	if _, err := fdbased.New(opts); err != nil {
		t.Fatal(err)
	}
	req := unix.TpacketReq{Block_size: 65664 * 32, Block_nr: 32, Frame_size: 65664, Frame_nr: 1024}
	if err := unix.SetsockoptTpacketReq(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err != unix.EBUSY {
		t.Fatalf("second PACKET_RX_RING: %v, want EBUSY from the link's ring", err)
	}
}

// ringFrames is the PacketMMap ring's frame count: 32 blocks of 32 frames, set
// for equal resources in place of runsc's 32 frames (fdbased/mmap.go).
const ringFrames = 1024

// The link's ring is 1,024 frames of 65,664 B: packet_mmap maps only the whole
// ring (Linux v6.8 af_packet.c:4567-4577), so a mapping of that size succeeds
// and one of runsc's 32-frame ring fails with EINVAL. With nothing reading it,
// the ring fills with exactly 1,024 frames and the kernel drops the rest; the
// attached dispatcher then delivers all 1,024, reading every block.
func TestPacketMMapRingHolds1024Frames(t *testing.T) {
	fd := packetSocket(t)
	release, err := hostRelease()
	if err != nil {
		t.Fatal(err)
	}
	if mode, err := dispatchMode(release); err != nil || mode != fdbased.PacketMMap {
		t.Skipf("dispatch mode %v, %v on kernel %s", mode, err, release)
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	opts, err := linkOptions(fd, 1500, mac)
	if err != nil {
		t.Fatal(err)
	}
	link, err := fdbased.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Mmap(fd, 0, 65664*32, unix.PROT_READ, unix.MAP_SHARED); err != unix.EINVAL {
		t.Fatalf("mmap of a 32-frame ring: %v, want EINVAL", err)
	}
	ring, err := unix.Mmap(fd, 0, 65664*ringFrames, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatalf("mmap of a %d-frame ring: %v", ringFrames, err)
	}
	defer unix.Munmap(ring)

	sender := packetSocket(t)
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	const etherType = 0x88b5 // IEEE 802 local experimental
	frame := make([]byte, 64)
	copy(frame, mac)
	copy(frame[6:], mac)
	frame[12], frame[13] = etherType>>8, etherType&0xff
	to := &unix.SockaddrLinklayer{Protocol: htons(etherType), Ifindex: lo.Index}
	for i := 0; i < ringFrames+1000; i++ {
		frame[14], frame[15] = byte(i>>8), byte(i)
		if err := unix.Sendto(sender, frame, 0, to); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
	}
	full := 0
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		full = 0
		for i := 0; i < ringFrames; i++ {
			// tp_status is the first word of each TPACKET_V1 frame header.
			if atomic.LoadUint32((*uint32)(unsafe.Pointer(&ring[i*65664])))&unix.TP_STATUS_USER != 0 {
				full++
			}
		}
		if full == ringFrames {
			break
		}
	}
	if full != ringFrames {
		t.Fatalf("%d ring frames hold a packet, want %d", full, ringFrames)
	}
	st, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		t.Fatal(err)
	}
	if st.Packets < ringFrames+1000 || st.Packets-st.Drops != ringFrames {
		t.Fatalf("tp_packets=%d tp_drops=%d, want %d kept of at least %d", st.Packets, st.Drops, ringFrames, ringFrames+1000)
	}

	d := &countingDispatcher{}
	link.Attach(d)
	defer link.Attach(nil)
	for deadline := time.Now().Add(5 * time.Second); d.n.Load() < ringFrames && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n, bad := d.n.Load(), d.bad.Load(); n != ringFrames || bad != 0 {
		t.Fatalf("dispatcher delivered %d frames (%d not ours), want %d", n, bad, ringFrames)
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// countingDispatcher counts the frames the link delivers, and those that are not
// TestPacketMMapRingHolds1024Frames' 50 B payloads.
type countingDispatcher struct {
	n, bad atomic.Int64
}

func (d *countingDispatcher) DeliverNetworkPacket(p tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if p != 0x88b5 || pkt.Data().Size() != 50 {
		d.bad.Add(1)
	}
	d.n.Add(1)
}

func (*countingDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// The bridge prints the ring geometry fdbased requests, or that it has no ring.
func TestReportRing(t *testing.T) {
	for _, tc := range []struct {
		mode fdbased.PacketDispatchMode
		want string
	}{
		{fdbased.PacketMMap, "gvisor packet_mmap ring: frames=1024 frame_size=65664 block_size=2101248 blocks=32 bytes=67239936\n"},
		{fdbased.RecvMMsg, "gvisor packet_mmap ring: off (dispatch=RecvMMsg)\n"},
		{fdbased.Readv, "gvisor packet_mmap ring: off (dispatch=Readv)\n"},
	} {
		if got := captureStderr(t, func() { reportRing(tc.mode) }); got != tc.want {
			t.Fatalf("reportRing(%v) printed %q, want %q", tc.mode, got, tc.want)
		}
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
	s, n := newStack()
	if n != 0 {
		t.Fatal(n)
	}
	q, _ := newQDisc(link)
	if n := configure(s, link, q, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	defer stopStack(s, link)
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
