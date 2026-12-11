package main

import (
	"fmt"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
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

// sizeRcvBuf forces the receive buffer with CAP_NET_ADMIN and fails loudly
// without it, as in the Nix build sandbox. It runs on a socketpair because a
// packet socket needs CAP_NET_RAW; SO_RCVBUFFORCE is a socket-level option.
func TestSizeRcvBuf(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	before, err := unix.GetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	got := captureStderr(t, func() { n = sizeRcvBuf(fds[0]) })
	after, err := unix.GetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatal(err)
	}
	switch n {
	case 0:
		if after != 2*packetRcvBuf {
			t.Fatalf("SO_RCVBUF %d want %d", after, 2*packetRcvBuf)
		}
		if want := fmt.Sprintf("gvisor: packet socket SO_RCVBUF=%d\n", 2*packetRcvBuf); got != want {
			t.Fatalf("stderr %q want %q", got, want)
		}
	case -int(syscall.EPERM):
		if after != before {
			t.Fatalf("SO_RCVBUF changed from %d to %d without CAP_NET_ADMIN", before, after)
		}
		if want := "gvisor: setsockopt(SO_RCVBUFFORCE, 16777216) on the packet socket: operation not permitted\n"; got != want {
			t.Fatalf("stderr %q want %q", got, want)
		}
		t.Log("no CAP_NET_ADMIN: checked the failure path only")
	default:
		t.Fatalf("sizeRcvBuf = %d, stderr %q", n, got)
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
	req := unix.TpacketReq{Block_size: 65664 * 32, Block_nr: 1, Frame_size: 65664, Frame_nr: 32}
	if err := unix.SetsockoptTpacketReq(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err != unix.EBUSY {
		t.Fatalf("second PACKET_RX_RING: %v, want EBUSY from the link's ring", err)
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
