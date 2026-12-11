package main

import (
	"fmt"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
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
	link, err := newLink(fds[0], 1500, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	caps := link.Capabilities()
	if caps&stack.CapabilityRXChecksumOffload == 0 || caps&stack.CapabilityTXChecksumOffload != 0 {
		t.Fatalf("capabilities %#x: want RX checksum offload and not TX", caps)
	}
}
