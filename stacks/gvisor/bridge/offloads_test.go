package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// onVeth runs the calling test again in a user and network namespace of its own.
// There mux0 and peer0 are a veth pair with TSO, GSO and GRO on at both ends, and
// peer0 has the kernel's TCP at 10.0.0.2. It returns true there, and false in the
// test that started it, which then has the result. It skips without the tools or
// the right to make namespaces, as in a build.
func onVeth(t *testing.T) bool {
	t.Helper()
	if os.Getenv("ON_VETH") != "" {
		run(t, "ip link add mux0 mtu 1500 type veth peer name peer0 mtu 1500")
		for _, name := range []string{"mux0", "peer0"} {
			run(t, "ethtool -K "+name+" tso on gso on gro on")
			run(t, "ip link set "+name+" up")
		}
		run(t, "ip address add 10.0.0.2/24 dev peer0")
		return true
	}
	for _, tool := range []string{"ip", "tc", "ethtool"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	again := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=2m")
	again.Env = append(os.Environ(), "ON_VETH=1")
	again.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
	}
	out, err := again.CombinedOutput()
	if errors.Is(err, unix.EPERM) {
		t.Skip("no right to make a namespace")
	}
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	return false
}

func run(t *testing.T, command string) {
	t.Helper()
	words := strings.Fields(command)
	if out, err := exec.Command(words[0], words[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", command, err, out)
	}
}

// losePackets makes what name sends arrive as over a wire: large segments cut into packets,
// of which one in a hundred is lost and the others come close enough to be joined again. The
// tbf cuts, since its burst is one packet; its rate is no limit. TSO goes off, since the other
// end of a veth pair joins only what comes from an end without it. GSO stays on, so the
// sender's TCP still hands over large segments.
func losePackets(t *testing.T, name string) {
	t.Helper()
	run(t, "ethtool -K "+name+" tso off")
	run(t, "tc qdisc add dev "+name+" root handle 1: tbf rate 100gbit burst 2400 limit 10000000")
	run(t, "tc qdisc add dev "+name+" parent 1:1 netem loss 1% delay 200us limit 10000")
}

// startOnVeth starts the bridge on mux0, as an application does, and returns what it printed.
func startOnVeth(t *testing.T) string {
	t.Helper()
	return captureStderr(t, func() {
		if n := initDevice("mux0", "10.0.0.1/24", ""); n != 0 {
			t.Fatalf("initDevice = %d", n)
		}
	})
}

// connectFromKernel returns both ends of a connection from the kernel's TCP to the
// stack's. The kernel's segments carry at most mss bytes with their options, if it isn't 0.
func connectFromKernel(t *testing.T, mss int) (*net.TCPConn, tcpip.Endpoint, *waiter.Queue) {
	t.Helper()
	var lq waiter.Queue
	listener, e := registry.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &lq)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	if e := listener.Bind(tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1})}); e != nil {
		t.Fatal(e)
	}
	if e := listener.Listen(16); e != nil {
		t.Fatal(e)
	}
	address, e := listener.GetLocalAddress()
	if e != nil {
		t.Fatal(e)
	}
	dialer := net.Dialer{Timeout: 10 * time.Second, Control: func(_, _ string, c syscall.RawConn) (err error) {
		if mss != 0 {
			c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_TCP, unix.TCP_MAXSEG, mss) })
		}
		return err
	}}
	kernel, err := dialer.DialContext(context.Background(), "tcp4", fmt.Sprintf("10.0.0.1:%d", address.Port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kernel.Close() })
	var ep tcpip.Endpoint
	var q *waiter.Queue
	waitFor(t, &lq, waiter.ReadableEvents, func() bool {
		var e tcpip.Error
		ep, q, e = listener.Accept(nil)
		return e == nil
	})
	t.Cleanup(ep.Close)
	return kernel.(*net.TCPConn), ep, q
}

func kernelInfo(t *testing.T, c *net.TCPConn) (info *unix.TCPInfo) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) { info, err = unix.GetsockoptTCPInfo(int(fd), unix.SOL_TCP, unix.TCP_INFO) })
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// noise is data in which no stretch repeats, so that a lost, doubled or misplaced one shows.
func noise() []byte {
	data := make([]byte, 8<<20)
	rand.NewChaCha8([32]byte{}).Read(data)
	return data
}

// The bridge takes the host's GSO and the interface's limit if GSO is on, and netstack's
// own if it is off, as stock runsc does, and says which.
func TestGSOAsStockRunsc(t *testing.T) {
	if !onVeth(t) {
		return
	}
	for _, tc := range []struct {
		command, line string
		gso           stack.GSOType
	}{
		{"ethtool -K mux0 gso on", "gvisor gso: by=host max_size=65536\n", stack.GSOTCPv4},
		{"ip link set mux0 gso_max_size 32768", "gvisor gso: by=host max_size=32768\n", stack.GSOTCPv4},
		{"ethtool -K mux0 gso off", "gvisor gso: by=software max_size=65536\n", stack.GSOGvisor},
	} {
		run(t, tc.command)
		if got := startOnVeth(t); !strings.Contains(got, tc.line) {
			t.Fatalf("after %q the bridge printed %q, want %q in it", tc.command, got, tc.line)
		}
		_, ep, _ := connectFromKernel(t, 0)
		if got := gsoType(t, ep); got != tc.gso {
			t.Fatalf("after %q the connection's GSO type is %d, want %d", tc.command, got, tc.gso)
		}
		if n := fini(); n != 0 {
			t.Fatalf("fini = %d", n)
		}
	}
}

// What the stack sends in large segments the host cuts to the size their headers name,
// and with packets lost every byte arrives once and in order.
func TestLargeSegmentsSentAreCutAsTheirHeaderSays(t *testing.T) {
	if !onVeth(t) {
		return
	}
	losePackets(t, "mux0")
	startOnVeth(t)
	kernel, ep, q := connectFromKernel(t, 0)
	data := noise()
	start := time.Now()
	go func() {
		entry, writable := waiter.NewChannelEntry(waiter.WritableEvents)
		q.EventRegister(&entry)
		defer q.EventUnregister(&entry)
		for rd := bytes.NewReader(data); rd.Len() > 0; {
			if _, e := ep.Write(rd, tcpip.WriteOptions{}); e != nil {
				if _, ok := e.(*tcpip.ErrWouldBlock); !ok {
					t.Errorf("Write: %v", e)
					return
				}
				<-writable
			}
		}
		if e := ep.Shutdown(tcpip.ShutdownWrite); e != nil {
			t.Errorf("Shutdown: %v", e)
		}
	}()
	kernel.SetReadDeadline(start.Add(time.Minute))
	got, err := io.ReadAll(kernel)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("%d of %d bytes sent in large segments reached the kernel: %v", len(got), len(data), err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("the kernel got %d bytes that aren't the %d sent", len(got), len(data))
	}
	info, stats := kernelInfo(t, kernel), registry.s.Stats().TCP
	size := len(data) / int(info.Segs_in)
	t.Logf("%v; %d segments sent became %d packets of %d bytes on average; %d sent again, %d timeouts",
		took, stats.SegmentsSent.Value(), info.Segs_in, size, stats.Retransmits.Value(), stats.Timeouts.Value())
	// The header names 1420 bytes, as TestTCPSegmentsFollowLinkMTU has them; what arrives twice lowers the average.
	if size < 1300 {
		t.Fatalf("the kernel got packets of %d bytes on average, want nearly the 1420 the header names", size)
	}
	if uint64(info.Segs_in) < 2*stats.SegmentsSent.Value() {
		t.Fatalf("%d segments sent became %d packets: they weren't large", stats.SegmentsSent.Value(), info.Segs_in)
	}
	if stats.Retransmits.Value() == 0 {
		t.Fatal("nothing was lost")
	}
}

// The stack takes the size of the segments that the host joined from their header, not
// from the frame's length, so it acknowledges two at once and doesn't wait for more; and
// with packets lost every byte arrives once and in order.
func TestLargeSegmentsReceivedCountAsTheirHeaderSays(t *testing.T) {
	if !onVeth(t) {
		return
	}
	startOnVeth(t)
	received := registry.s.Stats().TCP.ValidSegmentsReceived

	// The kernel's segments are small enough for two to be taken for one of the stack's own size.
	kernel, _, _ := connectFromKernel(t, 536)
	pair := make([]byte, 2*kernelInfo(t, kernel).Snd_mss)
	before := received.Value()
	var waits []time.Duration
	for range 60 {
		start := time.Now()
		if _, err := kernel.Write(pair); err != nil {
			t.Fatal(err)
		}
		for kernelInfo(t, kernel).Unacked != 0 {
			time.Sleep(50 * time.Microsecond)
		}
		waits = append(waits, time.Since(start))
	}
	// A new connection acknowledges its first segments without delay.
	waits = waits[40:]
	slices.Sort(waits)
	t.Logf("two segments of %d bytes, joined, are acknowledged after %v", len(pair)/2, waits[len(waits)/2])
	if wait := waits[len(waits)/2]; wait > 20*time.Millisecond {
		t.Fatalf("the ACK of two joined segments of %d bytes came after %v: the stack took them for one", len(pair)/2, wait)
	}
	if n := received.Value() - before; n >= 2*60 {
		t.Fatalf("60 joined pairs arrived as %d segments", n)
	}

	losePackets(t, "peer0")
	kernel, ep, q := connectFromKernel(t, 0)
	data := noise()
	before = received.Value()
	start := time.Now()
	go func() {
		if _, err := kernel.Write(data); err != nil {
			t.Errorf("Write: %v", err)
		}
		kernel.CloseWrite()
	}()
	var got bytes.Buffer
	for closed := false; !closed; {
		waitFor(t, q, waiter.ReadableEvents, func() bool {
			_, e := ep.Read(&got, tcpip.ReadOptions{})
			switch e.(type) {
			case *tcpip.ErrWouldBlock:
				return false
			case *tcpip.ErrClosedForReceive:
				closed = true
			case nil:
			default:
				t.Fatal(e)
			}
			return true
		})
	}
	took := time.Since(start)
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("the stack got %d bytes that aren't the %d sent", got.Len(), len(data))
	}
	info, n := kernelInfo(t, kernel), received.Value()-before
	t.Logf("%v; %d packets arrived as %d segments and got %d ACKs; %d sent again", took, info.Segs_out, n, info.Segs_in, info.Total_retrans)
	if uint64(info.Segs_out) < 2*n {
		t.Fatalf("%d packets arrived as %d segments: they weren't joined", info.Segs_out, n)
	}
	if info.Total_retrans == 0 {
		t.Fatal("nothing was lost")
	}
}
