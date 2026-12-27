package main

import (
	"bytes"
	"math"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func setup(t *testing.T) { setupProbe(t, nil) }

func setupProbe(t *testing.T, probe tcp.TCPProbeFunc) {
	t.Helper()
	s, n := newStack(probe)
	if n != 0 {
		t.Fatal(n)
	}
	link := loopback.New()
	// runsc uses no qdisc on loopback.
	if n := configure(s, link, nil, netip.MustParsePrefix("10.0.0.1/24"), netip.Addr{}); n != 0 {
		t.Fatal(n)
	}
	registry.Lock()
	if registry.s != nil {
		registry.Unlock()
		s.Destroy()
		t.Fatal("stack already initialized")
	}
	registry.s = s
	registry.sockets = nil
	registry.pollers = make(map[int]*poller)
	// No qdisc writes through it, so fini prints its zero counts.
	registry.tx = &txWriter{link: link}
	registry.rawFD = -1
	registry.Unlock()
	t.Cleanup(func() {
		registry.Lock()
		initialized := registry.s != nil
		registry.Unlock()
		if initialized {
			if n := fini(); n != 0 {
				t.Error(n)
			}
		}
	})
}
func mustSocket(t *testing.T, nonblock bool) (int, *socket) {
	t.Helper()
	typ := syscall.SOCK_STREAM
	if nonblock {
		typ |= syscall.SOCK_NONBLOCK
	}
	fd := socketNew(syscall.AF_INET, typ, 0)
	if fd < 0 {
		t.Fatal(fd)
	}
	s, _ := getSocket(fd)
	if s == nil || fd == 0 {
		t.Fatalf("missing socket %d", fd)
	}
	return fd, s
}
func pair(t *testing.T) (int, *socket, int, *socket) {
	t.Helper()
	_, listener := mustSocket(t, false)
	if e := listener.ep.Bind(tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 12345}); e != nil {
		t.Fatal(e)
	}
	if e := listener.ep.Listen(16); e != nil {
		t.Fatal(e)
	}
	clientFD, client := mustSocket(t, false)
	addr, e := listener.ep.GetLocalAddress()
	if e != nil {
		t.Fatal(e)
	}
	if n := connectSocket(client, addr); n != 0 {
		t.Fatal(n)
	}
	serverFD, _ := acceptSocket(listener)
	if serverFD < 0 {
		t.Fatal(serverFD)
	}
	server, _ := getSocket(serverFD)
	if server == nil || serverFD <= clientFD {
		t.Fatalf("accept returned %d after %d", serverFD, clientFD)
	}
	return clientFD, client, serverFD, server
}
func waitUntil(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestNativeConnectAcceptIO(t *testing.T) {
	setup(t)
	c, cs, s, ss := pair(t)
	if n := receive(s, [][]byte{make([]byte, 1)}, syscall.MSG_DONTWAIT); n != -int64(syscall.EAGAIN) {
		t.Fatal(n)
	}
	v := [][]byte{[]byte("hello"), []byte(" world")}
	if n := send(c, v, 0); n != 11 {
		t.Fatal(n)
	}
	for _, b := range v {
		for i := range b {
			b[i] = 'x'
		}
	}
	waitUntil(t, func() bool { return ss.ep.Readiness(waiter.EventIn) != 0 })
	peek := make([]byte, 3)
	if n := receive(s, [][]byte{peek}, syscall.MSG_PEEK); n != 3 || string(peek) != "hel" {
		t.Fatalf("peek %d %q", n, peek)
	}
	a, b := make([]byte, 4), make([]byte, 7)
	if n := receive(s, [][]byte{a, b}, 0); n != 11 || string(a)+string(b) != "hello world" {
		t.Fatalf("readv %d %q%q", n, a, b)
	}
	if e := cs.ep.Shutdown(tcpip.ShutdownWrite); e != nil {
		t.Fatal(e)
	}
	if n := receive(s, [][]byte{make([]byte, 1)}, 0); n != 0 {
		t.Fatalf("EOF %d", n)
	}
	if n := send(c, [][]byte{[]byte("x")}, 0); n != -int64(syscall.EPIPE) {
		t.Fatal(n)
	}
	if n := closeSocket(c); n != 0 {
		t.Fatal(n)
	}
	if n := closeSocket(c); n != -int(syscall.EBADF) {
		t.Fatal(n)
	}
}
func TestShortWriteOwnedPrefix(t *testing.T) {
	setup(t)
	c, cs, s, _ := pair(t)
	cs.ep.SocketOptions().SetSendBufferSize(4096, true)
	payload := bytes.Repeat([]byte{0x5a}, 4<<20)
	n := send(c, [][]byte{payload[:31], payload[31:]}, syscall.MSG_DONTWAIT)
	if n <= 0 || n >= int64(len(payload)) {
		t.Fatalf("expected short native write, got %d", n)
	}
	for i := range payload {
		payload[i] = 0
	}
	got := make([]byte, int(n))
	off := 0
	for off < len(got) {
		k := receive(s, [][]byte{got[off:]}, 0)
		if k <= 0 {
			t.Fatal(k)
		}
		off += int(k)
	}
	for i, b := range got {
		if b != 0x5a {
			t.Fatalf("caller buffer retained at %d", i)
		}
	}
}

// Sends read the caller's vectors in place: every byte arrives once and in order over
// vector and chunk boundaries, short writes and blocking retries, whatever the caller
// does to its buffer once a send has returned.
func TestSendGathersCallerVectors(t *testing.T) {
	setup(t)
	c, cs, s, _ := pair(t)
	value := func(i int) byte { return byte(i*31 + i>>8) }
	for _, sndbuf := range []int64{4096, 1 << 20} {
		cs.ep.SocketOptions().SetSendBufferSize(sndbuf, true)
		const total = 1 << 20
		sent := make(chan int64, 1)
		go func() {
			for off := 0; off < total; {
				var v [][]byte
				for _, n := range []int{0, 1, 0, 3, 70000, 131072, 0, 5} {
					b := make([]byte, min(n, total-off))
					for i := range b {
						b[i] = value(off + i)
					}
					off += len(b)
					v = append(v, b)
				}
				off -= totalLength(v)
				n := send(c, v, 0)
				if n <= 0 {
					sent <- n
					return
				}
				off += int(n)
				for _, b := range v {
					clear(b)
				}
			}
			sent <- total
		}()
		got := make([]byte, total)
		for off := 0; off < total; {
			k := receive(s, [][]byte{got[off:]}, 0)
			if k <= 0 {
				t.Fatal(k)
			}
			off += int(k)
		}
		if n := <-sent; n != total {
			t.Fatal(n)
		}
		for i, b := range got {
			if b != value(i) {
				t.Fatalf("send buffer %d: byte %d is %#x, not %#x", sndbuf, i, b, value(i))
			}
		}
	}
}
func TestPollLevelMasksUserdataAndCtl(t *testing.T) {
	setup(t)
	c, cs, s, ss := pair(t)
	epfd := newPoller(0)
	if epfd < 0 {
		t.Fatal(epfd)
	}
	p, _ := getPoller(epfd)
	if epfd == c || epfd == s {
		t.Fatal("poll ID collision")
	}
	data := uint64(math.MaxUint64 - 123)
	if n := p.ctl(syscall.EPOLL_CTL_ADD, s, syscall.EPOLLIN|syscall.EPOLLRDHUP, data); n != 0 {
		t.Fatal(n)
	}
	if n := p.ctl(syscall.EPOLL_CTL_ADD, s, syscall.EPOLLIN, 0); n != -int(syscall.EEXIST) {
		t.Fatal(n)
	}
	if _, n := p.wait(4, 0); n != 0 {
		t.Fatal(n)
	}
	if n := send(c, [][]byte{[]byte("x")}, 0); n != 1 {
		t.Fatal(n)
	}
	waitUntil(t, func() bool { return ss.ep.Readiness(waiter.EventIn) != 0 })
	for i := 0; i < 2; i++ {
		out, n := p.wait(4, 1000)
		if n != 1 || out[0].data != data || out[0].mask&syscall.EPOLLIN == 0 {
			t.Fatalf("%d %#v", n, out)
		}
	}
	old := p.regs[s]
	if n := p.ctl(syscall.EPOLL_CTL_MOD, s, syscall.EPOLLOUT, 0x8000000100000002); n != 0 {
		t.Fatal(n)
	}
	old.entry.NotifyEvent(waiter.EventIn)
	out, n := p.wait(1, 0)
	if n != 1 || out[0].data != 0x8000000100000002 || out[0].mask&syscall.EPOLLOUT == 0 {
		t.Fatalf("MOD %d %#v", n, out)
	}
	if n := p.ctl(syscall.EPOLL_CTL_MOD, s, uint32(1<<31), 0); n != -int(syscall.EINVAL) {
		t.Fatal(n)
	}
	if n := p.ctl(syscall.EPOLL_CTL_DEL, s, 0, 0); n != 0 {
		t.Fatal(n)
	}
	old.entry.NotifyEvent(waiter.EventIn)
	if _, n := p.wait(4, 0); n != 0 {
		t.Fatal(n)
	}
	if n := p.ctl(syscall.EPOLL_CTL_DEL, s, 0, 0); n != -int(syscall.ENOENT) {
		t.Fatal(n)
	}
	if n := p.ctl(syscall.EPOLL_CTL_ADD, s, syscall.EPOLLRDHUP, data); n != 0 {
		t.Fatal(n)
	}
	if e := cs.ep.Shutdown(tcpip.ShutdownWrite); e != nil {
		t.Fatal(e)
	}
	out, n = p.wait(1, 1000)
	if n != 1 || out[0].mask&syscall.EPOLLRDHUP == 0 {
		t.Fatalf("RDHUP %d %#v", n, out)
	}
	if n := closeSocket(s); n != 0 {
		t.Fatal(n)
	}
	if _, n := p.wait(1, 0); n != 0 {
		t.Fatal(n)
	}
}
func TestPollUnconditionalHUPAndTimeout(t *testing.T) {
	setup(t)
	fd, _ := mustSocket(t, false)
	epfd := newPoller(0)
	p, _ := getPoller(epfd)
	if n := p.ctl(syscall.EPOLL_CTL_ADD, fd, 0, 123); n != 0 {
		t.Fatal(n)
	}
	out, n := p.wait(1, 0)
	if n != 1 || out[0].mask&syscall.EPOLLHUP == 0 {
		t.Fatalf("%d %#v", n, out)
	}
	p.ctl(syscall.EPOLL_CTL_DEL, fd, 0, 0)
	start := time.Now()
	if _, n := p.wait(1, 20); n != 0 {
		t.Fatal(n)
	}
	if time.Since(start) < 15*time.Millisecond {
		t.Fatal("timeout returned early")
	}
}

func TestSocketPages(t *testing.T) {
	var table socketTable
	a, b, c := new(socket), new(socket), new(socket)
	table.add(0, a)
	page := table[0]
	table.remove(0)
	table.add(1, a)
	if table[0] != page || table.get(0) != nil {
		t.Fatal("sequential connections should reuse the current page")
	}
	table.remove(1)
	table.add(pageSize-1, a)
	table.add(pageSize, b)
	table.add(3*pageSize, c)
	for _, fd := range []int{-1, 0, 2 * pageSize, 4 * pageSize} {
		if table.get(fd) != nil {
			t.Fatalf("unexpected socket for %d", fd)
		}
	}
	table.remove(pageSize)
	if table[1] != nil || table.get(pageSize-1) != a || table.get(3*pageSize) != c {
		t.Fatal("removing a socket did not release exactly its empty page")
	}
}

func TestPollReuse(t *testing.T) {
	setup(t)
	p, _ := getPoller(newPoller(0))
	fd, _ := mustSocket(t, true)
	if n := p.ctl(syscall.EPOLL_CTL_ADD, fd, 0, 42); n != 0 {
		t.Fatal(n)
	}
	first, n := p.wait(1, 0)
	if n != 1 {
		t.Fatal(n)
	}
	second, n := p.wait(1, 0)
	if n != 1 || &first[0] == &second[0] {
		t.Fatal("overlapping callers share results")
	}
	p.recycle(second)
	if allocs := testing.AllocsPerRun(20, func() {
		out, n := p.wait(1, 0)
		if n != 1 || out[0].data != 42 {
			t.Fatal(n, out)
		}
		p.recycle(out)
	}); allocs != 0 {
		t.Fatalf("%g allocations per warmed level wait", allocs)
	}
}

// A wait that finds more ready than it may report leaves the others first in line:
// ones that stay ready, or are notified again meanwhile, don't keep them from their turn.
func TestPollFullWaitsTakeTurns(t *testing.T) {
	setup(t)
	p, _ := getPoller(newPoller(0))
	const count, max = 5, 2
	fds := make([]int, count)
	for i := range fds {
		// Never connected: ready with EPOLLHUP as long as it is open.
		fds[i], _ = mustSocket(t, true)
		if n := p.ctl(syscall.EPOLL_CTL_ADD, fds[i], 0, uint64(i)); n != 0 {
			t.Fatal(n)
		}
	}
	reported := make([]int, count)
	round := func(waits int) {
		t.Helper()
		for ; waits > 0; waits-- {
			out, n := p.wait(max, 0)
			if n != max || out[0].data == out[1].data {
				t.Fatalf("%d %#v", n, out)
			}
			for _, e := range out {
				reported[e.data]++
				p.regs[fds[e.data]].entry.NotifyEvent(waiter.EventHUp)
			}
			p.recycle(out)
		}
	}
	round(count)
	for i, n := range reported {
		if n != max {
			t.Fatalf("socket %d reported %d times in %d waits: %v", i, n, count, reported)
		}
	}
	// One that waits for its turn and is deregistered or closed isn't reported.
	round(1)
	next, after := uint64(max), uint64(max+1)
	if n := p.ctl(syscall.EPOLL_CTL_DEL, fds[next], 0, 0); n != 0 {
		t.Fatal(n)
	}
	if n := closeSocket(fds[after]); n != 0 {
		t.Fatal(n)
	}
	out, n := p.wait(count, 0)
	if n != count-2 {
		t.Fatalf("%d %#v", n, out)
	}
	for _, e := range out {
		if e.data == next || e.data == after {
			t.Fatalf("reported after its removal: %#v", out)
		}
	}
	if out[0].data != count-1 {
		t.Fatalf("not the one whose turn it was: %#v", out)
	}
}

// gvisor_yield runs the ready goroutines on the one P of a caller that is locked
// to its thread, as a callback's goroutine is.
func TestYieldRunsReadyGoroutines(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var ran atomic.Bool
	go ran.Store(true)
	// Every 61st scheduling takes the global queue first, so the caller itself.
	for i := 0; i < 2 && !ran.Load(); i++ {
		gvisor_yield()
	}
	if !ran.Load() {
		t.Fatal("the ready goroutine did not run")
	}
}
func TestConcurrentPollCloseAndIO(t *testing.T) {
	setup(t)
	c, _, s, _ := pair(t)
	epfd := newPoller(0)
	p, _ := getPoller(epfd)
	p.ctl(syscall.EPOLL_CTL_ADD, s, syscall.EPOLLIN, 42)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); receive(s, [][]byte{make([]byte, 1)}, 0) }()
	go func() { defer wg.Done(); p.wait(2, -1) }()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			p.ctl(syscall.EPOLL_CTL_MOD, s, syscall.EPOLLIN, uint64(i))
		}
	}()
	closeSocket(s)
	closePoller(epfd)
	closeSocket(c)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("close deadlocked")
	}
}
func TestOptionsAndErrors(t *testing.T) {
	setup(t)
	_, s := mustSocket(t, false)
	for _, option := range [][3]int{{syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1}, {syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1}, {syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1}, {syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1}, {syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, 30}, {syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, 4}, {syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, 3}} {
		if n := setIntOption(s, option[0], option[1], option[2]); n != 0 {
			t.Fatal(option, n)
		}
		if v, n := getIntOption(s, option[0], option[1]); n != 0 || v != option[2] {
			t.Fatal(option, v, n)
		}
	}
	if n := setIntOption(s, syscall.SOL_SOCKET, syscall.SO_TYPE, 1); n != -int(syscall.ENOPROTOOPT) {
		t.Fatal(n)
	}
	if n := socketNew(syscall.AF_INET6, syscall.SOCK_STREAM, 0); n != -int(syscall.EAFNOSUPPORT) {
		t.Fatal(n)
	}
	if n := newPoller(1); n != -int(syscall.EINVAL) {
		t.Fatal(n)
	}
	if errno(&tcpip.ErrConnectionReset{}) != -int(syscall.ECONNRESET) {
		t.Fatal("error mapping")
	}
}

func TestFiniUnblocksActivePollAndRead(t *testing.T) {
	setup(t)
	_, _, fd, _ := pair(t)
	epfd := newPoller(0)
	p, _ := getPoller(epfd)
	p.ctl(syscall.EPOLL_CTL_ADD, fd, syscall.EPOLLIN, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); receive(fd, [][]byte{make([]byte, 1)}, 0) }()
	go func() { defer wg.Done(); p.wait(1, -1) }()
	done := make(chan int, 1)
	go func() { done <- fini() }()
	select {
	case n := <-done:
		if n != 0 {
			t.Fatal(n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fini blocked on a waiter")
	}
	joined := make(chan struct{})
	go func() { wg.Wait(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("active waiters did not stop")
	}
}

func TestNonblockingConnectRefusalReportsNativeError(t *testing.T) {
	setup(t)
	fd, s := mustSocket(t, true)
	n := connectSocket(s, tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 54321})
	if n != -int(syscall.EINPROGRESS) {
		t.Fatalf("connect %d", n)
	}
	epfd := newPoller(0)
	p, _ := getPoller(epfd)
	if n := p.ctl(syscall.EPOLL_CTL_ADD, fd, 0, 0xdeadbeef00000001); n != 0 {
		t.Fatal(n)
	}
	out, n := p.wait(1, 1000)
	if n != 1 || out[0].mask&syscall.EPOLLERR == 0 || out[0].data != 0xdeadbeef00000001 {
		t.Fatalf("ERR %d %#v", n, out)
	}
	if value, n := getIntOption(s, syscall.SOL_SOCKET, syscall.SO_ERROR); n != 0 || value != int(syscall.ECONNREFUSED) {
		t.Fatalf("SO_ERROR %d %d", value, n)
	}
}

func TestAcceptBlockingCloseAndNonblocking(t *testing.T) {
	setup(t)
	fd, s := mustSocket(t, true)
	if e := s.ep.Bind(tcpip.FullAddress{Port: 12346}); e != nil {
		t.Fatal(e)
	}
	if e := s.ep.Listen(1); e != nil {
		t.Fatal(e)
	}
	if n, _ := acceptSocket(s); n != -int(syscall.EAGAIN) {
		t.Fatal(n)
	}
	s.nonblock.Store(false)
	done := make(chan int, 1)
	go func() { n, _ := acceptSocket(s); done <- n }()
	closeSocket(fd)
	select {
	case n := <-done:
		if n != -int(syscall.EBADF) {
			t.Fatal(n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("accept did not unblock")
	}
}

func TestPollFullShutdownAndHalfCloseMasks(t *testing.T) {
	setup(t)
	c, _, fd, ss := pair(t)
	epfd := newPoller(0)
	p, _ := getPoller(epfd)
	p.ctl(syscall.EPOLL_CTL_ADD, fd, syscall.EPOLLOUT|syscall.EPOLLRDHUP, 7)
	if n := shutdownSocket(ss, tcpip.ShutdownRead|tcpip.ShutdownWrite); n != 0 {
		t.Fatal(n)
	}
	out, n := p.wait(1, 1000)
	want := uint32(syscall.EPOLLOUT | syscall.EPOLLRDHUP | syscall.EPOLLHUP)
	if n != 1 || out[0].mask&want != want {
		t.Fatalf("local full shutdown %d %#v", n, out)
	}
	closeSocket(fd)
	closeSocket(c)
}

func TestStackDescriptorSequence(t *testing.T) {
	setup(t)
	fd, _ := mustSocket(t, false)
	closeSocket(fd)
	next, _ := mustSocket(t, false)
	if next <= fd {
		t.Fatalf("native ID reused %d -> %d", fd, next)
	}
	epfd := newPoller(0)
	if epfd != next+1 {
		t.Fatalf("poller did not use stack allocator: %d after %d", epfd, next)
	}
	last, _ := mustSocket(t, false)
	if last <= epfd {
		t.Fatalf("endpoint and poller namespaces diverged %d -> %d", epfd, last)
	}
	registry.Lock()
	registry.lastID = math.MaxInt32 - 1
	registry.Unlock()
	if newPoller(0) != math.MaxInt32 || newPoller(0) != -int(syscall.EMFILE) ||
		socketNew(syscall.AF_INET, syscall.SOCK_STREAM, 0) != -int(syscall.EMFILE) {
		t.Fatal("descriptor exhaustion")
	}
	if n := fini(); n != 0 {
		t.Fatal(n)
	}
	setup(t)
	if newPoller(0) != 1 {
		t.Fatal("new stack inherited descriptor sequence")
	}
}

func TestDescriptorFlags(t *testing.T) {
	setup(t)
	for _, enabled := range []bool{false, true} {
		socketFlags, pollFlags, want := syscall.SOCK_STREAM, 0, 0
		if enabled {
			socketFlags |= syscall.SOCK_CLOEXEC
			pollFlags = syscall.EPOLL_CLOEXEC
			want = syscall.FD_CLOEXEC
		}
		fd := socketNew(syscall.AF_INET, socketFlags, 0)
		epfd := newPoller(pollFlags)
		if fd < 0 || epfd < 0 {
			t.Fatal(fd, epfd)
		}
		for _, id := range []int{fd, epfd} {
			for _, check := range [][3]int{
				{syscall.F_GETFD, 0, want},
				{syscall.F_SETFD, syscall.FD_CLOEXEC, 0},
				{syscall.F_GETFD, 0, syscall.FD_CLOEXEC},
				{syscall.F_SETFD, syscall.FD_CLOEXEC | 2, -int(syscall.EINVAL)},
				{syscall.F_SETFD, -1, -int(syscall.EINVAL)},
				{syscall.F_GETFD, 0, syscall.FD_CLOEXEC},
				{syscall.F_SETFD, 0, 0},
				{syscall.F_GETFD, 0, 0},
			} {
				if n := fcntl(id, check[0], check[1]); n != check[2] {
					t.Fatalf("fd %d fcntl(%d,%d): %d want %d", id, check[0], check[1], n, check[2])
				}
			}
		}
	}
	if n := fcntl(-1, syscall.F_GETFD, 0); n != -int(syscall.EBADF) {
		t.Fatal(n)
	}
	if n := fcntl(-1, syscall.F_SETFD, 0); n != -int(syscall.EBADF) {
		t.Fatal(n)
	}
}

func TestAcceptClearsDescriptorFlags(t *testing.T) {
	setup(t)
	fd := socketNew(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	listener, e := getSocket(fd)
	if e != 0 {
		t.Fatal(e)
	}
	if err := listener.ep.Bind(tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1})}); err != nil {
		t.Fatal(err)
	}
	if err := listener.ep.Listen(1); err != nil {
		t.Fatal(err)
	}
	addr, err := listener.ep.GetLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	_, client := mustSocket(t, false)
	if n := connectSocket(client, addr); n != 0 {
		t.Fatal(n)
	}
	accepted, _ := acceptSocket(listener)
	if accepted < 0 {
		t.Fatal(accepted)
	}
	if n := fcntl(fd, syscall.F_GETFD, 0); n != syscall.FD_CLOEXEC {
		t.Fatal(n)
	}
	if n := fcntl(accepted, syscall.F_GETFD, 0); n != 0 {
		t.Fatalf("accepted socket inherited CLOEXEC: %d", n)
	}
}

func TestNonblockingRetryHasNoWaiter(t *testing.T) {
	setup(t)
	for _, flags := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		fd, s := mustSocket(t, flags[0])
		called := false
		n := s.retry(waiter.ReadableEvents, flags[1], func() int64 {
			called = true
			if !s.q.IsEmpty() {
				t.Error("nonblocking retry registered a waiter")
			}
			return -int64(syscall.EAGAIN)
		})
		if !called || n != -int64(syscall.EAGAIN) {
			t.Fatal(called, n)
		}
		closeSocket(fd)
		called = false
		n = s.retry(waiter.ReadableEvents, flags[1], func() int64 { called = true; return 0 })
		if called || n != -int64(syscall.EBADF) {
			t.Fatal(called, n)
		}
	}
}

func TestBlockingRetryRegistersBeforeRecheck(t *testing.T) {
	setup(t)
	_, s := mustSocket(t, false)
	calls := 0
	n := s.retry(waiter.ReadableEvents, false, func() int64 {
		if s.q.IsEmpty() {
			t.Error("blocking retry did not register before recheck")
		}
		calls++
		if calls == 1 {
			s.q.Notify(waiter.EventIn)
			return -int64(syscall.EAGAIN)
		}
		return 1
	})
	if n != 1 || calls != 2 || !s.q.IsEmpty() {
		t.Fatal(n, calls, s.q.IsEmpty())
	}
}
