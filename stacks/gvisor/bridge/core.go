package main

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type socket struct {
	ep         tcpip.Endpoint
	q          *waiter.Queue
	nonblock   atomic.Bool
	cloexec    atomic.Bool
	shutdownMu sync.RWMutex
	shutdown   tcpip.ShutdownFlags
	done       chan struct{}
}

// Endpoint IDs increase over the stack lifetime. Release empty pages so
// closed connections don't leave a socket pointer per historical ID.
const pageSize = 4096

type socketPage struct {
	entries [pageSize]*socket
	live    int
}

type socketTable []*socketPage

func (t socketTable) get(fd int) *socket {
	if uint(fd)/pageSize >= uint(len(t)) || t[fd/pageSize] == nil {
		return nil
	}
	return t[fd/pageSize].entries[fd%pageSize]
}

func (t *socketTable) add(fd int, s *socket) {
	i := fd / pageSize
	if i >= len(*t) {
		// Keep the newest page through sequential connect/close cycles.
		if last := len(*t) - 1; last >= 0 && (*t)[last].live == 0 {
			(*t)[last] = nil
		}
		*t = append(*t, make(socketTable, i+1-len(*t))...)
	}
	p := (*t)[i]
	if p == nil {
		p = new(socketPage)
		(*t)[i] = p
	}
	p.entries[fd%pageSize] = s
	p.live++
}

func (t socketTable) remove(fd int) {
	p := t[fd/pageSize]
	p.entries[fd%pageSize] = nil
	p.live--
	if p.live == 0 && fd/pageSize != len(t)-1 {
		t[fd/pageSize] = nil
	}
}

var registry = struct {
	sync.Mutex
	s        *stack.Stack
	lastID   int
	sockets  socketTable
	pollers  map[int]*poller
	stopping bool
	tx       *txWriter
	rawFD    int
}{rawFD: -1}

// An explicit 32 MiB receive window needs twice that in buffer space.
const maxBufferSize = 64 << 20

// tunedSendBuffer is the range of every TCP send buffer unless setSendBuffer sets
// another: it starts at netstack's 1 MiB, and auto-tuning grows it.
var tunedSendBuffer = tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: tcp.MaxBufferSize}

// tunedReceiveBuffer is the range of every TCP receive buffer beside a send buffer that
// setSendBuffer set, unless setReceiveBuffer sets another: it starts at netstack's 1 MiB,
// and auto-tuning grows it. With neither set, netstack's own 32 MiB is the maximum.
var tunedReceiveBuffer = tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: maxBufferSize}

// sendBuffer and receiveBuffer are the ranges newStack gives every TCP buffer.
var (
	sendBuffer    = tunedSendBuffer
	receiveBuffer = tunedReceiveBuffer
)

// bufferSize reads the size of a send or receive buffer, which kind names.
func bufferSize(kind, text string) (int, int) {
	size, err := strconv.ParseUint(text, 10, 31)
	if err != nil || size < tcp.MinBufferSize || size > maxBufferSize {
		fmt.Fprintf(os.Stderr, "gvisor: %s buffer %q is not a number of bytes from %d to %d\n", kind, text, tcp.MinBufferSize, maxBufferSize)
		return 0, -int(syscall.EINVAL)
	}
	return int(size), 0
}

// fixedSendBuffer is the range that holds every TCP send buffer at the size text
// names, in bytes. An accepted connection starts at Default (endpoint.go:874-877):
// it doesn't inherit its listener's SO_SNDBUF. Max is the same size, so neither
// auto-tuning (endpoint.go:3300-3302) nor an SO_SNDBUF that setIntOption doubles
// goes above it. Netstack counts only payload against a send buffer
// (endpoint.go:1545-1546, 1628), so the size is what an application can hand over.
func fixedSendBuffer(text string) (tcpip.TCPSendBufferSizeRangeOption, int) {
	size, n := bufferSize("send", text)
	return tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: size, Max: size}, n
}

// fixedReceiveBuffer is the range that holds every TCP receive buffer at the size text
// names, in bytes, whatever auto-tuning or SO_RCVBUF asks for (endpoint.go:1421-1423).
// The peer is offered half of it (endpoint.go:69-72, 1319-1321).
func fixedReceiveBuffer(text string) (tcpip.TCPReceiveBufferSizeRangeOption, int) {
	size, n := bufferSize("receive", text)
	return tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: size, Max: size}, n
}

// setSendBuffer gives the next stack's TCP send buffers their range.
func setSendBuffer(send tcpip.TCPSendBufferSizeRangeOption) int {
	registry.Lock()
	defer registry.Unlock()
	if registry.s != nil || registry.stopping {
		return -int(syscall.EBUSY)
	}
	sendBuffer = send
	return 0
}

// setReceiveBuffer gives the next stack's TCP receive buffers their range.
func setReceiveBuffer(receive tcpip.TCPReceiveBufferSizeRangeOption) int {
	registry.Lock()
	defer registry.Unlock()
	if registry.s != nil || registry.stopping {
		return -int(syscall.EBUSY)
	}
	receiveBuffer = receive
	return 0
}

func newStack(probe tcp.TCPProbeFunc) (*stack.Stack, int) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolProbe(probe)}, HandleLocal: true})
	if sendBuffer == tunedSendBuffer && receiveBuffer == tunedReceiveBuffer {
		return s, 0
	}
	send, receive := sendBuffer, receiveBuffer
	for _, option := range []struct {
		what  string
		value tcpip.SettableTransportProtocolOption
	}{{"setting the TCP send buffer range", &send}, {"setting the TCP receive buffer range", &receive}} {
		if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, option.value); e != nil {
			fmt.Fprintf(os.Stderr, "gvisor: %s: %v\n", option.what, e)
			s.Destroy()
			return nil, errno(e)
		}
	}
	return s, 0
}

// Netstack returns endpoint objects. Sockets and pollers share one sequence
// under the registry lock until this stack is destroyed.
func nextIDLocked() int {
	if registry.lastID == math.MaxInt32 {
		return -int(syscall.EMFILE)
	}
	registry.lastID++
	return registry.lastID
}

func publishLocked(ep tcpip.Endpoint, q *waiter.Queue, flags int) int {
	fd := nextIDLocked()
	if fd < 0 {
		ep.Close()
		return fd
	}
	s := &socket{ep: ep, q: q, done: make(chan struct{})}
	s.nonblock.Store(flags&syscall.SOCK_NONBLOCK != 0)
	s.cloexec.Store(flags&syscall.SOCK_CLOEXEC != 0)
	registry.sockets.add(fd, s)
	return fd
}

func getSocket(fd int) (*socket, int) {
	registry.Lock()
	defer registry.Unlock()
	s := registry.sockets.get(fd)
	if s == nil {
		return nil, -int(syscall.EBADF)
	}
	return s, 0
}

func socketNew(domain, typ, protocol int) int {
	if domain != syscall.AF_INET {
		return -int(syscall.EAFNOSUPPORT)
	}
	if typ & ^(syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC) != syscall.SOCK_STREAM {
		return -int(syscall.ESOCKTNOSUPPORT)
	}
	if protocol != 0 && protocol != syscall.IPPROTO_TCP {
		return -int(syscall.EPROTONOSUPPORT)
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.s == nil || registry.stopping {
		return -int(syscall.ENETDOWN)
	}
	q := new(waiter.Queue)
	ep, err := registry.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, q)
	if err != nil {
		return errno(err)
	}
	return publishLocked(ep, q, typ)
}

func closeSocket(fd int) int {
	registry.Lock()
	s := registry.sockets.get(fd)
	if s == nil {
		registry.Unlock()
		return -int(syscall.EBADF)
	}
	registry.sockets.remove(fd)
	close(s.done)
	ps := make([]*poller, 0, len(registry.pollers))
	for _, p := range registry.pollers {
		ps = append(ps, p)
	}
	registry.Unlock()
	for _, p := range ps {
		p.remove(fd, false)
	}
	s.ep.Close()
	return 0
}

// Blocking calls register before trying the operation to avoid missed wakes.
func (s *socket) retry(mask waiter.EventMask, dontwait bool, fn func() int64) int64 {
	select {
	case <-s.done:
		return -int64(syscall.EBADF)
	default:
	}
	if dontwait || s.nonblock.Load() {
		return fn()
	}
	e, ch := waiter.NewChannelEntry(mask | waiter.EventErr | waiter.EventHUp)
	s.q.EventRegister(&e)
	defer s.q.EventUnregister(&e)
	for {
		select {
		case <-s.done:
			return -int64(syscall.EBADF)
		default:
		}
		n := fn()
		if n != -int64(syscall.EAGAIN) || s.nonblock.Load() {
			return n
		}
		select {
		case <-ch:
		case <-s.done:
			return -int64(syscall.EBADF)
		}
	}
}

func shutdownSocket(s *socket, flags tcpip.ShutdownFlags) int {
	s.shutdownMu.Lock()
	defer s.shutdownMu.Unlock()
	if err := s.ep.Shutdown(flags); err != nil {
		return errno(err)
	}
	s.shutdown |= flags
	return 0
}

func (s *socket) readiness(mask waiter.EventMask) waiter.EventMask {
	s.shutdownMu.RLock()
	defer s.shutdownMu.RUnlock()
	ready := s.ep.Readiness(mask | waiter.ReadableEvents)
	// Native Readiness loses RDHUP when both directions are closed. Native
	// TCP state and successful local shutdowns still identify receive EOF.
	state := tcp.EndpointState(s.ep.State())
	peerEOF := state == tcp.StateCloseWait || state == tcp.StateLastAck || state == tcp.StateClosing || state == tcp.StateTimeWait
	if peerEOF || s.shutdown&tcpip.ShutdownRead != 0 {
		ready |= waiter.EventRdHUp
	}
	if (peerEOF && s.shutdown&tcpip.ShutdownWrite != 0) || s.shutdown == tcpip.ShutdownRead|tcpip.ShutdownWrite || state == tcp.StateLastAck || state == tcp.StateClosing || state == tcp.StateTimeWait {
		ready |= waiter.EventHUp
	}
	return ready & mask
}

func connectSocket(s *socket, addr tcpip.FullAddress) int {
	e, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr | waiter.EventHUp)
	s.q.EventRegister(&e)
	defer s.q.EventUnregister(&e)
	err := s.ep.Connect(addr)
	if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
		return errno(err)
	}
	if s.nonblock.Load() {
		return -int(syscall.EINPROGRESS)
	}
	for {
		if s.ep.Readiness(waiter.WritableEvents|waiter.EventErr|waiter.EventHUp) != 0 {
			return errno(s.ep.LastError())
		}
		select {
		case <-ch:
		case <-s.done:
			return -int(syscall.EBADF)
		}
	}
}

func acceptSocket(s *socket) (int, tcpip.FullAddress) {
	var addr tcpip.FullAddress
	var accepted tcpip.Endpoint
	var q *waiter.Queue
	n := s.retry(waiter.ReadableEvents, false, func() int64 {
		var err tcpip.Error
		accepted, q, err = s.ep.Accept(&addr)
		return int64(errno(err))
	})
	if n < 0 {
		return int(n), addr
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.s == nil || registry.stopping {
		accepted.Close()
		return -int(syscall.ENETDOWN), addr
	}
	// Like Linux accept(), the accepted socket starts in blocking mode.
	return publishLocked(accepted, q, 0), addr
}

func errno(err tcpip.Error) int {
	switch err.(type) {
	case nil:
		return 0
	case *tcpip.ErrWouldBlock:
		return -int(syscall.EAGAIN)
	case *tcpip.ErrConnectStarted:
		return -int(syscall.EINPROGRESS)
	case *tcpip.ErrAlreadyConnecting:
		return -int(syscall.EALREADY)
	case *tcpip.ErrAlreadyConnected:
		return -int(syscall.EISCONN)
	case *tcpip.ErrClosedForSend:
		return -int(syscall.EPIPE)
	case *tcpip.ErrClosedForReceive:
		return 0
	case *tcpip.ErrConnectionRefused:
		return -int(syscall.ECONNREFUSED)
	case *tcpip.ErrConnectionReset:
		return -int(syscall.ECONNRESET)
	case *tcpip.ErrConnectionAborted, *tcpip.ErrAborted:
		return -int(syscall.ECONNABORTED)
	case *tcpip.ErrNotConnected:
		return -int(syscall.ENOTCONN)
	case *tcpip.ErrTimeout:
		return -int(syscall.ETIMEDOUT)
	case *tcpip.ErrPortInUse, *tcpip.ErrDuplicateAddress:
		return -int(syscall.EADDRINUSE)
	case *tcpip.ErrBadLocalAddress:
		return -int(syscall.EADDRNOTAVAIL)
	case *tcpip.ErrNoPortAvailable:
		return -int(syscall.EADDRNOTAVAIL)
	case *tcpip.ErrBadAddress, *tcpip.ErrBadBuffer:
		return -int(syscall.EFAULT)
	case *tcpip.ErrAddressFamilyNotSupported:
		return -int(syscall.EAFNOSUPPORT)
	case *tcpip.ErrNetworkUnreachable, *tcpip.ErrNoNet:
		return -int(syscall.ENETUNREACH)
	case *tcpip.ErrHostUnreachable:
		return -int(syscall.EHOSTUNREACH)
	case *tcpip.ErrHostDown:
		return -int(syscall.EHOSTDOWN)
	case *tcpip.ErrNoBufferSpace:
		return -int(syscall.ENOBUFS)
	case *tcpip.ErrMessageTooLong:
		return -int(syscall.EMSGSIZE)
	case *tcpip.ErrDestinationRequired:
		return -int(syscall.EDESTADDRREQ)
	case *tcpip.ErrNotPermitted, *tcpip.ErrBroadcastDisabled:
		return -int(syscall.EACCES)
	case *tcpip.ErrUnknownProtocolOption:
		return -int(syscall.ENOPROTOOPT)
	case *tcpip.ErrUnknownProtocol:
		return -int(syscall.EPROTONOSUPPORT)
	case *tcpip.ErrNotSupported:
		return -int(syscall.EOPNOTSUPP)
	case *tcpip.ErrUnknownDevice, *tcpip.ErrUnknownNICID:
		return -int(syscall.ENODEV)
	case *tcpip.ErrNoSuchFile:
		return -int(syscall.ENOENT)
	case *tcpip.ErrInvalidEndpointState, *tcpip.ErrInvalidOptionValue, *tcpip.ErrAlreadyBound, *tcpip.ErrInvalidPortRange, *tcpip.ErrMalformedHeader, *tcpip.ErrMissingRequiredFields, *tcpip.ErrDuplicateNICID, *tcpip.ErrQueueSizeNotSupported, *tcpip.ErrMulticastInputCannotBeOutput:
		return -int(syscall.EINVAL)
	default:
		return -int(syscall.EIO)
	}
}

func main() {}

func fcntl(fd, command, value int) int {
	if command == syscall.F_GETFD || command == syscall.F_SETFD {
		registry.Lock()
		var cloexec *atomic.Bool
		if s := registry.sockets.get(fd); s != nil {
			cloexec = &s.cloexec
		} else if p := registry.pollers[fd]; p != nil && !p.closing {
			cloexec = &p.cloexec
		}
		registry.Unlock()
		if cloexec == nil {
			return -int(syscall.EBADF)
		}
		if command == syscall.F_GETFD {
			if cloexec.Load() {
				return syscall.FD_CLOEXEC
			}
			return 0
		}
		if value & ^syscall.FD_CLOEXEC != 0 {
			return -int(syscall.EINVAL)
		}
		cloexec.Store(value&syscall.FD_CLOEXEC != 0)
		return 0
	}
	s, e := getSocket(fd)
	if e != 0 {
		return e
	}
	switch command {
	case syscall.F_GETFL:
		if s.nonblock.Load() {
			return syscall.O_RDWR | syscall.O_NONBLOCK
		}
		return syscall.O_RDWR
	case syscall.F_SETFL:
		if value & ^(syscall.O_NONBLOCK|syscall.O_ACCMODE) != 0 {
			return -int(syscall.EINVAL)
		}
		s.nonblock.Store(value&syscall.O_NONBLOCK != 0)
		return 0
	default:
		return -int(syscall.EINVAL)
	}
}
