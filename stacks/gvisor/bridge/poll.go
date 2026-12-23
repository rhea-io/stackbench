package main

import (
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/waiter"
)

type registration struct {
	fd             int
	s              *socket
	mask           waiter.EventMask
	data           uint64
	entry          waiter.Entry
	active, queued bool // guarded by poller.mu
}
type pollEvent struct {
	mask uint32
	data uint64
}

// maxUnyielded is how many events waits report, and how many sends callers make,
// before the netstack gets a turn. A callback's thread keeps its P between calls
// (gvisor_yield), and under a backlog no wait blocks: the netstack would receive and
// send nothing until sysmon takes the P, after 10 ms or more, and the receive ring
// (1,024 frames) and the qdisc (qdiscQueueLen) overflow meanwhile. 512 still
// overflowed both. Events alone don't bound a caller that answers every request it
// has read on one event. A wait that finds fewer events at once doesn't yield: without
// a backlog these are a few leftover requests, which would each wait for a round of
// the netstack first.
const maxUnyielded = 256

// unyielded counts both since an owner last blocked in a wait or yielded here. Owners
// share it: a P that any of them gives up runs the netstack.
var unyielded struct{ events, sends atomic.Int32 }

func yield() {
	unyielded.events.Store(0)
	unyielded.sends.Store(0)
	runtime.Gosched()
}

type poller struct {
	cloexec atomic.Bool
	opMu    sync.Mutex // Never held by callbacks.
	mu      sync.Mutex
	regs    map[int]*registration
	ready   []*registration
	wake    chan struct{}
	done    chan struct{}
	closed  bool
	closing bool // guarded by registry.Mutex; kept visible to endpoint close until detached
}

func newPoller(flags int) int {
	if flags & ^syscall.EPOLL_CLOEXEC != 0 {
		return -int(syscall.EINVAL)
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.s == nil || registry.stopping {
		return -int(syscall.ENETDOWN)
	}
	id := registry.s.UniqueID()
	if id > math.MaxInt32 {
		return -int(syscall.EMFILE)
	}
	p := &poller{regs: make(map[int]*registration), wake: make(chan struct{}, 1), done: make(chan struct{})}
	p.cloexec.Store(flags&syscall.EPOLL_CLOEXEC != 0)
	registry.pollers[int(id)] = p
	return int(id)
}
func getPoller(fd int) (*poller, int) {
	registry.Lock()
	defer registry.Unlock()
	p := registry.pollers[fd]
	if p == nil || p.closing {
		return nil, -int(syscall.EBADF)
	}
	return p, 0
}
func (p *poller) enqueue(r *registration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || !r.active || r.queued {
		return
	}
	r.queued = true
	p.ready = append(p.ready, r)
	p.signalLocked()
}
func (p *poller) signalLocked() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// putBack returns the rest of a detached batch, still marked queued, to the front:
// before what this wait reported, as Linux does, or connections that stay ready
// keep the others from ever being reported.
func (p *poller) putBack(rest []*registration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.ready = append(rest, p.ready...)
	p.signalLocked()
}
func (p *poller) removeLocked(fd int) *registration {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.regs[fd]
	if r != nil {
		r.active = false
		delete(p.regs, fd)
		for i, candidate := range p.ready {
			if candidate == r {
				copy(p.ready[i:], p.ready[i+1:])
				p.ready[len(p.ready)-1] = nil
				p.ready = p.ready[:len(p.ready)-1]
				break
			}
		}
	}
	return r
}
func (p *poller) remove(fd int, required bool) int {
	p.opMu.Lock()
	defer p.opMu.Unlock()
	r := p.removeLocked(fd)
	if r == nil {
		if required {
			return -int(syscall.ENOENT)
		}
		return 0
	}
	r.s.q.EventUnregister(&r.entry)
	return 0
}
func (p *poller) ctl(op, fd int, mask uint32, data uint64) int {
	p.opMu.Lock()
	defer p.opMu.Unlock()
	p.mu.Lock()
	closed := p.closed
	old := p.regs[fd]
	p.mu.Unlock()
	if closed {
		return -int(syscall.EBADF)
	}
	s, e := getSocket(fd)
	if e != 0 {
		return e
	}
	switch op {
	case syscall.EPOLL_CTL_ADD, syscall.EPOLL_CTL_MOD:
		if mask & ^uint32(syscall.EPOLLIN|syscall.EPOLLOUT|syscall.EPOLLRDHUP|syscall.EPOLLERR|syscall.EPOLLHUP) != 0 {
			return -int(syscall.EINVAL)
		}
		if op == syscall.EPOLL_CTL_ADD && old != nil {
			return -int(syscall.EEXIST)
		}
		if op == syscall.EPOLL_CTL_MOD && old == nil {
			return -int(syscall.ENOENT)
		}
	case syscall.EPOLL_CTL_DEL:
		if old == nil {
			return -int(syscall.ENOENT)
		}
	default:
		return -int(syscall.EINVAL)
	}
	if old != nil {
		p.removeLocked(fd)
		old.s.q.EventUnregister(&old.entry)
	}
	if op == syscall.EPOLL_CTL_DEL {
		return 0
	}
	r := &registration{fd: fd, s: s, mask: waiter.EventMask(mask) | waiter.EventErr | waiter.EventHUp, data: data, active: true}
	// Native TCP signals direction shutdown with readable/writable events;
	// observe both even when the caller only requests unconditional HUP.
	entryMask := r.mask | waiter.ReadableEvents | waiter.WritableEvents
	r.entry = waiter.NewFunctionEntry(entryMask, func(waiter.EventMask) { p.enqueue(r) })
	p.mu.Lock()
	p.regs[fd] = r
	p.mu.Unlock()
	s.q.EventRegister(&r.entry)
	// The initial candidate rechecks readiness outside all poller locks.
	p.enqueue(r)
	return 0
}
func (p *poller) close() {
	p.opMu.Lock()
	defer p.opMu.Unlock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.done)
	regs := p.regs
	p.regs = nil
	p.ready = nil
	for _, r := range regs {
		r.active = false
	}
	p.mu.Unlock()
	for _, r := range regs {
		r.s.q.EventUnregister(&r.entry)
	}
}
func closePoller(fd int) bool {
	registry.Lock()
	p := registry.pollers[fd]
	if p == nil || p.closing {
		registry.Unlock()
		return false
	}
	p.closing = true
	registry.Unlock()
	p.close()
	registry.Lock()
	if registry.pollers[fd] == p {
		delete(registry.pollers, fd)
	}
	registry.Unlock()
	return true
}
func (p *poller) wait(max, timeout int) ([]pollEvent, int) {
	if max <= 0 {
		return nil, -int(syscall.EINVAL)
	}
	var timer *time.Timer
	var deadline <-chan time.Time
	if timeout > 0 {
		timer = time.NewTimer(time.Duration(timeout) * time.Millisecond)
		defer timer.Stop()
		deadline = timer.C
	}
	for waited := false; ; waited = true {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, -int(syscall.EBADF)
		}
		// Detach one batch so level-triggered requeue cannot repeat an fd in a result.
		batch := p.ready
		p.ready = nil
		p.mu.Unlock()
		out := make([]pollEvent, 0)
		for i, r := range batch {
			if len(out) == max {
				p.putBack(batch[i:])
				break
			}
			// Before the check: a callback from here on queues it again.
			p.mu.Lock()
			r.queued = false
			active := r.active
			p.mu.Unlock()
			if !active {
				continue
			}
			mask := r.s.readiness(r.mask)
			if mask == 0 {
				continue
			}
			p.mu.Lock()
			if r.active && !p.closed {
				out = append(out, pollEvent{uint32(mask), r.data})
			}
			p.mu.Unlock()
			p.enqueue(r)
		}
		if len(out) != 0 {
			n := int32(len(out))
			if waited {
				unyielded.events.Store(n)
				unyielded.sends.Store(0)
			} else if unyielded.events.Add(n) > maxUnyielded {
				yield()
				unyielded.events.Store(n)
			}
			return out, len(out)
		}
		if timeout == 0 {
			return nil, 0
		}
		select {
		case <-p.done:
			return nil, -int(syscall.EBADF)
		case <-deadline:
			return nil, 0
		case <-p.wake:
		}
	}
}
