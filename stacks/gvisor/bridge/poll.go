package main

import (
	"math"
	"slices"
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
type poller struct {
	cloexec atomic.Bool
	opMu    sync.Mutex // Never held by callbacks.
	mu      sync.Mutex
	regs    map[int]*registration
	ready   []*registration
	spare   []*registration
	events  []pollEvent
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
	p.enqueueLocked(r)
}
func (p *poller) enqueueLocked(r *registration) {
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
	n := len(p.ready)
	p.ready = slices.Grow(p.ready, len(rest))[:n+len(rest)]
	copy(p.ready[len(rest):], p.ready[:n])
	copy(p.ready, rest)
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

// The caller owns its results through the last copy, even with concurrent waits.
func (p *poller) recycle(out []pollEvent) {
	p.mu.Lock()
	p.events = out[:0]
	p.mu.Unlock()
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
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, -int(syscall.EBADF)
		}
		// Detach one batch so level-triggered requeue cannot repeat an fd in a result.
		batch := p.ready
		var out []pollEvent
		if len(batch) != 0 {
			p.ready, p.spare = p.spare, nil
			out, p.events = p.events, nil
		}
		p.mu.Unlock()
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
			p.enqueueLocked(r)
			p.mu.Unlock()
		}
		if len(batch) != 0 {
			clear(batch)
			p.mu.Lock()
			p.spare = batch[:0]
			if len(out) == 0 {
				p.events = out
			}
			p.mu.Unlock()
		}
		if len(out) != 0 {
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
