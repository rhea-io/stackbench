//go:build bridge_test

package main

/*
#include "gvisor_netstack.h"
#include <errno.h>
#include <netinet/in.h>
#include <fcntl.h>
static inline uint64_t test_event_data(struct epoll_event *e) { return e->data.u64; }
static inline void test_event_init(struct epoll_event *e, uint32_t events, uint64_t data) { e->events=events; e->data.u64=data; }
*/
import "C"

import (
	"fmt"
	"math"
	"unsafe"
)

// cgo cannot be imported by a _test.go file; this helper is test-tag-only.
func checkABI() error {
	fd := gvisor_socket(C.AF_INET, C.SOCK_STREAM|C.SOCK_CLOEXEC, 0)
	if fd < 0 {
		return fmt.Errorf("socket: %d", fd)
	}
	defer gvisor_close(fd)
	fail := func(name string, got, want C.int) error {
		if got != want {
			return fmt.Errorf("%s: %d want %d", name, got, want)
		}
		return nil
	}
	if e := fail("nil init", gvisor_init(nil, nil, nil), -C.EFAULT); e != nil {
		return e
	}
	if e := fail("nil bind", gvisor_bind(fd, nil, 0), -C.EFAULT); e != nil {
		return e
	}
	var addr C.struct_sockaddr_in
	addr.sin_family = C.AF_INET
	p := (*C.struct_sockaddr)(unsafe.Pointer(&addr))
	if e := fail("short bind", gvisor_bind(fd, p, 2), -C.EINVAL); e != nil {
		return e
	}
	addr.sin_family = C.AF_INET6
	if e := fail("IPv6 bind", gvisor_bind(fd, p, C.sizeof_struct_sockaddr_in), -C.EAFNOSUPPORT); e != nil {
		return e
	}
	addr.sin_family = C.AF_INET
	if e := fail("bind", gvisor_bind(fd, p, C.sizeof_struct_sockaddr_in), 0); e != nil {
		return e
	}
	var length C.socklen_t = 2
	if e := fail("truncated name", gvisor_getsockname(fd, p, &length), 0); e != nil {
		return e
	}
	if length != C.sizeof_struct_sockaddr_in {
		return fmt.Errorf("sockaddr length: %d", length)
	}
	if e := fail("null name length", gvisor_getsockname(fd, p, nil), -C.EFAULT); e != nil {
		return e
	}
	if e := fail("null recv", C.int(gvisor_recv(fd, nil, 1, 0)), -C.EFAULT); e != nil {
		return e
	}
	if e := fail("oversized recv", C.int(gvisor_recv(fd, nil, C.size_t(math.MaxUint64), 0)), -C.EINVAL); e != nil {
		return e
	}
	if e := fail("negative iovec", C.int(gvisor_readv(fd, nil, -1)), -C.EINVAL); e != nil {
		return e
	}
	if e := fail("null iovec", C.int(gvisor_writev(fd, nil, 1)), -C.EFAULT); e != nil {
		return e
	}
	if e := fail("too many iovecs", C.int(gvisor_writev(fd, nil, 1025)), -C.EINVAL); e != nil {
		return e
	}
	var b C.char
	v := [2]C.struct_iovec{{iov_base: unsafe.Pointer(&b), iov_len: C.size_t(math.MaxInt)}, {iov_base: unsafe.Pointer(&b), iov_len: 1}}
	if e := fail("iovec sum overflow", C.int(gvisor_writev(fd, &v[0], 2)), -C.EINVAL); e != nil {
		return e
	}
	if e := fail("unsupported read flag", C.int(gvisor_recv(fd, nil, 0, C.MSG_WAITALL)), -C.EOPNOTSUPP); e != nil {
		return e
	}
	if e := fail("null recvmsg", C.int(gvisor_recvmsg(fd, nil, 0)), -C.EFAULT); e != nil {
		return e
	}
	msg := C.struct_msghdr{msg_control: unsafe.Pointer(&b), msg_controllen: 1}
	if e := fail("ancillary send", C.int(gvisor_sendmsg(fd, &msg, 0)), -C.EOPNOTSUPP); e != nil {
		return e
	}
	if e := fail("invalid shutdown", gvisor_shutdown(fd, 4), -C.EINVAL); e != nil {
		return e
	}
	if e := fail("nonblock", gvisor_fcntl(fd, C.F_SETFL, C.O_NONBLOCK), 0); e != nil {
		return e
	}
	if e := fail("get flags", gvisor_fcntl(fd, C.F_GETFL, 0), C.O_RDWR|C.O_NONBLOCK); e != nil {
		return e
	}
	length = 1
	var typ C.int
	if e := fail("truncated option", gvisor_getsockopt(fd, C.SOL_SOCKET, C.SO_TYPE, unsafe.Pointer(&typ), &length), 0); e != nil {
		return e
	}
	if length != 1 {
		return fmt.Errorf("option length %d", length)
	}
	var lowat C.int = 1
	if e := fail("set default recvlowat", gvisor_setsockopt(fd, C.SOL_SOCKET, C.SO_RCVLOWAT, unsafe.Pointer(&lowat), C.sizeof_int), 0); e != nil {
		return e
	}
	for _, value := range []C.int{0, 2} {
		lowat = value
		if e := fail("unsupported recvlowat", gvisor_setsockopt(fd, C.SOL_SOCKET, C.SO_RCVLOWAT, unsafe.Pointer(&lowat), C.sizeof_int), -C.ENOPROTOOPT); e != nil {
			return e
		}
	}
	length = C.sizeof_int
	if e := fail("get recvlowat", gvisor_getsockopt(fd, C.SOL_SOCKET, C.SO_RCVLOWAT, unsafe.Pointer(&lowat), &length), 0); e != nil {
		return e
	}
	if lowat != 1 || length != C.sizeof_int {
		return fmt.Errorf("recvlowat: %d length %d", lowat, length)
	}
	var linger C.struct_linger
	linger.l_onoff = 1
	linger.l_linger = 2
	if e := fail("set linger", gvisor_setsockopt(fd, C.SOL_SOCKET, C.SO_LINGER, unsafe.Pointer(&linger), C.sizeof_struct_linger), 0); e != nil {
		return e
	}
	linger = C.struct_linger{}
	length = C.sizeof_struct_linger
	if e := fail("get linger", gvisor_getsockopt(fd, C.SOL_SOCKET, C.SO_LINGER, unsafe.Pointer(&linger), &length), 0); e != nil {
		return e
	}
	if linger.l_onoff != 1 || linger.l_linger != 2 {
		return fmt.Errorf("linger: %v", linger)
	}
	epfd := gvisor_epoll_create(C.EPOLL_CLOEXEC)
	if epfd < 0 {
		return fmt.Errorf("epoll create %d", epfd)
	}
	defer gvisor_close(epfd)

	for _, id := range []C.int{fd, epfd} {
		for _, check := range []struct {
			name             string
			cmd, value, want C.int
		}{
			{"creation CLOEXEC", C.F_GETFD, 0, C.FD_CLOEXEC},
			{"unknown descriptor flag", C.F_SETFD, C.FD_CLOEXEC | 2, -C.EINVAL},
			{"invalid set preserves CLOEXEC", C.F_GETFD, 0, C.FD_CLOEXEC},
			{"clear CLOEXEC", C.F_SETFD, 0, 0},
			{"cleared descriptor flags", C.F_GETFD, 0, 0},
			{"set CLOEXEC", C.F_SETFD, C.FD_CLOEXEC, 0},
			{"get CLOEXEC", C.F_GETFD, 0, C.FD_CLOEXEC},
		} {
			if e := fail(check.name, gvisor_fcntl(id, check.cmd, check.value), check.want); e != nil {
				return e
			}
		}
	}
	var event C.struct_epoll_event
	C.test_event_init(&event, C.EPOLLIN, C.uint64_t(0xfedcba9876543210))
	if e := fail("epoll add", gvisor_epoll_ctl(epfd, C.EPOLL_CTL_ADD, fd, &event), 0); e != nil {
		return e
	}
	if e := fail("epoll nil event", gvisor_epoll_ctl(epfd, C.EPOLL_CTL_MOD, fd, nil), -C.EFAULT); e != nil {
		return e
	}
	if e := fail("epoll wait", gvisor_epoll_wait(epfd, &event, 1, 0), 1); e != nil {
		return e
	}
	if uint64(C.test_event_data(&event)) != 0xfedcba9876543210 || event.events&C.EPOLLHUP == 0 {
		return fmt.Errorf("packed event: %#v", event)
	}
	if e := fail("epoll null output", gvisor_epoll_wait(epfd, nil, 1, 0), -C.EFAULT); e != nil {
		return e
	}
	if e := fail("epoll zero count", gvisor_epoll_wait(epfd, &event, 0, 0), -C.EINVAL); e != nil {
		return e
	}
	if e := fail("epoll del nil", gvisor_epoll_ctl(epfd, C.EPOLL_CTL_DEL, fd, nil), 0); e != nil {
		return e
	}
	return nil
}
