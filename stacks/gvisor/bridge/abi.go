package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#include "gvisor_netstack.h"
#include <netinet/in.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
static inline uint64_t bridge_event_data(struct epoll_event *e) { uint64_t d; memcpy(&d, &e->data, sizeof(d)); return d; }
static inline void bridge_event_set(struct epoll_event *e, uint32_t mask, uint64_t data) { e->events=mask; memcpy(&e->data, &data, sizeof(data)); }
*/
import "C"

import (
	"encoding/binary"
	"math"
	"runtime"
	"syscall"
	"unsafe"

	"gvisor.dev/gvisor/pkg/tcpip"
)

func inputAddress(p *C.struct_sockaddr, length C.socklen_t) (tcpip.FullAddress, int) {
	if p == nil {
		return tcpip.FullAddress{}, -int(syscall.EFAULT)
	}
	if uint64(length) < uint64(C.sizeof_struct_sockaddr_in) {
		return tcpip.FullAddress{}, -int(syscall.EINVAL)
	}
	a := (*C.struct_sockaddr_in)(unsafe.Pointer(p))
	if a.sin_family != C.AF_INET {
		return tcpip.FullAddress{}, -int(syscall.EAFNOSUPPORT)
	}
	port := unsafe.Slice((*byte)(unsafe.Pointer(&a.sin_port)), 2)
	ip := unsafe.Slice((*byte)(unsafe.Pointer(&a.sin_addr)), 4)
	var nativeIP tcpip.Address
	if ip[0]|ip[1]|ip[2]|ip[3] != 0 {
		nativeIP = tcpip.AddrFrom4Slice(ip)
	}
	return tcpip.FullAddress{Addr: nativeIP, Port: binary.BigEndian.Uint16(port)}, 0
}
func validOutputAddress(p *C.struct_sockaddr, length *C.socklen_t, optional bool) int {
	if p == nil && optional {
		return 0
	}
	if p == nil || length == nil {
		return -int(syscall.EFAULT)
	}
	return 0
}
func outputAddress(addr tcpip.FullAddress, p *C.struct_sockaddr, length *C.socklen_t) {
	if p == nil {
		return
	}
	var a C.struct_sockaddr_in
	a.sin_family = C.AF_INET
	binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&a.sin_port)), 2), addr.Port)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&a.sin_addr)), 4), addr.Addr.AsSlice())
	n := min(uint64(*length), uint64(C.sizeof_struct_sockaddr_in))
	copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n)), unsafe.Slice((*byte)(unsafe.Pointer(&a)), int(n)))
	*length = C.sizeof_struct_sockaddr_in
}
func cBuffer(p unsafe.Pointer, length C.size_t) ([]byte, int) {
	if uint64(length) > uint64(math.MaxInt) {
		return nil, -int(syscall.EINVAL)
	}
	if p == nil && length != 0 {
		return nil, -int(syscall.EFAULT)
	}
	if uint64(length) > uint64(^uintptr(0)-uintptr(p)) {
		return nil, -int(syscall.EFAULT)
	}
	return unsafe.Slice((*byte)(p), int(length)), 0
}
func vectors(p *C.struct_iovec, count uint64) ([][]byte, int) {
	if count > 1024 {
		return nil, -int(syscall.EINVAL)
	}
	if p == nil && count != 0 {
		return nil, -int(syscall.EFAULT)
	}
	iov := unsafe.Slice(p, int(count))
	total := uint64(0)
	for _, v := range iov {
		if uint64(v.iov_len) > uint64(math.MaxInt)-total {
			return nil, -int(syscall.EINVAL)
		}
		total += uint64(v.iov_len)
	}
	out := make([][]byte, 0, int(count))
	for _, v := range iov {
		b, e := cBuffer(v.iov_base, v.iov_len)
		if e != 0 {
			return nil, e
		}
		out = append(out, b)
	}
	return out, 0
}

//export gvisor_init
func gvisor_init(device, address, gateway *C.char) C.int {
	if device == nil || address == nil {
		return -C.EFAULT
	}
	gw := ""
	if gateway != nil {
		gw = C.GoString(gateway)
	}
	return C.int(initDevice(C.GoString(device), C.GoString(address), gw))
}

//export gvisor_set_send_buffer
func gvisor_set_send_buffer(bytes *C.char) C.int {
	send := tunedSendBuffer
	if bytes != nil {
		var e int
		if send, e = fixedSendBuffer(C.GoString(bytes)); e != 0 {
			return C.int(e)
		}
	}
	return C.int(setSendBuffer(send))
}

//export gvisor_set_receive_buffer
func gvisor_set_receive_buffer(bytes *C.char) C.int {
	receive := tunedReceiveBuffer
	if bytes != nil {
		var e int
		if receive, e = fixedReceiveBuffer(C.GoString(bytes)); e != 0 {
			return C.int(e)
		}
	}
	return C.int(setReceiveBuffer(receive))
}

//export gvisor_fini
func gvisor_fini() C.int { return C.int(fini()) }

//export gvisor_socket
func gvisor_socket(domain, typ, protocol C.int) C.int {
	return C.int(socketNew(int(domain), int(typ), int(protocol)))
}

//export gvisor_close
func gvisor_close(fd C.int) C.int {
	if closePoller(int(fd)) {
		return 0
	}
	return C.int(closeSocket(int(fd)))
}

//export gvisor_shutdown
func gvisor_shutdown(fd, how C.int) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	var flags tcpip.ShutdownFlags
	switch int(how) {
	case syscall.SHUT_RD:
		flags = tcpip.ShutdownRead
	case syscall.SHUT_WR:
		flags = tcpip.ShutdownWrite
	case syscall.SHUT_RDWR:
		flags = tcpip.ShutdownRead | tcpip.ShutdownWrite
	default:
		return -C.EINVAL
	}
	return C.int(shutdownSocket(s, flags))
}

//export gvisor_bind
func gvisor_bind(fd C.int, p *C.struct_sockaddr, length C.socklen_t) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	a, e := inputAddress(p, length)
	if e != 0 {
		return C.int(e)
	}
	return C.int(errno(s.ep.Bind(a)))
}

//export gvisor_connect
func gvisor_connect(fd C.int, p *C.struct_sockaddr, length C.socklen_t) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	a, e := inputAddress(p, length)
	if e != 0 {
		return C.int(e)
	}
	return C.int(connectSocket(s, a))
}

//export gvisor_listen
func gvisor_listen(fd, backlog C.int) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	if backlog < 0 {
		return -C.EINVAL
	}
	return C.int(errno(s.ep.Listen(int(backlog))))
}

//export gvisor_accept
func gvisor_accept(fd C.int, p *C.struct_sockaddr, length *C.socklen_t) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	if e = validOutputAddress(p, length, true); e != 0 {
		return C.int(e)
	}
	n, a := acceptSocket(s)
	if n >= 0 {
		outputAddress(a, p, length)
	}
	return C.int(n)
}

//export gvisor_fcntl
func gvisor_fcntl(fd, command, value C.int) C.int {
	return C.int(fcntl(int(fd), int(command), int(value)))
}

func socketName(fd C.int, p *C.struct_sockaddr, length *C.socklen_t, peer bool) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	if e = validOutputAddress(p, length, false); e != 0 {
		return C.int(e)
	}
	var a tcpip.FullAddress
	var err tcpip.Error
	if peer {
		a, err = s.ep.GetRemoteAddress()
	} else {
		a, err = s.ep.GetLocalAddress()
	}
	if err != nil {
		return C.int(errno(err))
	}
	outputAddress(a, p, length)
	return 0
}

//export gvisor_getsockname
func gvisor_getsockname(fd C.int, p *C.struct_sockaddr, length *C.socklen_t) C.int {
	return socketName(fd, p, length, false)
}

//export gvisor_getpeername
func gvisor_getpeername(fd C.int, p *C.struct_sockaddr, length *C.socklen_t) C.int {
	return socketName(fd, p, length, true)
}

//export gvisor_recv
func gvisor_recv(fd C.int, p unsafe.Pointer, length C.size_t, flags C.int) C.ssize_t {
	b, e := cBuffer(p, length)
	if e != 0 {
		return C.ssize_t(e)
	}
	return C.ssize_t(receive(int(fd), [][]byte{b}, int(flags)))
}

//export gvisor_send
func gvisor_send(fd C.int, p unsafe.Pointer, length C.size_t, flags C.int) C.ssize_t {
	b, e := cBuffer(p, length)
	if e != 0 {
		return C.ssize_t(e)
	}
	return C.ssize_t(send(int(fd), [][]byte{b}, int(flags)))
}

//export gvisor_readv
func gvisor_readv(fd C.int, p *C.struct_iovec, count C.int) C.ssize_t {
	if count < 0 {
		return -C.EINVAL
	}
	v, e := vectors(p, uint64(count))
	if e != 0 {
		return C.ssize_t(e)
	}
	return C.ssize_t(receive(int(fd), v, 0))
}

//export gvisor_writev
func gvisor_writev(fd C.int, p *C.struct_iovec, count C.int) C.ssize_t {
	if count < 0 {
		return -C.EINVAL
	}
	v, e := vectors(p, uint64(count))
	if e != 0 {
		return C.ssize_t(e)
	}
	return C.ssize_t(send(int(fd), v, 0))
}

//export gvisor_recvfrom
func gvisor_recvfrom(fd C.int, p unsafe.Pointer, length C.size_t, flags C.int, addr *C.struct_sockaddr, addrlen *C.socklen_t) C.ssize_t {
	if e := validOutputAddress(addr, addrlen, true); e != 0 {
		return C.ssize_t(e)
	}
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.ssize_t(e)
	}
	var a tcpip.FullAddress
	if addr != nil {
		var err tcpip.Error
		a, err = s.ep.GetRemoteAddress()
		if err != nil {
			return C.ssize_t(errno(err))
		}
	}
	n := gvisor_recv(fd, p, length, flags)
	if n >= 0 {
		outputAddress(a, addr, addrlen)
	}
	return n
}

//export gvisor_sendto
func gvisor_sendto(fd C.int, p unsafe.Pointer, length C.size_t, flags C.int, addr *C.struct_sockaddr, addrlen C.socklen_t) C.ssize_t {
	if addr != nil {
		if _, e := inputAddress(addr, addrlen); e != 0 {
			return C.ssize_t(e)
		}
	} else if addrlen != 0 {
		return -C.EFAULT
	}
	// TCP uses its connected peer, as Linux does for sendto on a stream.
	return gvisor_send(fd, p, length, flags)
}

//export gvisor_recvmsg
func gvisor_recvmsg(fd C.int, msg *C.struct_msghdr, flags C.int) C.ssize_t {
	if msg == nil {
		return -C.EFAULT
	}
	v, e := vectors(msg.msg_iov, uint64(msg.msg_iovlen))
	if e != 0 {
		return C.ssize_t(e)
	}
	if msg.msg_controllen != 0 && msg.msg_control == nil {
		return -C.EFAULT
	}
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.ssize_t(e)
	}
	var a tcpip.FullAddress
	if msg.msg_name != nil {
		var err tcpip.Error
		a, err = s.ep.GetRemoteAddress()
		if err != nil {
			return C.ssize_t(errno(err))
		}
	}
	n := receive(int(fd), v, int(flags))
	if n >= 0 {
		if msg.msg_name != nil {
			outputAddress(a, (*C.struct_sockaddr)(msg.msg_name), &msg.msg_namelen)
		} else {
			msg.msg_namelen = 0
		}
		msg.msg_controllen = 0
		msg.msg_flags = 0
	}
	return C.ssize_t(n)
}

//export gvisor_sendmsg
func gvisor_sendmsg(fd C.int, msg *C.struct_msghdr, flags C.int) C.ssize_t {
	if msg == nil {
		return -C.EFAULT
	}
	if msg.msg_controllen != 0 {
		if msg.msg_control == nil {
			return -C.EFAULT
		}
		return -C.EOPNOTSUPP
	}
	if msg.msg_name != nil {
		if _, e := inputAddress((*C.struct_sockaddr)(msg.msg_name), msg.msg_namelen); e != 0 {
			return C.ssize_t(e)
		}
	} else if msg.msg_namelen != 0 {
		return -C.EFAULT
	}
	v, e := vectors(msg.msg_iov, uint64(msg.msg_iovlen))
	if e != 0 {
		return C.ssize_t(e)
	}
	return C.ssize_t(send(int(fd), v, int(flags)))
}

//export gvisor_epoll_create
func gvisor_epoll_create(flags C.int) C.int { return C.int(newPoller(int(flags))) }

//export gvisor_epoll_ctl
func gvisor_epoll_ctl(epfd, operation, fd C.int, event *C.struct_epoll_event) C.int {
	p, e := getPoller(int(epfd))
	if e != 0 {
		return C.int(e)
	}
	if epfd == fd {
		return -C.EINVAL
	}
	if operation != C.EPOLL_CTL_ADD && operation != C.EPOLL_CTL_MOD && operation != C.EPOLL_CTL_DEL {
		return -C.EINVAL
	}
	var mask uint32
	var data uint64
	if int(operation) != syscall.EPOLL_CTL_DEL {
		if event == nil {
			return -C.EFAULT
		}
		mask = uint32(event.events)
		data = uint64(C.bridge_event_data(event))
	}
	return C.int(p.ctl(int(operation), int(fd), mask, data))
}

//export gvisor_epoll_wait
func gvisor_epoll_wait(epfd C.int, events *C.struct_epoll_event, count, timeout C.int) C.int {
	p, e := getPoller(int(epfd))
	if e != 0 {
		return C.int(e)
	}
	if count <= 0 || uint64(count) > uint64(math.MaxInt32/C.sizeof_struct_epoll_event) {
		return -C.EINVAL
	}
	if events == nil {
		return -C.EFAULT
	}
	ready, n := p.wait(int(count), int(timeout))
	if n < 0 {
		return C.int(n)
	}
	out := unsafe.Slice(events, int(count))
	for i, r := range ready {
		C.bridge_event_set(&out[i], C.uint32_t(r.mask), C.uint64_t(r.data))
	}
	if n > 0 {
		p.recycle(ready)
	}
	return C.int(n)
}

// gvisor_yield queues the caller's goroutine behind the ready ones. A callback's
// goroutine is locked to its thread, so the thread hands its P to another one at
// once (go1.24.9 runtime/proc.go goschedImpl, stoplockedm) and sleeps until its
// turn. Without it, a thread back in C keeps its P in _Psyscall: a goroutine that
// wakes can't take it, and sysmon retakes it from a thread that keeps calling
// only after 10 ms (retake, forcePreemptNS).
//
//export gvisor_yield
func gvisor_yield() { runtime.Gosched() }
