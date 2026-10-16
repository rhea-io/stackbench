package main

/*
#include "gvisor_netstack.h"
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
*/
import "C"

import (
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
)

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
func getIntOption(s *socket, level, name int) (int, int) {
	so := s.ep.SocketOptions()
	switch level {
	case syscall.SOL_SOCKET:
		switch name {
		case syscall.SO_REUSEADDR:
			return boolInt(so.GetReuseAddress()), 0
		case unix.SO_REUSEPORT:
			return boolInt(so.GetReusePort()), 0
		case syscall.SO_ERROR:
			return -errno(so.GetLastError()), 0
		case syscall.SO_TYPE:
			return syscall.SOCK_STREAM, 0
		case syscall.SO_ACCEPTCONN:
			return boolInt(so.GetAcceptConn()), 0
		case syscall.SO_KEEPALIVE:
			return boolInt(so.GetKeepAlive()), 0
		case syscall.SO_SNDBUF:
			return int(so.GetSendBufferSize()), 0
		case syscall.SO_RCVBUF:
			return int(so.GetReceiveBufferSize()), 0
		case syscall.SO_RCVLOWAT:
			return int(so.GetRcvlowat()), 0
		}
	case syscall.IPPROTO_TCP:
		switch name {
		case syscall.TCP_NODELAY:
			return boolInt(!so.GetDelayOption()), 0
		case syscall.TCP_KEEPIDLE:
			var v tcpip.KeepaliveIdleOption
			e := s.ep.GetSockOpt(&v)
			return int(time.Duration(v) / time.Second), errno(e)
		case syscall.TCP_KEEPINTVL:
			var v tcpip.KeepaliveIntervalOption
			e := s.ep.GetSockOpt(&v)
			return int(time.Duration(v) / time.Second), errno(e)
		case syscall.TCP_KEEPCNT:
			v, e := s.ep.GetSockOptInt(tcpip.KeepaliveCountOption)
			return v, errno(e)
		}
	}
	return 0, -int(syscall.ENOPROTOOPT)
}
func setIntOption(s *socket, level, name, value int) int {
	so := s.ep.SocketOptions()
	switch level {
	case syscall.SOL_SOCKET:
		switch name {
		case syscall.SO_REUSEADDR:
			so.SetReuseAddress(value != 0)
			return 0
		case unix.SO_REUSEPORT:
			so.SetReusePort(value != 0)
			return 0
		case syscall.SO_KEEPALIVE:
			so.SetKeepAlive(value != 0)
			return 0
		case syscall.SO_RCVLOWAT:
			// Native TCP supports only its fixed default readiness threshold.
			if value != int(so.GetRcvlowat()) {
				return -int(syscall.ENOPROTOOPT)
			}
			return 0
		case syscall.SO_SNDBUF:
			if value < 0 {
				return -int(syscall.EINVAL)
			}
			minimum, maximum := so.SendBufferLimits()
			so.SetSendBufferSize(min(max(int64(value)*2, minimum), maximum), true)
			return 0
		case syscall.SO_RCVBUF:
			if value < 0 {
				return -int(syscall.EINVAL)
			}
			minimum, maximum := so.ReceiveBufferLimits()
			so.SetReceiveBufferSize(min(max(int64(value)*2, minimum), maximum), true)
			return 0
		}
	case syscall.IPPROTO_TCP:
		switch name {
		case syscall.TCP_NODELAY:
			so.SetDelayOption(value == 0)
			return 0
		case syscall.TCP_KEEPIDLE:
			if value <= 0 || value > 32767 {
				return -int(syscall.EINVAL)
			}
			v := tcpip.KeepaliveIdleOption(time.Duration(value) * time.Second)
			return errno(s.ep.SetSockOpt(&v))
		case syscall.TCP_KEEPINTVL:
			if value <= 0 || value > 32767 {
				return -int(syscall.EINVAL)
			}
			v := tcpip.KeepaliveIntervalOption(time.Duration(value) * time.Second)
			return errno(s.ep.SetSockOpt(&v))
		case syscall.TCP_KEEPCNT:
			if value <= 0 || value > 127 {
				return -int(syscall.EINVAL)
			}
			return errno(s.ep.SetSockOptInt(tcpip.KeepaliveCountOption, value))
		}
	}
	return -int(syscall.ENOPROTOOPT)
}

//export gvisor_getsockopt
func gvisor_getsockopt(fd, level, name C.int, value unsafe.Pointer, length *C.socklen_t) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	if length == nil || (value == nil && *length != 0) {
		return -C.EFAULT
	}
	var src []byte
	var integer C.int
	var linger C.struct_linger
	if int(level) == syscall.SOL_SOCKET && int(name) == syscall.SO_LINGER {
		v := s.ep.SocketOptions().GetLinger()
		linger.l_onoff = C.int(boolInt(v.Enabled))
		linger.l_linger = C.int(v.Timeout / time.Second)
		src = unsafe.Slice((*byte)(unsafe.Pointer(&linger)), C.sizeof_struct_linger)
	} else {
		n, e := getIntOption(s, int(level), int(name))
		if e != 0 {
			return C.int(e)
		}
		integer = C.int(n)
		src = unsafe.Slice((*byte)(unsafe.Pointer(&integer)), C.sizeof_int)
	}
	n := min(uint64(*length), uint64(len(src)))
	copy(unsafe.Slice((*byte)(value), int(n)), src[:int(n)])
	*length = C.socklen_t(n)
	return 0
}

//export gvisor_setsockopt
func gvisor_setsockopt(fd, level, name C.int, value unsafe.Pointer, length C.socklen_t) C.int {
	s, e := getSocket(int(fd))
	if e != 0 {
		return C.int(e)
	}
	if value == nil {
		return -C.EFAULT
	}
	if int(level) == syscall.SOL_SOCKET && int(name) == syscall.SO_LINGER {
		if length < C.sizeof_struct_linger {
			return -C.EINVAL
		}
		var v C.struct_linger
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&v)), C.sizeof_struct_linger), unsafe.Slice((*byte)(value), C.sizeof_struct_linger))
		if v.l_linger < 0 {
			return -C.EINVAL
		}
		s.ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: v.l_onoff != 0, Timeout: time.Duration(v.l_linger) * time.Second})
		return 0
	}
	if length < C.sizeof_int {
		return -C.EINVAL
	}
	var v C.int
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&v)), C.sizeof_int), unsafe.Slice((*byte)(value), C.sizeof_int))
	return C.int(setIntOption(s, int(level), int(name), int(v)))
}
