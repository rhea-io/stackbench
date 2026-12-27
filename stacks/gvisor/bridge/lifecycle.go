// Copyright (c) 2025-2026 Minhu Wang
// Modified for StackBench
// Licensed under the MIT license; see LICENSE at the root of the repository.
//
// The parts that quote or follow gVisor's runsc name its files and keep its notice (runsc/boot/network.go,
// runsc/sandbox/network.go; runsc/config/flags.go):
//
// Copyright 2018 The gVisor Authors.
// Copyright 2020 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/fifo"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// qdiscQueueLen is the capacity in packets of each FIFO queue, as in stock runsc.
const qdiscQueueLen = 1000

// runsc/boot/network.go uses one FIFO queue per processor.
func newQDisc(link stack.LinkWriter) (stack.QueueingDiscipline, *txWriter) {
	tx := &txWriter{link: link}
	return fifo.New(tx, runtime.GOMAXPROCS(0), qdiscQueueLen), tx
}

// txWriter passes the qdisc's batches to link and counts the batches link
// fails and the packets they leave unwritten. The FIFO qdisc ignores a failed
// write (fifo.go:116), so these frames are lost without the sender seeing it.
// fdbased returns at a batch's first failed syscall with the packets it wrote
// (endpoint.go:693-696), with EAGAIN as ErrWouldBlock (rawfile/errors.go:50-51).
type txWriter struct {
	link stack.LinkWriter
	// eagain and otherErrors count the failed writes, with EAGAIN and with any other
	// error; dropped counts the packets they didn't write.
	eagain, otherErrors, dropped atomic.Uint64
}

func (w *txWriter) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	total := pkts.Len()
	n, err := w.link.WritePackets(pkts)
	if err != nil {
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			w.eagain.Add(1)
		} else {
			w.otherErrors.Add(1)
		}
		w.dropped.Add(uint64(total - n))
	}
	return n, err
}

// configure creates the NIC on link with qdisc, which it closes if that fails,
// and gives the NIC its address and routes. A nil qdisc makes the NIC write on
// the sending goroutine.
func configure(s *stack.Stack, link stack.LinkEndpoint, qdisc stack.QueueingDiscipline, prefix netip.Prefix, gateway netip.Addr) int {
	if e := s.CreateNICWithOptions(1, link, stack.NICOptions{QDisc: qdisc}); e != nil {
		if qdisc != nil {
			qdisc.Close()
		}
		link.Close()
		return errno(e)
	}
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: prefix}, stack.AddressProperties{}); e != nil {
		return errno(e)
	}
	routes := []tcpip.Route{{Destination: prefix.Masked(), NIC: 1}}
	if gateway.IsValid() {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: gateway, NIC: 1})
	}
	s.SetRouteTable(routes)
	return 0
}

func aggregationOffloadError(value, mask uint32) int {
	if value&mask != 0 {
		return -int(syscall.EOPNOTSUPP)
	}
	return 0
}

// NIC configuration belongs to the operator; checkOffloads refuses a NIC with
// host TSO, GSO, GRO or LRO on. The stack under test must process wire-sized
// segments; host aggregation would move per-packet work into the host kernel,
// outside the measured stack.
func checkOffloads(name string) int {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -int(err.(syscall.Errno))
	}
	defer unix.Close(fd)
	// ethtool_value and ifreq have stable Linux UAPI layouts on our 64-bit ABI.
	for _, command := range []uint32{0x1e, 0x23, 0x2b} { // GTSO, GGSO, GGRO
		value := struct{ Cmd, Data uint32 }{Cmd: command}
		req := struct {
			Name [16]byte
			Data unsafe.Pointer
			Pad  [16]byte
		}{Data: unsafe.Pointer(&value)}
		copy(req.Name[:], name)
		_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req)))
		if e != 0 {
			fmt.Fprintf(os.Stderr, "gvisor: ethtool query %#x on %s: %v\n", command, name, e)
			return -int(e)
		}
		if n := aggregationOffloadError(value.Data, ^uint32(0)); n != 0 {
			fmt.Fprintf(os.Stderr, "gvisor: aggregation feature %#x is enabled on %s\n", command, name)
			return n
		}
	}
	// LRO is a bit in ETHTOOL_GFLAGS/SFLAGS rather than an ethtool_value toggle.
	value := struct{ Cmd, Data uint32 }{Cmd: 0x25}
	req := struct {
		Name [16]byte
		Data unsafe.Pointer
		Pad  [16]byte
	}{Data: unsafe.Pointer(&value)}
	copy(req.Name[:], name)
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req)))
	if e != 0 {
		return -int(e)
	}
	return aggregationOffloadError(value.Data, 1<<15)
}

// maxMTU is the largest MTU whose frames fdbased's readv and recvmmsg
// dispatchers read whole: they read into the fdbased.BufConfig buffers and cannot
// tell a longer frame was cut.
func maxMTU() int {
	frame := 0
	for _, n := range fdbased.BufConfig {
		frame += n
	}
	return min(frame-header.EthernetMinimumSize, ipv4.MaxTotalSize)
}

func checkMTU(name string, mtu int) int {
	if mtu < header.IPv4MinimumMTU || mtu > maxMTU() {
		fmt.Fprintf(os.Stderr, "gvisor: MTU %d of %s is outside [%d, %d]\n", mtu, name, header.IPv4MinimumMTU, maxMTU())
		return -int(syscall.EINVAL)
	}
	return 0
}

// runsc/sandbox/network.go createSocket requests 4 MiB per direction.
const packetBufSize = 4 << 20

// sizeBuffers sizes the packet socket's buffers as stock runsc does, then
// prints what the kernel set; it fails only if it can't read them back.
func sizeBuffers(fd int, name string) int {
	for _, b := range []struct {
		force, opt    int
		kind, optName string
	}{
		{unix.SO_RCVBUFFORCE, unix.SO_RCVBUF, "rcv", "SO_RCVBUF"},
		{unix.SO_SNDBUFFORCE, unix.SO_SNDBUF, "snd", "SO_SNDBUF"},
	} {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, b.force, packetBufSize); err != nil {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, b.opt, packetBufSize)
			sz, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, b.opt)
			if sz < packetBufSize {
				fmt.Fprintf(os.Stderr, "gvisor: failed to increase %s buffer to %d on SOCK_RAW on %s. Current buffer %d: %v\n", b.kind, packetBufSize, name, sz, err)
			}
		}
		n, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, b.opt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gvisor: getsockopt(%s) on the packet socket: %v\n", b.optName, err)
			return -int(err.(syscall.Errno))
		}
		fmt.Fprintf(os.Stderr, "gvisor: packet socket %s=%d\n", b.optName, n)
	}
	return 0
}

func reportSizes(s *stack.Stack) int {
	var send tcpip.TCPSendBufferSizeRangeOption
	var receive tcpip.TCPReceiveBufferSizeRangeOption
	for _, option := range []tcpip.GettableTransportProtocolOption{&send, &receive} {
		if e := s.TransportProtocolOption(tcp.ProtocolNumber, option); e != nil {
			fmt.Fprintf(os.Stderr, "gvisor: reading %T: %v\n", option, e)
			return errno(e)
		}
	}
	fmt.Fprintf(os.Stderr, "gvisor sizes: rx_queue_frames=none send_buffer=%d send_buffer_max=%d receive_buffer=%d receive_buffer_max=%d receive_window_max=%d\n",
		send.Default, send.Max, receive.Default, receive.Max, receive.Max/2)
	return 0
}

// Match runsc's RecvMMsg dispatch and software GSO when host GSO is off.
func linkOptions(fd, mtu int, address net.HardwareAddr) *fdbased.Options {
	return &fdbased.Options{FDs: []int{fd}, MTU: uint32(mtu), EthernetHeader: true, Address: tcpip.LinkAddress(address), PacketDispatchMode: fdbased.RecvMMsg, GSOMaxSize: tcpip.GVisorGSOMaxSize, GVisorGSOEnabled: true, RXChecksumOffload: true}
}

func initDevice(device, address, gateway string) int {
	prefix, err := netip.ParsePrefix(address)
	if err != nil || !prefix.Addr().Is4() {
		return -int(syscall.EINVAL)
	}
	var gw netip.Addr
	if gateway != "" {
		gw, err = netip.ParseAddr(gateway)
		if err != nil || !gw.Is4() {
			return -int(syscall.EINVAL)
		}
	}
	if device == "" || len(device) >= unix.IFNAMSIZ {
		return -int(syscall.EINVAL)
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.s != nil || registry.stopping {
		return -int(syscall.EBUSY)
	}
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return -int(syscall.ENODEV)
	}
	if len(iface.HardwareAddr) != 6 {
		return -int(syscall.EINVAL)
	}
	if n := checkMTU(device, iface.MTU); n != 0 {
		return n
	}
	if n := checkOffloads(device); n != 0 {
		return n
	}
	protocol := int((uint16(unix.ETH_P_ALL)<<8)&0xff00 | uint16(unix.ETH_P_ALL)>>8)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -int(err.(syscall.Errno))
	}
	fail := func(n int) int { unix.Close(fd); return n }
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(protocol), Ifindex: iface.Index}); err != nil {
		return fail(-int(err.(syscall.Errno)))
	}
	if n := sizeBuffers(fd, device); n != 0 {
		return fail(n)
	}
	opts := linkOptions(fd, iface.MTU, iface.HardwareAddr)
	link, err := fdbased.New(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gvisor: fdbased link: %v\n", err)
		return fail(-int(syscall.EIO))
	}
	s, n := newStack(nil)
	if n != 0 {
		link.Close()
		return fail(n)
	}
	if n := reportSizes(s); n != 0 {
		link.Close()
		s.Destroy()
		return fail(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, prefix, gw); n != 0 {
		s.Destroy()
		return fail(n)
	}
	registry.s = s
	registry.sockets = nil
	registry.pollers = make(map[int]*poller)
	registry.tx = tx
	registry.rawFD = fd
	return 0
}

// packetStatistics reads the packet socket's PACKET_STATISTICS, which the
// kernel resets on each read; tests replace it to drive the report.
var packetStatistics = func(fd int) (*unix.TpacketStats, error) {
	return unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
}

// reportDrops prints one line with the frames the packet socket dropped, what
// the netstack dropped and received, the packets the full qdisc refused and the
// link writes that failed under it, without failing teardown.
func reportDrops(s *stack.Stack, fd int, tx *txWriter) {
	packet := ""
	if st, err := packetStatistics(fd); err != nil {
		packet = fmt.Sprintf("tp_error=%q", err.Error())
	} else {
		packet = fmt.Sprintf("tp_packets=%d tp_drops=%d", st.Packets, st.Drops)
	}
	stats := s.Stats()
	// A full qdisc queue refuses a packet with ErrNoBufferSpace (fifo.go:135-142),
	// which the NIC counts (stack/nic.go:399-403). A write fdbased fails with
	// ENOBUFS (rawfile/errors.go:72-73) doesn't reach the NIC: the qdisc ignores
	// it, and only tx_write_errors counts it.
	nic := s.NICInfo()[1].Stats
	fmt.Fprintf(os.Stderr, "gvisor: drops packet_socket %s netstack_dropped=%d tcp_valid_segments_rx=%d tcp_segments_sent=%d qdisc_full_dropped=%d tx_write_eagain=%d tx_write_errors=%d tx_write_dropped=%d\n",
		packet, stats.DroppedPackets.Value(), stats.TCP.ValidSegmentsReceived.Value(), stats.TCP.SegmentsSent.Value(),
		nic.TxPacketsDroppedNoBufferSpace.Value(), tx.eagain.Load(), tx.otherErrors.Load(), tx.dropped.Load())
}

func fini() int {
	registry.Lock()
	if registry.s == nil || registry.stopping {
		registry.Unlock()
		return -int(syscall.ENETDOWN)
	}
	registry.stopping = true
	s := registry.s
	tx := registry.tx
	rawFD := registry.rawFD
	sockets := registry.sockets
	pollers := registry.pollers
	registry.sockets = nil
	registry.pollers = make(map[int]*poller)
	var live []*socket
	for _, page := range sockets {
		if page != nil {
			for _, so := range page.entries {
				if so != nil {
					close(so.done)
					live = append(live, so)
				}
			}
		}
	}
	registry.Unlock()
	for _, p := range pollers {
		p.close()
	}
	for _, so := range live {
		so.ep.Close()
	}
	reportDrops(s, rawFD, tx)
	s.Destroy()
	registry.Lock()
	if registry.rawFD >= 0 {
		unix.Close(registry.rawFD)
		registry.rawFD = -1
	}
	registry.s = nil
	registry.lastID = 0
	registry.tx = nil
	registry.stopping = false
	registry.Unlock()
	return 0
}
