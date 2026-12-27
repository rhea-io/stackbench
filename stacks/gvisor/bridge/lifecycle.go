// Copyright (c) 2025-2026 Minhu Wang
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
	"regexp"
	"runtime"
	"strconv"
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

// newQDisc is the egress qdisc of the NIC on the packet socket: a FIFO of
// GOMAXPROCS queues of 1000 packets each, as stock runsc (at d272e9e5) gives
// its fdbased links by default:
//
//	runsc/config/flags.go:120
//	flagSet.Var(queueingDisciplinePtr(QDiscFIFO), "qdisc", "specifies which queueing discipline to apply by default to the non loopback nics used by the sandbox.")
//	runsc/boot/network.go:339-345
//	var qDisc stack.QueueingDiscipline
//	switch link.QDisc {
//	case config.QDiscNone:
//	case config.QDiscFIFO:
//		log.Infof("Enabling FIFO QDisc on %q", link.Name)
//		qDisc = fifo.New(sniffEP, runtime.GOMAXPROCS(0), 1000)
//	}
//
// runsc's sniffEP wraps the fdbased endpoint in a sniffer and a packetsocket
// endpoint, which pass writes through; here the qdisc writes to link through a
// txWriter, which counts the writes link fails.
func newQDisc(link stack.LinkWriter) (stack.QueueingDiscipline, *txWriter) {
	tx := &txWriter{link: link}
	// runsc wraps its link in sniffer and packetsocket endpoints (runsc/boot/network.go:322-336): not copied, since both pass writes through and return the lower link's result (sniffer.go:165-169, packetsocket.go:50-55 at d272e9e5); no other reason recorded.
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
		return errno(e)
	}
	addr := tcpip.AddrFrom4(prefix.Addr().As4())
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: prefix.Bits()}}, stack.AddressProperties{}); e != nil {
		return errno(e)
	}
	routes := []tcpip.Route{{Destination: (tcpip.AddressWithPrefix{Address: addr, PrefixLen: prefix.Bits()}).Subnet(), NIC: 1}}
	if gateway.IsValid() {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: tcpip.AddrFrom4(gateway.As4()), NIC: 1})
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
// tell a longer frame was cut. The PacketMMap dispatcher's 65664 B ring frames
// (fdbased/mmap.go:64) hold any such frame after the kernel's 66 B TPACKET_V1
// offset.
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

// packetBufSize is the size sizeBuffers asks for on the packet socket's receive
// and send buffers, as stock runsc (at d272e9e5) does:
//
//	runsc/sandbox/network.go:401-423
//	// Use SO_RCVBUFFORCE/SO_SNDBUFFORCE because on linux the receive/send buffer
//	// for an AF_PACKET socket is capped by "net.core.rmem_max/wmem_max".
//	// wmem_max/rmem_max default to a unusually low value of 208KB. This is too
//	// low for gVisor to be able to receive packets at high throughputs without
//	// incurring packet drops.
//	const bufSize = 4 << 20 // 4MB.
//
//	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, bufSize); err != nil {
//		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, bufSize)
//		sz, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
//
//		if sz < bufSize {
//			log.Warningf("Failed to increase rcv buffer to %d on SOCK_RAW on %s. Current buffer %d: %v", bufSize, iface.Name, sz, err)
//		}
//	}
//
//	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, bufSize); err != nil {
//		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, bufSize)
//		sz, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
//		if sz < bufSize {
//			log.Warningf("Failed to increase snd buffer to %d on SOCK_RAW on %s. Current buffer %d: %v", bufSize, iface.Name, sz, err)
//		}
//	}
//
// With the PacketMMap dispatcher the receive buffer doesn't decide RX loss:
// Linux checks only for a free ring frame there (v6.12 af_packet.c:1342-1365,
// 2346-2349) and reads sk_rcvbuf only for PACKET_COPY_THRESH copies (:2381-2382),
// which fdbased doesn't set. The send buffer bounds the frames the qdisc has
// sent that the NIC hasn't freed yet: past it packet_snd's allocation fails with
// EAGAIN under MSG_DONTWAIT (af_packet.c:2994, 3089), and the qdisc drops the
// rest of its batch.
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

// dispatchMode picks the inbound dispatcher as stock runsc does for its fdbased
// links (runsc at d272e9e5, runsc/boot/network.go:276-286):
//
//	// Choose a dispatch mode.
//	dispatchMode := fdbased.RecvMMsg
//	version, err := hostos.KernelVersion()
//	if err != nil {
//		return err
//	}
//	if version.AtLeast(5, 6) {
//		dispatchMode = fdbased.PacketMMap
//	} else {
//		log.Infof("Host kernel version < 5.6, falling back to RecvMMsg dispatch")
//	}
//
// release is a uname release; it is read as pkg/hostos.KernelVersion reads it,
// by its first [0-9]+\.[0-9]+(\.[0-9]+)?.
func dispatchMode(release string) (fdbased.PacketDispatchMode, error) {
	m := regexp.MustCompile(`([0-9]+)\.([0-9]+)(\.[0-9]+)?`).FindStringSubmatch(release)
	if m == nil {
		return 0, fmt.Errorf("invalid version found in release %q", release)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, err
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return 0, err
	}
	if major > 5 || major == 5 && minor >= 6 {
		return fdbased.PacketMMap, nil
	}
	fmt.Fprintf(os.Stderr, "gvisor: host kernel version < 5.6, falling back to RecvMMsg dispatch\n")
	return fdbased.RecvMMsg, nil
}

// reportRing prints, once at init, the PACKET_RX_RING geometry the PacketMMap
// dispatcher requests (fdbased.PacketMMapRing, the constants its tPacketReq is
// built from), or that the link reads without a ring.
func reportRing(mode fdbased.PacketDispatchMode) {
	if mode != fdbased.PacketMMap {
		fmt.Fprintf(os.Stderr, "gvisor packet_mmap ring: off (dispatch=%v)\n", mode)
		return
	}
	frameSize, blockSize, blocks, frames := fdbased.PacketMMapRing()
	fmt.Fprintf(os.Stderr, "gvisor packet_mmap ring: frames=%d frame_size=%d block_size=%d blocks=%d bytes=%d\n",
		frames, frameSize, blockSize, blocks, blockSize*blocks)
}

// reportSizes prints, once at init, the sizes in effect: the frames the receive
// queue holds, which the kernel took as requested or fdbased.New failed, and s's
// range of each TCP buffer, in bytes. The window is half of a receive buffer
// (rcvAdvWndScale, endpoint.go:68-71, 1241-1243).
func reportSizes(mode fdbased.PacketDispatchMode, s *stack.Stack) int {
	frames := "none"
	if mode == fdbased.PacketMMap {
		_, _, _, n := fdbased.PacketMMapRing()
		frames = strconv.Itoa(n)
	}
	var send tcpip.TCPSendBufferSizeRangeOption
	var receive tcpip.TCPReceiveBufferSizeRangeOption
	for _, option := range []tcpip.GettableTransportProtocolOption{&send, &receive} {
		if e := s.TransportProtocolOption(tcp.ProtocolNumber, option); e != nil {
			fmt.Fprintf(os.Stderr, "gvisor: reading %T: %v\n", option, e)
			return errno(e)
		}
	}
	fmt.Fprintf(os.Stderr, "gvisor sizes: rx_queue_frames=%s send_buffer=%d send_buffer_max=%d receive_buffer=%d receive_buffer_max=%d receive_window_max=%d\n",
		frames, send.Default, send.Max, receive.Default, receive.Max, receive.Max/2)
	return 0
}

// hostRelease is the running kernel's uname release.
func hostRelease() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// linkOptions are the fdbased options of the link on the packet socket fd.
//
// The dispatcher is dispatchMode's, on the host kernel.
//
// It enables gVisor GSO as stock runsc does when host GSO is off (runsc
// at d272e9e5):
//
//	runsc/config/flags.go:116
//	flagSet.Bool("software-gso", true, "enable gVisor segmentation offload when host offload can't be enabled.")
//	runsc/sandbox/network.go:315-318
//	if link.GSOMaxSize == 0 && conf.GvisorGSO {
//		// Host GSO is disabled. Let's enable gVisor GSO.
//		link.GSOMaxSize = stack.GvisorGSOMaxSize
//		link.GvisorGSOEnabled = true
//
// This keeps checkOffloads' refusal of host TSO/GSO/GRO intact: netstack cuts
// each large segment into MSS-sized packets itself (sendTCPBatch,
// tcp/connect.go:851-895, 907-908), and fdbased writes a virtio header only for
// host GSO (fdbased/endpoint.go:553, 623), so the packet socket gets only
// Ethernet frames that fit the MTU.
//
// It trusts RX checksums and leaves TX checksums to netstack, as stock runsc
// does by default and passes to fdbased (runsc/boot/network.go:307-316):
//
//	runsc/config/flags.go:118-119
//	flagSet.Bool("tx-checksum-offload", false, "enable TX checksum offload.")
//	flagSet.Bool("rx-checksum-offload", true, "enable RX checksum offload.")
func linkOptions(fd, mtu int, address net.HardwareAddr) (*fdbased.Options, error) {
	release, err := hostRelease()
	if err != nil {
		return nil, err
	}
	mode, err := dispatchMode(release)
	if err != nil {
		return nil, err
	}
	return &fdbased.Options{FDs: []int{fd}, MTU: uint32(mtu), EthernetHeader: true, Address: tcpip.LinkAddress(address), PacketDispatchMode: mode, GSOMaxSize: stack.GvisorGSOMaxSize, GvisorGSOEnabled: true, RXChecksumOffload: true}, nil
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
	// runsc opens it with protocol 0 and binds ETH_P_ALL ("to avoid slow bind()"): not copied; no reason recorded.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, protocol)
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
	if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
		return fail(-int(err.(syscall.Errno)))
	}
	opts, err := linkOptions(fd, iface.MTU, iface.HardwareAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gvisor: link options: %v\n", err)
		return fail(-int(syscall.EIO))
	}
	link, err := fdbased.New(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gvisor: fdbased link: %v\n", err)
		return fail(-int(syscall.EIO))
	}
	reportRing(opts.PacketDispatchMode)
	s, n := newStack()
	if n != 0 {
		return fail(n)
	}
	if n := reportSizes(opts.PacketDispatchMode, s); n != 0 {
		s.Destroy()
		return fail(n)
	}
	qdisc, tx := newQDisc(link)
	if n := configure(s, link, qdisc, prefix, gw); n != 0 {
		s.Close()
		link.Attach(nil)
		s.Wait()
		return fail(n)
	}
	registry.s = s
	registry.sockets = nil
	registry.pollers = make(map[int]*poller)
	registry.link = link
	registry.tx = tx
	registry.rawFD = fd
	return 0
}

// stopStack stops the link's dispatchers outside the stack lock: RemoveNIC
// waits for them under it, and a dispatcher delivering a frame takes it, e.g.
// to answer a late segment with a RST.
func stopStack(s *stack.Stack, link stack.LinkEndpoint) {
	s.Close()
	link.Attach(nil)
	s.RemoveNIC(1)
	s.Wait()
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
	link := registry.link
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
	stopStack(s, link)
	registry.Lock()
	if registry.rawFD >= 0 {
		unix.Close(registry.rawFD)
		registry.rawFD = -1
	}
	registry.s = nil
	registry.link = nil
	registry.tx = nil
	registry.stopping = false
	registry.Unlock()
	return 0
}
