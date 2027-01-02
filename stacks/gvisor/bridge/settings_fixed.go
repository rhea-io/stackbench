// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT

//go:build fixed

package main

import (
	"fmt"
	"os"
	"runtime/metrics"
	"strconv"
	"syscall"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	envQDisc         = "SB_SET_QDISC"
	envPacketBufSize = "SB_SET_PACKET_BUF_SIZE"

	minPacketBufSize = 2 << 20
	maxPacketBufSize = 8 << 20
)

// useFIFOQDisc, packetBufSize and packetBufSet hold the bridge's tuning
// settings, read once at start in initDevice.
var (
	useFIFOQDisc  = true
	packetBufSize = stockPacketBufSize
	packetBufSet  = false
)

type bridgeSettings struct {
	fifoQDisc     bool
	packetBufSize int
	packetBufSet  bool
}

func parseQDisc(lookup func(string) (string, bool)) (bool, error) {
	val, ok := lookup(envQDisc)
	if !ok {
		return true, nil
	}
	switch val {
	case "fifo":
		return true, nil
	case "none":
		return false, nil
	default:
		return false, fmt.Errorf("gvisor: %s=%q is not one of fifo, none", envQDisc, val)
	}
}

func parsePacketBufSize(lookup func(string) (string, bool)) (int, bool, error) {
	val, ok := lookup(envPacketBufSize)
	if !ok {
		return stockPacketBufSize, false, nil
	}
	size, err := strconv.ParseUint(val, 10, 31)
	if err != nil || size < minPacketBufSize || size > maxPacketBufSize {
		return 0, false, fmt.Errorf("gvisor: %s=%q is not a decimal integer from %d to %d", envPacketBufSize, val, minPacketBufSize, maxPacketBufSize)
	}
	return int(size), true, nil
}

func parseSettings(lookup func(string) (string, bool)) (bridgeSettings, error) {
	fifo, err := parseQDisc(lookup)
	if err != nil {
		return bridgeSettings{}, err
	}
	buf, set, err := parsePacketBufSize(lookup)
	if err != nil {
		return bridgeSettings{}, err
	}
	return bridgeSettings{fifoQDisc: fifo, packetBufSize: buf, packetBufSet: set}, nil
}

func loadSettings() {
	cfg, err := parseSettings(os.LookupEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	useFIFOQDisc = cfg.fifoQDisc
	packetBufSize = cfg.packetBufSize
	packetBufSet = cfg.packetBufSet
}

// checkPacketBufSizes returns the un-doubled packet socket buffer size in
// force. When SB_SET_PACKET_BUF_SIZE was not set, startup accepts whatever the
// kernel granted and reports the smaller direction, halved. Only when the
// variable was set are unequal, non-positive or odd sizes an error.
func checkPacketBufSizes(rcv, snd int) (int, int) {
	if !packetBufSet {
		return min(rcv, snd) / 2, 0
	}
	if rcv != snd {
		fmt.Fprintf(os.Stderr, "gvisor: packet socket SO_RCVBUF=%d differs from SO_SNDBUF=%d\n", rcv, snd)
		return 0, -int(syscall.EIO)
	}
	if rcv <= 0 || rcv%2 != 0 {
		fmt.Fprintf(os.Stderr, "gvisor: packet socket buffer size %d is not a positive even number\n", rcv)
		return 0, -int(syscall.EIO)
	}
	return rcv / 2, 0
}

func gogcPercent() (uint64, error) {
	sample := [1]metrics.Sample{{Name: "/gc/gogc:percent"}}
	metrics.Read(sample[:])
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0, fmt.Errorf("gvisor: runtime/metrics %q has unexpected kind %v", sample[0].Name, sample[0].Value.Kind())
	}
	return sample[0].Value.Uint64(), nil
}

func reportSettings(qdisc stack.QueueingDiscipline, packetBufInForce int) int {
	gogc, err := gogcPercent()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return -int(syscall.EIO)
	}
	var qdiscName string
	switch qdisc.(type) {
	case *directQDisc:
		qdiscName = "none"
	case nil:
		fmt.Fprintln(os.Stderr, "gvisor: nil queueing discipline")
		return -int(syscall.EIO)
	default:
		qdiscName = "fifo"
	}
	fmt.Fprintf(os.Stderr, "sb: setting qdisc=%s\n", qdiscName)
	fmt.Fprintf(os.Stderr, "sb: setting packet_buf_size=%d\n", packetBufInForce)
	fmt.Fprintf(os.Stderr, "sb: setting gogc=%d\n", gogc)
	return 0
}
