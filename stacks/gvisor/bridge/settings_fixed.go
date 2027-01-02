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
)

// useFIFOQDisc and packetBufSize hold the bridge's tuning settings, read once
// at start in initDevice.
var (
	useFIFOQDisc  = true
	packetBufSize = stockPacketBufSize
)

func loadSettings() {
	if val, ok := os.LookupEnv(envQDisc); ok {
		switch val {
		case "fifo":
		case "none":
			useFIFOQDisc = false
		default:
			fmt.Fprintf(os.Stderr, "gvisor: %s=%q is not one of fifo, none\n", envQDisc, val)
			os.Exit(1)
		}
	}
	if val, ok := os.LookupEnv(envPacketBufSize); ok {
		size, err := strconv.ParseUint(val, 10, 31)
		if err != nil || size == 0 {
			fmt.Fprintf(os.Stderr, "gvisor: %s=%q is not a positive decimal integer\n", envPacketBufSize, val)
			os.Exit(1)
		}
		packetBufSize = int(size)
	}
}

func reportSettings(qdisc stack.QueueingDiscipline, packetBufInForce int) int {
	sample := [1]metrics.Sample{{Name: "/gc/gogc:percent"}}
	metrics.Read(sample[:])
	if sample[0].Value.Kind() != metrics.KindUint64 {
		fmt.Fprintf(os.Stderr, "gvisor: runtime/metrics %q has unexpected kind %v\n", sample[0].Name, sample[0].Value.Kind())
		return -int(syscall.EIO)
	}
	qdiscName := "fifo"
	if _, ok := qdisc.(*directQDisc); ok {
		qdiscName = "none"
	}
	fmt.Fprintf(os.Stderr, "sb: setting qdisc=%s\n", qdiscName)
	fmt.Fprintf(os.Stderr, "sb: setting packet_buf_size=%d\n", packetBufInForce)
	fmt.Fprintf(os.Stderr, "sb: setting gogc=%d\n", sample[0].Value.Uint64())
	return 0
}
