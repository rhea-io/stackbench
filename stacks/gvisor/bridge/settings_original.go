// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT

//go:build !fixed

package main

import "gvisor.dev/gvisor/pkg/tcpip/stack"

const packetBufSize = stockPacketBufSize

const useFIFOQDisc = true

func loadSettings() {}

func reportSettings(stack.QueueingDiscipline, int) int { return 0 }
