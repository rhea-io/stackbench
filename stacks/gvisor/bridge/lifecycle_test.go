package main

import (
	"syscall"
	"testing"
)

func TestAggregationOffloadGuard(t *testing.T) {
	for _, tc := range []struct {
		value, mask uint32
		want        int
	}{
		{0, ^uint32(0), 0},
		{1, ^uint32(0), -int(syscall.EOPNOTSUPP)},
		{1 << 15, 1 << 15, -int(syscall.EOPNOTSUPP)},
		{1 << 14, 1 << 15, 0},
	} {
		if got := aggregationOffloadError(tc.value, tc.mask); got != tc.want {
			t.Fatalf("value=%#x mask=%#x: %d want %d", tc.value, tc.mask, got, tc.want)
		}
	}
}
