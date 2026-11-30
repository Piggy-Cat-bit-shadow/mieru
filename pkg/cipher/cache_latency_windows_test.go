// Copyright (C) 2026  mieru authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//go:build windows

package cipher

import (
	"sort"
	"syscall"
	"time"
	"unsafe"
)

// time.Now() is too coarse on this platform to sample a sub-microsecond cache
// lookup, so the latency probe reads the Windows performance counter directly.
// The counter has a 100 ns quantum, which is reported with the measurements.
var (
	latencyKernel32  = syscall.NewLazyDLL("kernel32.dll")
	latencyCounter   = latencyKernel32.NewProc("QueryPerformanceCounter")
	latencyFrequency = latencyKernel32.NewProc("QueryPerformanceFrequency")
	latencyTicks     int64
)

func init() {
	latencyFrequency.Call(uintptr(unsafe.Pointer(&latencyTicks)))
}

func latencyClock() int64 {
	var counter int64
	latencyCounter.Call(uintptr(unsafe.Pointer(&counter)))
	return counter
}

// latencyDuration converts a counter difference to a duration.
func latencyDuration(delta int64) time.Duration {
	if latencyTicks <= 0 {
		return 0
	}
	return time.Duration(delta * int64(time.Second) / latencyTicks)
}

// latencyResolution is the smallest measurable duration.
func latencyResolution() time.Duration {
	return latencyDuration(1)
}

// latencyClockOverhead is the median cost of a start/stop pair, so it can be
// subtracted from the reported latencies.
func latencyClockOverhead() time.Duration {
	const samples = 1000
	observed := make([]int64, 0, samples)
	for i := 0; i < samples; i++ {
		start := latencyClock()
		observed = append(observed, latencyClock()-start)
	}
	sort.Slice(observed, func(i, j int) bool { return observed[i] < observed[j] })
	return latencyDuration(observed[len(observed)/2])
}
