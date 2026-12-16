// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procQueryUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// awakeTime returns how long the machine has been awake since it booted.
// Go's monotonic clock keeps running through sleep on Windows, so this reads
// the unbiased interrupt time, which does not.
var awakeTime = func() time.Duration {
	var ticks uint64 // 100 ns units

	// On failure ticks stays 0, which reads as "never awake" and reports no sleep.
	_, _, _ = procQueryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&ticks)))

	return time.Duration(ticks) * 100
}
