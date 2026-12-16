// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build linux || darwin

package main

import "time"

var processStart = time.Now()

// awakeTime returns how long the machine has been awake since the process
// started. Go's monotonic clock does not run while the machine sleeps
// (CLOCK_MONOTONIC on Linux, mach_absolute_time on macOS).
var awakeTime = func() time.Duration {
	return time.Since(processStart)
}
