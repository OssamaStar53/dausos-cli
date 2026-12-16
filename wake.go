// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"context"
	"time"
)

const (
	wakePollInterval = 1 * time.Second
	wakeMinSleep     = 5 * time.Second
)

// watchWake calls onWake after the machine resumes from sleep.
//
// The wall clock keeps running while the machine sleeps and awakeTime does
// not. A wall clock that ran ahead of awakeTime by wakeMinSleep means the
// machine slept in between.
func watchWake(ctx context.Context, onWake func(slept time.Duration)) {
	ticker := time.NewTicker(wakePollInterval)
	defer ticker.Stop()

	// Round(0) drops the monotonic reading, so Sub compares wall clocks.
	lastWall, lastAwake := time.Now().Round(0), awakeTime()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			wall, awake := time.Now().Round(0), awakeTime()
			slept := wall.Sub(lastWall) - (awake - lastAwake)
			lastWall, lastAwake = wall, awake

			if slept >= wakeMinSleep {
				onWake(slept)
			}
		}
	}
}
