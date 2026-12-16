// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchWakeDetectsSleep(t *testing.T) {
	// A fake awake clock that the test can hold still while the wall clock
	// runs on, which is what a sleep looks like to watchWake.
	var awake atomic.Int64

	real := awakeTime
	awakeTime = func() time.Duration { return time.Duration(awake.Load()) }
	t.Cleanup(func() { awakeTime = real })

	start := time.Now()
	awake.Store(int64(time.Since(start)))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	woke := make(chan time.Duration, 1)
	go watchWake(ctx, func(slept time.Duration) {
		select {
		case woke <- slept:
		default:
		}
	})

	// Let the watcher take its first reading with the clocks in step, then
	// leave the awake clock ten seconds behind the wall clock.
	time.Sleep(wakePollInterval + wakePollInterval/2)
	awake.Store(int64(time.Since(start) - 10*time.Second))

	select {
	case slept := <-woke:
		if slept < 9*time.Second || slept > 12*time.Second {
			t.Fatalf("slept %s, want about 10s", slept)
		}
	case <-time.After(3 * wakePollInterval):
		t.Fatal("wake not reported")
	}
}
