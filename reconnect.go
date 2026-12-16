// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	corelog "github.com/surfshark/dausos-core/log"
)

const (
	reconnectMinDelay = 1 * time.Second
	reconnectMaxDelay = 15 * time.Second
)

// errNoNetwork is returned by a reconnect attempt that was skipped because
// the gateway interface has no network.
var errNoNetwork = errors.New("no network")

// reconnector owns every reconnect: the expiry event, wake from sleep and the
// "reconnect" command only signal it, so reconnects and route updates never overlap.
type reconnector struct {
	// attempt runs one reconnect.
	attempt func() error
	// kick holds at most one pending request. The value is true when the
	// request is a fresh outside signal that should cut a backoff wait short.
	kick chan bool
	// done is closed when run returns.
	done chan struct{}
}

func newReconnector(attempt func() error) *reconnector {
	return &reconnector{attempt: attempt, kick: make(chan bool, 1), done: make(chan struct{})}
}

// request asks for a reconnect and never blocks, so it is safe to call from the
// event hook. A request made while another is pending is dropped.
func (r *reconnector) request(reason string, urgent bool) {
	select {
	case r.kick <- urgent:
		corelog.Info(fmt.Sprintf("reconnect requested: %s", reason))
	default:
	}
}

// run serves reconnect requests until ctx is cancelled.
func (r *reconnector) run(ctx context.Context) {
	defer close(r.done)

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
			r.reconnectUntilDone(ctx)
		}
	}
}

// reconnectUntilDone retries until a reconnect succeeds or ctx is cancelled.
// The delay doubles from reconnectMinDelay up to reconnectMaxDelay.
func (r *reconnector) reconnectUntilDone(ctx context.Context) {
	delay := reconnectMinDelay

	for attempt := 1; ; attempt++ {
		err := r.attempt()
		if err == nil || ctx.Err() != nil {
			return
		}

		// Wait between 50% and 100% of delay, so that clients dropped by the
		// same outage do not all come back in the same second.
		wait := delay/2 + rand.N(delay/2+1)
		corelog.Error(fmt.Sprintf("reconnect attempt %d: %v; next attempt in %s",
			attempt, err, wait.Round(time.Millisecond)))

		timer := time.NewTimer(wait)

		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case urgent := <-r.kick:
			timer.Stop()

			if urgent {
				delay = reconnectMinDelay
			}
		case <-timer.C:
			delay = min(delay*2, reconnectMaxDelay)
		}
	}
}
