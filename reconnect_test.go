// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// attempts counts reconnect attempts and fails the first n of them.
type attempts struct {
	calls atomic.Int32
	fail  int32
}

func (a *attempts) run() error {
	if a.calls.Add(1) <= a.fail {
		return errors.New("still down")
	}

	return nil
}

func TestReconnectorRetriesUntilSuccess(t *testing.T) {
	t.Parallel()

	a := &attempts{fail: 1}
	r := newReconnector(a.run)

	ctx, cancel := context.WithCancel(context.Background())
	go r.run(ctx)

	r.request("test", true)

	deadline := time.Now().Add(3 * time.Second)
	for a.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-r.done

	if got := a.calls.Load(); got != 2 {
		t.Fatalf("%d attempts, want 2 (one failure, one success)", got)
	}
}

func TestReconnectorDropsPendingRequest(t *testing.T) {
	t.Parallel()

	r := newReconnector(func() error { return nil })

	r.request("first", false)
	r.request("second", false)

	if len(r.kick) != 1 {
		t.Fatalf("%d requests queued, want 1", len(r.kick))
	}
}

func TestReconnectorStopsOnCancel(t *testing.T) {
	t.Parallel()

	a := &attempts{fail: 100}
	r := newReconnector(a.run)

	ctx, cancel := context.WithCancel(context.Background())
	go r.run(ctx)

	r.request("test", false)

	for a.calls.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}

	cancel()

	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not return after cancel")
	}
}
