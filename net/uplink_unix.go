// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build linux || darwin

package net

import (
	"context"
	"errors"
	"fmt"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/unix"
)

// listenNetworkEvents calls notify whenever the kernel reports a link,
// address or route change.
func listenNetworkEvents(_ context.Context, notify func()) error {
	fd, err := openNetworkEventSocket()
	if err != nil {
		return fmt.Errorf("network event socket: %w", err)
	}

	// The read blocks, so this goroutine lives until the process exits.
	go func() {
		buf := make([]byte, 4096)

		for {
			_, err := unix.Read(fd, buf)

			// ENOBUFS means events were dropped, which is an event too.
			if err != nil && !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.ENOBUFS) {
				log.Warn(fmt.Sprintf("network events stopped: %v", err))
				return
			}

			notify()
		}
	}()

	return nil
}
