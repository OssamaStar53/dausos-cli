// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/unix"
)

var ConnectionCallback = func(fd int) bool {
	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, opts.GwIfName); err != nil {
		log.Error(fmt.Sprintf("control: %v", err))

		return false
	}

	return true
}
