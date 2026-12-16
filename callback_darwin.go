// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"
	"net"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/unix"
)

var ConnectionCallback = func(fd int) bool {
	iface, err := net.InterfaceByName(opts.GwIfName)
	if err != nil {
		log.Error(fmt.Sprintf("control: %s %v", opts.GwIfName, err))

		return false
	}

	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index); err != nil {
		log.Error(fmt.Sprintf("control: %v", err))

		return false
	}

	return true
}
