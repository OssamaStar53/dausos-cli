// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"
	"math/bits"
	"net"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/windows"
)

var ConnectionCallback = func(fd int) bool {
	iface, err := net.InterfaceByName(opts.GwIfName)
	if err != nil {
		log.Error(fmt.Sprintf("control: %s %v", opts.GwIfName, err))

		return false
	}

	// IP_UNICAST_IF expects the interface index in network byte order.
	if err := windows.SetsockoptInt(
		windows.Handle(fd),
		windows.IPPROTO_IP,
		31,
		int(bits.ReverseBytes32(uint32(iface.Index))),
	); err != nil {
		log.Error(fmt.Sprintf("control: %v", err))

		return false
	}

	return true
}
