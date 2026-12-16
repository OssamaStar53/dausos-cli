// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// defaultGateway returns the gateway of the default route through ifName.
func defaultGateway(ifName string) (string, error) {
	out, err := exec.Command("route", "-n", "get", "default", "-ifscope", ifName).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("interface %s has no default route: %w: %s", ifName, err, out)
	}

	for _, line := range strings.Split(string(out), "\n") {
		if gateway, ok := strings.CutPrefix(strings.TrimSpace(line), "gateway:"); ok {
			return strings.TrimSpace(gateway), nil
		}
	}

	return "", fmt.Errorf("interface %s has no default route", ifName)
}

// openNetworkEventSocket opens a routing socket. The kernel sends every
// link, address and route change to it.
func openNetworkEventSocket() (int, error) {
	return unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
}
