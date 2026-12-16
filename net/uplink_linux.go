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
	out, err := exec.Command("ip", "route", "show", "default", "dev", ifName).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip route show: %w: %s", err, out)
	}

	words := strings.Fields(string(out))
	if len(words) == 0 {
		return "", fmt.Errorf("interface %s has no default route", ifName)
	}

	for i, word := range words[:len(words)-1] {
		if word == "via" {
			return words[i+1], nil
		}
	}

	return "", nil
}

// openNetworkEventSocket opens a netlink socket subscribed to link, address
// and route changes.
func openNetworkEventSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}

	err = unix.Bind(fd, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE,
	})
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}

	return fd, nil
}
