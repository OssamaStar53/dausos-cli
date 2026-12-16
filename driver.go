// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"os"
)

const (
	driverInstall  = "install"
	driverRemove   = "remove"
	driverVersions = "versions"
)

func isDriver() bool {
	if len(os.Args) < 2 {
		return false
	}

	switch os.Args[1] {
	case driverInstall, driverRemove, driverVersions:
		return true
	default:
		return false
	}
}
