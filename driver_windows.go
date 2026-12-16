// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/surfshark/dausos-core/kernel"
	corelog "github.com/surfshark/dausos-core/log"
)

func runDriver(args []string) int {
	switch {
	case len(args) == 2 && args[0] == driverInstall:
		return installDriver(args[1])
	case len(args) == 1 && args[0] == driverRemove:
		return removeDriver()
	case len(args) == 1 && args[0] == driverVersions:
		return listDriverVersions()
	default:
		_, _ = fmt.Fprintf(os.Stderr, "usage: %s install <inf> | remove | versions\n", os.Args[0])
		return 2
	}
}

func installDriver(infPath string) int {
	if err := kernel.NewDriver().Install(infPath); err != nil {
		corelog.Error(fmt.Sprintf("install driver: %v", err))
		return 1
	}

	corelog.Info("driver package installed")

	return 0
}

func removeDriver() int {
	reboot, err := kernel.NewDriver().Remove()
	if err != nil {
		corelog.Error(fmt.Sprintf("remove driver: %v", err))
		return 1
	}

	corelog.Info("driver package removed")

	if reboot {
		corelog.Warn("a reboot is required")
	}

	return 0
}

func listDriverVersions() int {
	versions, err := kernel.NewDriver().Versions()
	if err != nil {
		corelog.Error(fmt.Sprintf("driver versions: %v", err))
		return 1
	}

	corelog.Info(fmt.Sprintf("installed driver versions: %s", strings.Join(versions, ",")))

	return 0
}
