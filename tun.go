// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"

	dausos "github.com/surfshark/dausos-client"
)

func updateTun(tunData *dausos.TunData) error {
	if err := routeManager.UpdateTunnel(tunData.InternalAddress, tunData.ServerAddress); err != nil {
		return fmt.Errorf("update route: %w", err)
	}

	if err := routeManager.SetupDNS(); err != nil {
		return fmt.Errorf("setup dns: %w", err)
	}

	return nil
}
