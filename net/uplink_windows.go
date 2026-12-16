// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows"
)

// defaultGateway returns the gateway of the default route through ifName.
func defaultGateway(ifName string) (string, error) {
	_, gateway, err := lookupGateway(ifName)

	return gateway, err
}

// listenNetworkEvents calls notify whenever Windows reports an IPv4 route
// change or an address change. Call it once: the callback is never released.
func listenNetworkEvents(ctx context.Context, notify func()) error {
	callback := windows.NewCallback(func(_, _ uintptr, _ uint32) uintptr {
		notify()

		return 0
	})

	var routes, addresses windows.Handle

	if err := windows.NotifyRouteChange2(windows.AF_INET, callback, nil, false, &routes); err != nil {
		return fmt.Errorf("watch route changes: %w", err)
	}

	if err := windows.NotifyUnicastIpAddressChange(windows.AF_UNSPEC, callback, nil, false, &addresses); err != nil {
		_ = windows.CancelMibChangeNotify2(routes)

		return fmt.Errorf("watch address changes: %w", err)
	}

	go func() {
		<-ctx.Done()

		_ = windows.CancelMibChangeNotify2(routes)
		_ = windows.CancelMibChangeNotify2(addresses)
	}()

	return nil
}
