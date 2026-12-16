// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// uplinkSettleDelay is how long a burst of network events is left to settle
// before the uplink is read.
const uplinkSettleDelay = 500 * time.Millisecond

// Uplink is the network the gateway interface is on.
type Uplink struct {
	Address string // addresses of the interface, without the link-local ones
	Gateway string // default gateway through the interface; empty when the route has none
}

// CurrentUplink returns the uplink of the interface. It fails while the
// interface is down, has no address or has no default route.
func CurrentUplink(ifName string) (Uplink, error) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return Uplink{}, fmt.Errorf("interface %s: %w", ifName, err)
	}

	if iface.Flags&net.FlagUp == 0 {
		return Uplink{}, fmt.Errorf("interface %s is down", ifName)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return Uplink{}, fmt.Errorf("interface %s: %w", ifName, err)
	}

	var addresses []string

	for _, addr := range addrs {
		// A link-local address is there without a network, so it does not count.
		if ipNet, ok := addr.(*net.IPNet); ok && !ipNet.IP.IsLinkLocalUnicast() {
			addresses = append(addresses, ipNet.IP.String())
		}
	}

	if len(addresses) == 0 {
		return Uplink{}, fmt.Errorf("interface %s has no address", ifName)
	}

	slices.Sort(addresses)

	gateway, err := defaultGateway(ifName)
	if err != nil {
		return Uplink{}, err
	}

	return Uplink{Address: strings.Join(addresses, ","), Gateway: gateway}, nil
}

// WatchUplink calls onChange when the interface gets its network back or its
// address or gateway changes. It stays silent while there is no network.
// It stops when ctx is cancelled.
func WatchUplink(ctx context.Context, ifName string, onChange func(Uplink)) error {
	events := make(chan struct{}, 1)

	// The events are not inspected: any of them makes the loop below read the
	// uplink again, so the client's own route changes cause no callback.
	err := listenNetworkEvents(ctx, func() {
		select {
		case events <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}

	go func() {
		// A missing uplink is remembered as the zero value.
		last, _ := CurrentUplink(ifName)

		var settled <-chan time.Time

		for {
			select {
			case <-ctx.Done():
				return
			case <-events:
				if settled == nil {
					settled = time.After(uplinkSettleDelay)
				}
			case <-settled:
				settled = nil

				current, err := CurrentUplink(ifName)
				changed := err == nil && current != last
				last = current

				if changed {
					onChange(current)
				}
			}
		}
	}()

	return nil
}
