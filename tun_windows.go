// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"

	"github.com/surfshark/dausos-cli/firewall"
	"github.com/surfshark/dausos-cli/net"
	dausosclient "github.com/surfshark/dausos-client"
	core "github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/kernel"
	corelog "github.com/surfshark/dausos-core/log"
)

// defaultTunName is the adapter name used when tun_name is not set.
const defaultTunName = "Dausos"

var (
	tun       *kernel.Tunnel
	kernelLog *kernel.Logger
)

func prepareTun(o *options) error {
	kernelLog = kernel.NewLogger()
	if err := kernelLog.Start(); err != nil {
		corelog.Warn(fmt.Sprintf("start kernel log consumer: %v", err))
		kernelLog = nil
	}

	tunnel, err := kernel.Create(o.TunName)
	if err != nil {
		return fmt.Errorf("create tunnel %q: %w", o.TunName, err)
	}

	tun = tunnel

	o.VPNOptions.Tunnel = core.NewTunHandle(tunnel)
	o.VPNOptions.AdapterName = o.TunName

	return nil
}

func setupTun(vpnOpts *dausosclient.Options, tunData *dausosclient.TunData) error {
	if tun == nil {
		return fmt.Errorf("tunnel not created")
	}

	route, err := net.NewRoute(vpnOpts.ServerAddress, tun.LUID(), opts.GwIfName, opts.DNS)
	if err != nil {
		return fmt.Errorf("create route: %w", err)
	}

	routeManager = route

	_ = routeManager.ClearRoutes()
	_ = routeManager.ClearDNS()

	if err = routeManager.SetupRoutes(); err != nil {
		return fmt.Errorf("setup route: %w", err)
	}

	return updateTun(tunData)
}

func configureTun(vpnOpts *dausosclient.Options, tunData *dausosclient.TunData) error {
	if tun == nil {
		return fmt.Errorf("tunnel not created")
	}

	if tunData.TunMTU > 0 {
		if err := net.SetMTU(tun.LUID(), uint32(tunData.TunMTU)); err != nil {
			return fmt.Errorf("set mtu: %w", err)
		}
	}

	if err := setupTun(vpnOpts, tunData); err != nil {
		return err
	}

	if !opts.Firewall {
		return nil
	}

	if err := firewall.Enable(tun.LUID()); err != nil {
		return fmt.Errorf("enable firewall: %w", err)
	}

	return nil
}

func closeTun() {
	firewall.Disable()

	if tun != nil {
		tun.Release()
		tun = nil
	}

	if kernelLog != nil {
		kernelLog.Stop()
		kernelLog = nil
	}
}
