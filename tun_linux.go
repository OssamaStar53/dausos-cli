// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"fmt"

	"github.com/surfshark/dausos-cli/firewall"
	vpnnet "github.com/surfshark/dausos-cli/net"
	dausos "github.com/surfshark/dausos-client"
	"golang.org/x/sys/unix"
)

const defaultTunnelOpenPath = "/dev/net/tun"

// defaultTunName is the interface name used when tun_name is not set.
const defaultTunName = dausos.OptionsDefaultTUNName

var tunFd = -1

func prepareTun(o *options) error {
	fd, err := openTunFD(o.TunName, false /* multiQueue */)
	if err != nil {
		return err
	}

	tunFd = fd
	o.VPNOptions.TunName = o.TunName
	o.VPNOptions.TunFd = &tunFd

	return nil
}

func setupTun(vpnOpts *dausos.Options, tunData *dausos.TunData) error {
	route, err := vpnnet.NewRoute(vpnOpts.ServerAddress, opts.TunName, opts.DNS)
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

func configureTun(vpnOpts *dausos.Options, tunData *dausos.TunData) error {
	if err := configureInterface(opts.TunName, tunData.TunMTU); err != nil {
		return err
	}

	if err := setupTun(vpnOpts, tunData); err != nil {
		return err
	}

	if !opts.Firewall {
		return nil
	}

	if err := firewall.Enable(opts.TunName, vpnOpts.ServerAddress); err != nil {
		return fmt.Errorf("enable firewall: %w", err)
	}

	return nil
}

func closeTun() {
	firewall.Disable()

	if tunFd > 0 {
		_ = unix.Close(tunFd)
		tunFd = -1
	}
}

func openTunFD(name string, multiQueue bool) (int, error) {
	fd, err := unix.Open(defaultTunnelOpenPath, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", defaultTunnelOpenPath, err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return 0, fmt.Errorf("interface name %q: %w", name, err)
	}

	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if multiQueue {
		flags |= unix.IFF_MULTI_QUEUE
	}

	ifr.SetUint16(flags)

	// Attach/create device
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return 0, fmt.Errorf("ioctl(TUNSETIFF %s): %w", name, err)
	}

	return fd, nil
}

// configureInterface sets the MTU and queue length and brings the interface
// up. The address is assigned with the routes, in Route.UpdateTunnel.
func configureInterface(name string, mtu int) error {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}

	defer func() {
		_ = unix.Close(sock)
	}()

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("interface name %q: %w", name, err)
	}

	if mtu > 0 {
		ifr.SetUint32(uint32(mtu))

		if err = unix.IoctlIfreq(sock, unix.SIOCSIFMTU, ifr); err != nil {
			return fmt.Errorf("SIOCSIFMTU %s: %w", name, err)
		}
	}

	ifr.SetUint32(10000)

	if err = unix.IoctlIfreq(sock, unix.SIOCSIFTXQLEN, ifr); err != nil {
		return fmt.Errorf("SIOCSIFTXQLEN %s: %w", name, err)
	}

	if err = unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCGIFFLAGS %s: %w", name, err)
	}

	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)

	if err = unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCSIFFLAGS %s: %w", name, err)
	}

	return nil
}
