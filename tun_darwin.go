// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/surfshark/dausos-cli/firewall"
	"github.com/surfshark/dausos-cli/net"
	dausos "github.com/surfshark/dausos-client"
	"golang.org/x/sys/unix"
)

const (
	sockOptNetServiceTypeBE = 0
	sysProtoControl         = 2
	uTunOptIfName           = 2
	uTunControlName         = "com.apple.net.utun_control"
)

// defaultTunName is the interface name used when tun_name is not set.
const defaultTunName = dausos.OptionsDefaultTUNName

var tunFd = -1

func prepareTun(o *options) error {
	fd, ifName, err := newTun(o.TunName)
	if err != nil {
		return err
	}

	tunFd = fd
	o.TunName = ifName
	o.VPNOptions.TunName = ifName
	o.VPNOptions.TunFd = &tunFd

	return nil
}

func setupTun(vpnOpts *dausos.Options, tunData *dausos.TunData) error {
	route, err := net.NewRoute(vpnOpts.ServerAddress, opts.TunName, opts.GwIfName, opts.DNS)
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
	if err := setInterfaceMTU(opts.TunName, tunData.TunMTU); err != nil {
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

func newTun(name string) (fd int, ifName string, err error) {
	fd, err = unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysProtoControl)
	if err != nil {
		return 0, "", fmt.Errorf("socket(AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL): %w", err)
	}

	defer func() {
		if err != nil {
			_ = unix.Close(fd)
		}
	}()

	if _, err = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return 0, "", fmt.Errorf("fcntl(FD_CLOEXEC): %w", err)
	}

	var info unix.CtlInfo
	copy(info.Name[:], uTunControlName)
	if err = unix.IoctlCtlInfo(fd, &info); err != nil {
		return 0, "", fmt.Errorf("ioctl(CTLIOCGINFO) for %q: %w", uTunControlName, err)
	}

	unit := uint32(0)
	if n, okParse := parseUTunUnit(name); okParse {
		unit = uint32(n + 1)
	}

	if err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit}); err != nil {
		return 0, "", fmt.Errorf("connect utun: %w", err)
	}

	_ = unix.SetNonblock(fd, true)

	ifName, _ = unix.GetsockoptString(fd, sysProtoControl, uTunOptIfName)
	if ifName == "" {
		ifName = name
	}

	if err = tuneTun(fd); err != nil {
		return 0, "", err
	}

	return fd, ifName, nil
}

func tuneTun(fd int) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NOSIGPIPE, 1); err != nil {
		return fmt.Errorf("no sig pipe: %w", err)
	}

	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NET_SERVICE_TYPE, sockOptNetServiceTypeBE)
}

func parseUTunUnit(name string) (int, bool) {
	if !strings.HasPrefix(name, "utun") {
		return 0, false
	}

	n, err := strconv.Atoi(name[4:])
	if err != nil || n < 0 {
		return 0, false
	}

	return n, true
}

func setInterfaceMTU(ifName string, mtu int) error {
	if mtu <= 0 {
		return nil
	}

	return runIfConfig(ifName, "mtu", strconv.Itoa(mtu))
}

func runIfConfig(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ifconfig", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig %v: %w: %s", args, err, strings.TrimSpace(string(out)))
	}

	return nil
}
