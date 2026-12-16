// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/surfshark/dausos-core/log"
)

const dnsServiceKey = "State:/Network/Service/dausos-cli/DNS"

func NewRoute(remoteAddr, tunIfName, gwIfName string, dns []string) (Route, error) {
	return newRoute(remoteAddr, tunIfName, gwIfName, dns)
}

type route struct {
	remoteAddress string
	localAddress  string
	tunIfName     string
	gwAddr        string
	dns           []string
}

func (r *route) SetupRoutes() error {
	out, err := exec.Command("route", "-n", "add", "-host", r.remoteAddress, r.gwAddr).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "File exists") {
		return fmt.Errorf("add host route: %w: %s", err, out)
	}

	return nil
}

// SetGateway moves the host route to gwAddr. With the same gateway it adds
// the route again, because macOS drops it when the interface goes down.
func (r *route) SetGateway(gwAddr string) error {
	if gwAddr != r.gwAddr {
		// The old route is usually gone together with the old network.
		_ = r.deleteHostRoute()

		r.gwAddr = gwAddr
	}

	return r.SetupRoutes()
}

func (r *route) UpdateTunnel(localAddress, peerAddress string) error {
	peerAddress = strings.Split(peerAddress, "/")[0]

	if err := r.macDeleteRouteAllThroughUTUN(); err != nil {
		log.Warn(err.Error())
	}

	if r.localAddress != "" {
		out, err := exec.Command("ifconfig", r.tunIfName, "inet", r.localAddress, "remove").CombinedOutput()
		if err != nil {
			log.Warn(fmt.Sprintf("ifconfig remove: %v: %s", err, out))
		}
	}

	out, err := exec.Command("ifconfig", r.tunIfName, "inet", localAddress, peerAddress).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "already assigned") {
		return fmt.Errorf("ifconfig add: %w: %s", err, out)
	}

	r.localAddress = localAddress

	return r.macRouteAllThroughUTUN()
}

func (r *route) ClearRoutes() error {
	return errors.Join(r.macDeleteRouteAllThroughUTUN(), r.deleteHostRoute())
}

func (r *route) SetupDNS() error {
	script := "open\n" +
		"d.init\n" +
		"d.add ServerAddresses * " + strings.Join(r.dns, " ") + "\n" +
		"d.add SupplementalMatchDomains * \"\"\n" +
		"d.add SupplementalMatchOrders * 1\n" +
		"set " + dnsServiceKey + "\n" +
		"quit\n"

	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader(script)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("set dns: %w: %s", err, out)
	}

	return nil
}

func (r *route) ClearDNS() error {
	script := "open\nremove " + dnsServiceKey + "\nquit\n"

	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader(script)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("clear dns: %w: %s", err, out)
	}

	return nil
}

func newRoute(remote, tunIfName, gwIfName string, dns []string) (*route, error) {
	gwAddr, err := defaultGateway(gwIfName)
	if err != nil {
		return nil, err
	}

	r := &route{
		remoteAddress: remote,
		tunIfName:     tunIfName,
		gwAddr:        gwAddr,
		dns:           dns,
	}

	return r, nil
}

func (r *route) deleteHostRoute() error {
	out, err := exec.Command("route", "-n", "delete", "-host", r.remoteAddress, r.gwAddr).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "not in table") {
		return fmt.Errorf("del host route: %w: %s", err, out)
	}

	return nil
}

func (r *route) macRouteAllThroughUTUN() error {
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := r.macRoute("add", "-net", cidr); err != nil {
			return err
		}
	}

	for _, cidr := range []string{"::/1", "8000::/1"} {
		if err := r.macRejectIPv6("add", cidr); err != nil {
			return err
		}
	}

	return nil
}

func (r *route) macDeleteRouteAllThroughUTUN() error {
	var errs []error

	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := r.macRoute("delete", "-net", cidr); err != nil {
			errs = append(errs, err)
		}
	}

	for _, cidr := range []string{"::/1", "8000::/1"} {
		if err := r.macRejectIPv6("delete", cidr); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func (r *route) macRejectIPv6(action, cidr string) error {
	args := []string{"-n", action, "-inet6", cidr, "::1"}
	if action == "add" {
		args = append(args, "-reject")
	}

	out, err := exec.Command("route", args...).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "File exists") && !strings.Contains(string(out), "not in table") {
		return fmt.Errorf("route %s %s: %w: %s", action, cidr, err, out)
	}

	return nil
}

func (r *route) macRoute(action, family, cidr string) error {
	out, err := exec.Command("route", "-n", action, family, cidr, "-interface", r.tunIfName).CombinedOutput()

	if err != nil && !strings.Contains(string(out), "File exists") && !strings.Contains(string(out), "not in table") {
		return fmt.Errorf("route %s %s: %w: %s", action, cidr, err, out)
	}

	return nil
}
