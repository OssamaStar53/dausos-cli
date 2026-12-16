// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"

	"github.com/surfshark/dausos-core/log"
)

func NewRoute(remoteAddr, tunIfName string, dns []string) (Route, error) {
	return newRoute(remoteAddr, tunIfName, dns)
}

type route struct {
	remoteAddress string
	tunIfName     string
	localAddress  string
	dns           []string
}

func (r *route) SetupRoutes() error {
	return nil
}

// SetGateway does nothing: the bound sockets reach the server without a host route.
func (r *route) SetGateway(string) error {
	return nil
}

func (r *route) UpdateTunnel(localAddress, _ string) error {
	if r.localAddress != "" {
		out, err := exec.Command("ip", "a", "del", r.localAddress, "dev", r.tunIfName).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "not found") {
			log.Warn(fmt.Sprintf("addr del: %v: %s", err, out))
		}
	}

	out, err := exec.Command("ip", "a", "add", localAddress, "dev", r.tunIfName).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "File exists") && !strings.Contains(string(out), "Address already assigned") {
		return fmt.Errorf("addr add: %w: %s", err, out)
	}

	r.localAddress = localAddress

	return r.routeAllThoughTun()
}

func (r *route) ClearRoutes() error {
	var errs []error

	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := r.deleteRoute("", cidr); err != nil {
			errs = append(errs, err)
		}
	}

	for _, cidr := range []string{"::/1", "8000::/1"} {
		if err := r.deleteUnreachable(cidr); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func (r *route) SetupDNS() error {
	args := append([]string{"dns", r.tunIfName}, r.dns...)

	out, err := exec.Command("resolvectl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolvectl dns: %w: %s", err, out)
	}

	out, err = exec.Command("resolvectl", "domain", r.tunIfName, "~.").CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolvectl domain: %w: %s", err, out)
	}

	return nil
}

func (r *route) ClearDNS() error {
	out, err := exec.Command("resolvectl", "revert", r.tunIfName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("resolvectl revert: %w: %s", err, out)
	}

	return nil
}

func newRoute(remoteAddr, tunIfName string, dns []string) (*route, error) {
	if _, _, err := getRouteData(remoteAddr); err != nil {
		return nil, err
	}

	return &route{
		remoteAddress: remoteAddr,
		tunIfName:     tunIfName,
		dns:           dns,
	}, nil
}

func getRouteData(remoteAddress string) (ifName, gwAddr string, err error) {
	out, err := exec.Command("ip", "route", "get", remoteAddress).CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("ip route get: %w; %s", err, out)
	}

	words := strings.Fields(string(out))
	if len(words) == 0 {
		return "", "", fmt.Errorf("ip route get: unexpected output")
	}

	for i, word := range words {
		if word == "via" && i != len(words)-1 {
			gwAddr = words[i+1]
		}

		if word == "dev" && i != len(words)-1 {
			ifName = words[i+1]
		}
	}

	if _, err := net.InterfaceByName(ifName); err != nil {
		return "", "", fmt.Errorf("ip route get: could not find interface name")
	}

	return ifName, gwAddr, nil
}

func (r *route) routeAllThoughTun() error {
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := r.addRoute("", cidr); err != nil {
			return err
		}
	}

	for _, cidr := range []string{"::/1", "8000::/1"} {
		if err := r.addUnreachable(cidr); err != nil {
			return err
		}
	}

	return nil
}

func (r *route) addRoute(family, cidr string) error {
	args := []string{"route", "add", cidr, "dev", r.tunIfName}
	if family != "" {
		args = append([]string{family}, args...)
	}

	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "File exists") {
		return fmt.Errorf("add route %s: %w; %s", cidr, err, out)
	}

	return nil
}

func (r *route) deleteRoute(family, cidr string) error {
	args := []string{"route", "delete", cidr, "dev", r.tunIfName}
	if family != "" {
		args = append([]string{family}, args...)
	}

	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such process") && !strings.Contains(string(out), "Cannot find device") {
		return fmt.Errorf("delete route %s: %w; %s", cidr, err, out)
	}

	return nil
}

func (r *route) addUnreachable(cidr string) error {
	out, err := exec.Command("ip", "-6", "route", "add", "unreachable", cidr).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "File exists") &&
		!strings.Contains(string(out), "Operation not supported") &&
		!strings.Contains(string(out), "Address family not supported") {
		return fmt.Errorf("add unreachable %s: %w; %s", cidr, err, out)
	}

	return nil
}

func (r *route) deleteUnreachable(cidr string) error {
	out, err := exec.Command("ip", "-6", "route", "del", "unreachable", cidr).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such process") &&
		!strings.Contains(string(out), "Operation not supported") &&
		!strings.Contains(string(out), "Address family not supported") {
		return fmt.Errorf("delete unreachable %s: %w; %s", cidr, err, out)
	}

	return nil
}
