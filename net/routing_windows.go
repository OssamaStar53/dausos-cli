// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"errors"
	"fmt"
	"strings"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/sys/windows"
)

var (
	splitDefaultRoutes  = []string{"0.0.0.0/1", "128.0.0.0/1"}
	splitDefaultRoutes6 = []string{"::/1", "8000::/1"}
)

type route struct {
	remoteAddress string
	localAddress  string
	gwAddr        string
	outLUID       uint64
	tunLUID       uint64
	dns           []string
}

func NewRoute(remoteAddr string, tunLUID uint64, gwIfName string, dns []string) (Route, error) {
	return newRoute(remoteAddr, tunLUID, gwIfName, dns)
}

func (r *route) SetupRoutes() error {
	err := addRoute(r.outLUID, r.remoteAddress, r.gwAddr)
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fmt.Errorf("add host route: %w", err)
	}

	return nil
}

// SetGateway moves the host route to gwAddr. With the same gateway it adds
// the route again, because Windows drops it when the interface goes down.
func (r *route) SetGateway(gwAddr string) error {
	if gwAddr != r.gwAddr {
		// The old route is usually gone together with the old network.
		_ = r.deleteHostRoute()

		r.gwAddr = gwAddr
	}

	return r.SetupRoutes()
}

func (r *route) UpdateTunnel(localAddress, _ string) error {
	if r.localAddress != "" {
		err := deleteAddress(r.tunLUID, r.localAddress)
		if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			log.Warn(fmt.Sprintf("addr del: %v", err))
		}
	}

	err := addAddress(r.tunLUID, localAddress)
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fmt.Errorf("set tunnel address: %w", err)
	}

	r.localAddress = localAddress

	return r.routeAllThroughTun()
}

func (r *route) ClearRoutes() error {
	var errs []error

	for _, cidr := range splitDefaultRoutes {
		err := deleteRoute(r.tunLUID, cidr, "0.0.0.0")
		if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			errs = append(errs, fmt.Errorf("delete route %s: %w", cidr, err))
		}
	}

	for _, cidr := range splitDefaultRoutes6 {
		err := deleteRoute(r.tunLUID, cidr, "::")
		if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			errs = append(errs, fmt.Errorf("delete route %s: %w", cidr, err))
		}
	}

	if err := r.deleteHostRoute(); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func (r *route) SetupDNS() error {
	if err := setDNS(r.tunLUID, strings.Join(r.dns, ",")); err != nil {
		return fmt.Errorf("set dns: %w", err)
	}

	return nil
}

func (r *route) ClearDNS() error {
	if err := setDNS(r.tunLUID, ""); err != nil {
		return fmt.Errorf("clear dns: %w", err)
	}

	return nil
}

func newRoute(remoteAddr string, tunLUID uint64, gwIfName string, dns []string) (*route, error) {
	if gwIfName == "" {
		return nil, errors.New("gateway interface must be set")
	}

	gwLUID, gwAddr, err := lookupGateway(gwIfName)
	if err != nil {
		return nil, err
	}

	return &route{
		remoteAddress: remoteAddr,
		gwAddr:        gwAddr,
		outLUID:       gwLUID,
		tunLUID:       tunLUID,
		dns:           dns,
	}, nil
}

func (r *route) deleteHostRoute() error {
	err := deleteRoute(r.outLUID, r.remoteAddress, r.gwAddr)
	if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("del host route: %w", err)
	}

	return nil
}

func (r *route) routeAllThroughTun() error {
	for _, cidr := range splitDefaultRoutes {
		err := addRoute(r.tunLUID, cidr, "0.0.0.0")
		if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("add route %s: %w", cidr, err)
		}
	}

	for _, cidr := range splitDefaultRoutes6 {
		err := addRoute(r.tunLUID, cidr, "::")
		if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) &&
			!errors.Is(err, windows.ERROR_NOT_FOUND) {
			return fmt.Errorf("add route %s: %w", cidr, err)
		}
	}

	return nil
}
