// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

type Route interface {
	SetupRoutes() error
	SetGateway(gwAddr string) error
	UpdateTunnel(localAddress, peerAddress string) error
	ClearRoutes() error
	SetupDNS() error
	ClearDNS() error
}
