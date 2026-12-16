// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// SetInterfaceDnsSettings takes the GUID by value. On x64 that is a pointer
// to a 16-byte-aligned copy, which Go does not guarantee for a GUID.
func setInterfaceDNS(adapter windows.GUID, settings *dnsSettings) error {
	var buf [32]byte

	aligned := unsafe.Add(unsafe.Pointer(&buf), -uintptr(unsafe.Pointer(&buf))&15)
	*(*windows.GUID)(aligned) = adapter

	return ipError(procDNSSet.Call(uintptr(aligned), uintptr(unsafe.Pointer(settings))))
}
