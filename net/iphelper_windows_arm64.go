// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SetInterfaceDnsSettings takes the GUID by value. On ARM64 that is two
// registers of eight bytes each.
func setInterfaceDNS(adapter windows.GUID, settings *dnsSettings) error {
	low := uint64(adapter.Data1) | uint64(adapter.Data2)<<32 | uint64(adapter.Data3)<<48
	high := binary.LittleEndian.Uint64(adapter.Data4[:])

	return ipError(procDNSSet.Call(uintptr(low), uintptr(high), uintptr(unsafe.Pointer(settings))))
}
