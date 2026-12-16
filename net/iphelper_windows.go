// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

// The IP Helper calls (netioapi.h) that golang.org/x/sys/windows does not
// wrap. An interface is named by its NET_LUID.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")

	procRouteInit     = iphlpapi.NewProc("InitializeIpForwardEntry")
	procRouteCreate   = iphlpapi.NewProc("CreateIpForwardEntry2")
	procRouteDelete   = iphlpapi.NewProc("DeleteIpForwardEntry2")
	procAddressInit   = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procAddressCreate = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procAddressDelete = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInterfaceSet  = iphlpapi.NewProc("SetIpInterfaceEntry")
	procDNSSet        = iphlpapi.NewProc("SetInterfaceDnsSettings")
)

const (
	dnsVersion1      = 1   // DNS_INTERFACE_SETTINGS_VERSION1
	dnsStaticServers = 0x2 // DNS_SETTING_NAMESERVER
)

// dnsSettings is DNS_INTERFACE_SETTINGS; only the name servers are used.
type dnsSettings struct {
	version    uint32
	flags      uint64
	_          *uint16 // Domain
	nameServer *uint16
	_          [4]uint64 // SearchList to ProfileNameServer
}

// 64-bit layout (amd64, arm64); any other size does not compile.
var _ = [1]byte{}[unsafe.Sizeof(dnsSettings{})-64]

// dst is a CIDR, or a plain address for a host route. A next hop of 0.0.0.0
// or :: makes dst on-link.
func addRoute(luid uint64, dst, nextHop string) error {
	var row windows.MibIpForwardRow2

	_, _, _ = procRouteInit.Call(uintptr(unsafe.Pointer(&row)))

	if err := fillRoute(&row, luid, dst, nextHop); err != nil {
		return err
	}

	// InitializeIpForwardEntry leaves these three invalid.
	row.SitePrefixLength = 0
	row.Metric = 0
	row.Protocol = windows.MIB_IPPROTO_NETMGMT

	return ipError(procRouteCreate.Call(uintptr(unsafe.Pointer(&row))))
}

func deleteRoute(luid uint64, dst, nextHop string) error {
	var row windows.MibIpForwardRow2

	if err := fillRoute(&row, luid, dst, nextHop); err != nil {
		return err
	}

	return ipError(procRouteDelete.Call(uintptr(unsafe.Pointer(&row))))
}

func fillRoute(row *windows.MibIpForwardRow2, luid uint64, dst, nextHop string) error {
	prefix, err := netip.ParsePrefix(dst)
	if err != nil {
		addr, err := netip.ParseAddr(dst)
		if err != nil {
			return err
		}

		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}

	hop, err := netip.ParseAddr(nextHop)
	if err != nil {
		return err
	}

	row.InterfaceLuid = luid
	row.DestinationPrefix.Prefix = sockaddr(prefix.Addr())
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	row.NextHop = sockaddr(hop)

	return nil
}

func addAddress(luid uint64, cidr string) error {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}

	var row windows.MibUnicastIpAddressRow

	_, _, _ = procAddressInit.Call(uintptr(unsafe.Pointer(&row)))

	row.InterfaceLuid = luid
	row.Address = unicastSockaddr(prefix.Addr())
	row.OnLinkPrefixLength = uint8(prefix.Bits())

	// Usable at once, without about three seconds of duplicate address detection.
	row.DadState = windows.IpDadStatePreferred

	return ipError(procAddressCreate.Call(uintptr(unsafe.Pointer(&row))))
}

func deleteAddress(luid uint64, cidr string) error {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}

	row := windows.MibUnicastIpAddressRow{InterfaceLuid: luid, Address: unicastSockaddr(prefix.Addr())}

	return ipError(procAddressDelete.Call(uintptr(unsafe.Pointer(&row))))
}

// SetMTU sets the IPv4 MTU of the interface.
func SetMTU(luid uint64, mtu uint32) error {
	row := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: luid}

	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return err
	}

	row.NlMtu = mtu
	row.SitePrefixLength = 0 // SetIpInterfaceEntry requires 0 for IPv4

	return ipError(procInterfaceSet.Call(uintptr(unsafe.Pointer(&row))))
}

// setDNS takes a comma-separated list of IPv4 servers; an empty one removes them.
func setDNS(luid uint64, servers string) error {
	if err := procDNSSet.Find(); err != nil {
		return err
	}

	adapter := windows.MibIfRow2{InterfaceLuid: luid}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &adapter); err != nil {
		return fmt.Errorf("read adapter: %w", err)
	}

	nameServer, err := windows.UTF16PtrFromString(servers)
	if err != nil {
		return err
	}

	settings := dnsSettings{version: dnsVersion1, flags: dnsStaticServers, nameServer: nameServer}

	return setInterfaceDNS(adapter.InterfaceGuid, &settings)
}

// lookupGateway returns the LUID of the named interface and the gateway of
// its IPv4 default route with the lowest metric.
func lookupGateway(ifName string) (luid uint64, gateway string, err error) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return 0, "", fmt.Errorf("get gateway interface %q: %w", ifName, err)
	}

	adapter := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
	if err = windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &adapter); err != nil {
		return 0, "", fmt.Errorf("read gateway interface %q: %w", ifName, err)
	}

	if adapter.OperStatus != windows.IfOperStatusUp {
		return 0, "", fmt.Errorf("gateway interface %q is down", ifName)
	}

	var table *windows.MibIpForwardTable2

	if err = windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return 0, "", fmt.Errorf("get route table: %w", err)
	}

	defer windows.FreeMibTable(unsafe.Pointer(table))

	found := false
	lowest := uint32(0)

	for _, row := range table.Rows() {
		if row.InterfaceLuid != adapter.InterfaceLuid || row.DestinationPrefix.PrefixLength != 0 {
			continue
		}

		if found && row.Metric >= lowest {
			continue
		}

		found, lowest = true, row.Metric
		gateway = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop)).Addr).String()
	}

	if !found {
		return 0, "", errors.New("no default route on gateway interface")
	}

	return adapter.InterfaceLuid, gateway, nil
}

func sockaddr(addr netip.Addr) windows.RawSockaddrInet {
	var union windows.RawSockaddrInet

	if addr.Is4() {
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&union)) = windows.RawSockaddrInet4{
			Family: windows.AF_INET,
			Addr:   addr.As4(),
		}
	} else {
		*(*windows.RawSockaddrInet6)(unsafe.Pointer(&union)) = windows.RawSockaddrInet6{
			Family: windows.AF_INET6,
			Addr:   addr.As16(),
		}
	}

	return union
}

// x/sys declares the same union as RawSockaddrInet6 in an address row.
func unicastSockaddr(addr netip.Addr) windows.RawSockaddrInet6 {
	union := sockaddr(addr)

	return *(*windows.RawSockaddrInet6)(unsafe.Pointer(&union))
}

// ipError must wrap proc.Call(...) directly, so the pointers passed stay
// valid during the call.
func ipError(status, _ uintptr, _ error) error {
	if uint32(status) == 0 {
		return nil
	}

	return windows.Errno(uint32(status))
}
