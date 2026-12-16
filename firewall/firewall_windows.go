// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package firewall

// The Windows firewall, built on the Windows Filtering Platform (WFP).
//
// Allowed: the tunnel adapter, this process (its control connection and the
// driver's UDP sockets), loopback, DHCP, DHCPv6 and IPv6 neighbor discovery.
// Everything else is blocked, IPv4 and IPv6.
//
// The rules live in a dynamic WFP session, so Windows removes them when the
// process exits.
//
// The struct layouts below are the 64-bit ones (amd64, arm64), like the driver.

import (
	"fmt"
	"os"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwEngineOpen  = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwEngineClose = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwTxnBegin    = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwTxnCommit   = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwSublayerAdd = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwFilterAdd   = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwGetAppID    = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwFreeMemory  = fwpuclnt.NewProc("FwpmFreeMemory0")
)

// Layers: where outbound and inbound connections are authorized (fwpmu.h).
var (
	fwLayerConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	fwLayerConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	fwLayerAcceptV4  = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	fwLayerAcceptV6  = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}
)

// Condition fields (fwpmu.h). For ICMP the local port field holds the type.
var (
	fwFieldLocalInterface = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	fwFieldAppID          = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	fwFieldFlags          = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	fwFieldProtocol       = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	fwFieldLocalPort      = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	fwFieldRemotePort     = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
)

const (
	fwSessionDynamic = 0x1 // FWPM_SESSION_FLAG_DYNAMIC
	fwAuthnWinNT     = 10  // RPC_C_AUTHN_WINNT

	// FWP_DATA_TYPE
	fwUint8    = 1
	fwUint16   = 2
	fwUint32   = 3
	fwUint64   = 4  // the value is a pointer to a uint64
	fwByteBlob = 12 // the value is a pointer to an FWP_BYTE_BLOB

	// FWP_MATCH_TYPE
	fwMatchEqual       = 0
	fwMatchFlagsAllSet = 6

	// FWP_ACTION_TYPE
	fwBlock  = 0x1001
	fwPermit = 0x1002

	fwFlagLoopback = 0x1 // FWP_CONDITION_FLAG_IS_LOOPBACK

	protoUDP    = 17
	protoICMPv6 = 58
)

// fwDisplay is FWPM_DISPLAY_DATA0.
type fwDisplay struct {
	name, description *uint16
}

// fwBlob is FWP_BYTE_BLOB.
type fwBlob struct {
	size uint32
	data *byte
}

// fwValue is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type tag and a union that
// holds small integers directly and everything else by pointer.
type fwValue struct {
	kind uint32
	data uintptr
}

// fwSession is FWPM_SESSION0.
type fwSession struct {
	key              windows.GUID
	display          fwDisplay
	flags            uint32
	txnWaitTimeoutMs uint32
	processID        uint32
	sid              uintptr
	username         *uint16
	kernelMode       int32
}

// fwSublayer is FWPM_SUBLAYER0.
type fwSublayer struct {
	key          windows.GUID
	display      fwDisplay
	flags        uint32
	providerKey  *windows.GUID
	providerData fwBlob
	weight       uint16
}

// fwCondition is FWPM_FILTER_CONDITION0.
type fwCondition struct {
	field windows.GUID
	match uint32
	value fwValue
}

// fwFilter is FWPM_FILTER0.
type fwFilter struct {
	key            windows.GUID
	display        fwDisplay
	flags          uint32
	providerKey    *windows.GUID
	providerData   fwBlob
	layer          windows.GUID
	sublayer       windows.GUID
	weight         fwValue
	conditionCount uint32
	conditions     *fwCondition
	action         struct {
		kind uint32
		_    windows.GUID
	}
	context         [2]uint64
	reserved        *windows.GUID
	id              uint64
	effectiveWeight fwValue
}

// The build fails here if a layout does not match the 64-bit Windows one.
var (
	_ = [1]struct{}{}[unsafe.Sizeof(fwSession{})-72]
	_ = [1]struct{}{}[unsafe.Sizeof(fwSublayer{})-72]
	_ = [1]struct{}{}[unsafe.Sizeof(fwCondition{})-40]
	_ = [1]struct{}{}[unsafe.Sizeof(fwFilter{})-200]
)

// fwRule is one line of the policy, applied on each of its layers.
type fwRule struct {
	name       string
	layers     []windows.GUID
	action     uint32
	conditions []fwCondition // different fields are ANDed, the same field ORed
}

// state is package-level so the address of luid stays valid: a filter
// condition refers to it by pointer.
var state struct {
	engine uintptr
	luid   uint64
}

// Enable blocks all traffic that does not use the adapter tunLUID,
// except what the comment at the top of this file lists. Calling it again
// while it is on does nothing.
func Enable(tunLUID uint64) error {
	if state.engine != 0 {
		return nil
	}

	state.luid = tunLUID

	// The application ID WFP knows this executable by. WFP allocates it.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("executable path: %w", err)
	}

	exePath, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}

	var appID uintptr // FWP_BYTE_BLOB*

	err = fwError(procFwGetAppID.Call(uintptr(unsafe.Pointer(exePath)), uintptr(unsafe.Pointer(&appID))))
	if err != nil {
		return fmt.Errorf("application id: %w", err)
	}

	defer func() {
		_, _, _ = procFwFreeMemory.Call(uintptr(unsafe.Pointer(&appID)))
	}()

	v4 := []windows.GUID{fwLayerConnectV4, fwLayerAcceptV4}
	v6 := []windows.GUID{fwLayerConnectV6, fwLayerAcceptV6}

	all := slices.Concat(v4, v6)

	rules := []fwRule{
		{"tunnel adapter", all, fwPermit, []fwCondition{
			fwEqual(fwFieldLocalInterface, fwUint64, uintptr(unsafe.Pointer(&state.luid))),
		}},
		{"client and its tunnel sockets", all, fwPermit, []fwCondition{
			fwEqual(fwFieldAppID, fwByteBlob, appID),
		}},
		{"loopback", all, fwPermit, []fwCondition{
			{field: fwFieldFlags, match: fwMatchFlagsAllSet, value: fwValue{fwUint32, fwFlagLoopback}},
		}},
		{"DHCP", v4, fwPermit, []fwCondition{
			fwEqual(fwFieldProtocol, fwUint8, protoUDP),
			fwEqual(fwFieldLocalPort, fwUint16, 68),
			fwEqual(fwFieldRemotePort, fwUint16, 67),
		}},
		{"DHCPv6", v6, fwPermit, []fwCondition{
			fwEqual(fwFieldProtocol, fwUint8, protoUDP),
			fwEqual(fwFieldLocalPort, fwUint16, 546),
			fwEqual(fwFieldRemotePort, fwUint16, 547),
		}},
		{"IPv6 neighbor discovery", v6, fwPermit, []fwCondition{
			fwEqual(fwFieldProtocol, fwUint8, protoICMPv6),
			fwEqual(fwFieldLocalPort, fwUint16, 133), // router solicitation
			fwEqual(fwFieldLocalPort, fwUint16, 134), // router advertisement
			fwEqual(fwFieldLocalPort, fwUint16, 135), // neighbor solicitation
			fwEqual(fwFieldLocalPort, fwUint16, 136), // neighbor advertisement
		}},
	}

	rules = append(rules, fwRule{"everything else", all, fwBlock, nil})

	title, err := windows.UTF16PtrFromString("Dausos firewall")
	if err != nil {
		return err
	}

	session := fwSession{display: fwDisplay{name: title}, flags: fwSessionDynamic}

	var engine uintptr

	err = fwError(procFwEngineOpen.Call(0, fwAuthnWinNT, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine))))
	if err != nil {
		return fmt.Errorf("open filter engine: %w", err)
	}

	// One transaction, so the block is never in force without the permits.
	// Closing the engine drops an unfinished transaction.
	if err = addRules(engine, title, rules); err != nil {
		_, _, _ = procFwEngineClose.Call(engine)

		return err
	}

	state.engine = engine

	return nil
}

// Disable removes every rule Enable added.
func Disable() {
	if state.engine != 0 {
		_, _, _ = procFwEngineClose.Call(state.engine)
		state.engine = 0
	}
}

func addRules(engine uintptr, title *uint16, rules []fwRule) error {
	if err := fwError(procFwTxnBegin.Call(engine, 0)); err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}

	// Our own sublayer: its verdict does not depend on the weights other
	// software chose, and a block from any sublayer is final.
	sublayerKey, err := windows.GenerateGUID()
	if err != nil {
		return err
	}

	sublayer := fwSublayer{key: sublayerKey, display: fwDisplay{name: title}, weight: 0xffff}

	if err = fwError(procFwSublayerAdd.Call(engine, uintptr(unsafe.Pointer(&sublayer)), 0)); err != nil {
		return fmt.Errorf("add sublayer: %w", err)
	}

	for _, rule := range rules {
		name, err := windows.UTF16PtrFromString("Dausos: " + rule.name)
		if err != nil {
			return err
		}

		filter := fwFilter{
			display:        fwDisplay{name: name},
			sublayer:       sublayerKey,
			weight:         fwValue{fwUint8, 1}, // the block
			conditionCount: uint32(len(rule.conditions)),
			conditions:     unsafe.SliceData(rule.conditions),
		}
		filter.action.kind = rule.action

		if rule.action == fwPermit {
			filter.weight.data = 2 // permits are evaluated before the block
		}

		for _, layer := range rule.layers {
			filter.layer = layer

			if err = fwError(procFwFilterAdd.Call(engine, uintptr(unsafe.Pointer(&filter)), 0, 0)); err != nil {
				return fmt.Errorf("add filter %q: %w", rule.name, err)
			}
		}
	}

	if err = fwError(procFwTxnCommit.Call(engine)); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	return nil
}

func fwEqual(field windows.GUID, kind uint32, value uintptr) fwCondition {
	return fwCondition{field: field, match: fwMatchEqual, value: fwValue{kind, value}}
}

// fwError turns the result of a WFP call into an error. Use it directly
// around proc.Call(...), so the pointers passed stay valid during the call.
func fwError(code, _ uintptr, _ error) error {
	if code == 0 {
		return nil
	}

	return windows.Errno(code)
}
