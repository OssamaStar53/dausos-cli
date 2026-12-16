// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package net

import (
	"strings"
	"testing"
)

func TestCurrentUplinkRefusesInterfacesWithoutNetwork(t *testing.T) {
	t.Parallel()

	if _, err := CurrentUplink("no-such-interface-0"); err == nil {
		t.Error("missing interface accepted")
	}

	// Loopback is up and addressed but has no default route.
	for _, lo := range []string{"lo0", "lo"} {
		_, err := CurrentUplink(lo)
		if err == nil {
			t.Errorf("%s accepted as an uplink", lo)
		}

		if err != nil && !strings.Contains(err.Error(), lo) {
			t.Errorf("%s: error does not name the interface: %v", lo, err)
		}
	}
}
