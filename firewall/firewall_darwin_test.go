// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package firewall

import (
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	t.Parallel()

	r := rules("utun7", "203.0.113.10")

	for _, want := range []string{
		"pass quick on utun7 all no state",
		"block drop in quick on ! utun7 from any to (utun7)",
		"pass out quick proto { tcp, udp } from any to 203.0.113.10 user root no state",
		"pass in quick proto { tcp, udp } from 203.0.113.10 to any user root no state",
		"block drop quick inet all",
		"block drop quick inet6 all",
	} {
		if !strings.Contains(r, want+"\n") {
			t.Errorf("ruleset lacks %q:\n%s", want, r)
		}
	}

	if strings.Contains(r, "port 53") {
		t.Error("ruleset passes DNS outside the tunnel")
	}

	if strings.Contains(r, "pass quick from any to 203.0.113.10") {
		t.Error("ruleset passes unscoped traffic to the server address")
	}
}

func TestHasRule(t *testing.T) {
	t.Parallel()

	ruleset := "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"

	if !hasRule(ruleset, pfParentRule) {
		t.Error("parent anchor rule not found")
	}

	if hasRule(ruleset, `anchor "com.example/*"`) {
		t.Error("absent rule reported present")
	}
}
