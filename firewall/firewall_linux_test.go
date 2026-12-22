// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package firewall

import (
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	t.Parallel()

	if _, err := rules("tun0", "vpn.example.com"); err == nil {
		t.Error("hostname accepted as the server address")
	}

	v4, err := rules("tun0", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"delete table inet dausos\n",
		"policy drop;",
		`iifname "tun0" accept`,
		"ip saddr 203.0.113.10 meta l4proto { tcp, udp } accept",
		"ip daddr 203.0.113.10 meta l4proto { tcp, udp } meta skuid 0 accept",
		"udp sport 68 udp dport 67 accept",
		`iifname "tun0" ct state established,related accept`,
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, v4)
		}
	}

	v6, err := rules("tun0", "2001:db8::10")
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(v6, "ip6 saddr 2001:db8::10 meta l4proto { tcp, udp } accept") || !strings.Contains(v6, "ip6 daddr 2001:db8::10 meta l4proto { tcp, udp } meta skuid 0 accept") || strings.Contains(v6, "ip saddr") || strings.Contains(v6, "ip daddr") {
		t.Errorf("IPv6 server not keyed with ip6:\n%s", v6)
	}
}
