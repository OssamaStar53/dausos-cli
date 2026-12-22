// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package firewall

// The Linux firewall, built on nftables.
//
// Allowed: the tunnel interface, the server address, loopback, DHCP, DHCPv6
// and IPv6 neighbor discovery. Everything else is blocked, IPv4 and IPv6,
// including forwarded traffic that does not use the tunnel.
//
// The rules are a table of their own, `inet dausos`.
//
// The table stays when the process is killed, until the next start or
// `nft delete table inet dausos`.

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// Enable blocks everything except the tunnel interface, the server address,
// loopback and DHCP.
func Enable(tunName, serverAddr string) error {
	ruleset, err := rules(tunName, serverAddr)
	if err != nil {
		return err
	}

	_, err = nft(ruleset, "-f", "-")

	return err
}

// Disable removes the rules, also the ones a killed run left behind.
func Disable() {
	_, _ = nft("", "delete", "table", "inet", "dausos")
}

// rules returns the ruleset. Loading it replaces the table in one step.
func rules(tunName, serverAddr string) (string, error) {
	addr, err := netip.ParseAddr(serverAddr)
	if err != nil {
		return "", fmt.Errorf("server address: %w", err)
	}

	ip := "ip"
	if addr.Is6() {
		ip = "ip6"
	}

	nd := "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"

	input := []string{
		"type filter hook input priority filter; policy drop;",
		`iifname "lo" accept`,
		`iifname "` + tunName + `" accept`,
		"fib daddr . iif type != { local, broadcast, multicast } drop",
		ip + " saddr " + serverAddr + " meta l4proto { tcp, udp } accept",
		"meta nfproto ipv4 udp sport 67 udp dport 68 accept",
		"meta nfproto ipv6 udp sport 547 udp dport 546 accept",
		nd,
	}

	output := []string{
		"type filter hook output priority filter; policy drop;",
		`oifname "lo" accept`,
		`oifname "` + tunName + `" accept`,
		ip + " daddr " + serverAddr + " meta l4proto { tcp, udp } meta skuid 0 accept",
		"meta nfproto ipv4 udp sport 68 udp dport 67 accept",
		"meta nfproto ipv6 udp sport 546 udp dport 547 accept",
		nd,
	}

	forward := []string{
		"type filter hook forward priority filter; policy drop;",
		`iifname "` + tunName + `" ct state established,related accept`,
		`oifname "` + tunName + `" accept`,
	}

	// Naming the table first lets delete succeed when there is none.
	return "table inet dausos\ndelete table inet dausos\ntable inet dausos {\n" +
		chain("input", input) + chain("output", output) + chain("forward", forward) + "}\n", nil
}

func chain(name string, rules []string) string {
	return "\tchain " + name + " {\n\t\t" + strings.Join(rules, "\n\t\t") + "\n\t}\n"
}

func nft(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(stdin)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft %v: %w: %s", args, err, strings.TrimSpace(string(out)))
	}

	return string(out), nil
}
