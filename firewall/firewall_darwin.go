// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package firewall

// The macOS firewall, built on pf.
//
// Allowed: the tunnel interface, root's TCP and UDP traffic to and from the
// server address, loopback, DHCP, DHCPv6 and IPv6 neighbor discovery.
// Everything else is blocked, IPv4 and IPv6.
//
// The rules go into an anchor under "com.apple/", which the default
// /etc/pf.conf already evaluates.
//
// The rules stay when the process is killed, until the next start or
// `pfctl -a com.apple/100.dausos -F rules`.

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	pfAnchor = "com.apple/100.dausos"
	// pfParentRule is the main ruleset rule that evaluates pfAnchor.
	pfParentRule = `anchor "com.apple/*"`
)

// pfToken is the reference Enable holds on pf being enabled.
var pfToken string

// Enable blocks everything except the tunnel interface, the server address,
// loopback and DHCP.
func Enable(tunName, serverAddr string) error {
	ruleset, err := pfctl("", "-sr")
	if err != nil {
		return err
	}

	if !hasRule(ruleset, pfParentRule) {
		return errors.New("pf main ruleset has no " + pfParentRule + " rule")
	}

	if _, err = pfctl(rules(tunName, serverAddr), "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}

	out, err := pfctl("", "-E")
	if err != nil {
		Disable()
		return err
	}

	// pfctl -E prints "Token : <number>".
	if _, after, found := strings.Cut(out, "Token : "); found {
		token, _, _ := strings.Cut(after, "\n")
		pfToken = strings.TrimSpace(token)
	}

	return nil
}

// Disable removes the rules, also the ones a killed run left behind.
func Disable() {
	_, _ = pfctl("", "-a", pfAnchor, "-F", "rules")

	if pfToken != "" {
		_, _ = pfctl("", "-X", pfToken)
		pfToken = ""
	}
}

// rules returns the anchor ruleset. Every rule is quick, so the first match
// decides and the main ruleset cannot override it.
func rules(tunName, serverAddr string) string {
	r := []string{
		"pass quick on lo0 all no state",
		"pass quick on " + tunName + " all no state",
		"block drop in quick on ! " + tunName + " from any to (" + tunName + ")",
		"pass out quick proto { tcp, udp } from any to " + serverAddr + " user root no state",
		"pass in quick proto { tcp, udp } from " + serverAddr + " to any user root no state",
		"pass quick inet proto udp from any port 68 to any port 67 no state",
		"pass quick inet proto udp from any port 67 to any port 68 no state",
		"block drop quick inet all",
		"pass quick inet6 proto udp from any port 546 to any port 547 no state",
		"pass quick inet6 proto udp from any port 547 to any port 546 no state",
		"pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv } no state",
		"block drop quick inet6 all",
	}

	return strings.Join(r, "\n") + "\n"
}

func hasRule(ruleset, rule string) bool {
	for line := range strings.Lines(ruleset) {
		if strings.HasPrefix(line, rule) {
			return true
		}
	}

	return false
}

func pfctl(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "pfctl", args...)
	cmd.Stdin = strings.NewReader(stdin)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("pfctl %v: %w: %s", args, err, strings.TrimSpace(string(out)))
	}

	return string(out), nil
}
