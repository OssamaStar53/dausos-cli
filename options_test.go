// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/surfshark/dausos-crypto/encryption"
)

// optionsKit writes option and auth files for one test.
type optionsKit struct {
	t   *testing.T
	dir string
}

func newOptionsKit(t *testing.T) *optionsKit {
	t.Helper()

	return &optionsKit{t: t, dir: t.TempDir()}
}

func (k *optionsKit) file(name, content string) string {
	k.t.Helper()

	path := filepath.Join(k.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		k.t.Fatal(err)
	}

	return path
}

func (k *optionsKit) config() *fileOptions {
	return &fileOptions{
		ServerHostname:   "vpn.example.com",
		ServerAddress:    "203.0.113.10",
		PQSRootFile:      "root.pem",
		SharedAEADLabel:  "label",
		GatewayInterface: "en0",
		DNS:              []string{"1.1.1.1"},
	}
}

const validOptionsJSON = `{
  "server_hostname": "vpn.example.com",
  "server_address": "203.0.113.10",
  "pqs_root_file": "root.pem",
  "shared_aead_label": "label",
  "gateway_interface": "en0",
  "dns": [" 1.1.1.1 ", "2606:4700:4700::1111"],
  "encryption": "aes256gcm",
  "firewall": true
}`

func TestLoadOptions(t *testing.T) {
	t.Parallel()

	k := newOptionsKit(t)
	o, err := loadOptions(
		k.file("options.json", validOptionsJSON),
		k.file("auth.json", `{"username":"alice","password":"secret"}`),
	)
	if err != nil {
		t.Fatal(err)
	}

	if o.TunName != defaultTunName {
		t.Errorf("tun name %q, want the default %q", o.TunName, defaultTunName)
	}

	if got := strings.Join(o.DNS, ","); got != "1.1.1.1,2606:4700:4700::1111" {
		t.Errorf("dns %q: entries are not trimmed", got)
	}

	if !o.Firewall || o.VPNOptions.Username != "alice" || o.VPNOptions.Password != "secret" ||
		o.VPNOptions.ServerAddress != "203.0.113.10" {
		t.Errorf("options not mapped: %+v", o)
	}

	if o.VPNOptions.EncryptionAlgorithm != encryption.AlgorithmAES256GCM {
		t.Errorf("encryption %v, want aes256gcm", o.VPNOptions.EncryptionAlgorithm)
	}
}

func TestReadConfigRejectsUnknownField(t *testing.T) {
	t.Parallel()

	k := newOptionsKit(t)
	if _, err := readConfig(k.file("options.json", `{"kill_switch": true}`)); err == nil ||
		!strings.Contains(err.Error(), "kill_switch") {
		t.Fatalf("unknown field accepted: %v", err)
	}
}

func TestReadAuthRequiresBothFields(t *testing.T) {
	t.Parallel()

	k := newOptionsKit(t)
	for _, content := range []string{`{"username":"alice"}`, `{"password":"secret"}`, `{"username":"alice","password":"secret","token":"x"}`} {
		if _, err := readAuth(k.file("auth.json", content)); err == nil {
			t.Errorf("%s accepted", content)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	k := newOptionsKit(t)
	if err := validate(k.config()); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}

	for name, change := range map[string]func(*fileOptions){
		"no hostname":        func(c *fileOptions) { c.ServerHostname = " " },
		"port too big":       func(c *fileOptions) { c.ServerPort = 65536 },
		"empty alpn":         func(c *fileOptions) { c.ALPN = []string{""} },
		"no root":            func(c *fileOptions) { c.PQSRootFile = "" },
		"no label":           func(c *fileOptions) { c.SharedAEADLabel = "" },
		"no gateway":         func(c *fileOptions) { c.GatewayInterface = "" },
		"negative mtu":       func(c *fileOptions) { c.LinkMTU = -1 },
		"negative keepalive": func(c *fileOptions) { c.KeepaliveSeconds = -1 },
		"no dns":             func(c *fileOptions) { c.DNS = nil },
	} {
		c := k.config()
		change(c)

		if err := validate(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseDNS(t *testing.T) {
	t.Parallel()

	if _, err := parseDNS([]string{"1.1.1.1", "dns.example.com"}); err == nil {
		t.Error("hostname accepted as a DNS server")
	}

	servers, err := parseDNS([]string{" 9.9.9.9", "::1 "})
	if err != nil || len(servers) != 2 || servers[0] != "9.9.9.9" || servers[1] != "::1" {
		t.Errorf("parseDNS = %v, %v", servers, err)
	}
}

func TestParseEncryptionStr(t *testing.T) {
	t.Parallel()

	if _, err := parseEncryptionStr("rc4"); err == nil {
		t.Error("unknown algorithm accepted")
	}

	got, err := parseEncryptionStr("")
	if err != nil {
		t.Fatal(err)
	}

	want := encryption.AlgorithmAEGIS256x2
	if runtime.GOOS == "windows" {
		want = encryption.AlgorithmAES256GCM
	}

	if got != want {
		t.Errorf("default algorithm %v, want %v", got, want)
	}

	_, err = parseEncryptionStr("chacha20poly1305")
	if (err != nil) != (runtime.GOOS == "windows") {
		t.Errorf("chacha20poly1305 on %s: %v", runtime.GOOS, err)
	}
}

func TestResolveServerAddress(t *testing.T) {
	t.Parallel()

	if got, err := resolveServerAddress("203.000.113.010", "ignored"); err == nil {
		t.Errorf("malformed address accepted as %q", got)
	}

	if got, err := resolveServerAddress("2001:db8::1", "ignored"); err != nil ||
		got != "2001:db8::1" {
		t.Errorf("resolveServerAddress = %q, %v", got, err)
	}

	if got, err := resolveServerAddress("", "localhost"); err != nil || got == "" {
		t.Errorf("localhost: %q, %v", got, err)
	}
}
