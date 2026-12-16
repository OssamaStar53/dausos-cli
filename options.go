// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	dausos "github.com/surfshark/dausos-client"
	"github.com/surfshark/dausos-crypto/encryption"
)

const optionsDefaultLogLevel = 0

type options struct {
	VPNOptions  dausos.Options
	ServerPort  int
	ALPN        []string
	PQSRootFile string
	GwIfName    string
	TunName     string
	DNS         []string
	Firewall    bool
	LogLevel    int
}

// fileAuth is the JSON auth file.
type fileAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// fileOptions is the JSON options file. Zero values fall back to the defaults.
type fileOptions struct {
	ServerHostname  string   `json:"server_hostname"`
	ServerAddress   string   `json:"server_address"`
	ServerPort      int      `json:"server_port"`
	ALPN            []string `json:"alpn"`
	PQSRootFile     string   `json:"pqs_root_file"`
	SharedAEADLabel string   `json:"shared_aead_label"`

	GatewayInterface string   `json:"gateway_interface"`
	TunName          string   `json:"tun_name"`
	DNS              []string `json:"dns"`
	Firewall         bool     `json:"firewall"`

	LinkMTU       int    `json:"link_mtu"`
	Encryption    string `json:"encryption"`
	ServerTimeout int    `json:"server_timeout"`
	Workers       int    `json:"workers"`
	Streams       int    `json:"streams"`
	TunReaders    int    `json:"tun_readers"`

	KeepaliveSeconds int `json:"keepalive_seconds"`

	LogLevel int `json:"log_level"`
}

func loadOptions(optionsPath, authPath string) (*options, error) {
	cfg, err := readConfig(optionsPath)
	if err != nil {
		return nil, err
	}

	auth, err := readAuth(authPath)
	if err != nil {
		return nil, err
	}

	if err = validate(cfg); err != nil {
		return nil, err
	}

	enc, err := parseEncryptionStr(cfg.Encryption)
	if err != nil {
		return nil, fmt.Errorf("encryption: %w", err)
	}

	dns, err := parseDNS(cfg.DNS)
	if err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}

	address, err := resolveServerAddress(cfg.ServerAddress, cfg.ServerHostname)
	if err != nil {
		return nil, err
	}

	o := &options{
		ServerPort:  cfg.ServerPort,
		ALPN:        cfg.ALPN,
		PQSRootFile: cfg.PQSRootFile,
		GwIfName:    cfg.GatewayInterface,
		TunName:     cfg.TunName,
		DNS:         dns,
		Firewall:    cfg.Firewall,
		LogLevel:    cfg.LogLevel,
	}

	if o.TunName == "" {
		o.TunName = defaultTunName
	}

	o.VPNOptions.Username = auth.Username
	o.VPNOptions.Password = auth.Password
	o.VPNOptions.SharedAEADLabel = cfg.SharedAEADLabel
	o.VPNOptions.ServerHostname = cfg.ServerHostname
	o.VPNOptions.ServerAddress = address
	o.VPNOptions.ServerTimeout = cfg.ServerTimeout
	o.VPNOptions.LinkMTU = cfg.LinkMTU
	o.VPNOptions.EncryptionAlgorithm = enc
	o.VPNOptions.WorkerCount = cfg.Workers
	o.VPNOptions.StreamCount = cfg.Streams
	o.VPNOptions.TunReaderCount = cfg.TunReaders
	o.VPNOptions.KeepaliveSeconds = cfg.KeepaliveSeconds
	o.VPNOptions.ServerConnCallback = ConnectionCallback

	return o, nil
}

func readConfig(path string) (*fileOptions, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("options: %w", err)
	}

	cfg := &fileOptions{}

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()

	if err = dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("options: %w", err)
	}

	return cfg, nil
}

func readAuth(path string) (*fileAuth, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}

	auth := &fileAuth{}

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()

	if err = dec.Decode(auth); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}

	if auth.Username == "" || auth.Password == "" {
		return nil, errors.New("auth: username and password are required")
	}

	return auth, nil
}

func validate(cfg *fileOptions) error {
	if strings.TrimSpace(cfg.ServerHostname) == "" {
		return errors.New("server_hostname is required")
	}

	if cfg.ServerPort < 0 || cfg.ServerPort > 65535 {
		return errors.New("server_port must be a port from 1 to 65535, or 0 for the default")
	}

	for _, proto := range cfg.ALPN {
		if proto == "" || len(proto) > 255 {
			return fmt.Errorf("alpn: %q must be 1 to 255 bytes long", proto)
		}
	}

	if strings.TrimSpace(cfg.PQSRootFile) == "" {
		return errors.New("pqs_root_file is required")
	}

	if cfg.SharedAEADLabel == "" {
		return errors.New("shared_aead_label is required")
	}

	if strings.TrimSpace(cfg.GatewayInterface) == "" {
		return errors.New("gateway_interface is required")
	}

	if cfg.LinkMTU < 0 || cfg.ServerTimeout < 0 || cfg.Workers < 0 || cfg.Streams < 0 || cfg.TunReaders < 0 {
		return errors.New("link_mtu, server_timeout, workers, streams and tun_readers must not be negative")
	}

	if cfg.KeepaliveSeconds < 0 {
		return errors.New("keepalive_seconds must not be negative")
	}

	if len(cfg.DNS) == 0 {
		return errors.New("dns is required")
	}

	return nil
}

// resolveServerAddress returns the address to dial: server_address when it
// is set, otherwise the address server_hostname resolves to.
func resolveServerAddress(address, hostname string) (string, error) {
	if address != "" {
		ip := net.ParseIP(address)
		if ip == nil {
			return "", fmt.Errorf("server_address: %q is not an IP address", address)
		}

		return ip.String(), nil
	}

	addr, err := net.ResolveIPAddr("ip", hostname)
	if err != nil {
		return "", fmt.Errorf("server_hostname: resolve: %w", err)
	}

	return addr.IP.String(), nil
}

func parseDNS(raw []string) ([]string, error) {
	servers := make([]string, 0, len(raw))

	for _, entry := range raw {
		server := strings.TrimSpace(entry)
		if net.ParseIP(server) == nil {
			return nil, fmt.Errorf("invalid address %q", entry)
		}

		servers = append(servers, server)
	}

	return servers, nil
}

func parseEncryptionStr(s string) (encryption.Algorithm, error) {
	var algorithm encryption.Algorithm

	switch s {
	case "":
		if runtime.GOOS == "windows" {
			algorithm = encryption.AlgorithmAES256GCM
		} else {
			algorithm = encryption.AlgorithmAEGIS256x2
		}
	case "aegis256x2":
		algorithm = encryption.AlgorithmAEGIS256x2
	case "chacha20poly1305":
		algorithm = encryption.AlgorithmChaCha20Poly1305
	case "aes256gcm":
		algorithm = encryption.AlgorithmAES256GCM
	default:
		return 0, fmt.Errorf(
			"unknown algorithm %q; valid values: aegis256x2, chacha20poly1305, aes256gcm",
			s,
		)
	}

	if runtime.GOOS == "windows" && algorithm != encryption.AlgorithmAES256GCM {
		return 0, errors.New("windows kernel driver requires aes256gcm")
	}

	return algorithm, nil
}
