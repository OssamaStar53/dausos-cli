// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/surfshark/dausos-cli/firewall"
	"github.com/surfshark/dausos-cli/net"
	dausos "github.com/surfshark/dausos-client"
	"github.com/surfshark/dausos-client/control"
	"github.com/surfshark/dausos-client/event"
	corelog "github.com/surfshark/dausos-core/log"
)

var (
	opts         = &options{}
	routeManager net.Route
)

func main() {
	setupLogger(optionsDefaultLogLevel)

	if isDriver() {
		os.Exit(runDriver(os.Args[1:]))
	}

	optionsPath := flag.String("options", "", "path to the options JSON file")
	authPath := flag.String("auth", "", "path to the auth JSON file")
	flag.Usage = printUsage
	flag.Parse()

	if *optionsPath == "" || *authPath == "" || flag.NArg() != 0 {
		printUsage()
		os.Exit(2)
	}

	// Rules left by a killed run would block the lookup of server_hostname.
	firewall.Disable()

	loaded, err := loadOptions(*optionsPath, *authPath)
	if err != nil {
		corelog.Error(err.Error())
		os.Exit(2)
	}

	opts = loaded

	setupLogger(opts.LogLevel)

	// The ML-DSA-87 root is the only root the server's TLS chain is verified against.
	if err = control.PQSRoot.SetFile(opts.PQSRootFile); err != nil {
		corelog.Error(err.Error())
		os.Exit(1)
	}

	// A zero port means 443, and an empty ALPN list adds nothing to the default one.
	control.Transports.Set([]control.Transport{&control.HTTPSTransport{
		Port: opts.ServerPort,
		ALPN: opts.ALPN,
	}})

	sigC := make(chan os.Signal, 1)
	signal.Notify(sigC, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	if err = runVPNClient(sigC); err != nil {
		corelog.Error(err.Error())
		os.Exit(1)
	}
}

func printUsage() {
	_, _ = fmt.Fprintf(os.Stderr,
		`usage:
	%[1]s -options options.json -auth auth.json
		Connect using the options and auth JSON files. Stop with Ctrl+C.

	%[1]s install <inf> | remove | versions
		Manage the Dausos kernel driver package. Windows only.
`,
		os.Args[0],
	)
}

func runVPNClient(c <-chan os.Signal) error {
	defer closeTun()

	defer func() {
		if routeManager == nil {
			return
		}

		if err := routeManager.ClearRoutes(); err != nil {
			corelog.Error(err.Error())
		}

		if err := routeManager.ClearDNS(); err != nil {
			corelog.Error(err.Error())
		}
	}()

	client := dausos.NewClient()

	if err := prepareTun(opts); err != nil {
		return fmt.Errorf("prepare tun: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	rc := newReconnector(func() error { return reconnect(client) })
	go rc.run(ctx)

	defer func() {
		corelog.Info("Exiting...")

		// Stop the retry loop first, so no new reconnect starts.
		cancel()

		// Disconnect aborts a reconnect that is still in flight.
		if err := client.Disconnect(); err != nil {
			corelog.Error(fmt.Sprintf("disconnect: %v", err))
		}

		// Wait for the reconnector, so it cannot touch the routes while
		// the deferred cleanup removes them.
		<-rc.done
	}()

	tunData, err := client.Connect(&opts.VPNOptions)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}

	corelog.Info(fmt.Sprintf("VPN client connected; tun data: %+v", tunData))

	if err := configureTun(&opts.VPNOptions, tunData); err != nil {
		return err
	}

	// The hook runs on the client's single event goroutine, so it only signals.
	event.SetHook(func(code event.Code, _ string) {
		if code == event.SessionExpiredNeedReconnect {
			rc.request("session expired", false)
		}
	})

	go watchWake(ctx, func(slept time.Duration) {
		rc.request(fmt.Sprintf("woke up after %s", slept.Round(time.Second)), true)
	})

	err = net.WatchUplink(ctx, opts.GwIfName, func(uplink net.Uplink) {
		rc.request(fmt.Sprintf("network changed: %s via %s", uplink.Address, uplink.Gateway), true)
	})
	if err != nil {
		corelog.Warn(fmt.Sprintf("network changes are not watched: %v", err))
	}

	go listenForCommands(client, rc)

	<-c

	return nil
}

// listenForCommands reads commands typed on stdin while the client runs:
// "reconnect" requests a reconnect and "stats" prints the traffic counters.
func listenForCommands(client *dausos.Client, rc *reconnector) {
	reader := bufio.NewReader(os.Stdin)

	for {
		text, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		switch strings.TrimSpace(text) {
		case "reconnect":
			rc.request("user command", true)
		case "stats":
			printStats(client)
		}
	}
}

// reconnect runs one reconnect attempt. Without a network it returns
// errNoNetwork and leaves the client alone.
func reconnect(client *dausos.Client) error {
	uplink, err := net.CurrentUplink(opts.GwIfName)
	if err != nil {
		return fmt.Errorf("%w: %v", errNoNetwork, err)
	}

	if err = routeManager.SetGateway(uplink.Gateway); err != nil {
		return fmt.Errorf("reset host route: %w", err)
	}

	tunData, err := client.Reconnect(&dausos.DynamicOptions{}, false)
	if err != nil {
		return err
	}

	// A nil tunData means the session was kept and routing stays as is.
	if tunData == nil {
		corelog.Info("VPN client reconnected")
		return nil
	}

	corelog.Info(fmt.Sprintf("VPN client reconnected; tun data: %+v", tunData))

	if err := updateTun(tunData); err != nil {
		corelog.Error(fmt.Sprintf("update routes: %v", err))
	}

	return nil
}

// printStats logs the cumulative wire bytes sent and received.
func printStats(client *dausos.Client) {
	stats, err := client.Stats()
	if err != nil {
		corelog.Error(fmt.Sprintf("stats: %v", err))
		return
	}

	corelog.Info(fmt.Sprintf("stats: tx %d bytes, rx %d bytes", stats.TxBytes, stats.RxBytes))
}

// setupLogger prints core log messages to stdout. logLevel uses the same
// values as the options file: -4 (Debug), 0 (Info), 4 (Warning), 8 (Error).
func setupLogger(logLevel int) {
	minLevel := corelog.LevelError

	switch {
	case logLevel <= -4:
		minLevel = corelog.LevelDebug
	case logLevel <= 0:
		minLevel = corelog.LevelInfo
	case logLevel <= 4:
		minLevel = corelog.LevelWarn
	}

	corelog.SetMinLevel(minLevel)
	corelog.SetLogHook(func(level corelog.Level, msg string) {
		name := "error"

		switch level {
		case corelog.LevelDebug:
			name = "debug"
		case corelog.LevelInfo:
			name = "info"
		case corelog.LevelWarn:
			name = "warn"
		default:
		}

		_, _ = fmt.Fprintf(os.Stdout, "%s: %s\n", name, msg)
	})
}
