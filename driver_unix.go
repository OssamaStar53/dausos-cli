// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package main

import (
	"fmt"
	"os"
)

func runDriver(args []string) int {
	_, _ = fmt.Fprintf(os.Stderr, "driver %s is only supported on Windows\n", args[0])
	return 1
}
