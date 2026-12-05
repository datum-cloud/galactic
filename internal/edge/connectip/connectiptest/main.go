// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package connectiptest holds test helpers for packages that serve
// CONNECT-IP over HTTP/2.
package connectiptest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.datum.net/galactic/internal/edge/connectip"
)

// Main runs the package's tests with HTTP/2 Extended CONNECT enabled. Call it
// from TestMain. net/http reads GODEBUG once, when it initializes, and its
// HTTP/2 server offers Extended CONNECT only when GODEBUG contains
// http2xconnect=1, so setting the variable inside a test has no effect. When
// the variable is missing, Main re-runs the test binary with it added and
// exits with the child's status.
func Main(m *testing.M) {
	if connectip.ExtendedConnectEnabled() {
		os.Exit(m.Run())
	}
	cmd := exec.CommandContext(context.Background(), os.Args[0], os.Args[1:]...)
	cmd.Env = append(os.Environ(), "GODEBUG="+strings.TrimPrefix(os.Getenv("GODEBUG")+",http2xconnect=1", ","))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
