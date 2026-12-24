// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"strconv"
	"testing"
)

// pickPorts asks the kernel for two loopback ports for a sidecar's metrics and
// health listeners. Both listeners stay open until both numbers are known, so
// the kernel cannot hand the same port out twice, and the pick is checked
// before it is returned.
func pickPorts(t *testing.T) (metrics, health string) {
	t.Helper()
	cfg := &net.ListenConfig{}
	var ports [2]int
	for i := range ports {
		l, err := cfg.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close() //nolint:errcheck // only its address is needed
		addr, ok := l.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("listener address %v is not a TCP address", l.Addr())
		}
		ports[i] = addr.Port
	}
	if err := checkPorts(ports[0], ports[1]); err != nil {
		t.Fatalf("picked unusable sidecar ports: %v", err)
	}
	return strconv.Itoa(ports[0]), strconv.Itoa(ports[1])
}

// checkPorts reports why metrics and health cannot be a sidecar's two ports.
func checkPorts(metrics, health int) error {
	for name, p := range map[string]int{"metrics": metrics, "health": health} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("%s port %d is outside 1-65535", name, p)
		}
	}
	if metrics == health {
		return fmt.Errorf("metrics and health ports are both %d", metrics)
	}
	return nil
}

func TestPickPortsAreDistinctAndInRange(t *testing.T) {
	for range 2000 {
		m, h := pickPorts(t)
		mp, merr := strconv.Atoi(m)
		hp, herr := strconv.Atoi(h)
		if merr != nil || herr != nil {
			t.Fatalf("ports %q and %q are not numbers", m, h)
		}
		if err := checkPorts(mp, hp); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckPortsRefusesAnInvalidPick(t *testing.T) {
	for _, tc := range [][2]int{{0, 80}, {80, 0}, {80, 80}, {70000, 80}, {80, 65536}, {-1, 80}} {
		if checkPorts(tc[0], tc[1]) == nil {
			t.Errorf("checkPorts(%d, %d) accepted an invalid pick", tc[0], tc[1])
		}
	}
	if err := checkPorts(1, 65535); err != nil {
		t.Errorf("checkPorts(1, 65535) = %v", err)
	}
}
