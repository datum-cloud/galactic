// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// portAttempts bounds how often a sidecar is started on new ports after it
// lost a port to another process.
const portAttempts = 5

// portWait is how long a started sidecar has to serve its ports or exit.
const portWait = 30 * time.Second

// spawned is one started sidecar process: exited closes when it has exited and
// its output is complete.
type spawned struct {
	exited <-chan struct{}
	out    fmt.Stringer
}

// startOnFreePorts starts a sidecar with spawn on two free ports and returns
// the ports of the attempt that stuck. A port picked by pickPorts is free only
// until pickPorts returns: another test's connection or pick can take it
// before the sidecar binds it, and the sidecar then exits with "address
// already in use". Such a sidecar is started again on new ports. Any other
// early exit is left to the test, so a real startup failure still fails it.
func startOnFreePorts(t *testing.T, spawn func(metrics, health string) spawned) (metrics, health string) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		metrics, health = pickPorts(t)
		s := spawn(metrics, health)
		if attempt == portAttempts || !lostPort(t.Context(), s, "127.0.0.1:"+metrics, "127.0.0.1:"+health) {
			return metrics, health
		}
		t.Logf("the sidecar lost port %s or %s to another process; starting it again (attempt %d of %d)",
			metrics, health, attempt+1, portAttempts)
	}
}

// lostPort waits until the sidecar answers HTTP on every address or exits, and
// reports whether it exited because a port was already in use.
func lostPort(ctx context.Context, s spawned, addrs ...string) bool {
	ctx, cancel := context.WithTimeout(ctx, portWait)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.exited:
			return strings.Contains(s.out.String(), "address already in use")
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
		if servesAll(ctx, addrs) {
			return false
		}
	}
}

// servesAll reports whether every address answers an HTTP request.
func servesAll(ctx context.Context, addrs []string) bool {
	for _, addr := range addrs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/", nil)
		if err != nil {
			return false
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
	}
	return true
}

// TestStartOnFreePortsRestartsASidecarThatLostAPort checks that a sidecar that
// exits because its port is taken is started again on new ports, and that the
// ports returned are the ones the surviving attempt serves.
func TestStartOnFreePortsRestartsASidecarThatLostAPort(t *testing.T) {
	t.Parallel()
	var attempts int
	var served []string
	metrics, health := startOnFreePorts(t, func(metrics, health string) spawned {
		attempts++
		out := &lockedBuffer{}
		done := make(chan struct{})
		if attempts == 1 {
			out.b.WriteString("Error: listen tcp :" + metrics + ": bind: address already in use\n")
			close(done)
			return spawned{exited: done, out: out}
		}
		// Another test can take a picked port before this one binds it; a
		// sidecar that loses it exits, and is started again.
		served = served[:0]
		var listeners []net.Listener
		for _, port := range []string{metrics, health} {
			l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:"+port)
			if err != nil {
				for _, open := range listeners {
					_ = open.Close()
				}
				served = served[:0]
				out.b.WriteString("Error: " + err.Error() + "\n")
				close(done)
				return spawned{exited: done, out: out}
			}
			listeners = append(listeners, l)
			srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
			go func() { _ = srv.Serve(l) }()
			t.Cleanup(func() { _ = srv.Close() })
			served = append(served, port)
		}
		return spawned{exited: done, out: out}
	})
	if attempts < 2 {
		t.Errorf("sidecar started %d times, want at least 2", attempts)
	}
	if len(served) != 2 || served[0] != metrics || served[1] != health {
		t.Errorf("returned ports %s and %s, but the surviving attempt served %v", metrics, health, served)
	}
}

// TestStartOnFreePortsLeavesOtherExitsToTheTest checks that a sidecar that
// exits for any other reason is not started again.
func TestStartOnFreePortsLeavesOtherExitsToTheTest(t *testing.T) {
	t.Parallel()
	var attempts int
	startOnFreePorts(t, func(string, string) spawned {
		attempts++
		out := &lockedBuffer{}
		out.b.WriteString("Error: the Kubernetes API refused the sidecar\n")
		done := make(chan struct{})
		close(done)
		return spawned{exited: done, out: out}
	})
	if attempts != 1 {
		t.Errorf("sidecar started %d times, want 1", attempts)
	}
}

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
