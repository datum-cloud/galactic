// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package connectip

import (
	"context"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// Two workload sessions, each with a /112 of one /96, beside a connector with
// its own /96: each packet reaches only its own session, and an address of the
// pool no session holds reaches none.
func TestSessionsShareAPoolBesideADevice(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	peer := os.NewFile(uintptr(fds[1]), "peer")
	defer func() { _ = peer.Close() }()
	backend, err := NewTUNBackend(os.NewFile(uintptr(fds[0]), "backend"), vpcBlue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	prefixes := map[string]string{"a": "fd00:a:0:1:0:5:0:0/112", "b": "fd00:a:0:1:0:5:1:0/112",
		"device": "fd00:a:0:1:0:6::/96"}
	inside := map[string][]string{
		"a":      {"fd00:a:0:1:0:5:0:1", "fd00:a:0:1:0:5:0:ffff"},
		"b":      {"fd00:a:0:1:0:5:1:1", "fd00:a:0:1:0:5:1:ffff"},
		"device": {"fd00:a:0:1:0:6:0:1", "fd00:a:0:1:0:6:abcd:1"},
	}
	sessions := map[string]BackendSession{}
	for name, p := range prefixes {
		s, err := backend.Open(t.Context(), SessionInfo{VPC: vpcBlue, Prefix: netip.MustParsePrefix(p)})
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		sessions[name] = s
	}
	send := func(a string) {
		if _, err := peer.Write(echoRequest(t, testTarget, netip.MustParseAddr(a), 1, 128)); err != nil {
			t.Fatal(err)
		}
	}
	send("fd00:a:0:1:0:5:2:1") // the pool, but no session: must reach nobody
	for name, addrs := range inside {
		for _, a := range addrs {
			send(a)
			ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
			buf := make([]byte, maxPacketSize)
			n, err := sessions[name].ReadPacket(ctx, buf)
			cancel()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got := parseICMPv6(t, buf[:n]).dst.String(); got != a {
				t.Fatalf("%s got %s, want %s", name, got, a)
			}
		}
	}
	for name, s := range sessions {
		if q := len(s.(*tunSession).in); q != 0 {
			t.Fatalf("%s has %d stray packets", name, q)
		}
	}
}
