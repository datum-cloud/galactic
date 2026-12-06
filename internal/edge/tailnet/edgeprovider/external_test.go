// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

// TestExternalHostname: the hostname is datum-<vpc>-<slot>, one DNS label.
func TestExternalHostname(t *testing.T) {
	long := "a-very-long-vpc-name-that-will-not-fit-in-one-dns-label-with-its-prefix"
	for _, tc := range []struct {
		vpc  string
		slot int
		want string
	}{
		{vpc: "prod", slot: 0, want: "datum-prod-0"},
		{vpc: "Prod.East_1", slot: 12, want: "datum-prod-east-1-12"},
		{vpc: "", slot: 3, want: "datum-3"},
		{vpc: long, slot: 7, want: "datum-a-very-long-vpc-name-that-will-not-fit-in-one-dns-label-7"},
	} {
		got := externalHostname(tc.vpc, tc.slot)
		if got != tc.want || len(got) > maxHostname {
			t.Errorf("externalHostname(%q, %d) = %q (%d), want %q", tc.vpc, tc.slot, got, len(got), tc.want)
		}
	}
}

// TestModeConfig: an empty mode is hosted, external mode refuses a slot
// listener, and an unknown mode is refused.
func TestModeConfig(t *testing.T) {
	cfg := func(mode Mode, slot bool) Config {
		c := Config{
			Client: fake.NewClientBuilder().Build(), Provider: providerName, Mode: mode, Slots: 1,
			Claims: &claim.Instance{}, Pod: Pod{Namespace: podNS, UID: "pod-uid", Node: nodeName},
			OpenDevice:  func(string) (datapath.PacketDevice, error) { return nil, nil },
			StartEngine: func(context.Context, EngineParams) (Engine, error) { return nil, nil },
		}
		if slot {
			c.SlotListener = SlotConfig{Namespace: "galactic-system", HealthPort: 9191,
				ListenHealth: func(context.Context, string, netip.Addr, uint16) (net.Listener, error) { return nil, nil }}
		}
		return c
	}
	p, err := New(cfg("", false))
	if err != nil || p.cfg.Mode != ModeHosted {
		t.Fatalf("empty mode: %v, mode %q", err, p.cfg.Mode)
	}
	if _, err := New(cfg(ModeExternal, false)); err != nil {
		t.Errorf("external mode: %v", err)
	}
	if _, err := New(cfg(ModeExternal, true)); err == nil {
		t.Error("external mode accepted a slot listener")
	}
	if _, err := New(cfg("headscale", false)); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

// TestStartBackoff: failed starts wait one second, doubling to a minute.
func TestStartBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 6: 32 * time.Second,
		7: time.Minute, 50: time.Minute} {
		if got := startBackoff(n); got != want {
			t.Errorf("startBackoff(%d) = %v, want %v", n, got, want)
		}
	}
}

// TestContainsAll: every wanted prefix must be present, and nothing wanted
// is never all present.
func TestContainsAll(t *testing.T) {
	a, b := netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:2::/64")
	for _, tc := range []struct {
		have, want []netip.Prefix
		ok         bool
	}{
		{have: []netip.Prefix{a, b}, want: []netip.Prefix{a, b}, ok: true},
		{have: []netip.Prefix{a}, want: []netip.Prefix{a, b}},
		{have: []netip.Prefix{a}, want: nil},
	} {
		if got := containsAll(tc.have, tc.want); got != tc.ok {
			t.Errorf("containsAll(%v, %v) = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
}
