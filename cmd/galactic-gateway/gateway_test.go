// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// TestSetupGatewayDatapath_InvalidAddressIsError covers the address-parse
// failure path, which runs before any kernel/eBPF interaction -- no root
// needed. Unlike cmd/galactic-router's removed identically-named test
// file, there is no "empty interface is a no-op" case to cover here: this
// binary's config.GatewayConfig.Validate rejects an empty
// PublicInterfaces/SRv6Address before setupGatewayDatapath is ever called.
func TestSetupGatewayDatapath_InvalidAddressIsError(t *testing.T) {
	_, err := setupGatewayDatapath(context.Background(), []string{"eth0"}, nil, "not-an-ip-address",
		xdpConfig{attach: "dispatch"}, nil,
		newDatapathCoverage(nil))
	if err == nil {
		t.Error("setupGatewayDatapath with an invalid SRv6 address: want an error, got nil")
	}
}

// Bond and member names for the public-target tests.
const (
	testBond    = "bond0"
	testMember1 = "eth1"
	testMember2 = "eth2"
)

// stubResolveTargets makes resolveTargetsFn answer from targets, failing for
// a name it does not hold, for the life of t.
func stubResolveTargets(t *testing.T, targets map[string][]string) {
	t.Helper()
	orig := resolveTargetsFn
	t.Cleanup(func() { resolveTargetsFn = orig })
	resolveTargetsFn = func(iface string) ([]string, error) {
		if got, ok := targets[iface]; ok {
			return got, nil
		}
		return nil, errors.New("no such interface")
	}
}

// TestPublicTargets_TwoUplinks: edge_lb's targets are those of every public
// interface, a bond expanded to its slaves as before, each listed once.
func TestPublicTargets_TwoUplinks(t *testing.T) {
	stubResolveTargets(t, map[string][]string{testIfaceA: {testIfaceA}, testBond: {testMember1, testMember2}})
	public := []string{testIfaceA, testBond}

	perPublic, errs := resolvePublicTargets(public, nil)
	if errs != nil {
		t.Fatalf("resolvePublicTargets errors = %v, want none", errs)
	}
	want := []string{testIfaceA, testMember1, testMember2}
	if got := joinPublicTargets(public, perPublic); !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
}

// TestPublicTargets_OneUplinkUnchanged: one public interface gives exactly the
// targets edgeattach.ResolveTargets gives it, as before the list setting.
func TestPublicTargets_OneUplinkUnchanged(t *testing.T) {
	stubResolveTargets(t, map[string][]string{testBond: {testMember1, testMember2}})
	perPublic, errs := resolvePublicTargets([]string{testBond}, nil)
	if errs != nil {
		t.Fatalf("resolvePublicTargets errors = %v, want none", errs)
	}
	want := []string{testMember1, testMember2}
	if got := joinPublicTargets([]string{testBond}, perPublic); !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
}

// TestPublicTargets_OneFailingKeepsTheOther: a public interface that stops
// resolving is reported and keeps its last targets, and the other uplink's
// targets are resolved afresh, so neither is detached.
func TestPublicTargets_OneFailingKeepsTheOther(t *testing.T) {
	public := []string{testIfaceA, testIfaceB}
	previous := map[string][]string{testIfaceA: {testIfaceA}, testIfaceB: {testIfaceB}}
	stubResolveTargets(t, map[string][]string{testIfaceB: {testIfaceB}})

	perPublic, errs := resolvePublicTargets(public, previous)
	if errs[testIfaceA] == nil || errs[testIfaceB] != nil {
		t.Fatalf("errors = %v, want one for up0 only", errs)
	}
	if got, want := joinPublicTargets(public, perPublic), []string{testIfaceA, testIfaceB}; !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v (up0 kept from its last resolution)", got, want)
	}

	// With nothing resolved before, the failing interface has no targets.
	perPublic, _ = resolvePublicTargets(public, nil)
	if got, want := joinPublicTargets(public, perPublic), []string{testIfaceB}; !slices.Equal(got, want) {
		t.Errorf("targets with no previous resolution = %v, want %v", got, want)
	}
}

// TestUsidIngressAttachedToAll: local delivery needs usid_ingress on every
// public uplink, since edge_lb hands a local backend's flow up on whichever one
// it arrived on.
func TestUsidIngressAttachedToAll(t *testing.T) {
	attached := func(set ...string) func(string) bool {
		return func(iface string) bool { return slices.Contains(set, iface) }
	}
	tests := []struct {
		name   string
		ifaces []string
		on     func(string) bool
		want   bool
	}{
		{name: "one uplink attached", ifaces: []string{testIfaceA}, on: attached(testIfaceA), want: true},
		{name: "one uplink not attached", ifaces: []string{testIfaceA}, on: attached(), want: false},
		{name: "both attached", ifaces: []string{testIfaceA, testIfaceB}, on: attached(testIfaceA, testIfaceB), want: true},
		{name: "one of two attached", ifaces: []string{testIfaceA, testIfaceB}, on: attached(testIfaceA), want: false},
		{name: "no uplinks", ifaces: nil, on: attached(testIfaceA), want: false},
	}
	for _, tt := range tests {
		if got := usidIngressAttachedToAll(tt.ifaces, tt.on); got != tt.want {
			t.Errorf("%s: usidIngressAttachedToAll = %t, want %t", tt.name, got, tt.want)
		}
	}
}
