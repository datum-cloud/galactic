// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

// defaultOnly stubs the resolver so every SID resolves to its own link under
// AllowDefaultRoute, and each SID in only matches nothing but a default route:
// it fails to resolve without AllowDefaultRoute and fails specificRouteFn.
func defaultOnly(t *testing.T, only ...net.IP) {
	t.Helper()
	isDefaultOnly := func(sid net.IP) bool {
		for _, d := range only {
			if d.Equal(sid) {
				return true
			}
		}
		return false
	}
	prev, prevSpecific := resolveLinkAndL2Fn, specificRouteFn
	resolveLinkAndL2Fn = func(sid net.IP, policy defaultRoutePolicy) (int, net.HardwareAddr, net.HardwareAddr, error) {
		if policy == rejectDefault && isDefaultOnly(sid) {
			return 0, nil, nil, fmt.Errorf("%w: only a default route matches %s", ErrNoUplinkRoute, sid)
		}
		link := 10 + int(sid[5])
		return link, net.HardwareAddr{0xAA, 0, 0, 0, 0, byte(link)}, net.HardwareAddr{0xBB, 0, 0, 0, 0, 1}, nil
	}
	specificRouteFn = func(sid net.IP) error {
		if isDefaultOnly(sid) {
			return fmt.Errorf("only a default route matches %s", sid)
		}
		return nil
	}
	t.Cleanup(func() { resolveLinkAndL2Fn, specificRouteFn = prev, prevSpecific })
}

// TestRegisterECMP_AllowDefaultRouteLeavesOutADeadGateway is the regression
// test for #1855: when the fabric withdraws one gateway's route, its SID
// matches only the default route, and it must leave the group while its peers
// still have specific routes.
func TestRegisterECMP_AllowDefaultRouteLeavesOutADeadGateway(t *testing.T) {
	defaultOnly(t, ecmpSIDC)
	f := newECMPFixture()

	err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB, ecmpSIDC}, AllowDefaultRoute())
	if !errors.Is(err, ErrECMPPathsUnresolved) {
		t.Fatalf("RegisterECMP error = %v, want ErrECMPPathsUnresolved for the default-only SID", err)
	}
	sids, _ := f.paths(t, ecmpPrefix)
	if want := []string{ecmpSIDA.String(), ecmpSIDB.String()}; !equalStrings(sids, want) {
		t.Errorf("group paths = %v, want only the SIDs with a specific route %v", sids, want)
	}
}

func TestRegisterECMP_AllowDefaultRouteOneLiveGatewayIsAPlainEntry(t *testing.T) {
	defaultOnly(t, ecmpSIDA)
	f := newECMPFixture()

	err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}, AllowDefaultRoute())
	if !errors.Is(err, ErrECMPPathsUnresolved) {
		t.Fatalf("RegisterECMP error = %v, want ErrECMPPathsUnresolved for the default-only SID", err)
	}
	v, ok := f.entry(t, ecmpPrefix)
	if !ok {
		t.Fatal("no entry written")
	}
	if isECMPSentinel(v) {
		t.Fatalf("entry is an ECMP sentinel, want a plain entry toward %s", ecmpSIDB)
	}
	if got := net.IP(v.Sid[:]); !got.Equal(ecmpSIDB) {
		t.Errorf("entry SID = %s, want %s, the only SID with a specific route", got, ecmpSIDB)
	}
}

// TestRegisterECMP_AllowDefaultRouteKeepsInternetSiteGateways: every gateway
// at a site reached over the Internet matches only the default route, and all
// of them stay.
func TestRegisterECMP_AllowDefaultRouteKeepsInternetSiteGateways(t *testing.T) {
	defaultOnly(t, ecmpSIDA, ecmpSIDB)
	f := newECMPFixture()

	if err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB}, AllowDefaultRoute()); err != nil {
		t.Fatalf("RegisterECMP: %v", err)
	}
	sids, _ := f.paths(t, ecmpPrefix)
	if want := []string{ecmpSIDA.String(), ecmpSIDB.String()}; !equalStrings(sids, want) {
		t.Errorf("group paths = %v, want every default-only SID %v", sids, want)
	}
}

func TestRegisterECMP_WithoutAllowDefaultRouteSkipsTheCheck(t *testing.T) {
	defaultOnly(t, ecmpSIDC)
	specificRouteFn = func(sid net.IP) error {
		t.Errorf("specificRouteFn(%s) called without AllowDefaultRoute", sid)
		return nil
	}
	f := newECMPFixture()

	err := f.table.RegisterECMP(42, ecmpPrefix, []net.IP{ecmpSIDA, ecmpSIDB, ecmpSIDC})
	if !errors.Is(err, ErrECMPPathsUnresolved) {
		t.Fatalf("RegisterECMP error = %v, want ErrECMPPathsUnresolved for the default-only SID", err)
	}
	sids, _ := f.paths(t, ecmpPrefix)
	if want := []string{ecmpSIDA.String(), ecmpSIDB.String()}; !equalStrings(sids, want) {
		t.Errorf("group paths = %v, want %v", sids, want)
	}
}
