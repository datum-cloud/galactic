// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpmode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The claim tests run on a temp directory. A flock belongs to an open file
// description, so two claims made in one test process contend exactly as two
// processes would.

const (
	testGateway = "galactic-gateway"
	testNAT     = "galactic-nat"
)

var (
	driverNative  = Decision{Mode: Native, Source: SourceDriver, Reason: "no NIC needs generic"}
	driverGeneric = Decision{Mode: Generic, Source: SourceDriver, Reason: testBnxt3}
	forcedGeneric = Decision{Mode: Generic, Source: SourceForced, Reason: "forced by GALACTIC_XDP_MODE=generic"}
	forcedNative  = Decision{Mode: Native, Source: SourceForced, Reason: "forced by GALACTIC_XDP_MODE=native"}
)

func mustClaim(t *testing.T, dir, component string, d Decision) *HostClaim {
	t.Helper()
	c, err := Claim(t.Context(), dir, component, d)
	if err != nil {
		t.Fatalf("Claim(%s, %s): %v", component, d.Mode, err)
	}
	t.Cleanup(func() { _ = c.Release() })
	return c
}

func TestClaim_SameModeCoexists(t *testing.T) {
	dir := t.TempDir()
	mustClaim(t, dir, testGateway, forcedGeneric)
	// The sources differ, the modes agree: nothing is mixed.
	mustClaim(t, dir, testNAT, driverGeneric)
}

// TestClaim_RejectsMixedModes covers two live components resolving different
// modes, whatever each decision came from.
func TestClaim_RejectsMixedModes(t *testing.T) {
	tests := []struct {
		name          string
		first, second Decision
		wantPeer      string
	}{
		{"forced generic beside driver native", driverNative, forcedGeneric,
			"galactic-gateway attaches in native mode (driver)"},
		{"driver native beside forced generic", forcedGeneric, driverNative,
			"galactic-gateway attaches in generic mode (forced)"},
		{"forced native beside forced generic", forcedGeneric, forcedNative,
			"galactic-gateway attaches in generic mode (forced)"},
		// A bnxt_en NIC hot-added while the first component runs: both are
		// driver-based and still disagree.
		{"driver generic beside driver native", driverNative, driverGeneric,
			"galactic-gateway attaches in native mode (driver)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			mustClaim(t, dir, testGateway, tt.first)
			_, err := Claim(t.Context(), dir, testNAT, tt.second)
			if !errors.Is(err, ErrHostModeConflict) {
				t.Fatalf("Claim: got %v, want ErrHostModeConflict", err)
			}
			for _, want := range []string{
				tt.wantPeer,
				"galactic-nat resolved " + tt.second.Mode.String() + " mode (" + string(tt.second.Source),
				tt.second.Reason,
				SettingEnv,
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
			// The refused component recorded nothing, so the live one's
			// record is the only one a third component would compare with.
			if _, _, err := readRecord(filepath.Join(dir, testNAT)); err == nil {
				t.Error("the refused component left a record behind")
			}
		})
	}
}

// TestClaim_StaleClaimIsReplaced covers a component that exited and a peer
// that then starts in a new mode: the exited claim blocks nothing, and the
// component's own next claim takes the new mode.
func TestClaim_StaleClaimIsReplaced(t *testing.T) {
	dir := t.TempDir()
	old := mustClaim(t, dir, testGateway, driverNative)
	if err := old.Release(); err != nil {
		t.Fatal(err)
	}
	mustClaim(t, dir, testNAT, forcedGeneric)
	mustClaim(t, dir, testGateway, forcedGeneric)
	mode, source, err := readRecord(filepath.Join(dir, testGateway))
	if err != nil || mode != Generic || source != SourceForced {
		t.Fatalf("gateway record = %s, %q, %v; want generic, forced", mode, source, err)
	}
}

// TestClaim_PeerWithoutClaimIsNotSeen covers an upgrade: a pod of a release
// older than claims runs beside a new one. It writes no claim, so the new pod
// starts. The dispatcher's own pins beside the claim directory, the host_mode
// record among them, are not claims and are never read as one.
func TestClaim_PeerWithoutClaimIsNotSeen(t *testing.T) {
	pinDir := t.TempDir()
	for _, sub := range []string{"abi", "links"} {
		if err := os.Mkdir(filepath.Join(pinDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pinDir, "host_mode"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(pinDir, "modes")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustClaim(t, dir, testNAT, forcedGeneric)
}

// TestClaim_WaitsForTheSameComponent covers a restart whose old process still
// holds the component's claim: the new one waits for it rather than racing
// it, and gives up when its context ends.
func TestClaim_WaitsForTheSameComponent(t *testing.T) {
	dir := t.TempDir()
	old := mustClaim(t, dir, testGateway, driverNative)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := Claim(ctx, dir, testGateway, forcedGeneric); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Claim while the old process holds it: got %v, want a deadline", err)
	}

	// A peer can still claim while the new process waits.
	mustClaim(t, dir, testNAT, driverNative)

	released := make(chan error, 1)
	go func() {
		time.Sleep(2 * claimRetryInterval)
		released <- old.Release()
	}()
	mustClaim(t, dir, testGateway, driverNative)
	if err := <-released; err != nil {
		t.Fatal(err)
	}
}

func TestClaim_ReadsAnUnreadableLiveRecordAsAnError(t *testing.T) {
	dir := t.TempDir()
	mustClaim(t, dir, testGateway, driverNative)
	// A second entry makes the live record ambiguous.
	if err := os.Mkdir(filepath.Join(dir, testGateway, "generic_forced"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := Claim(t.Context(), dir, testNAT, driverNative)
	if err == nil || errors.Is(err, ErrHostModeConflict) || !strings.Contains(err.Error(), "2 entries") {
		t.Fatalf("Claim: got %v, want an unreadable-record error", err)
	}
}

func TestClaim_RejectsAnInvalidComponent(t *testing.T) {
	for _, name := range []string{"", "a/b", "..", "gw.1"} {
		if _, err := Claim(t.Context(), t.TempDir(), name, driverNative); err == nil {
			t.Errorf("Claim(%q): want an error", name)
		}
	}
}

func TestHostClaim_ReleaseTwice(t *testing.T) {
	c := mustClaim(t, t.TempDir(), testGateway, driverNative)
	if err := c.Release(); err != nil {
		t.Fatal(err)
	}
	if err := c.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
}
