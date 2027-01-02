// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/tenantsrc"
)

// seededVPC is a VPC whose rule has gone.
const seededVPC = "orphaned-vpc"

// staticSource lists a fixed set of attachments.
type staticSource []tenantsrc.Attachment

func (s staticSource) Attachments(context.Context) ([]tenantsrc.Attachment, error) { return s, nil }

// The release hold lives in the process, so a restart would forget it. The
// first pass finds the VPCs whose rows are enforced and the holder starts the
// full hold for them again, so the neighbours stay enforced for at most twice
// the hold in all.
func TestRestartedHolderKeepsAnEnforcedVPCForTheFullHold(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := newRuleHolder()
	h.now = func() time.Time { return now }
	block := netip.MustParsePrefix("fd20:0:7:a::/96")
	other := netip.MustParsePrefix("fd20:0:7:b::/96")
	filter, _ := tenantsrcmap.NewFake()
	// Rows the previous process wrote: one VPC enforced for a rule that has
	// since gone, one not.
	if _, err := filter.SyncBlocks(map[uint32]tenantsrcmap.Block{
		10: {Prefix: block, Enforce: true},
		11: {Prefix: other},
	}); err != nil {
		t.Fatal(err)
	}
	rec, err := tenantsrc.New(tenantsrc.Options{
		Settings: tenantsrc.Settings{Mode: tenantsrcmap.ModeAudit},
		Table:    filter,
		Source: staticSource{
			{VPC: "vpcA", VPCAttachment: "a1", HostIfindex: 10, IPv6Blocks: []netip.Prefix{block}},
			{VPC: "vpcB", VPCAttachment: "b1", HostIfindex: 11, IPv6Blocks: []netip.Prefix{other}},
		},
		Rules: h,
	})
	if err != nil {
		t.Fatal(err)
	}
	enforced := func(ifindex uint32) bool {
		rows, err := filter.ListBlocks()
		if err != nil {
			t.Fatal(err)
		}
		return rows[ifindex].Enforce
	}

	// The restarted process has read the rules, and none names either VPC.
	h.synced.Store(true)
	h.replace(map[ruleAttachmentKey]struct{}{})
	if _, err := rec.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !enforced(10) || enforced(11) {
		t.Fatalf("after the restart: enforced a = %v, b = %v, want only the VPC that was enforced",
			enforced(10), enforced(11))
	}
	if len(h.releasing) != 1 {
		t.Fatalf("holds = %v, want one, for the enforced VPC", h.releasing)
	}

	now = now.Add(h.hold - time.Second)
	if _, err := rec.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !enforced(10) {
		t.Error("the VPC was released before the restarted hold ended")
	}
	now = now.Add(2 * time.Second)
	h.expire()
	if _, err := rec.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if enforced(10) {
		t.Error("the VPC stayed enforced after the restarted hold ended")
	}
}

// A VPC a rule names needs no seeded hold, and a hold already running keeps its
// own end.
func TestSeedHoldSkipsNamedVPCsAndRunningHolds(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := newRuleHolder()
	h.now = func() time.Time { return now }
	h.replace(map[ruleAttachmentKey]struct{}{{vpc: "named"}: {}})
	h.SeedHold([]string{"named", seededVPC})
	if _, ok := h.releasing["named"]; ok {
		t.Error("a VPC a rule names was given a hold")
	}
	first := h.releasing[seededVPC]
	now = now.Add(time.Minute)
	h.SeedHold([]string{seededVPC})
	if h.releasing[seededVPC] != first {
		t.Error("a running hold was restarted")
	}
	// A seeded hold ends when a rule comes to name the VPC.
	h.replace(map[ruleAttachmentKey]struct{}{{vpc: seededVPC}: {}})
	if _, ok := h.releasing[seededVPC]; ok {
		t.Error("the hold stayed after a rule named the VPC")
	}
}

// follow arms its timer for a hold seeded after its last read.
func TestFollowCallsOnChangeWhenASeededHoldEnds(t *testing.T) {
	h := newRuleHolder()
	h.hold = 50 * time.Millisecond
	refresh := make(chan struct{}, 1)
	sets := make(chan map[ruleAttachmentKey]struct{}, 1)
	changes := make(chan struct{}, 8)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.follow(ctx, refresh, readFrom(sets), func() { changes <- struct{}{} })
	wait := func(what string) {
		t.Helper()
		select {
		case <-changes:
		case <-time.After(5 * time.Second):
			t.Fatalf("onChange was not called: %s", what)
		}
	}
	sets <- map[ruleAttachmentKey]struct{}{}
	refresh <- struct{}{}
	wait("the first read")
	h.SeedHold([]string{"vpcid1"})
	if !h.HoldsRuleVPC("vpcid1") {
		t.Fatal("the seeded VPC is not held")
	}
	wait("the seeded hold ending")
	if h.HoldsRuleVPC("vpcid1") {
		t.Error("the VPC is still held after the seeded hold ended")
	}
}
