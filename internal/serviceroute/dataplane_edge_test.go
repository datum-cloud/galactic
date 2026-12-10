//go:build linux

// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package serviceroute

import (
	"errors"
	"fmt"
	"testing"

	"github.com/vishvananda/netlink"
)

const testEdgeAlias = "galactic-edge:vpc-a.attachment-a"

// edgeTestProgrammer returns a programmer whose testConsumerDeviceName link
// (ifindex 10) is an edge link and whose testOtherConsumerDevice link
// (ifindex 11) is a workload link. guarded decides whether the edge link's
// service classifier is a guarded one.
func edgeTestProgrammer(routes *recordingTable, guarded *bool) *EBPFRouteProgrammer {
	programmer := testRouteProgrammer(routes, &recordingTable{}, &recordingTable{})
	programmer.mapIDs = mapSetIDs{1, 2, 3, 4, 5, 6}
	programmer.mapIDsValid = true
	programmer.readMapIDsFn = func(string) (mapSetIDs, error) { return programmer.mapIDs, nil }
	programmer.targetIndexFn = func(name string) (uint32, error) {
		switch name {
		case testConsumerDeviceName:
			return 10, nil
		case testOtherConsumerDevice:
			return 11, nil
		case testProducerDeviceName:
			return 20, nil
		default:
			return 0, fmt.Errorf("unknown interface %q", name)
		}
	}
	programmer.edgeLinkFn = func(index int) (netlink.Link, error) {
		if index != 10 {
			return nil, fmt.Errorf("unexpected edge link index %d", index)
		}
		return &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: testConsumerDeviceName, Alias: testEdgeAlias}}, nil
	}
	programmer.serviceGuardedFn = func(_, ifaceName string) (bool, error) {
		if ifaceName != testConsumerDeviceName {
			return false, fmt.Errorf("unexpected guard check of %q", ifaceName)
		}
		return *guarded, nil
	}
	return programmer
}

func edgeTestIntent() RouteIntent {
	intent := localTestIntent()
	intent.ConsumerEdgeAlias = testEdgeAlias
	return intent
}

// An edge link whose service classifier predates the edge source and public
// listener checks gets no grant, and the node's other routes still program.
func TestUnguardedEdgeLinkWithholdsOnlyItsGrant(t *testing.T) {
	routes := &recordingTable{}
	guarded := false
	programmer := edgeTestProgrammer(routes, &guarded)
	edge := edgeTestIntent()
	workload := localTestIntent()
	workload.ConsumerDevice = testOtherConsumerDevice

	if err := programmer.Apply(edge); err != nil {
		t.Fatalf("Apply unguarded edge intent: %v", err)
	}
	if sets := programmer.appliedRefs[intentKey(edge)]; len(sets) != 1 || len(sets[0]) != 0 {
		t.Fatalf("unguarded edge entries = %#v, want none", sets)
	}
	if routes.puts != 0 {
		t.Fatalf("unguarded edge link programmed %d routes, want 0", routes.puts)
	}
	// The policy controller rechecks a held intent sooner.
	if !programmer.Holding([]RouteIntent{edge}) {
		t.Fatal("unguarded edge intent is not held")
	}
	if err := programmer.Apply(workload); err != nil {
		t.Fatalf("Apply workload intent: %v", err)
	}
	if routes.puts != 1 {
		t.Fatalf("workload route puts = %d, want 1", routes.puts)
	}
	if err := programmer.Initialize(); err != nil {
		t.Fatalf("repair with an unguarded edge link: %v", err)
	}
	if sets := programmer.appliedRefs[intentKey(edge)]; len(sets) != 1 || len(sets[0]) != 0 {
		t.Fatalf("repair granted the unguarded edge link: %#v", sets)
	}
	if _, logged := programmer.unguardedEdgeLinks[edge.ConsumerDevice]; !logged {
		t.Fatal("unguarded edge link was not noted")
	}
	if err := programmer.Remove(edge); err != nil {
		t.Fatalf("Remove unguarded edge intent: %v", err)
	}
	if _, logged := programmer.unguardedEdgeLinks[edge.ConsumerDevice]; logged {
		t.Fatal("removed edge intent left its unguarded mark")
	}
}

// Repair grants an edge link once it runs a guarded classifier, and withdraws
// the grant when it stops.
func TestEdgeGrantFollowsServiceClassifierGuard(t *testing.T) {
	routes := &recordingTable{}
	guarded := false
	programmer := edgeTestProgrammer(routes, &guarded)
	edge := edgeTestIntent()
	if err := programmer.Apply(edge); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	guarded = true
	if err := programmer.Initialize(); err != nil {
		t.Fatalf("repair after reattach: %v", err)
	}
	sets := programmer.appliedRefs[intentKey(edge)]
	if len(sets) != 1 || len(sets[0]) == 0 || routes.puts != 1 {
		t.Fatalf("guarded edge entries = %#v, route puts = %d; want the grant programmed", sets, routes.puts)
	}

	guarded = false
	if err := programmer.Initialize(); err != nil {
		t.Fatalf("repair after downgrade: %v", err)
	}
	if sets := programmer.appliedRefs[intentKey(edge)]; len(sets) != 1 || len(sets[0]) != 0 {
		t.Fatalf("edge entries after losing the guard = %#v, want none", sets)
	}
	if routes.deletes != 1 {
		t.Fatalf("route deletes = %d, want 1", routes.deletes)
	}
}

func TestCheckEdgeLinkErrors(t *testing.T) {
	routes := &recordingTable{}
	guarded := true
	programmer := edgeTestProgrammer(routes, &guarded)

	foreign := edgeTestIntent()
	foreign.ConsumerEdgeAlias = "galactic-edge:vpc-a.attachment-b"
	err := programmer.checkEdgeLink(10, foreign)
	if err == nil || errors.Is(err, errEdgeServiceUnguarded) {
		t.Fatalf("foreign alias error = %v, want an ownership error", err)
	}

	lookupFailure := errors.New("filter list failed")
	programmer.serviceGuardedFn = func(string, string) (bool, error) { return false, lookupFailure }
	if err := programmer.checkEdgeLink(10, edgeTestIntent()); !errors.Is(err, lookupFailure) ||
		!errors.Is(err, errEdgeServiceUnguarded) {
		t.Fatalf("guard lookup error = %v, want %v reported as unguarded", err, lookupFailure)
	}
}

// A guard that stops being readable withdraws a grant already in place, and
// the repair still succeeds, so the grant cannot outlive its proof.
func TestUnreadableGuardWithdrawsEdgeGrant(t *testing.T) {
	routes := &recordingTable{}
	guarded := true
	programmer := edgeTestProgrammer(routes, &guarded)
	edge := edgeTestIntent()
	if err := programmer.Apply(edge); err != nil {
		t.Fatalf("Apply guarded edge intent: %v", err)
	}
	if sets := programmer.appliedRefs[intentKey(edge)]; len(sets) != 1 || len(sets[0]) == 0 {
		t.Fatalf("guarded edge entries = %#v, want the grant programmed", sets)
	}

	programmer.serviceGuardedFn = func(string, string) (bool, error) {
		return false, errors.New("filter list failed")
	}
	if err := programmer.Initialize(); err != nil {
		t.Fatalf("repair with an unreadable guard: %v", err)
	}
	if sets := programmer.appliedRefs[intentKey(edge)]; len(sets) != 1 || len(sets[0]) != 0 {
		t.Fatalf("edge entries with an unreadable guard = %#v, want none", sets)
	}
	if routes.deletes != 1 {
		t.Fatalf("route deletes = %d, want 1", routes.deletes)
	}
}

// HeldEdgeGrants counts a desired edge intent while its grant is withheld for
// an unguarded classifier, and stops counting it once repair grants it or it
// is removed. A workload intent never counts.
func TestHeldEdgeGrantsFollowsTheGuard(t *testing.T) {
	routes := &recordingTable{}
	guarded := false
	programmer := edgeTestProgrammer(routes, &guarded)
	edge := edgeTestIntent()
	workload := localTestIntent()
	workload.ConsumerDevice = testOtherConsumerDevice

	if got := programmer.HeldEdgeGrants(); got != 0 {
		t.Fatalf("held edge grants before any intent = %d, want 0", got)
	}
	if err := programmer.Apply(edge); err != nil {
		t.Fatalf("Apply unguarded edge intent: %v", err)
	}
	if err := programmer.Apply(workload); err != nil {
		t.Fatalf("Apply workload intent: %v", err)
	}
	if got := programmer.HeldEdgeGrants(); got != 1 {
		t.Fatalf("held edge grants with an unguarded link = %d, want 1", got)
	}

	guarded = true
	if err := programmer.Initialize(); err != nil {
		t.Fatalf("repair after reattach: %v", err)
	}
	if got := programmer.HeldEdgeGrants(); got != 0 {
		t.Fatalf("held edge grants after reattach = %d, want 0", got)
	}

	guarded = false
	if err := programmer.Initialize(); err != nil {
		t.Fatalf("repair after downgrade: %v", err)
	}
	if got := programmer.HeldEdgeGrants(); got != 1 {
		t.Fatalf("held edge grants after losing the guard = %d, want 1", got)
	}

	if err := programmer.Remove(edge); err != nil {
		t.Fatalf("Remove edge intent: %v", err)
	}
	if got := programmer.HeldEdgeGrants(); got != 0 {
		t.Fatalf("held edge grants after Remove = %d, want 0", got)
	}
}
