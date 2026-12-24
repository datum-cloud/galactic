// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"testing"

	"go.datum.net/galactic/internal/exitplacement"
)

// A neighbour galactic-bgp marked when it created the advertisement never needs
// the grace: the rule stays applied at once, the sessions and entries are
// untouched, and no wake-up is armed for a grace that was never entered.
func TestPluginMarkedNeighbourNeverNeedsTheGrace(t *testing.T) {
	e := appliedRule(t)
	removes := e.table.removes
	e.create(siblingAdvertisement(eligTrue))
	e.sync()
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonApplied || !e.table.live()[testPrefix] {
		t.Fatalf("entry = %+v live = %v, want applied with no grace", ent, e.table.live())
	}
	if len(e.ctl.unmarked) != 0 {
		t.Errorf("unmarked = %v, want no neighbour tracked for a grace", e.ctl.unmarked)
	}
	if e.table.removes != removes {
		t.Errorf("the rule's entries were removed: %d removals", e.table.removes-removes)
	}
}

// A neighbour with an explicit mark that is not enforced refuses the rule at
// once, so the shard leaves the rule's holders and stops advertising it.
func TestExplicitlyUnenforcedNeighbourMakesTheShardStopAdvertisingTheRule(t *testing.T) {
	for _, mark := range []string{eligFalse, eligOnly} {
		t.Run(mark, func(t *testing.T) {
			e := newAdEnv(t, 0, "a", allPrefixRule())
			wantCall(t, e.settle(), allPrefixes, nil)

			e.create(siblingAdvertisement(mark))
			e.sync()
			e.sync()
			e.assertApplied(false)
			if _, held := exitplacement.RuleHolders(e.rule("r1"))[e.self]; held {
				t.Error("the shard still holds a rule it refused for an unchecked neighbour")
			}
			wantCall(t, e.sink.last(t), nil, nil)
		})
	}
}

// An unmarked neighbour, as a plugin from before the upgrade writes, keeps the
// rule advertised inside the grace and takes it away after.
func TestUnmarkedNeighbourKeepsTheAdvertisementOnlyForTheGrace(t *testing.T) {
	e := newAdEnv(t, 0, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes, nil)

	e.create(siblingAdvertisement(""))
	e.sync()
	e.assertApplied(true)
	wantCall(t, e.sink.last(t), allPrefixes, nil)

	e.clock.Add(peerGrace + 1)
	e.sync()
	e.sync()
	e.assertApplied(false)
	wantCall(t, e.sink.last(t), nil, nil)
}

// A shard with the gate off releases the rule and withdraws it while a
// neighbour is still inside its grace. The grace ends with the gate off and
// re-applies nothing, re-advertises nothing and arms no wake-up.
func TestGraceOfAnUnmarkedNeighbourDoesNotReapplyARuleTheGateReleased(t *testing.T) {
	e := newAdEnv(t, 0, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes, nil)
	e.create(siblingAdvertisement(""))
	e.sync()
	e.assertApplied(true)

	e.setGate(true)
	e.sync()
	if got := e.table.live(); len(got) != 0 {
		t.Fatalf("entries after the gate went off = %v", got)
	}
	wantCall(t, e.sink.last(t), nil, nil)
	if next := e.ctl.next(); !next.IsZero() && next.Before(e.clock.Now().Add(peerGrace)) {
		t.Errorf("a wake-up is armed for the grace of a gated shard: %v", next)
	}

	calls := len(e.sink.calls)
	e.clock.Add(peerGrace + 1)
	e.sync()
	e.sync()
	e.ctl.renewAdvertisements(context.Background())
	if got := e.table.live(); len(got) != 0 {
		t.Errorf("entries after the grace with the gate off = %v", got)
	}
	for _, call := range e.sink.calls[calls:] {
		wantCall(t, call, nil, nil)
	}
}
