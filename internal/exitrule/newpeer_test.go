// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"testing"
	"time"

	"go.datum.net/galactic/internal/exitplacement"
)

// A neighbour galactic-bgp marked when it created the advertisement keeps the
// rule applied: the sessions and entries are untouched.
func TestPluginMarkedNeighbourKeepsTheRuleApplied(t *testing.T) {
	e := appliedRule(t)
	removes := e.table.removes
	e.create(siblingAdvertisement(eligTrue))
	e.sync()
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonApplied || !e.table.live()[testPrefix] {
		t.Fatalf("entry = %+v live = %v, want applied", ent, e.table.live())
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
			e := newAdEnv(t, "a", allPrefixRule())
			wantCall(t, e.settle(), allPrefixes)

			e.create(siblingAdvertisement(mark))
			e.sync()
			e.sync()
			e.assertApplied(false)
			if _, held := exitplacement.RuleHolders(e.rule("r1"))[e.self]; held {
				t.Error("the shard still holds a rule it refused for an unchecked neighbour")
			}
			wantCall(t, e.sink.last(t), nil)
		})
	}
}

// An unmarked neighbour, as a plugin that could not write the source-check row
// leaves it, keeps the rule for the rebind grace and then makes the shard stop
// advertising it.
func TestUnmarkedNeighbourMakesTheShardStopAdvertisingTheRuleAfterTheGrace(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	e.create(siblingAdvertisement(""))
	e.sync()
	e.sync()
	e.assertApplied(true)

	e.clock.Add(3 * time.Minute)
	e.sync()
	e.sync()
	e.assertApplied(false)
	wantCall(t, e.sink.last(t), nil)
}

// A rule an unmarked neighbour refused stays released when the gate goes off:
// nothing is re-applied or re-advertised, and no wake-up is armed.
func TestUnmarkedNeighbourDoesNotReapplyARuleTheGateReleased(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	e.create(siblingAdvertisement(""))
	e.sync()
	e.clock.Add(3 * time.Minute)
	e.sync()
	e.sync()
	e.assertApplied(false)

	e.setGate(true)
	e.sync()
	if got := e.table.live(); len(got) != 0 {
		t.Fatalf("entries after the gate went off = %v", got)
	}
	wantCall(t, e.sink.last(t), nil)
	if next := e.ctl.next(); !next.IsZero() && next.Before(e.clock.Now().Add(time.Minute)) {
		t.Errorf("a wake-up is armed for a gated shard: %v", next)
	}

	calls := len(e.sink.calls)
	e.clock.Add(time.Minute)
	e.sync()
	e.sync()
	e.ctl.renewAdvertisements(context.Background())
	if got := e.table.live(); len(got) != 0 {
		t.Errorf("entries after the grace with the gate off = %v", got)
	}
	for _, call := range e.sink.calls[calls:] {
		wantCall(t, call, nil)
	}
}
