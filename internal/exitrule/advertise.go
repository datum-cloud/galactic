// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/exitplacement"
)

// Advertiser carries the exit prefixes a shard advertises into the fabric. The
// control loop hands it the complete desired state every pass, and an
// implementation makes the shard's advertisements match it, withdrawing the
// rest. ranks[i] goes out at exitplacement.PreferenceLadder[i]. Dedicated egress
// uses rank 0 only: the shard's own prefixes at the preferred preference, since
// a workload's rule lives on one shard and has no second choice. No ranks, or
// all empty, withdraws everything the shard advertises for exit rules. Apply must be safe to call
// every pass and leave alone what has not changed, and it renews the lease of
// what it advertises, so the loop calls it at least every LeaseRenew while it
// advertises anything. WithdrawAll removes every exit advertisement of this
// node whichever shard it names, for a node that has no shard to name.
type Advertiser interface {
	Apply(ctx context.Context, shard Shard, ranks [][]netip.Prefix) error
	WithdrawAll(ctx context.Context) error
}

// LeaseRenew is how often the loop runs a pass to renew the lease of the
// advertisements it holds. A lease is a deadline no event reports, so it is a
// timer; a pass that does not run lets the leases lapse and the routes go.
const LeaseRenew = exitplacement.LeaseRenew

// advertisedPrefixes is what the shard claims for a rule right now: every prefix
// the table holds for it, less the suspended ones. A suspended prefix is
// withdrawn at once. A prefix the operator removed stays until its drain
// deadline, as in the table, and then goes.
//
// A rule adopted after a restart is claimed too, whether or not this process has
// written it yet, in rebind grace or with its write refused: the table still
// serves its entries, so the shard still claims the replies, and withdrawing
// would blackhole them. Which of them are suspended is not known until the
// process writes the rule, so the spec's suspensions stand in until then.
func (st *ruleState) advertisedPrefixes(now time.Time) []netip.Prefix {
	if !st.programmed {
		return nil
	}
	cut := st.cut
	if !st.written && st.obj != nil {
		_, suspended, _, _ := desiredPrefixes(st.obj)
		cut = setOf(suspended)
	}
	set := map[netip.Prefix]struct{}{}
	for p := range st.prefixes {
		if _, isCut := cut[p]; !isCut {
			set[p] = struct{}{}
		}
	}
	for p, until := range st.draining {
		if _, isCut := cut[p]; !isCut && now.Before(until) {
			set[p] = struct{}{}
		}
	}
	return sortedKeys(set)
}

// advertise works out which of the rules' prefixes this shard advertises and
// hands the result to the Advertiser. It returns the next instant the answer
// can change with no event: the renewal of the advertisements' leases.
//
// A shard advertises, at the one preferred preference, the prefixes of every rule
// it holds. A rule is held only by the shard on its workload's node, so the
// replies to the workload's dedicated addresses come to the shard its own node
// sends the flows to. No other shard advertises them, and a shard that is
// draining keeps advertising its rules: a drain removes the shard from the
// hashed pool and does not touch its dedicated rules.
func (c *Controller) advertise(ctx context.Context, shard Shard, rules []*bgpv1alpha1.EgressExitRule,
	shards []bgpv1alpha1.EgressShard,
) (time.Time, error) {
	if c.opt.Advertiser == nil {
		return time.Time{}, nil
	}
	if shard.DedicatedDisabled {
		// The pass withdrew everything when it read the gate; see gate.go.
		c.advertised, c.lastRanks = true, nil
		return time.Time{}, nil
	}
	now := c.opt.Now()
	// holds is whether this shard's EgressShard is in the list. A shard that is
	// gone advertises nothing.
	holds := false
	for i := range shards {
		if shards[i].Name == shard.Name {
			holds = true
		}
	}
	ranks := make([][]netip.Prefix, len(exitplacement.PreferenceLadder))
	if holds && shard.Programmed {
		for _, r := range rules {
			st := c.states[keyOf(r)]
			if st == nil {
				continue
			}
			if _, mine := exitplacement.RuleHolders(r)[shard.Name]; !mine {
				continue
			}
			// A fenced prefix is refused on the rule's status and is not claimed
			// either, whether live, draining or adopted from before a restart.
			ranks[0] = append(ranks[0], c.fence.filter(st.advertisedPrefixes(now))...)
		}
	}
	ranks[0] = sortedKeys(setOf(ranks[0]))
	advertising := len(ranks[0]) > 0
	c.advertised = true
	if err := c.opt.Advertiser.Apply(ctx, shard, ranks); err != nil {
		return time.Time{}, fmt.Errorf("advertise exit prefixes: %w", err)
	}
	c.lastShard, c.lastRanks = shard, nil
	var recheck time.Time
	if advertising {
		c.lastRanks = ranks
		// The leases of what is advertised run out unless a pass renews them.
		recheck = now.Add(LeaseRenew)
	}
	return recheck, nil
}

// renewAdvertisements renews the leases of what the last good pass advertised,
// from that pass's desired set and nothing newer, after a pass that failed
// before it could work out a new one. An apiserver outage or a failed read must
// not let the routes lapse while the datapath still serves the entries and the
// nodes still place workloads on the shard. A rule deleted meanwhile is
// withdrawn by the next good pass, which computes the set afresh.
func (c *Controller) renewAdvertisements(ctx context.Context) {
	if c.opt.Advertiser == nil || c.lastRanks == nil {
		return
	}
	if err := c.opt.Advertiser.Apply(ctx, c.lastShard, c.lastRanks); err != nil {
		slog.Warn("Renewing exit prefix advertisements failed", "shard", c.lastShard.Name, "err", err)
		return
	}
	c.advRecheck = c.opt.Now().Add(LeaseRenew)
}

// withdrawAdvertisements withdraws every exit prefix this node advertises. It is
// what a shard does when it has no programmed identity: it is no candidate, so
// it must advertise nothing. With no shard of its own to name, as when the
// shard was deleted or a second one targets the node, it clears the node's exit
// advertisements by label.
func (c *Controller) withdrawAdvertisements(ctx context.Context, shard Shard) {
	if c.opt.Advertiser == nil {
		return
	}
	c.advertised, c.lastRanks = true, nil
	if shard.Name == "" {
		if err := c.opt.Advertiser.WithdrawAll(ctx); err != nil {
			slog.Warn("Withdrawing exit prefix advertisements failed", "err", err)
		}
		return
	}
	if err := c.opt.Advertiser.Apply(ctx, shard, nil); err != nil {
		slog.Warn("Withdrawing exit prefix advertisements failed", "shard", shard.Name, "err", err)
	}
}
