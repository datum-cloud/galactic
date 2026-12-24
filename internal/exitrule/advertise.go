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
// rest. ranks[i] goes out at exitplacement.PreferenceLadder[i]: rank 0 is the
// shard's own preferred prefixes, and the later ranks are the ones it holds as
// the second, third and later choice. No ranks, or all empty, withdraws
// everything the shard advertises for exit rules. Apply must be safe to call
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

// candidateShards turns the cluster's EgressShards into the shards an
// advertisement may rank: those whose published status admits them as a
// candidate, as a node reads it (exitplacement.PublishedSID), and that
// translate NAT66, which every node routes. A node also requires a shard to
// serve the NAT64 classes it is configured with, which the shard cannot see;
// see docs/nat/active-active.md.
func candidateShards(list []bgpv1alpha1.EgressShard) []exitplacement.Shard {
	var out []exitplacement.Shard
	for i := range list {
		s := &list[i]
		if _, ok := exitplacement.PublishedSID(s); !ok || s.Status.ShardAddressIPv6 == "" {
			continue
		}
		shard := exitplacement.Shard{
			Name: s.Name, Draining: s.Spec.Drain, Standby: s.Spec.NAT64Standby,
			DrainHold: exitplacement.PublishedHold(s), CandidateSince: exitplacement.PublishedSince(s),
		}
		if s.Status.DrainStartTime != nil {
			shard.DrainStart = s.Status.DrainStartTime.Time
		}
		out = append(out, shard)
	}
	return out
}

func workloadOf(r *bgpv1alpha1.EgressExitRule) exitplacement.Workload {
	ref := r.Spec.WorkloadRef
	return exitplacement.Workload{Namespace: ref.Namespace, Attachment: ref.VPCAttachmentRef}
}

// advertise works out which of the rules' prefixes this shard advertises, and at
// which preference, and hands the result to the Advertiser. It returns the next
// instant the answer can change with no event.
//
// A rule's prefixes are advertised by the first shard of the workload's order
// and by the next ones, each at a lower preference (exitplacement.PreferenceLadder),
// among the shards that are candidates for it: every shard that is Programmed
// and Ready and has the rule Applied. Every other shard advertises nothing for
// it. The order is exitplacement's, which the compute nodes use to place the
// workload, so the two agree.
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
	all := candidateShards(shards)
	byName := make(map[string]exitplacement.Shard, len(all))
	for _, s := range all {
		byName[s.Name] = s
	}
	var (
		reqs   []exitplacement.Request
		claims [][]netip.Prefix
	)
	for _, r := range rules {
		st := c.states[keyOf(r)]
		if st == nil {
			continue
		}
		// A fenced prefix is refused on the rule's status and is not claimed
		// either, whether live, draining or adopted from before a restart.
		prefixes := c.fence.filter(st.advertisedPrefixes(now))
		if len(prefixes) == 0 {
			continue
		}
		var candidates []exitplacement.Shard
		for name := range exitplacement.RuleHolders(r) {
			if s, ok := byName[name]; ok {
				candidates = append(candidates, s)
			}
		}
		reqs = append(reqs, exitplacement.Request{Workload: workloadOf(r), Candidates: candidates})
		claims = append(claims, prefixes)
	}
	advice, recheck := c.advisor.Advise(reqs, all)
	ranks := make([][]netip.Prefix, len(exitplacement.PreferenceLadder))
	for i, a := range advice {
		if rung, ok := a.Rung(shard.Name); ok {
			ranks[rung] = append(ranks[rung], claims[i]...)
		}
	}
	advertising := false
	for i := range ranks {
		ranks[i] = sortedKeys(setOf(ranks[i]))
		advertising = advertising || len(ranks[i]) > 0
	}
	c.advertised = true
	if err := c.opt.Advertiser.Apply(ctx, shard, ranks); err != nil {
		return recheck, fmt.Errorf("advertise exit prefixes: %w", err)
	}
	c.lastShard, c.lastRanks = shard, nil
	if advertising {
		c.lastRanks = ranks
	}
	if advertising {
		// The leases of what is advertised run out unless a pass renews them.
		if renew := now.Add(LeaseRenew); recheck.IsZero() || renew.Before(recheck) {
			recheck = renew
		}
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
