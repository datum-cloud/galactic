// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"net/netip"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// PublishedSID is the part of the candidate set every consumer applies to a
// shard's published status, so a node and an advertiser read it one way. It
// returns the shard's SID and true when the shard
//
//   - is not being deleted,
//   - has a status.shardSID, and
//   - is Programmed and Ready, and
//   - has not turned dedicated egress off (spec.disableDedicatedEgress), which
//     is read from the spec so a node releases its pins to the shard as soon as
//     the gate flips, without waiting for the shard to republish status.
//
// It does not read RulesSynced. That condition is False for the first pass
// after every restart and after a failed rule list, so gating on it would drop
// a shard from every dedicated workload on each rollout or apiserver blip and
// move them back, resetting their sessions twice. What says a shard holds a
// rule is the rule's own status, see RuleHolders, which a restarted shard keeps
// true for the entries it adopted until it truly drops them.
//
// What it also does not decide is whether the shard holds a given rule, and
// which translation classes it serves, which depends on the classes the node
// routes.
func PublishedSID(s *bgpv1alpha1.EgressShard) (netip.Addr, bool) {
	if s.Spec.DisableDedicatedEgress {
		return netip.Addr{}, false
	}
	return PublishedSIDIgnoringGate(s)
}

// PublishedSIDIgnoringGate is PublishedSID without the dedicated egress gate:
// it returns the SID of every shard that is published, whether or not the gate
// is off. A node keeps the address of such a shard in its list of shard
// addresses, because the datapath redirects a ruled workload configured to that
// address only while it is listed. The gate decides candidacy, not addressing.
func PublishedSIDIgnoringGate(s *bgpv1alpha1.EgressShard) (netip.Addr, bool) {
	if !s.DeletionTimestamp.IsZero() || s.Status.ShardSID == "" ||
		!meta.IsStatusConditionTrue(s.Status.Conditions, bgpv1alpha1.ConditionTypeProgrammed) ||
		!meta.IsStatusConditionTrue(s.Status.Conditions, bgpv1alpha1.ConditionTypeReady) {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s.Status.ShardSID)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// PublishedHold is the shard's published status.drainHold, or zero when it has
// none or it is outside ValidateDrainLimit's range.
func PublishedHold(s *bgpv1alpha1.EgressShard) time.Duration {
	if s.Status.DrainHold == nil || ValidateDrainLimit(s.Status.DrainHold.Duration) != nil {
		return 0
	}
	return s.Status.DrainHold.Duration
}

// PublishedSince is when the shard last became a candidate as its status says
// it: the later of the Programmed and Ready condition transition times, or the
// zero time when either has none. Both conditions must be true for a candidate,
// and a datapath flap, which the shard publishes as Ready going false and true
// again, moves it forward each time. Every reader takes it from the same
// status, which is why a node and the advertisement agree on the hold it feeds.
// A shard host that reboots moves no condition, so the shard also publishes
// status.activeSince, when it came up with nothing adopted, and the later of
// the two is used. The gate (spec.disableDedicatedEgress), a rule's entries and
// a host that is cut off from the API server but keeps serving publish no such
// time either, so a shard that regains any of these is not held.
func PublishedSince(s *bgpv1alpha1.EgressShard) time.Time {
	var since time.Time
	for _, t := range []string{bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady} {
		c := meta.FindStatusCondition(s.Status.Conditions, t)
		if c == nil || c.LastTransitionTime.IsZero() {
			return time.Time{}
		}
		if c.LastTransitionTime.After(since) {
			since = c.LastTransitionTime.Time
		}
	}
	// A host that restarted or was cut off publishes when, which no condition
	// moves for. The later of the two is the recovery time.
	if a := s.Status.ActiveSince; a != nil && a.After(since) {
		since = a.Time
	}
	return since
}

// RuleHolders names the shards that hold the rule's entries, as each reports in
// its entry of the rule's status.shards: the rule is Applied, or the entry
// counts IPv4 or IPv6 entries the shard still serves. A shard that has not
// reported on the rule, or refused it with nothing held, holds no entries for
// it, and a workload on that shard leaves from the shared address. A shard the
// rule's selector does not match never writes an entry, so it is never a
// holder.
//
// The count matters because a shard whose update of a working rule is refused,
// by the budget, an address in use or the entry limit, keeps serving the
// entries it holds and reports the rule not applied. Reading only Applied would
// take it out of the candidates and empty the preferred set over one refused
// prefix. A shard drops the counts with the entries, so the shard that serves
// nothing is not a holder.
//
// The entry's observed generation is not read: a shard keeps serving the
// entries it holds while it applies a newer generation, and moving the workload
// at every edit of a rule would reset its sessions for nothing.
func RuleHolders(r *bgpv1alpha1.EgressExitRule) map[string]struct{} {
	out := map[string]struct{}{}
	for _, s := range r.Status.Shards {
		if s.Applied || s.IPv4Entries > 0 || s.IPv6Entries > 0 {
			out[s.Name] = struct{}{}
		}
	}
	return out
}
