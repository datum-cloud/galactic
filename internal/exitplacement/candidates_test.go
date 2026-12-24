// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

func healthyShard() *bgpv1alpha1.EgressShard {
	s := &bgpv1alpha1.EgressShard{}
	s.Status.ShardSID = "fd00:1::"
	for _, c := range []string{
		bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady, bgpv1alpha1.ConditionTypeRulesSynced,
	} {
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue, Reason: "T"})
	}
	return s
}

// A restarted shard reports RulesSynced False until its first pass ends, and
// reports it False again when a list fails. Neither takes it out of the
// candidates: that would move every dedicated workload off the shard on each
// rollout or apiserver blip, and back.
func TestPublishedSIDIgnoresRulesSynced(t *testing.T) {
	s := healthyShard()
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{
		Type:   bgpv1alpha1.ConditionTypeRulesSynced,
		Status: metav1.ConditionFalse,
		Reason: bgpv1alpha1.RulesSyncedReasonSyncing,
	})
	if _, ok := PublishedSID(s); !ok {
		t.Error("a shard re-syncing its rules after a restart is not a candidate")
	}
	s.Status.Conditions = slicesDelete(s.Status.Conditions, bgpv1alpha1.ConditionTypeRulesSynced)
	if _, ok := PublishedSID(s); !ok {
		t.Error("a shard with no RulesSynced condition is not a candidate")
	}
}

func TestPublishedHoldIsTheShardsDrainHoldWhenInRange(t *testing.T) {
	s := healthyShard()
	if got := PublishedHold(s); got != 0 {
		t.Fatalf("no published hold = %v", got)
	}
	for hold, want := range map[time.Duration]time.Duration{
		time.Minute: time.Minute, 0: 0, -time.Second: 0, time.Millisecond: 0, 2 * time.Hour: 0,
	} {
		s.Status.DrainHold = &metav1.Duration{Duration: hold}
		if got := PublishedHold(s); got != want {
			t.Errorf("published %v read as %v, want %v", hold, got, want)
		}
	}
}

func TestPublishedSIDRequiresEveryPublishedCondition(t *testing.T) {
	if addr, ok := PublishedSID(healthyShard()); !ok || addr.String() != "fd00:1::" {
		t.Fatalf("healthy shard: %v %v", addr, ok)
	}
	for _, c := range []string{
		bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady,
	} {
		s := healthyShard()
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionFalse, Reason: "T"})
		if _, ok := PublishedSID(s); ok {
			t.Errorf("a shard with %s False is a candidate", c)
		}
		s = healthyShard()
		s.Status.Conditions = slicesDelete(s.Status.Conditions, c)
		if _, ok := PublishedSID(s); ok {
			t.Errorf("a shard with no %s condition is a candidate", c)
		}
	}
	s := healthyShard()
	s.Status.ShardSID = ""
	if _, ok := PublishedSID(s); ok {
		t.Error("a shard with no SID is a candidate")
	}
	s = healthyShard()
	s.Status.ShardSID = "not-an-address"
	if _, ok := PublishedSID(s); ok {
		t.Error("a shard with an unparsable SID is a candidate")
	}
	s = healthyShard()
	now := metav1.Now()
	s.DeletionTimestamp = &now
	if _, ok := PublishedSID(s); ok {
		t.Error("a deleting shard is a candidate")
	}
}

func slicesDelete(in []metav1.Condition, typ string) []metav1.Condition {
	var out []metav1.Condition
	for _, c := range in {
		if c.Type != typ {
			out = append(out, c)
		}
	}
	return out
}

// A shard that refused an update of a working rule keeps serving what it holds
// and reports the counts, so it stays a holder with the rule not applied.
func TestRuleHoldersIncludeAShardThatStillServesEntriesOfARefusedRule(t *testing.T) {
	r := &bgpv1alpha1.EgressExitRule{}
	r.Status.Shards = []bgpv1alpha1.EgressExitRuleShardStatus{
		{Name: "refused-v4", Reason: "BudgetExceeded", IPv4Entries: 3},
		{Name: "refused-v6", Reason: "AddressInUse", IPv6Entries: 1},
		{Name: "nothing", Reason: "BudgetExceeded"},
	}
	got := RuleHolders(r)
	if _, ok := got["refused-v4"]; !ok {
		t.Error("a shard serving three IPv4 entries is not a holder")
	}
	if _, ok := got["refused-v6"]; !ok {
		t.Error("a shard serving an IPv6 entry is not a holder")
	}
	if _, ok := got["nothing"]; ok {
		t.Error("a shard serving no entries is a holder")
	}
}

func TestRuleHoldersAreTheShardsThatReportItApplied(t *testing.T) {
	r := &bgpv1alpha1.EgressExitRule{}
	r.Status.Shards = []bgpv1alpha1.EgressExitRuleShardStatus{
		{Name: "a", Applied: true}, {Name: "b", Applied: false, Reason: "WriteFailed"}, {Name: "c", Applied: true},
	}
	got := RuleHolders(r)
	if len(got) != 2 {
		t.Fatalf("holders = %v, want a and c", got)
	}
	for _, n := range []string{"a", "c"} {
		if _, ok := got[n]; !ok {
			t.Errorf("%s is not a holder", n)
		}
	}
	if h := RuleHolders(&bgpv1alpha1.EgressExitRule{}); h == nil || len(h) != 0 {
		t.Errorf("a rule with no status has holders %v, want an empty set", h)
	}
}

// A shard whose gate is off is no candidate, whatever its status says: nodes
// read the spec, so they release their pins to it the moment the gate flips.
func TestPublishedSIDExcludesAShardWithTheGateOff(t *testing.T) {
	s := healthyShard()
	s.Spec.DisableDedicatedEgress = true
	if _, ok := PublishedSID(s); ok {
		t.Error("a shard with dedicated egress disabled is a candidate")
	}
	s.Spec.DisableDedicatedEgress = false
	if _, ok := PublishedSID(s); !ok {
		t.Error("a shard with the gate back on is not a candidate")
	}
}

// A shard that restarts or is cut off moves no condition, so status.activeSince
// carries the time. The later of it and the conditions is the recovery time;
// an absent or older one changes nothing.
func TestPublishedSinceTakesTheLaterOfActiveSinceAndTheConditions(t *testing.T) {
	old := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	later := metav1.NewTime(old.Add(time.Hour))
	earlier := metav1.NewTime(old.Add(-time.Hour))
	shard := func(active *metav1.Time) *bgpv1alpha1.EgressShard {
		s := healthyShard()
		for i := range s.Status.Conditions {
			s.Status.Conditions[i].LastTransitionTime = old
		}
		s.Status.ActiveSince = active
		return s
	}
	for name, tc := range map[string]struct {
		active *metav1.Time
		want   time.Time
	}{
		"absent":  {nil, old.Time},
		"older":   {&earlier, old.Time},
		"restart": {&later, later.Time},
	} {
		if got := PublishedSince(shard(tc.active)); !got.Equal(tc.want) {
			t.Errorf("%s: PublishedSince = %v, want %v", name, got, tc.want)
		}
	}
	s := shard(&later)
	s.Status.Conditions = slicesDelete(s.Status.Conditions, bgpv1alpha1.ConditionTypeReady)
	if got := PublishedSince(s); !got.IsZero() {
		t.Errorf("a shard with no Ready condition: PublishedSince = %v, want zero", got)
	}
}
