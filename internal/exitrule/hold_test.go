// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
)

const (
	// cutInA and cutInA2 lie inside testPrefix, cutInB inside otherPrefix.
	cutInA  = "192.0.2.128/25"
	cutInA2 = "192.0.2.64/26"
	cutInB2 = "198.51.100.64/26"
)

// setSpec replaces the rule's IPv4 allow-list and suspensions and moves it to
// the generation.
func (e *env) setSpec(gen int64, allow, cut []string) {
	e.t.Helper()
	r := e.rule("r1")
	r.Spec.IPv4Prefixes = nil
	for _, p := range allow {
		r.Spec.IPv4Prefixes = append(r.Spec.IPv4Prefixes, bgpv1alpha1.EgressExitIPv4CIDR(p))
	}
	r.Spec.SuspendedPrefixes = nil
	for _, p := range cut {
		r.Spec.SuspendedPrefixes = append(r.Spec.SuspendedPrefixes, bgpv1alpha1.EgressExitSuspendedCIDR(p))
	}
	r.Generation = gen
	if err := e.c.Update(context.Background(), r); err != nil {
		e.t.Fatal(err)
	}
}

// noWorkload removes the attachment, which puts the rule into rebind grace.
func (e *env) noWorkload() {
	e.t.Helper()
	if err := e.c.Delete(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		e.t.Fatal(err)
	}
}

// restart replaces the controller with a new one over the same table, as a
// process restart does.
func (e *env) restart() {
	e.ctl = New(Options{Client: e.c, Table: e.table, Shards: e.src, Recorder: e.rec,
		Drain: 5 * time.Minute, Grace: 2 * time.Minute, Now: e.clock.Now})
}

// state returns the controller's state of the only rule.
func (e *env) state() *ruleState {
	e.t.Helper()
	if len(e.ctl.states) != 1 {
		e.t.Fatalf("controller holds %d rule states, want 1", len(e.ctl.states))
	}
	for _, st := range e.ctl.states {
		return st
	}
	return nil
}

// A suspension already held does not make the status claim a write that failed:
// the removed prefix is still live and the new suspension is missing, and the
// note says neither was applied. Once the table takes the write, it does.
func TestFailedHoldWriteDoesNotClaimWhatItDidNotWrite(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.setSpec(1, []string{testPrefix, otherPrefix}, []string{cutInA})
	e.sync()
	e.noWorkload()
	e.setSpec(2, []string{testPrefix}, []string{cutInA, cutInA2})
	e.table.failPut = errors.New("table unavailable")
	e.sync()

	if !e.table.live()[otherPrefix] || e.table.suspended()[cutInA2] || !e.table.suspended()[cutInA] {
		t.Errorf("table changed by a failed write: live %v suspended %v", e.table.live(), e.table.suspended())
	}
	if ent, _ := e.shardEntry("r1"); strings.Contains(ent.Message, "applied") {
		t.Errorf("entry claims a write the table refused: %+v", ent)
	}

	e.table.failPut = nil
	e.sync()
	ent, _ := e.shardEntry("r1")
	if !strings.Contains(ent.Message, "removals, and its suspensions inside the entries held, were applied") {
		t.Errorf("entry after the write = %+v", ent)
	}
	if !e.table.draining()[otherPrefix] || !e.table.suspended()[cutInA2] {
		t.Errorf("draining %v suspended %v", e.table.draining(), e.table.suspended())
	}
}

// When the full write of the held entries is refused, the fallback writes only
// the suspensions: the status says so, does not claim the removals, and the
// removal is not held back for good by the fingerprint of the earlier write.
func TestSuspensionFallbackSaysOnlyWhatItWrote(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	e.table.refuseShrink = true
	e.setSpec(2, []string{testPrefix}, []string{cutInA})
	res := e.sync()
	if !res.Retry {
		t.Error("a refused update did not ask for a retry")
	}
	if !e.table.live()[otherPrefix] || !e.table.suspended()[cutInA] {
		t.Fatalf("live %v suspended %v, want the removal refused and the suspension written",
			e.table.live(), e.table.suspended())
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || !strings.Contains(ent.Message, "suspensions inside the entries held were applied") ||
		strings.Contains(ent.Message, "removals") {
		t.Errorf("entry = %+v", ent)
	}

	// The spec returns to what the first write had: the table must be written
	// again, since it no longer holds that.
	e.table.refuseShrink = false
	e.setSpec(3, []string{testPrefix, otherPrefix}, nil)
	e.sync()
	if got := e.table.suspended(); len(got) != 0 {
		t.Errorf("suspended = %v, want none once the spec drops the suspension", got)
	}
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.ObservedGeneration != 3 {
		t.Errorf("entry = %+v", ent)
	}
}

func hosts(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("100.64.0.%d/32", i))
	}
	return out
}

// The spec's suspensions are written before the held ones, so with the table's
// slots full a swap of one suspension for another still reaches the table.
func TestCapCutTakesTheSpecsSuspensionsFirst(t *testing.T) {
	allow := setOf(prefixesOf("100.64.0.0/24"))
	held := setOf(prefixesOf(hosts(0, natmap.ExitMaxSuspended-1)...))
	swap := prefixesOf(append(hosts(1, natmap.ExitMaxSuspended-1), "100.64.0.200/32")...)
	got := capCut(allow, held, swap)
	if len(got) != natmap.ExitMaxSuspended || !slices.Contains(got, netip.MustParsePrefix("100.64.0.200/32")) ||
		slices.Contains(got, netip.MustParsePrefix("100.64.0.0/32")) {
		t.Errorf("capCut = %v, want the spec's suspensions and not the dropped held one", got)
	}
	// With room left, held suspensions the spec no longer names still fill it.
	got = capCut(allow, held, prefixesOf("100.64.0.200/32"))
	if len(got) != natmap.ExitMaxSuspended || !slices.Contains(got, netip.MustParsePrefix("100.64.0.200/32")) {
		t.Errorf("capCut = %v, want the new one and %d held", got, natmap.ExitMaxSuspended-1)
	}
	// A suspension outside the allow-list is never taken.
	if got := capCut(allow, nil, prefixesOf("203.0.113.5/32")); len(got) != 0 {
		t.Errorf("capCut = %v, want none outside the allow-list", got)
	}
}

// The same swap while the workload is gone, with every slot held.
func TestSwapAtTheSuspensionLimitIsWrittenDuringTheRebindGrace(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4("100.64.0.0/24")))...)
	e.setSpec(1, []string{"100.64.0.0/24"}, hosts(0, natmap.ExitMaxSuspended-1))
	e.sync()
	if n := len(e.table.suspended()); n != natmap.ExitMaxSuspended {
		t.Fatalf("%d suspended, want %d", n, natmap.ExitMaxSuspended)
	}
	e.noWorkload()
	e.setSpec(2, []string{"100.64.0.0/24"}, append(hosts(1, natmap.ExitMaxSuspended-1), "100.64.0.200/32"))
	e.sync()
	got := e.table.suspended()
	if !got["100.64.0.200/32"] || got["100.64.0.0/32"] || len(got) != natmap.ExitMaxSuspended {
		t.Errorf("suspended = %v, want the spec's swap written", got)
	}
}

// A suspension the spec drops was withdrawn already, so it does not start to
// drain and is not advertised again.
func TestDroppedSuspensionDoesNotDrain(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix)))...)
	e.setSpec(1, []string{testPrefix}, []string{cutInA})
	e.sync()
	e.setSpec(2, []string{testPrefix}, nil)
	e.sync()
	if _, draining := e.state().draining[netip.MustParsePrefix(cutInA)]; draining {
		t.Errorf("a dropped suspension drains: %v", e.state().draining)
	}
}

// A prefix the table kept past its drain deadline is not adopted as held after a
// restart: the table no longer claims it for the rule.
func TestRestartDoesNotAdoptAPrefixPastItsDrainDeadline(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	e.setSpec(2, []string{testPrefix}, nil)
	e.sync()
	e.table.reapSkip = 1000
	e.clock.Add(10 * time.Minute)
	e.restart()
	e.noWorkload()
	e.sync()
	st := e.state()
	if _, held := st.prefixes[netip.MustParsePrefix(otherPrefix)]; held || st.v4 != 1 {
		t.Errorf("adopted %v with %d IPv4 entries, want only %s", st.prefixes, st.v4, testPrefix)
	}
	if ent, _ := e.shardEntry("r1"); ent.IPv4Entries != 1 {
		t.Errorf("entry = %+v", ent)
	}
}

// A restart in rebind grace, or with the update refused, rebuilds what a partial
// write needs from the table: the suspensions, a suspended prefix equal to an
// allow-list entry, and the bases. The removal is then written and none of them
// is lost.
func TestRestartRebuildsWhatAPartialWriteNeeds(t *testing.T) {
	for _, mode := range []string{"rebind grace", "refused write"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t, baseObjs(eligTrue,
				newRule("r1", 0, withV4(testPrefix, otherPrefix), withV6(v6Allow), withBases(baseA)))...)
			// The second prefix is suspended as a whole, the first inside, and one
			// more inside the second, which the spec stops naming below.
			e.setSpec(1, []string{testPrefix, otherPrefix}, []string{cutInA, otherPrefix, cutInB2})
			e.sync()
			if n := len(e.table.suspended()); n != 3 {
				t.Fatalf("setup: %d suspended, want 3", n)
			}
			e.restart()
			if mode == "rebind grace" {
				e.noWorkload()
			}

			// The spec drops the first prefix and, in the second case, adds one the
			// table refuses. The first write of the new process is this one.
			allow := []string{otherPrefix}
			if mode == "refused write" {
				allow = append(allow, thirdPrefix)
				e.table.refusePrefix = netip.MustParsePrefix(thirdPrefix)
			}
			e.setSpec(2, allow, []string{otherPrefix})
			e.sync()
			if !e.table.draining()[testPrefix] {
				t.Errorf("the removed prefix is not draining: %v", e.table.draining())
			}
			if !e.table.suspended()[otherPrefix] {
				t.Errorf("the suspended prefix was lost: live %v suspended %v", e.table.live(), e.table.suspended())
			}
			if !e.table.suspended()[cutInB2] {
				t.Errorf("a held suspension was lost: %v", e.table.suspended())
			}
			if e.table.live()[thirdPrefix] {
				t.Errorf("the refused prefix was written: %v", e.table.live())
			}
			if got := e.table.onlyRule(t).IPv6Bases; !slices.Equal(got, prefixesOf(baseA)) {
				t.Errorf("bases = %v, want %s kept", got, baseA)
			}
			ent, _ := e.shardEntry("r1")
			if !strings.Contains(ent.Message, "removals") {
				t.Errorf("entry = %+v, want the removal reported", ent)
			}
		})
	}
}
