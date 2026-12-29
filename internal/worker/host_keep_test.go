// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package worker

import (
	"context"
	"testing"
	"time"

	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/worker/module"
)

// keepingHost is a fakeHostState whose Reclaim keeps a VPC's state without
// an error, as gc.ReclaimVPC does for a VPC a node-local user still needs,
// such as the ingress proxy's return route.
type keepingHost struct {
	*fakeHostState
	kept map[string]bool
}

func (k *keepingHost) Reclaim(ctx context.Context, vpc string) (bool, error) {
	if k.kept[vpc] {
		k.mu.Lock()
		k.reclaims[vpc]++
		k.mu.Unlock()
		return false, nil
	}
	return k.fakeHostState.Reclaim(ctx, vpc)
}

// TestHostBacksOffAfterKeptReclaim: a reclaim that removes nothing is not
// repeated on every pass. Further passes inside the retry delay leave the
// host state alone.
func TestHostBacksOffAfterKeptReclaim(t *testing.T) {
	e, h := hostEnv(t)
	e.hostState = &keepingHost{fakeHostState: h, kept: map[string]bool{vpcA: true}}
	h.set(vpcA, 1)
	e.start()
	e.idle()

	h.set(vpcA, 0)
	e.w.HostChanged(vpcA)
	e.waitUnreferenced(vpcA)
	e.clock.Advance(time.Minute)
	e.eventually("the kept reclaim attempted", func() bool {
		_, rec, _ := h.counts(vpcA)
		return rec >= 1
	})
	e.idle()
	_, first, _ := h.counts(vpcA)

	const passes = 5
	for range passes {
		e.w.HostChanged(vpcA)
		e.idle()
	}
	if _, rec, _ := h.counts(vpcA); rec != first {
		t.Fatalf("reclaims %d after %d passes inside the delay, want %d", rec, passes, first)
	}
}

// keepState returns the back-off state of vpcA's scope.
func (e *env) keepState() (delay time.Duration, retry time.Time) {
	e.w.mu.Lock()
	defer e.w.mu.Unlock()
	s := e.w.scopes[vpcA]
	return s.keepDelay, s.retryAt
}

// TestHostKeptReclaimBackoffGrowsAndResets retries a kept reclaim once its
// delay has passed, doubles the delay each time up to MaxHostKeepDelay, and
// starts over once something uses the VPC again.
func TestHostKeptReclaimBackoffGrowsAndResets(t *testing.T) {
	e, h := hostEnv(t)
	e.hostState = &keepingHost{fakeHostState: h, kept: map[string]bool{vpcA: true}}
	h.set(vpcA, 1)
	e.start()
	e.idle()

	h.set(vpcA, 0)
	e.w.HostChanged(vpcA)
	e.waitUnreferenced(vpcA)
	attempts := 0
	next := func() {
		t.Helper()
		// The queue's timers run on real time, so each pass is requested.
		// Reclaim counts the attempt before keptReclaim records the back-off,
		// and idle does not wait for a reconcile still in flight. Wait for
		// the back-off of the previous attempt to be recorded before the
		// clock moves, or keptReclaim would read the advanced clock and set
		// a retry time the next pass has not reached.
		_, prev := e.keepState()
		e.clock.Advance(MaxHostKeepDelay + time.Second)
		e.w.HostChanged(vpcA)
		attempts++
		e.eventually("the next kept reclaim recorded", func() bool {
			_, retry := e.keepState()
			_, rec, _ := h.counts(vpcA)
			return rec >= attempts && retry.After(prev)
		})
		// The reclaim is counted before the pass records its back-off, and an
		// item being processed is not in the queue. Wait for the pass to set
		// the retry time ahead of the clock, or the next advance of the clock
		// lands inside this pass and the following attempt never comes.
		e.eventually("the kept reclaim's back-off recorded", func() bool {
			_, retry := e.keepState()
			return retry.After(e.clock.Now())
		})
		e.idle()
	}
	next()
	if d, _ := e.keepState(); d != e.cfg.HostGrace {
		t.Fatalf("first delay %v, want the grace %v", d, e.cfg.HostGrace)
	}
	next()
	if d, _ := e.keepState(); d != 2*e.cfg.HostGrace {
		t.Fatalf("second delay %v, want %v", d, 2*e.cfg.HostGrace)
	}
	for range 20 {
		next()
	}
	if d, _ := e.keepState(); d != MaxHostKeepDelay {
		t.Fatalf("delay %v after many kept reclaims, want the cap %v", d, MaxHostKeepDelay)
	}

	h.set(vpcA, 1)
	e.w.HostChanged(vpcA)
	e.idle()
	if d, r := e.keepState(); d != 0 || !r.IsZero() {
		t.Fatalf("delay %v, retry %v after the VPC was used again, want both cleared", d, r)
	}
}

// TestHostReleasesRecordOfReclaimedVPC leaves the scope unowned once a
// reclaim removes a VPC's host state, so discovery stops visiting it, and
// advances the generation so a ticket issued before stays refused.
func TestHostReleasesRecordOfReclaimedVPC(t *testing.T) {
	e, h := hostEnv(t)
	h.set(vpcB, 1)
	e.start()
	e.idle()
	before := e.fenceOwner(vpcB)
	if !ownership.WorkerOwned(before.Owner) {
		t.Fatalf("owner %q of an adopted VPC, want Worker", before.Owner)
	}
	h.set(vpcB, 0)
	e.w.HostChanged(vpcB)
	e.waitUnreferenced(vpcB)
	e.clock.Advance(time.Minute)
	e.eventually("the scope of the reclaimed VPC left unowned", func() bool {
		return e.fenceOwner(vpcB).Owner == ""
	})
	if after := e.fenceOwner(vpcB); after.Generation <= before.Generation {
		t.Fatalf("generation %d after release, want more than %d", after.Generation, before.Generation)
	}
}

// TestHostKeepsRecordOfEmptyScopeUntilGrace keeps the record of a scope with
// no VRF, which may be waiting for a CNI ADD to create it, until it has stayed
// empty for the grace.
func TestHostKeepsRecordOfEmptyScopeUntilGrace(t *testing.T) {
	e, _ := hostEnv(t)
	dead := ownership.WorkerOwnerPrefix + "node-a:dead"
	tk, err := e.fence.Claim(module.Scope{VPC: vpcB}.Name(), dead)
	e.mustOK(err)
	_, err = e.fence.CommitSnapshot(tk, func() error { return nil })
	e.mustOK(err)
	e.start()
	e.w.HostChanged(vpcB)
	e.idle()
	if owner := e.fenceOwner(vpcB).Owner; owner != dead {
		t.Fatalf("owner %q of an empty scope inside the grace, want %q", owner, dead)
	}
	e.clock.Advance(time.Minute)
	e.w.HostChanged(vpcB)
	e.eventually("the record of the scope that stayed empty released", func() bool {
		return e.fenceOwner(vpcB).Owner == ""
	})
}

// TestHostLeavesRecordsItDoesNotOwn keeps the record of an empty scope that a
// legacy writer owns or that was handed back, however long it stays empty.
func TestHostLeavesRecordsItDoesNotOwn(t *testing.T) {
	e, _ := hostEnv(t)
	owners := map[string]string{vpcA: "cni", vpcB: ownership.HandbackOwnerPrefix + "node-a"}
	for vpc, owner := range owners {
		tk, err := e.fence.Claim(module.Scope{VPC: vpc}.Name(), owner)
		e.mustOK(err)
		_, err = e.fence.CommitSnapshot(tk, func() error { return nil })
		e.mustOK(err)
	}
	e.start()
	e.clock.Advance(time.Hour)
	for vpc := range owners {
		e.w.HostChanged(vpc)
	}
	e.idle()
	time.Sleep(3 * e.cfg.HostGrace)
	e.idle()
	for vpc, owner := range owners {
		if got := e.fenceOwner(vpc).Owner; got != owner {
			t.Fatalf("owner of %s is %q after the grace, want %q", vpc, got, owner)
		}
	}
}

// leftoverHost is a fakeHostState whose Reclaim removes the VRF but keeps the
// BGPVRFInstance, as a reclaim does while a BGPAdvertisement of unknown
// liveness holds it, and reports the VPC as not gone.
type leftoverHost struct{ *fakeHostState }

func (l leftoverHost) Reclaim(_ context.Context, vpc string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reclaims[vpc]++
	delete(l.vrfs, vpc)
	delete(l.inPlace, vpc)
	return false, nil
}

// TestHostKeepsScopeWhileInstanceIsLeft keeps the scope, its record and the
// retry going while a reclaim leaves the BGPVRFInstance, and backs off instead
// of reclaiming on every pass.
func TestHostKeepsScopeWhileInstanceIsLeft(t *testing.T) {
	e, h := hostEnv(t)
	e.hostState = leftoverHost{h}
	h.set(vpcA, 1)
	e.start()
	e.idle()
	owner := e.fenceOwner(vpcA).Owner

	h.set(vpcA, 0)
	e.w.HostChanged(vpcA)
	e.waitUnreferenced(vpcA)
	e.clock.Advance(time.Minute)
	e.eventually("the reclaim that leaves the instance attempted", func() bool {
		_, rec, _ := h.counts(vpcA)
		return rec >= 1
	})
	e.idle()
	_, first, _ := h.counts(vpcA)
	for range 5 {
		e.w.HostChanged(vpcA)
		e.idle()
	}
	if _, rec, _ := h.counts(vpcA); rec != first {
		t.Fatalf("reclaims %d after passes inside the delay, want %d", rec, first)
	}
	e.w.mu.Lock()
	_, tracked := e.w.scopes[vpcA]
	e.w.mu.Unlock()
	if got := e.fenceOwner(vpcA).Owner; got != owner || !tracked {
		t.Fatalf("owner %q (was %q), tracked %t while the instance is left; want both kept", got, owner, tracked)
	}
}

// TestHostClaimResetsKeptBackoff starts the back-off over once a claim uses
// the VPC again.
func TestHostClaimResetsKeptBackoff(t *testing.T) {
	e, h := hostEnv(t)
	e.hostState = &keepingHost{fakeHostState: h, kept: map[string]bool{vpcA: true}}
	h.set(vpcA, 1)
	e.start()
	e.idle()
	h.set(vpcA, 0)
	e.w.HostChanged(vpcA)
	e.waitUnreferenced(vpcA)
	e.clock.Advance(time.Minute)
	e.eventually("the kept reclaim attempted", func() bool {
		d, _ := e.keepState()
		return d != 0
	})

	e.mustOK(e.request(natSA, key(vpcA, "svc-a"), 1, veth("guest-a1")))
	e.waitReady(mkey(vpcA, "svc-a"), 1)
	if d, r := e.keepState(); d != 0 || !r.IsZero() {
		t.Fatalf("delay %v, retry %v after a claim used the VPC, want both cleared", d, r)
	}
}
