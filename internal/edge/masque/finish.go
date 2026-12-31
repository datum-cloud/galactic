// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
)

const (
	// finishGrace is how long the EdgeRoute of an ended claim is kept. The node
	// drops its closed gate, and core the route's index entry, within about a
	// second of closedEpoch, and both read the object to do it.
	finishGrace = 5 * time.Second
	// lateWrite is how long after a claim write that ended without an answer
	// the API server may still store it. Its request timeout is a minute unless
	// set otherwise.
	lateWrite = 90 * time.Second
	// finishRetry is how long to wait before looking at a route again after a
	// failed call, or while a watch is down and reports nothing.
	finishRetry = 5 * time.Second
	// finishBatch is how many routes one pass looks at.
	finishBatch = 8
)

// finishing is what the finish loop knows of a route that no request holds.
// Adapter.mu guards it, and a request that takes the route clears it.
type finishing struct {
	// on is set while the loop has the route to finish.
	on bool
	// since is when the route's last request ended and due when to look at the
	// route next, on the lease clock.
	since, due time.Duration
	// waiting is set while the next look is on an event of the route, not at
	// due.
	waiting bool
	// ended is when the claim of epoch on the object uid was first seen ended.
	uid   types.UID
	epoch int64
	ended time.Duration
}

// finishLater gives a workload session's route to the finish loop, unless a
// request holds it. The loop releases the claim if that is still to be done,
// waits until the node has closed its gate, and deletes the EdgeRoute. Core
// would delete it only once the attachment is gone, which it never is while
// the network has a session on this pod.
func (a *Adapter) finishLater(r *route) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.refs > 0 || a.routes[r.name] != r {
		return
	}
	now := a.cfg.Claims.Clock()
	r.finish = finishing{on: true, since: now, due: now}
	a.finishes.Fire()
}

// routeChanged has the finish loop look at the route named name if it waits
// for an event of it, such as the node recording the gate closed.
func (a *Adapter) routeChanged(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.routes[name]; r != nil && r.finish.waiting {
		r.finish.waiting, r.finish.due = false, a.cfg.Claims.Clock()
		a.finishes.Fire()
	}
}

// watchesChanged has the finish loop look at every route that waits for an
// event: a watch that went down or came back may have missed it.
func (a *Adapter) watchesChanged() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.routes {
		if r.finish.waiting {
			r.finish.waiting, r.finish.due = false, a.cfg.Claims.Clock()
		}
	}
	a.finishes.Fire()
}

// adoptRoutes gives the finish loop the workload sessions' routes that an
// earlier process of this pod claimed: no session of this process uses them.
func (a *Adapter) adoptRoutes(ctx context.Context) error {
	var list galacticv1alpha1.EdgeRouteList
	if err := a.cfg.Client.List(ctx, &list, client.InNamespace(a.cfg.Pod.Namespace)); err != nil {
		return fmt.Errorf("list EdgeRoutes: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.cfg.Claims.Clock()
	for i := range list.Items {
		rt := &list.Items[i]
		prefix, err := netip.ParsePrefix(rt.Spec.Prefix)
		if err != nil || prefix.Bits() != SessionBits || rt.Spec.Claim == nil ||
			rt.Spec.Claim.HolderPodUID != a.cfg.Pod.UID {
			continue
		}
		a.routes[rt.Name] = &route{name: rt.Name, vpcUID: rt.Spec.VPCUID, prefix: prefix, prep: newPrepLock(),
			finish: finishing{on: true, since: now, due: now}}
	}
	return nil
}

// nextFinish is when the finish loop has a route to look at, or the zero time
// when it has none or the instance holds no lease. setLease wakes the loop.
func (a *Adapter) nextFinish() time.Time {
	if _, held := a.heldLease(); !held {
		return time.Time{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var next *route
	for _, r := range a.routes {
		if r.finish.on && !r.finish.waiting && (next == nil || r.finish.due < next.finish.due) {
			next = r
		}
	}
	if next == nil {
		return time.Time{}
	}
	return time.Now().Add(next.finish.due - a.cfg.Claims.Clock())
}

// finishPass looks once at the routes that are due, the longest due first. It
// has a loop of its own, so that a slow call never delays a check of an open
// request's attachment or route.
func (a *Adapter) finishPass(ctx context.Context) error {
	a.mu.Lock()
	now := a.cfg.Claims.Clock()
	var due []*route
	for _, r := range a.routes {
		if r.finish.on && !r.finish.waiting && r.finish.due <= now {
			due = append(due, r)
		}
	}
	slices.SortFunc(due, func(x, y *route) int { return cmp.Compare(x.finish.due, y.finish.due) })
	a.mu.Unlock()
	for _, r := range due[:min(len(due), finishBatch)] {
		l, held := a.heldLease()
		if !held {
			break
		}
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		if !a.finishRoute(cctx, r, l) {
			a.lookAgain(r)
		}
		cancel()
	}
	return nil
}

// finishRoute takes r one step nearer to its EdgeRoute's deletion, and
// reports false when it is to be looked at again after a wait. A request that
// took r before the step may use the claim on the object already, without
// having written it; one that takes r during the step waits for r.prep.
func (a *Adapter) finishRoute(ctx context.Context, r *route, l claim.Lease) bool {
	if !r.prep.tryLock() {
		return false
	}
	defer r.prep.unlock()
	a.mu.Lock()
	idle, since := r.finish.on && r.refs == 0, r.finish.since
	// Set before the read, so that an event from here on brings another look.
	r.finish.waiting = idle
	a.mu.Unlock()
	if !idle {
		return true
	}
	var rt galacticv1alpha1.EdgeRoute
	err := a.cfg.Client.Get(ctx, client.ObjectKey{Namespace: a.cfg.Pod.Namespace, Name: r.name}, &rt)
	switch {
	case apierrors.IsNotFound(err):
		return a.forgetRoute(r)
	case err != nil:
		return false
	case !a.ownClaim(&rt, r, l):
		return a.forgetRoute(r)
	}
	// The claim is read from the object: it may be one of an earlier lease
	// epoch or process, which r does not know.
	c := rt.Spec.Claim
	if !c.Released && rt.Status.ClosedEpoch < c.Epoch {
		if err := provider.Release(ctx, a.cfg.Client, &rt,
			claim.Lease{Key: c.HolderInstance, Epoch: uint64(c.InstanceEpoch)}); err != nil {
			a.log.Warn("could not release an ended session's route claim; trying again", "route", r.name, "error", err)
			return false
		}
		a.setReleased(r)
	}
	if !claimEnded(&rt) {
		return a.watching() // the watch reports the end; without it, look again
	}
	if !a.graceOver(r, &rt) {
		return true
	}
	uid, version := rt.UID, rt.ResourceVersion
	err = a.cfg.Client.Delete(ctx, &rt, client.Preconditions{UID: &uid, ResourceVersion: &version})
	if client.IgnoreNotFound(err) != nil {
		return false
	}
	a.logFinished(r, &rt, since)
	return a.forgetRoute(r)
}

// ownClaim reports whether rt is r's object with a claim of this pod's
// instance, written under l or an earlier epoch of it.
func (a *Adapter) ownClaim(rt *galacticv1alpha1.EdgeRoute, r *route, l claim.Lease) bool {
	c := rt.Spec.Claim
	return c != nil && c.HolderPodUID == a.cfg.Pod.UID && c.HolderInstance == l.Key &&
		c.InstanceEpoch <= int64(l.Epoch) && rt.Spec.ProviderRef.Name == a.cfg.Provider &&
		rt.Spec.VPCUID == r.vpcUID && rt.Spec.Prefix == r.prefix.String()
}

// claimEnded reports whether nothing can forward under rt's claim again, now
// or later: the claim is released or its gate closed, and the node recorded
// the gate of the holder core accepted last, if any, closed. rt must be read
// or written after the claim's release.
func claimEnded(rt *galacticv1alpha1.EdgeRoute) bool {
	c, acc, closed := rt.Spec.Claim, rt.Status.Accepted, rt.Status.ClosedEpoch
	return (c.Released || closed >= c.Epoch) && (acc == nil || closed >= acc.Epoch)
}

// graceOver reports whether rt's claim, just seen ended, was first seen so
// finishGrace ago, and otherwise sets when that will be. What was seen of
// another claim does not count, and a request that has taken r since cleared it.
func (a *Adapter) graceOver(r *route, rt *galacticv1alpha1.EdgeRoute) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, f := a.cfg.Claims.Clock(), &r.finish
	if f.uid != rt.UID || f.epoch != rt.Spec.Claim.Epoch {
		f.uid, f.epoch, f.ended = rt.UID, rt.Spec.Claim.Epoch, now
	}
	f.waiting, f.due = false, f.ended+finishGrace
	return now >= f.due
}

// lookAgain sets when the finish loop looks at r next, unless a request has
// taken r.
func (a *Adapter) lookAgain(r *route) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.finish.waiting, r.finish.due = false, a.cfg.Claims.Clock()+finishRetry
}

// forgetRoute drops r unless a request has taken it, so that a route in use
// has one lock. It reports false, and keeps r, while a claim write that got no
// answer may still be stored.
func (a *Adapter) forgetRoute(r *route) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.unanswered > 0 && a.cfg.Claims.Clock()-r.unanswered < lateWrite {
		return false
	}
	if r.refs == 0 && a.routes[r.name] == r {
		delete(a.routes, r.name)
	}
	return true
}

// logFinished records what rt held: once it is deleted, nothing else says who
// forwarded its prefix last.
func (a *Adapter) logFinished(r *route, rt *galacticv1alpha1.EdgeRoute, since time.Duration) {
	var accepted int64
	if acc := rt.Status.Accepted; acc != nil {
		accepted = acc.Epoch
	}
	c := rt.Spec.Claim
	a.log.Info("ended session's route deleted", "route", r.name, "routeUID", rt.UID, "prefix", r.prefix,
		"vpcUID", r.vpcUID, "claimEpoch", c.Epoch, "acceptedEpoch", accepted, "closedEpoch", rt.Status.ClosedEpoch,
		"attachment", c.Attachment, "instanceEpoch", c.InstanceEpoch,
		"sinceEnd", (a.cfg.Claims.Clock() - since).Round(time.Millisecond))
}
