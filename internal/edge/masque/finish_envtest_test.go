// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
)

// routeObject reads the EdgeRoute named name as the administrator, or returns
// nil.
func (f *coreFixture) routeObject(t testing.TB, name string) *galacticv1alpha1.EdgeRoute {
	t.Helper()
	var rt galacticv1alpha1.EdgeRoute
	err := f.admin.Get(context.Background(), client.ObjectKey{Namespace: coreProviderNS, Name: name}, &rt)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return &rt
}

// indexed reports whether the VPC's index has an entry for the route named
// name.
func (f *coreFixture) indexed(t testing.TB, name string) bool {
	t.Helper()
	var idx galacticv1alpha1.EdgeRouteIndex
	err := f.admin.Get(context.Background(), client.ObjectKey{Namespace: coreTenantNS, Name: string(f.vpc.UID)}, &idx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range idx.Spec.Routes {
		if e.Route == coreProviderNS+"/"+name {
			return true
		}
	}
	return false
}

// TestFinishAgainstCore ends workload sessions of a provider pod with only the
// shipped RBAC and admission policies, against core's controllers, while
// another session of the network stays. Each case runs alone too, but the
// restart comes last: it ends the process the other one uses.
func TestFinishAgainstCore(t *testing.T) {
	t.Parallel()
	f := startCore(t)
	pod := f.pod(t, "masque-0")
	svc := f.service(t, "sessions", "fd00:10:0:e::/120", Capabilities, "fd00:10:0:1::/64")
	f.connector("live", svc, "fd00:10:0:1:9:1::/112")
	f.connector("ends", svc, "fd00:10:0:1:9:2::/112")
	f.connector("crashed", svc, "fd00:10:0:1:9:3::/112")
	f.waitForBinding(pod)
	a := f.adapter(t, pod, pod)
	stop := f.run(t, a)
	held := func(a *Adapter) func() bool { return func() bool { _, ok := a.heldLease(); return ok } }
	eventually(t, "the adapter to hold the lease", held(a))
	// What core publishes a route into, so that it has an advertisement.
	f.create(t, &bgpv1alpha1.BGPVRFInstance{
		ObjectMeta: metav1.ObjectMeta{Name: crdnames.BGPVRFInstanceName(coreVPCID, coreNode), Namespace: "galactic-system"},
		Spec: bgpv1alpha1.BGPVRFInstanceSpec{
			RouterTarget: bgpv1alpha1.RouterTarget{RouterRef: &bgpv1alpha1.RouterRef{Name: "router"}}, VRFID: 1,
			ImportRouteTargets: []bgpv1alpha1.RouteTarget{{Value: "65000:1"}},
			ExportRouteTargets: []bgpv1alpha1.RouteTarget{{Value: "65000:1"}},
		},
	})
	live := f.admit(t, a, "live")

	t.Run("session closes", func(t *testing.T) {
		l := f.admit(t, a, "ends")
		ended := l.Info().Claim
		advertised := func(name string) bool {
			var ads bgpv1alpha1.BGPAdvertisementList
			if err := f.admin.List(context.Background(), &ads); err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(ads.Items, func(ad bgpv1alpha1.BGPAdvertisement) bool {
				return ad.Annotations[crdnames.AnnotationEdgeRoute] == coreProviderNS+"/"+name
			})
		}
		eventually(t, "the session's route to be advertised", func() bool { return advertised(ended) })
		_ = l.Close()
		if !f.routeObject(t, ended).Spec.Claim.Released {
			t.Fatal("the claim was not released as the session closed")
		}
		eventually(t, "the ended session's route to be deleted", func() bool { return f.routeObject(t, ended) == nil })
		if f.indexed(t, ended) {
			t.Error("the route was deleted before core dropped it from the index")
		}
		if advertised(ended) || !advertised(live.Info().Claim) {
			t.Error("want the live session's route advertised, and not the ended one's")
		}
		expectLive(t, live, "another session's route being deleted")
	})

	// The process dies without releasing anything. The next one, in the same
	// pod, takes the lease over, and releases and deletes what it left.
	t.Run("provider restarts", func(t *testing.T) {
		left := []string{f.admit(t, a, "crashed").Info().Claim, live.Info().Claim}
		stop()
		b := f.adapter(t, pod, pod)
		f.run(t, b)
		for _, name := range left {
			if f.routeObject(t, name).Spec.Claim.Released {
				t.Fatal("released before the new process holds the lease")
			}
		}
		eventually(t, "the restarted provider to hold the lease", held(b))
		for _, name := range left {
			eventually(t, "the earlier process's route to be deleted", func() bool { return f.routeObject(t, name) == nil })
		}

		// An address used again while core still keeps the deleted route's index
		// entry: the claim waits until that holder is fenced, and is accepted.
		name := left[0]
		again := f.admit(t, b, "crashed")
		if err := f.admin.Delete(context.Background(), f.routeObject(t, name)); err != nil {
			t.Fatal(err)
		}
		expectDoneWithin(t, again, 10*time.Second, "its route being deleted")
		_ = again.Close()
		start := time.Now()
		var next connectip.Lease
		eventually(t, "a session on the address again", func() bool {
			var err error
			next, err = b.Admit(context.Background(), "crashed", f.vpc.Name)
			return err == nil
		})
		defer func() { _ = next.Close() }()
		t.Logf("accepted after %v; the takeover wait is %v", time.Since(start).Round(time.Millisecond),
			shortParams.TakeoverWait())
		expectLive(t, next, "the earlier use of its address")
	})
}

// TestRestartRacesAcceptance: a provider process dies while core is about to
// accept a claim of it: core has checked the claim and not yet written its
// status. The next process in the pod releases the claim. Whichever write lands
// first, no claim is left that could forward, and the route is deleted.
func TestRestartRacesAcceptance(t *testing.T) {
	t.Parallel()
	f := startCore(t)
	svc := f.service(t, "sessions", "fd00:10:0:e::/120", Capabilities, "fd00:10:0:1::/64")
	f.waitForBinding(f.pod(t, "masque-0"))
	for i, c := range []struct {
		name         string
		releaseFirst bool
	}{{"release first", true}, {"acceptance first", false}} {
		t.Run(c.name, func(t *testing.T) {
			// A pod, a session and prefixes of its own: what the other case leaves
			// behind is not in the way.
			n := strconv.Itoa(i + 1)
			pod := f.pod(t, "masque-"+n)
			f.connector("live-"+n, svc, "fd00:10:0:1:9:"+n+"1::/112")
			a := f.adapter(t, pod, pod)
			stop := f.run(t, a)
			eventually(t, "the adapter to hold the lease", func() bool { _, ok := a.heldLease(); return ok })
			live := f.admit(t, a, "live-"+n)

			// The claim the process wrote last, as it would have.
			prefix := netip.MustParsePrefix("fd00:10:0:1:9:" + n + "2::/112")
			rt := provider.NewRoute(coreProviderNS, coreProvider, string(f.vpc.UID), prefix)
			claim := *f.routeObject(t, live.Info().Claim).Spec.Claim
			claim.Epoch = 1
			rt.Spec.Claim = &claim
			checked, write := make(chan struct{}), make(chan struct{})
			var once sync.Once
			routeName := rt.Name // the create below writes to rt while the hook runs
			f.mu.Lock()
			f.onRouteStatus = func(cur *galacticv1alpha1.EdgeRoute) {
				if cur.Name == routeName && cur.Status.Accepted != nil {
					once.Do(func() { close(checked) })
					<-write
				}
			}
			f.mu.Unlock()
			t.Cleanup(func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.onRouteStatus = nil
			})
			var unblock sync.Once
			release := func() { unblock.Do(func() { close(write) }) }
			t.Cleanup(release)
			f.create(t, rt)
			select {
			case <-checked:
			case <-time.After(30 * time.Second):
				t.Fatal("core never came to accept the claim")
			}
			stop()

			b := f.adapter(t, pod, pod)
			held := make(chan struct{})
			if !c.releaseFirst {
				// The release has read the route when the acceptance lands.
				b.cfg.Client = &afterRead{WithWatch: b.cfg.Client.(client.WithWatch), name: rt.Name, then: func() {
					release()
					for range 200 {
						var cur galacticv1alpha1.EdgeRoute
						if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(rt), &cur); err == nil &&
							cur.Status.Accepted != nil {
							close(held)
							return
						}
						time.Sleep(50 * time.Millisecond)
					}
					t.Error("core did not accept the claim")
				}}
			}
			f.run(t, b)
			if c.releaseFirst {
				eventually(t, "the claim to be released", func() bool { return f.routeObject(t, rt.Name).Spec.Claim.Released })
				release()
				time.Sleep(200 * time.Millisecond)
				if cur := f.routeObject(t, rt.Name); cur != nil && cur.Status.Accepted != nil {
					t.Fatal("core accepted a claim released before")
				}
			} else {
				select {
				case <-held:
				case <-time.After(30 * time.Second):
					t.Fatal("the restarted provider never read the route")
				}
			}
			eventually(t, "the route to be deleted", func() bool { return f.routeObject(t, rt.Name) == nil })
		})
	}
}
