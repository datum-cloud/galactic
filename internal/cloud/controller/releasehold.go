/*
Copyright © 2026 Datum Technology, Inc. All rights reserved.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/metrics"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"go.datum.net/galactic/internal/cloud/fabricidentity"
	networkingv1alpha "go.datum.net/network-services-operator/api/v1alpha"
)

const (
	// releaseResyncInterval is how often the claims are checked for gone
	// networks whose release is still pending.
	releaseResyncInterval = 5 * time.Minute

	// memberExecutionNamespacePrefix prefixes the hub namespace Karmada keeps a
	// member's Work objects in; the rest is the member's name.
	memberExecutionNamespacePrefix = "karmada-es-"

	// releasePendingRequeue is how often a held release is looked at again. The
	// Work list is the only signal, and nothing watches it.
	releasePendingRequeue = 15 * time.Second

	// workListPageSize bounds how many Work objects one list request returns.
	// Work carries its full manifests, so an unbounded list grows with
	// everything the hub propagates, and decoding it whole exhausts the
	// controller's memory long before the hub runs out of Work.
	workListPageSize = 500
)

var workGVK = schema.GroupVersionKind{
	Group:   "work.karmada.io",
	Version: "v1alpha1",
	Kind:    "Work",
}

// releasePendingAge is, per member, the age in seconds of the oldest fabric
// identity whose release that member is holding up. A member holding nothing
// has no series, so an alert on this fires only for a real hold, and its
// threshold is the operator's choice of how long a cell may take.
//
// The age is measured from when this process first saw the hold, so a leader
// change restarts it. The hold itself does not depend on this process: a new
// leader finds it again from the claim; see resumeReleases.
var releasePendingAge = metrics.NewGaugeVec(prometheus.GaugeOpts{
	Name: "galactic_fabric_identity_release_pending",
	Help: "Age in seconds of the oldest gone network's fabric identity whose claim is held " +
		"because the member still carries the identity.",
}, []string{"member"})

// releaseHolds remembers which members are holding each gone network's claim,
// and since when, so the gauge can report an age.
type releaseHolds struct {
	mu    sync.Mutex
	holds map[types.NamespacedName]releaseHold
}

type releaseHold struct {
	since   time.Time
	members []string
}

// set records the members holding a network's claim. A hold keeps the time it
// was first seen however its members change.
func (h *releaseHolds) set(key types.NamespacedName, members []string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.holds == nil {
		h.holds = map[types.NamespacedName]releaseHold{}
	}
	since := now
	if prior, ok := h.holds[key]; ok {
		since = prior.since
	}
	h.holds[key] = releaseHold{since: since, members: members}
	h.publish(now)
}

// clear forgets a network whose claim was released.
func (h *releaseHolds) clear(key types.NamespacedName, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.holds[key]; !ok {
		return
	}
	delete(h.holds, key)
	h.publish(now)
}

// publish must be called with mu held.
func (h *releaseHolds) publish(now time.Time) {
	oldest := map[string]float64{}
	for _, hold := range h.holds {
		age := now.Sub(hold.since).Seconds()
		for _, member := range hold.members {
			if prior, ok := oldest[member]; !ok || age > prior {
				oldest[member] = age
			}
		}
	}
	releasePendingAge.Reset()
	for member, age := range oldest {
		releasePendingAge.WithLabelValues(member).Set(age)
	}
}

// membersCarrying lists the members whose Work for this identity still exists
// on the hub.
//
// Karmada deletes a member's Work only after the member has applied the
// deletion, so a member that is offline or unhealthy keeps its Work and shows
// up here. Work is matched by the manifest it carries rather than by labels or
// annotations, which differ across Karmada versions; the cost is one list of
// Work per collected identity. The list is read a page at a time and each page
// is dropped once scanned, so memory stays bounded by the page size rather
// than by how much the hub propagates.
func (r *NetworkFabricIdentityReconciler) membersCarrying(
	ctx context.Context,
	namespace string,
	networkName string,
) ([]string, error) {
	seen := map[string]struct{}{}
	next := ""
	for {
		works := &unstructured.UnstructuredList{}
		works.SetGroupVersionKind(workGVK.GroupVersion().WithKind("WorkList"))
		opts := []client.ListOption{client.Limit(workListPageSize)}
		if next != "" {
			opts = append(opts, client.Continue(next))
		}
		if err := r.Hub.List(ctx, works, opts...); err != nil {
			return nil, fmt.Errorf("list the members still carrying the fabric identity for network %q: %w", networkName, err)
		}
		for i := range works.Items {
			work := &works.Items[i]
			member, ok := strings.CutPrefix(work.GetNamespace(), memberExecutionNamespacePrefix)
			if !ok || !workCarries(work, namespace, networkName) {
				continue
			}
			seen[member] = struct{}{}
		}
		if next = works.GetContinue(); next == "" {
			break
		}
	}

	members := make([]string, 0, len(seen))
	for member := range seen {
		members = append(members, member)
	}
	sort.Strings(members)
	return members, nil
}

// workCarries reports whether a Work's manifests include the identity.
func workCarries(work *unstructured.Unstructured, namespace, networkName string) bool {
	manifests, _, _ := unstructured.NestedSlice(work.Object, "spec", "workload", "manifests")
	for _, manifest := range manifests {
		object, ok := manifest.(map[string]any)
		if !ok {
			continue
		}
		candidate := unstructured.Unstructured{Object: object}
		if candidate.GetKind() == fabricIdentityKind &&
			candidate.GetNamespace() == namespace &&
			candidate.GetName() == networkName {
			return true
		}
	}
	return false
}

// resumeReleases returns a runnable that, on the leader, finds the gone
// networks still holding a claim and hands each to the reconciler. It runs
// once at start and then on a timer, so a hold survives a restart or a leader
// change: the claim is the record, and nothing else has to be remembered.
//
// It never returns an error. As a manager runnable an error would stop the
// manager, and a resync that cannot read the claims just tries again later.
func (r *NetworkFabricIdentityReconciler) resumeReleases(events chan<- event.GenericEvent) func(context.Context) error {
	return func(ctx context.Context) error {
		logger := ctrl.LoggerFrom(ctx)
		ticker := time.NewTicker(releaseResyncInterval)
		defer ticker.Stop()
		for {
			err := r.resyncReleases(ctx, func(key types.NamespacedName) {
				network := &networkingv1alpha.Network{}
				network.Namespace = key.Namespace
				network.Name = key.Name
				select {
				case events <- event.GenericEvent{Object: network}:
				case <-ctx.Done():
				}
			})
			if err != nil {
				logger.Error(err, "could not resume pending fabric identity releases; will retry")
			}
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
			}
		}
	}
}

// resyncReleases passes enqueue each network that holds a claim and is gone.
// A network that lives keeps its claim, and one that cannot be read is left
// for the next pass.
func (r *NetworkFabricIdentityReconciler) resyncReleases(ctx context.Context, enqueue func(types.NamespacedName)) error {
	ipamClient, err := r.IPAM.ClientForPlatform()
	if err != nil {
		return fmt.Errorf("reach the address service to list outstanding claims: %w", err)
	}
	outstanding, err := fabricidentity.OutstandingNetworks(ctx, ipamClient, r.IdentityNamespace)
	if err != nil {
		return err
	}
	for _, key := range outstanding {
		gone, err := r.confirmedGone(ctx, key.Namespace, key.Name)
		if err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "skipping a claim until its network can be read", "network", key.Name)
			continue
		}
		if gone {
			enqueue(key)
		}
	}
	return nil
}
