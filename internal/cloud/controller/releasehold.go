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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

const (
	// memberExecutionNamespacePrefix prefixes the hub namespace Karmada keeps a
	// member's Work objects in; the rest is the member's name.
	memberExecutionNamespacePrefix = "karmada-es-"

	// releasePendingRequeue is how often a held release is looked at again. The
	// Work list is the only signal, and nothing watches it.
	releasePendingRequeue = 15 * time.Second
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
// change restarts it.
var releasePendingAge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "galactic_fabric_identity_release_pending",
	Help: "Age in seconds of the oldest gone network's fabric identity whose claim is held " +
		"because the member still carries the identity.",
}, []string{"member"})

func init() {
	metrics.Registry.MustRegister(releasePendingAge)
}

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
// Work per collected identity.
func (r *NetworkFabricIdentityReconciler) membersCarrying(
	ctx context.Context,
	namespace string,
	networkName string,
) ([]string, error) {
	works := &unstructured.UnstructuredList{}
	works.SetGroupVersionKind(workGVK.GroupVersion().WithKind("WorkList"))
	if err := r.Hub.List(ctx, works); err != nil {
		return nil, fmt.Errorf("list the members still carrying the fabric identity for network %q: %w", networkName, err)
	}

	seen := map[string]struct{}{}
	for i := range works.Items {
		work := &works.Items[i]
		member, ok := strings.CutPrefix(work.GetNamespace(), memberExecutionNamespacePrefix)
		if !ok || !workCarries(work, namespace, networkName) {
			continue
		}
		seen[member] = struct{}{}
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
