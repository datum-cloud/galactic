// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// Finalizer holds a deleted EdgeListener until its NetworkServices are gone,
// which the gateways hold until they have withdrawn the listener's
// addresses, and then until its backends' /128s are withdrawn.
const Finalizer = "galactic.datumapis.com/edge-listener"

// Health check timing of every listener NetworkService: the API's defaults,
// written out so a written service compares equal to the one read back.
const (
	healthInterval  = 5
	healthTimeout   = 2
	healthThreshold = 3
)

// maxServiceName is the longest name ServiceName returns, so a name fits a
// label value.
const maxServiceName = 63

// serviceNameHashLen is how many hex characters of the listener name's
// SHA-256 ServiceName appends when it cannot use the name as it is.
const serviceNameHashLen = 8

// ServiceName returns the name of the NetworkService for the port of
// protocol and number port of the listener named listener:
// "<listener>-<protocol>-<port>", at most 63 characters. A listener name with
// a dot, which a label cannot hold, has its dots replaced by hyphens, and a
// name that is too long is cut; either way a hash of the listener's name is
// appended, so two listeners never share a service name.
func ServiceName(listener string, protocol galacticv1alpha1.EdgeListenerProtocol, port int32) string {
	suffix := "-" + string(protocol) + "-" + strconv.Itoa(int(port))
	base := listener
	if strings.Contains(base, ".") || len(base)+len(suffix) > maxServiceName {
		sum := sha256.Sum256([]byte(listener))
		hash := "-" + hex.EncodeToString(sum[:])[:serviceNameHashLen]
		base = strings.ReplaceAll(base, ".", "-")
		if limit := maxServiceName - len(suffix) - len(hash); len(base) > limit {
			base = base[:limit]
		}
		base = strings.TrimRight(base, "-") + hash
	}
	return base + suffix
}

// healthPort is the TCP port probed on l's backends: its healthPort, or its
// first tcp port's backendPort.
func healthPort(l *galacticv1alpha1.EdgeListener) int32 {
	if l.Spec.HealthPort != nil {
		return *l.Spec.HealthPort
	}
	for _, p := range l.Spec.Ports {
		if p.Protocol == galacticv1alpha1.EdgeListenerProtocolTCP {
			return p.BackendPort
		}
	}
	return 0
}

// desiredServices returns the NetworkServices accepted listener l needs, one
// per port, in the ingress gVPC with fabric identifier vpc.
func desiredServices(l *galacticv1alpha1.EdgeListener, vpc string) []*bgpv1alpha1.NetworkService {
	affinity := bgpv1alpha1.NetworkServiceSessionAffinity(l.Spec.SessionAffinity)
	if affinity == "" {
		affinity = bgpv1alpha1.NetworkServiceSessionAffinityClientIPAndProtocol
	}
	failure := string(l.Spec.FailurePolicy)
	if failure == "" {
		failure = bgpv1alpha1.NetworkServiceHealthFailOpen
	}
	out := make([]*bgpv1alpha1.NetworkService, 0, len(l.Spec.Ports))
	for _, p := range l.Spec.Ports {
		out = append(out, &bgpv1alpha1.NetworkService{
			ObjectMeta: metav1.ObjectMeta{
				Name: ServiceName(l.Name, p.Protocol, p.Port), Namespace: l.Namespace,
				Labels: map[string]string{crdnames.LabelEdgeListener: string(l.UID)},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: galacticv1alpha1.GroupVersion.String(), Kind: "EdgeListener", Name: l.Name, UID: l.UID,
					Controller: ptr.To(true), BlockOwnerDeletion: ptr.To(true),
				}},
			},
			Spec: bgpv1alpha1.NetworkServiceSpec{
				VPCRef:          vpc,
				VIPAddresses:    slices.Clone(l.Spec.Addresses),
				Protocol:        bgpv1alpha1.NetworkServiceProtocol(p.Protocol),
				Port:            p.Port,
				BackendPort:     p.BackendPort,
				SessionAffinity: affinity,
				EdgeListenerRef: &bgpv1alpha1.NetworkServiceEdgeListenerReference{Name: l.Name},
				HealthCheck: &bgpv1alpha1.NetworkServiceHealthCheck{
					FailurePolicy: failure, Port: healthPort(l), IntervalSeconds: healthInterval,
					TimeoutSeconds: healthTimeout, UnhealthyThreshold: healthThreshold, HealthyThreshold: healthThreshold,
				},
			},
		})
	}
	return out
}

// ownedServices reads the NetworkServices l controls.
func (r *Reconciler) ownedServices(ctx context.Context, l *galacticv1alpha1.EdgeListener,
) ([]bgpv1alpha1.NetworkService, error) {
	var list bgpv1alpha1.NetworkServiceList
	if err := r.APIReader.List(ctx, &list, client.InNamespace(l.Namespace),
		client.MatchingLabels{crdnames.LabelEdgeListener: string(l.UID)}); err != nil {
		return nil, fmt.Errorf("list NetworkServices of EdgeListener %s/%s: %w", l.Namespace, l.Name, err)
	}
	var out []bgpv1alpha1.NetworkService
	for i := range list.Items {
		if metav1.IsControlledBy(&list.Items[i], l) {
			out = append(out, list.Items[i])
		}
	}
	return out, nil
}

// syncServices writes the NetworkServices want and deletes every other one
// l controls. want is nil when l is not accepted. A wanted name held by a
// service l does not control is left alone and returned in taken. It also
// returns how many of the
// services l controls that want does not hold still exist, being deleted.
func (r *Reconciler) syncServices(ctx context.Context, l *galacticv1alpha1.EdgeListener,
	want []*bgpv1alpha1.NetworkService) (leaving int, taken []string, err error) {
	owned, err := r.ownedServices(ctx, l)
	if err != nil {
		return 0, nil, err
	}
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w.Name] = true
		switch ok, err := r.applyService(ctx, l, w); {
		case err != nil:
			return 0, nil, err
		case !ok:
			taken = append(taken, w.Name)
		}
	}
	for i := range owned {
		s := &owned[i]
		if wanted[s.Name] {
			continue
		}
		leaving++
		if !s.DeletionTimestamp.IsZero() {
			continue
		}
		uid := s.UID
		if err := r.Client.Delete(ctx, s, client.Preconditions{UID: &uid}); client.IgnoreNotFound(err) != nil {
			return 0, nil, fmt.Errorf("delete NetworkService %s/%s: %w", s.Namespace, s.Name, err)
		}
		log.FromContext(ctx).Info("deleting listener NetworkService", "networkService", s.Name)
	}
	return leaving, taken, nil
}

// applyService creates want, or updates l's service of its name to it. A
// service of that name l does not control is left alone, and applyService
// reports false.
func (r *Reconciler) applyService(ctx context.Context, l *galacticv1alpha1.EdgeListener,
	want *bgpv1alpha1.NetworkService) (bool, error) {
	var cur bgpv1alpha1.NetworkService
	switch err := r.APIReader.Get(ctx, client.ObjectKeyFromObject(want), &cur); {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, want); err != nil {
			return false, fmt.Errorf("create NetworkService %s/%s: %w", want.Namespace, want.Name, err)
		}
		log.FromContext(ctx).Info("created listener NetworkService", "networkService", want.Name)
		return true, nil
	case err != nil:
		return false, err
	case !metav1.IsControlledBy(&cur, l):
		return false, nil
	case !cur.DeletionTimestamp.IsZero():
		// Recreated once the gateways have let it go.
		return true, nil
	case equality.Semantic.DeepEqual(cur.Spec, want.Spec) && subset(want.Labels, cur.Labels):
		return true, nil
	}
	cur.Spec = want.Spec
	if cur.Labels == nil {
		cur.Labels = map[string]string{}
	}
	maps.Copy(cur.Labels, want.Labels)
	if err := r.Client.Update(ctx, &cur); err != nil {
		return false, fmt.Errorf("update NetworkService %s/%s: %w", cur.Namespace, cur.Name, err)
	}
	return true, nil
}
