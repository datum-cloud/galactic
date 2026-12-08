// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"k8s.io/apimachinery/pkg/types"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	edgeapi "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/serviceroute"
	"go.datum.net/galactic/pkg/serviceplan"
)

const maxServiceAuthorizationDuration = 2 * time.Minute

func (r *ServiceRoutePolicyReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *ServiceRoutePolicyReconciler) validateAuthorization(policy *networkv1alpha1.ServiceRoutePolicy) error {
	if policy.Spec.Frontend == nil {
		return nil
	}
	if policy.Spec.Authorization == nil {
		return errors.New("frontend translation requires access authorization")
	}
	if policy.Spec.Authorization.Persistent {
		if !policy.Spec.Authorization.ValidUntil.IsZero() {
			return errors.New("persistent access must omit validUntil")
		}
		return nil
	}
	deadline := policy.Spec.Authorization.ValidUntil.Time
	now := r.now()
	if !deadline.After(now) || deadline.After(now.Add(maxServiceAuthorizationDuration)) {
		return errors.New("network authorization deadline must be within the next two minutes")
	}
	return nil
}

func (r *ServiceRoutePolicyReconciler) conflictingPolicies(
	ctx context.Context, attachments []*cloudv1alpha1.VPCAttachment,
) (map[types.NamespacedName]bool, serviceplan.EdgeInputs, error) {
	var edge serviceplan.EdgeInputs
	policies := &networkv1alpha1.ServiceRoutePolicyList{}
	if err := r.List(ctx, policies); err != nil {
		return nil, edge, fmt.Errorf("list service policy conflicts: %w", err)
	}
	desired := map[types.NamespacedName][]serviceroute.RouteIntent{}
	translated := map[types.NamespacedName]bool{}
	nodes := map[string]bool{}
	for index := range policies.Items {
		if len(policies.Items[index].Spec.EdgeServiceRefs) > 0 {
			var services edgeapi.EdgeServiceList
			var consumers edgeapi.EdgeAttachmentList
			if err := r.List(ctx, &services); err != nil {
				return nil, edge, err
			}
			if err := r.List(ctx, &consumers); err != nil {
				return nil, edge, err
			}
			edge = serviceplan.EdgeInputs{Services: services.Items, Attachments: consumers.Items}
			for _, consumer := range consumers.Items {
				if consumer.Status.NodeName != "" {
					nodes[consumer.Status.NodeName] = true
				}
			}
			break
		}
	}
	for _, a := range attachments {
		nodes[a.Status.Node] = true
	}
	for i := range policies.Items {
		p := &policies.Items[i]
		if p.DeletionTimestamp != nil || r.validateAuthorization(p) != nil || (p.Spec.Frontend != nil && !r.FrontendEnabled) {
			continue
		}
		endpoint := &networkv1alpha1.ServiceEndpoint{}
		if err := r.Get(ctx, types.NamespacedName{
			Namespace: p.Namespace,
			Name:      p.Spec.ServiceRef.Name,
		}, endpoint); err != nil {
			continue
		}
		endpoint, err := r.withProducerReports(ctx, endpoint)
		if err != nil {
			return nil, edge, err
		}
		identity, err := r.consumerVPCIdentity(ctx, p)
		if err != nil {
			continue
		}
		key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
		translated[key] = p.Spec.Frontend != nil
		for node := range nodes {
			intents, err := r.compile(p, endpoint, attachments, node,
				func(*cloudv1alpha1.VPCAttachment) (net.IP, error) { return net.ParseIP("fd00::1"), nil }, identity, edge)
			if err == nil {
				desired[key] = append(desired[key], intents...)
			}
		}
	}
	return serviceroute.ConflictingPolicies(desired, translated), edge, nil
}
