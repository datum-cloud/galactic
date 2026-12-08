// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/pkg/serviceplan"
)

const serviceProgrammingAckDuration = 60 * time.Second

// serviceProgrammingAckRenewal is how much of an unchanged acknowledgment may
// remain before a reconcile renews it. A programmed policy reconciles at least
// every serviceRouteMapResyncInterval, so renewing once less than this is left
// keeps it current with half a resync interval to spare, while the many
// reconciles in between write nothing.
const serviceProgrammingAckRenewal = serviceProgrammingAckDuration - serviceRouteMapResyncInterval/2

func (r *ServiceRoutePolicyReconciler) setNodeProgramming(
	ctx context.Context, policy *networkv1alpha1.ServiceRoutePolicy, digest string, ready bool,
) error {
	deadline := r.now().Add(serviceProgrammingAckDuration)
	if policy.Spec.Authorization != nil && !policy.Spec.Authorization.Persistent &&
		policy.Spec.Authorization.ValidUntil.Before(&metav1.Time{Time: deadline}) {
		deadline = policy.Spec.Authorization.ValidUntil.Time
	}
	report := networkv1alpha1.ServiceRouteNodeStatus{
		NodeName:           r.NodeName,
		PolicyUID:          string(policy.UID),
		ObservedGeneration: policy.Generation,
		InputDigest:        digest,
		Ready:              ready,
		ValidUntil:         metav1.NewTime(deadline),
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current := &networkv1alpha1.ServiceRoutePolicy{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
		if err := r.Get(ctx, key, current); err != nil {
			return err
		}
		if current.UID != policy.UID || current.Generation != policy.Generation {
			return errors.New("policy changed before programming acknowledgment")
		}
		found := false
		for i := range current.Status.Nodes {
			if current.Status.Nodes[i].NodeName == r.NodeName {
				if ackCurrent(current.Status.Nodes[i], report, r.now()) {
					return nil
				}
				current.Status.Nodes[i] = report
				found = true
			}
		}
		if !found && !ready && digest == "" {
			return nil
		}
		if !found {
			current.Status.Nodes = append(current.Status.Nodes, report)
		}
		sort.Slice(current.Status.Nodes, func(i, j int) bool {
			return current.Status.Nodes[i].NodeName < current.Status.Nodes[j].NodeName
		})
		return r.Status().Update(ctx, current)
	})
}

// ackCurrent reports whether published already acknowledges what report does,
// and need not be renewed yet: the same policy generation and inputs, the same
// readiness, and either enough time left or an end the policy's authorization
// already caps it at.
func ackCurrent(published, report networkv1alpha1.ServiceRouteNodeStatus, now time.Time) bool {
	if published.PolicyUID != report.PolicyUID || published.ObservedGeneration != report.ObservedGeneration ||
		published.InputDigest != report.InputDigest || published.Ready != report.Ready {
		return false
	}
	if published.ValidUntil.Equal(&report.ValidUntil) {
		return true
	}
	return published.ValidUntil.Sub(now) > serviceProgrammingAckRenewal &&
		!published.ValidUntil.After(report.ValidUntil.Time)
}

func serviceProgrammingDigest(policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint,
	attachments []*cloudv1alpha1.VPCAttachment, vpcIdentity, nodeName string, edge ...serviceplan.EdgeInputs,
) string {
	plan, err := serviceplan.ProgrammingPlan(policy, endpoint, attachments, vpcIdentity, edge...)
	if err != nil || !slices.Contains(plan.Nodes, nodeName) {
		return ""
	}
	return plan.InputDigest
}
