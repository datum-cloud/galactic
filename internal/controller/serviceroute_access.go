// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"errors"
	"time"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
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
