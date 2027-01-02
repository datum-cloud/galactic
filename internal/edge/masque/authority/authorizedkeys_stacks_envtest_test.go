// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// secondNS is a second MASQUE stack's namespace, as
// tests/manifests/masque/second-stack renders it.
const secondNS = "masque-b-system"

// keyStatusWriter is the ClusterRole and binding that let both authorities
// write every key's status.
const keyStatusWriter = "key-status-writer"

// msgKeyStatusDenied is masque-authorized-key-status's refusal.
const msgKeyStatusDenied = "only the MASQUE grant authority writes authorized key status"

// TestAuthorizedKeyStatusPerStack runs config/masque's authorized key
// status policy with two stacks, the default one in masque-system and a
// second one in masque-b-system. RBAC lets both authorities write every
// key's status, so every refusal below is the policy's. Each authority may
// write the status of the keys in its own namespace and of no other.
func TestAuthorizedKeyStatusPerStack(t *testing.T) {
	f := startKeyFixture(t)
	ctx := context.Background()
	f.applyManifest("authorized-key-status-policy.yaml")
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: secondNS}})
	f.create(&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: keyStatusWriter},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{galacticv1alpha1.GroupVersion.Group},
			Resources: []string{"masqueauthorizedkeys/status"}, Verbs: []string{"get", "update"}}}})
	binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: keyStatusWriter},
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: keyStatusWriter}}
	keys := map[string]*galacticv1alpha1.MASQUEAuthorizedKey{}
	for i, ns := range []string{testNS, secondNS} {
		key := authorizedKey("key", "", fmt.Sprintf("%064x", i+1))
		key.Namespace = ns
		f.create(key)
		keys[ns] = key
		binding.Subjects = append(binding.Subjects,
			rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: "masque-authority"})
	}
	f.create(binding)

	for ns := range keys {
		other := testNS
		if ns == testNS {
			other = secondNS
		}
		authority := f.as("system:serviceaccount:" + ns + ":masque-authority")
		write := func(key *galacticv1alpha1.MASQUEAuthorizedKey) error {
			probe := key.DeepCopy()
			probe.Status.ObservedGeneration = 7
			return authority.Status().Update(ctx, probe, client.DryRunAll)
		}
		t.Run(ns, func(t *testing.T) {
			eventually(t, "the authority's write of the other stack's key status", func() error {
				err := write(keys[other])
				if err != nil && strings.Contains(err.Error(), msgKeyStatusDenied) {
					return nil
				}
				return fmt.Errorf("want the admission policy's denial, got %w", err)
			})
			if err := write(keys[ns]); err != nil {
				t.Fatalf("the authority's write of its own key status: %v", err)
			}
		})
	}
}
