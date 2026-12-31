// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// The rule loop learns that its node routes a class the shard does not
// translate from the shard's NodeClassesServed condition, and only while it is
// False.
func TestShardSourceReadsTheNodeClassGap(t *testing.T) {
	const gap = "the node routes NAT64 prefix 2001:db8:a:4000::/96, which the shard does not translate"
	for _, tc := range []struct {
		name   string
		status *metav1.ConditionStatus
		want   string
	}{
		{"no condition", nil, ""},
		{"served", ptr(metav1.ConditionTrue), ""},
		{"not served", ptr(metav1.ConditionFalse), gap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shard, _ := watchObjects()
			if tc.status != nil {
				meta.SetStatusCondition(&shard.Status.Conditions, metav1.Condition{
					Type: bgpv1alpha1.ConditionTypeNodeClassesServed, Status: *tc.status,
					Reason: "Test", Message: gap,
				})
			}
			src := &exitShardSource{
				reader:   fake.NewClientBuilder().WithScheme(watchScheme()).WithObjects(shard).Build(),
				node:     watchNode,
				datapath: disabledDatapath{},
			}
			got, ok, err := src.Shard(context.Background())
			if err != nil || !ok {
				t.Fatalf("Shard() = %+v, %v, %v", got, ok, err)
			}
			if got.ClassGap != tc.want {
				t.Fatalf("ClassGap = %q, want %q", got.ClassGap, tc.want)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }
