// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package cnibgp

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// TestOwnEgressShard checks which EgressShard CNI ADD takes as this node's
// own: one shard on the node that is programmed with a SID, and no other.
func TestOwnEgressShard(t *testing.T) {
	const (
		node      = "node-a"
		namespace = "galactic-system"
		sid       = "2001:db8:ff01:9:e001::"
	)
	shard := func(name, onNode, sid string, programmed metav1.ConditionStatus) *bgpv1alpha1.EgressShard {
		return &bgpv1alpha1.EgressShard{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec:       bgpv1alpha1.EgressShardSpec{TargetRef: bgpv1alpha1.TargetRef{Name: onNode}},
			Status: bgpv1alpha1.EgressShardStatus{ShardSID: sid, Conditions: []metav1.Condition{
				{Type: bgpv1alpha1.ConditionTypeProgrammed, Status: programmed},
			}},
		}
	}
	own := shard("own", node, sid, metav1.ConditionTrue)
	draining := shard("own", node, sid, metav1.ConditionTrue)
	draining.Spec.Drain = true
	remote := shard("remote", "node-b", "2001:db8:ff01:a:e001::", metav1.ConditionTrue)

	for name, tc := range map[string]struct {
		shards  []client.Object
		want    string
		wantErr bool
	}{
		"own among others":   {shards: []client.Object{remote, own}, want: sid},
		"own is draining":    {shards: []client.Object{draining}, want: sid},
		"no shard":           {},
		"only a remote":      {shards: []client.Object{remote}},
		"own not programmed": {shards: []client.Object{shard("own", node, sid, metav1.ConditionFalse)}},
		"own without a SID":  {shards: []client.Object{shard("own", node, "", metav1.ConditionTrue)}},
		"two on the node":    {shards: []client.Object{own, shard("second", node, sid, metav1.ConditionTrue)}},
		"unparseable SID": {
			shards: []client.Object{shard("own", node, "bogus", metav1.ConditionTrue)}, wantErr: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ownEgressShard(context.Background(), fakeClient(tc.shards...), node, namespace)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %t", err, tc.wantErr)
			}
			if tc.want == "" {
				if got.IsValid() {
					t.Errorf("own shard = %s, want none", got)
				}
				return
			}
			if got.String() != tc.want {
				t.Errorf("own shard = %s, want %s", got, tc.want)
			}
		})
	}
}
