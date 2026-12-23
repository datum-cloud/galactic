// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestWorkloadIdentityReportsNothingForAReplacement deletes a resource and
// creates another of the same name, at the same generation, between the
// sync's reconcile and its status write: the replacement never takes the
// first one's Applied or revision, and later syncs report its own.
func TestWorkloadIdentityReportsNothingForAReplacement(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	w := networkWorkloadIdentity("network")
	f.create(w)
	replacement := networkWorkloadIdentity("network")
	replacement.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, `"revision": 7`, 1)
	direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
	if err != nil {
		t.Fatal(err)
	}
	replaced := false
	f.c.Client = interceptor.NewClient(direct, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, subResource string, obj client.Object,
			patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if _, ok := obj.(*galacticv1alpha1.NetworkWorkloadIdentity); ok && !replaced {
				replaced = true
				if err := f.admin.Delete(ctx, w); err != nil {
					t.Fatal(err)
				}
				f.create(replacement)
			}
			return c.SubResource(subResource).Patch(ctx, obj, patch, opts...)
		},
	})
	if err := f.c.Sync(ctx); err == nil || !replaced {
		t.Fatalf("sync across the replacement: %v, want its status write refused", err)
	}
	f.c.Client = f.admin
	if c := f.ready(replacement); c != nil || replacement.Status.Revision != 0 {
		t.Fatalf("the replacement took the first resource's status: %+v", replacement.Status)
	}
	// The first resource's pool and policies name a UID no resource has now,
	// so the replacement waits one pass while they are removed.
	for range 3 {
		if err := f.c.Sync(ctx); err == nil {
			break
		}
	}
	f.sync()
	f.expectReason(replacement, ReasonApplied)
	f.expectWrittenStatus(replacement, 7)
}
