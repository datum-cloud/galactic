// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
)

// expectHeldBy fails unless the fixture's VPC's pool and configuration are
// w's, and the configuration holds marker.
func (f *wiFixture) expectHeldBy(w *galacticv1alpha1.NetworkWorkloadIdentity, marker string) {
	f.t.Helper()
	pool, cm := f.written()
	if pool == nil || cm == nil {
		f.t.Fatalf("pool written %v, configuration written %v", pool != nil, cm != nil)
		return
	}
	if pool.Annotations[AnnotationWorkloadIdentityOwner] != string(w.UID) ||
		cm.Annotations[AnnotationWorkloadIdentityOwner] != string(w.UID) ||
		!strings.Contains(cm.Data[tokenauth.ConfigKey], marker) {
		f.t.Fatalf("pool owner %s, configuration owner %s, configuration %q; want %s's with %s",
			pool.Annotations[AnnotationWorkloadIdentityOwner], cm.Annotations[AnnotationWorkloadIdentityOwner],
			cm.Data[tokenauth.ConfigKey], w.Name, marker)
	}
}

// TestWorkloadIdentityHolderKeepsItsVPC covers two resources that name one
// VPC: the one that wrote the pool and configuration keeps them while it is
// enabled, while its own configuration is refused, in a pass that ends before
// it reaches them, and when the other is the earlier one.
func TestWorkloadIdentityHolderKeepsItsVPC(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	first := networkWorkloadIdentity("first")
	f.create(first)
	f.sync()
	f.expectReason(first, ReasonApplied)
	second := networkWorkloadIdentity("second")
	second.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, `"revision": 7`, 1)
	f.create(second)
	f.sync()
	f.expectReason(second, ReasonVPCHeld)
	f.expectHeldBy(first, `"revision": 3`)

	// The earlier one's configuration is refused: it keeps what it wrote,
	// and the later one still writes nothing.
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Configuration = `{"Network": {}, ` + wiConfiguration[1:]
	})
	f.sync()
	f.expectReason(first, ReasonConfigurationRefused)
	f.expectReason(second, ReasonVPCHeld)
	f.expectHeldBy(first, `"revision": 3`)

	// The earlier one's VPC read fails in one pass, so it ends before it
	// claims the VPC; the later one, read fine, still takes over nothing.
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Configuration = wiConfiguration })
	f.sync()
	f.expectReason(first, ReasonApplied)
	direct, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.admin.Scheme()})
	if err != nil {
		t.Fatal(err)
	}
	failed := false
	f.c.Client = interceptor.NewClient(direct, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if _, ok := obj.(*cloudv1alpha1.VPC); ok && !failed {
				failed = true
				return apierrors.NewServiceUnavailable("the API server is busy")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	if err := f.c.Sync(ctx); err == nil {
		t.Fatal("a sync with a failed VPC read reported no error")
	}
	if !failed {
		t.Fatal("the VPC read never failed")
	}
	f.expectReason(second, ReasonVPCHeld)
	f.expectHeldBy(first, `"revision": 3`)

	// Once the earlier one is disabled, the later one takes the VPC over.
	f.c.Client = f.admin
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.expectReason(second, ReasonApplied)
	f.expectHeldBy(second, `"revision": 7`)

	// Enabled again, the earlier one takes nothing back from the holder.
	f.update(first, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
	f.sync()
	f.expectReason(first, ReasonVPCHeld)
	f.expectReason(second, ReasonApplied)
	f.expectHeldBy(second, `"revision": 7`)
}
