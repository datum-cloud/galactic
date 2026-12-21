// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// testHold is a finalizer that holds an object the authority deletes, as a
// controller of the cell might.
const testHold = "test.galactic.datumapis.com/hold"

// hold adds testHold to obj, or removes it with release.
func (f *wiFixture) hold(obj client.Object, release bool) {
	f.t.Helper()
	ctx := context.Background()
	if err := f.admin.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		f.t.Fatal(err)
	}
	if release {
		obj.SetFinalizers(nil)
	} else {
		obj.SetFinalizers(append(obj.GetFinalizers(), testHold))
	}
	if err := f.admin.Update(ctx, obj); err != nil {
		f.t.Fatal(err)
	}
}

// TestWorkloadIdentityReportsARemovalOnceItIsGone disables a resource whose
// pool, then whose configuration, a finalizer holds: Disabled, with the
// status cleared, comes only once the held object is gone.
func TestWorkloadIdentityReportsARemovalOnceItIsGone(t *testing.T) {
	f := startWIFixture(t)
	w := networkWorkloadIdentity("network")
	f.create(w)
	f.sync()
	f.expectReason(w, ReasonApplied)
	for _, held := range []string{"pool", "configuration"} {
		pool, cm := f.written()
		if pool == nil || cm == nil {
			t.Fatalf("pool written %v, configuration written %v", pool != nil, cm != nil)
			return
		}
		var obj client.Object = pool
		if held == "configuration" {
			obj = cm
		}
		f.hold(obj, false)
		f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
		for range 2 {
			f.sync()
			if c := f.ready(w); c == nil || c.Reason == ReasonDisabled {
				t.Fatalf("%s held: Ready = %+v before it is gone", held, c)
			}
			f.expectWrittenStatus(w, 3)
		}
		f.hold(obj, true)
		f.sync()
		f.expectReason(w, ReasonDisabled)
		f.expectWrittenStatus(w, 0)
		f.expectNothingWritten(held + " released")
		f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = true })
		f.sync()
		f.expectReason(w, ReasonApplied)
	}
}
