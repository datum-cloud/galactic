// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"strings"
	"testing"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
)

// TestWorkloadIdentityWaitsForAConfigurationBeingDeleted holds a resource's
// configuration with a finalizer, disables the resource, then enables it with
// a new revision before the configuration is gone: nothing is written, the
// pool included, and nothing reported Applied for the new generation, until
// the old configuration is gone; then both are written with the new revision.
func TestWorkloadIdentityWaitsForAConfigurationBeingDeleted(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	w := networkWorkloadIdentity("network")
	f.create(w)
	f.sync()
	f.expectReason(w, ReasonApplied)
	_, cm := f.written()
	if cm == nil {
		t.Fatal("no configuration written")
		return
	}
	f.hold(cm, false)
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Enabled = true
		w.Spec.Configuration = strings.Replace(wiConfiguration, `"revision": 3`, `"revision": 4`, 1)
	})
	if err := f.c.Sync(ctx); err == nil || !strings.Contains(err.Error(), "still being deleted") {
		t.Fatalf("sync while the configuration is held: %v, want it to wait for the configuration", err)
	}
	pool, held := f.written()
	if pool != nil {
		t.Fatal("a pool was written while the configuration is being deleted")
	}
	if held == nil || !strings.Contains(held.Data[tokenauth.ConfigKey], `"revision":3`) &&
		!strings.Contains(held.Data[tokenauth.ConfigKey], `"revision": 3`) {
		t.Fatalf("configuration %+v, want the held one unchanged", held)
	}
	if c := f.ready(w); c != nil && c.Reason == ReasonApplied && c.ObservedGeneration == w.Generation {
		t.Fatalf("Ready = %+v for a generation whose configuration is being deleted", c)
	}
	f.hold(cm, true)
	f.sync()
	f.expectReason(w, ReasonApplied)
	f.expectWrittenStatus(w, 4)
	if pool, cm := f.written(); pool == nil || cm == nil {
		t.Fatalf("pool %v, configuration %v, want both written again", pool != nil, cm != nil)
	}
}
