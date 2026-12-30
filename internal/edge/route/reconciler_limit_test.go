// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package route

import "testing"

// TestProductionIndexLimit: the limit a VPC's route index enforces in
// production is 1024, which EdgeRouteIndex's MaxItems must match. Changing
// it fails here.
func TestProductionIndexLimit(t *testing.T) {
	t.Parallel()
	if maxIndexEntries != 1024 {
		t.Fatalf("maxIndexEntries = %d, want 1024", maxIndexEntries)
	}
	if got := (&Reconciler{}).indexLimit(); got != 1024 {
		t.Fatalf("default index limit = %d, want 1024", got)
	}
	if got := (&Reconciler{IndexLimit: 3}).indexLimit(); got != 3 {
		t.Fatalf("overridden index limit = %d, want 3", got)
	}
}
