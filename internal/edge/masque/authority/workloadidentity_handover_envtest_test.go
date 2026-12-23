// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"
)

// TestWorkloadIdentityReportsVPCHeldOnlyForACheckedSuccessor covers the
// reasons a writer handing a network over waits on: VPCHeld only once the
// other resource holds the VPC's pool and this one passes every check, its
// ranges included, in either order of creation.
func TestWorkloadIdentityReportsVPCHeldOnlyForACheckedSuccessor(t *testing.T) {
	f := startWIFixture(t)
	ctx := context.Background()
	holder := networkWorkloadIdentity("holder")
	f.create(holder)
	successor := networkWorkloadIdentity("successor")
	f.create(successor)

	// In the pass that writes the holder's pool, the successor waits on a
	// claim, not yet a holder; then it is checked and waits on the holder.
	f.sync()
	f.expectReason(holder, ReasonApplied)
	f.expectReason(successor, ReasonPoolConflict)
	f.sync()
	f.expectReason(successor, ReasonVPCHeld)

	// A successor whose pool overlaps a ledger is refused for that, holder or
	// not.
	overlapping := networkWorkloadIdentity("overlapping")
	overlapping.Spec.Pool.Prefix = testConnectors.String()
	f.create(overlapping)
	f.sync()
	f.expectReason(overlapping, ReasonPrefixConflict)

	// Created before the holder, it is refused for its ranges too.
	for _, w := range []string{"holder", "successor", "overlapping"} {
		if err := f.admin.Delete(ctx, networkWorkloadIdentity(w)); err != nil {
			t.Fatal(err)
		}
	}
	f.sync()
	first := networkWorkloadIdentity("first")
	first.Spec.Pool.Prefix = testConnectors.String()
	f.create(first)
	later := networkWorkloadIdentity("later")
	f.create(later)
	f.sync()
	f.expectReason(first, ReasonPrefixConflict)
	f.expectReason(later, ReasonApplied)
}
