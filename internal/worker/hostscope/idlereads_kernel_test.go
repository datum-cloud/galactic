// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package hostscope

import "go.datum.net/galactic/internal/edge/maintenance"

// newIdleKernel builds the Kernel the idle-read test runs: state checks read
// cached, and the uncached client and guard are the ones Ensure, Advertise and
// Reclaim use.
func newIdleKernel(direct *countingClient, cachedReader *countingClient, guard, cachedGuard *maintenance.Guard) *Kernel {
	return &Kernel{K8s: direct, Reader: cachedReader, Namespace: testNS, Node: testNode, Edge: guard,
		PlanEdge: cachedGuard}
}
