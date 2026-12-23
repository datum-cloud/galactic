// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrcmap

import "go.datum.net/galactic/internal/plumbing/ebpf/srcfiltermap"

// NewFake returns a Filter over in-memory tables, and the tables themselves so
// a test can seed datapath-written state such as stats or denied sources.
//
// Block rows are prog.UsidTenantBlockValue keyed by uint32 ifindex, stats are
// []uint64 per-CPU slices keyed by uint32 slot, and denied sources are
// prog.UsidTenantSrcDeniedValue keyed by prog.UsidTenantSrcDeniedKey.
func NewFake() (*Filter, Tables) {
	t := Tables{
		Blocks: srcfiltermap.NewFakeTable(),
		Config: srcfiltermap.NewFakeTable(),
		Stats:  srcfiltermap.NewFakeTable(),
		Denied: srcfiltermap.NewFakeTable(),
	}
	return New(t), t
}
