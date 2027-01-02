// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

// Tenant source-block check constants mirroring usid.c's enum tenant_src_mode
// and enum tenant_src_stat. Hand-kept in sync with the C source for the same
// reason as the source filter constants.
const (
	TenantSrcModeOff     uint32 = 0
	TenantSrcModeAudit   uint32 = 1
	TenantSrcModeEnforce uint32 = 2

	TenantSrcStatChecked           uint32 = 0
	TenantSrcStatAllowed           uint32 = 1
	TenantSrcStatDenyBlock         uint32 = 2
	TenantSrcStatDropped           uint32 = 3
	TenantSrcStatBypassUnpopulated uint32 = 4
	TenantSrcStatExemptLocal       uint32 = 5
	TenantSrcStatCount             uint32 = 6
	TenantSrcStatSlots             uint32 = 8

	// TenantBlockFlagEnforce checks the attachment in enforce mode whatever the
	// global mode is.
	TenantBlockFlagEnforce uint32 = 1 << 0
)

// TenantSrcStatNames maps each tenant_src_stats index to a short, stable,
// metrics-friendly name.
var TenantSrcStatNames = map[uint32]string{
	TenantSrcStatChecked:           "checked",
	TenantSrcStatAllowed:           "allowed",
	TenantSrcStatDenyBlock:         "deny_block",
	TenantSrcStatDropped:           "dropped",
	TenantSrcStatBypassUnpopulated: "bypass_unpopulated",
	TenantSrcStatExemptLocal:       "exempt_local",
}
