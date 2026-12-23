// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tenantsrc is the control plane of the uSID datapath's tenant
// source-block check. It writes each workload attachment's owned IPv6 block into
// the check's table, sets the check's mode, and says which attachments the check
// can cover.
//
// An attachment gets a row only when it owns exactly one IPv6 block. A guest
// that manages its own addresses has none, an IPv4-only attachment has none,
// and an attachment advertising several blocks has no single one to check
// against. The datapath delivers an attachment with no row and counts it as a
// bypass, so none of these are covered, and Eligibility reports them as not
// eligible for a dedicated-egress rule. That is how a rule is refused for a
// workload that could borrow another's addresses.
//
// An attachment that holds a rule is checked in enforce mode whatever the
// global mode, which is set on its row. Which attachments hold a rule is a
// RuleHolder, a seam this package defines so it does not depend on the exit
// rule API.
package tenantsrc
