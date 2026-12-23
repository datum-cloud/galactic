// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tenantsrcmap is the typed read/write API over the maps of the uSID
// datapath's tenant source-block check: the block each attachment owns, the
// global mode, and the decision counters. usid.c's "Tenant source-block check"
// section is the datapath half; internal/tenantsrc is the control plane that
// fills these maps.
package tenantsrcmap
