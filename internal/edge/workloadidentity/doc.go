// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package workloadidentity checks the credential a workload presents to join a
// network, against that network's configuration, rendered ahead of time by the
// control plane.
//
// The configuration names the issuers the network's project registered, with
// their public keys, and rules that grant routes to an issuer's workloads.
// LoadConfig reads it, and refuses the whole configuration when any part is
// unusable, so a caller keeps its last good one. The package makes no network
// calls.
package workloadidentity
