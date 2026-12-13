// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package workloadidentity checks the credential a workload presents to join a
// network, against that network's configuration, rendered ahead of time by the
// control plane.
//
// The configuration names the issuers the network's project registered, with
// their public keys, and rules that grant routes to an issuer's workloads. A
// workload presents a token from one of those issuers. Verify checks the
// token's signature with the algorithm its issuer's key fixes, then its
// audience, times, lifetime and required claims. It returns the routes of the
// rules the token matches, and the token's expiry as the session's deadline.
//
// The package makes no network calls. Its only state is SpentTokenIDs, which
// records the IDs of admitted tokens so that a token is accepted once at a
// time. Refusals carry fixed reasons and never any token content.
package workloadidentity
