// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package external reconciles each ExternalTailnet into the objects its
// provider serves it from: one EdgeService in the gVPC's namespace, granting
// the tailnet prefix and a client pool from the gVPC, and a copy of the auth
// key Secret in the provider's namespace. It aggregates the provider
// instances' ExternalTailnetReports and the tailnet prefix EdgeRoute into
// the ExternalTailnet's status. tailnet-control runs it on the leader only.
// docs/edge/external-tailnet.md is the design.
package external
