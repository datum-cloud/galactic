// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tailnet allocates tailnet device addresses and derives the
// EdgeService that grants a tailnet's provider its shards.
//
// A Tailnet's device /80 is split into /96 shards. Only the first Shards of
// them are used, each holding SlotsPerShard devices. The allocator issues
// addresses in order from a counter on the Tailnet's status that only
// increases, so an address is never issued twice within a tailnet. The
// design is in docs/edge/tailnet.md.
package tailnet
