// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprog

// Drop reason indices into the drop_reasons map, mirroring the datapath's own
// enum and exported for callers outside this package, notably the Prometheus
// collector, which needs a stable label per index. Hand-kept in sync with the C
// source, because the generator cannot produce a Go type for an enum used only
// as a literal constant.
//
// A small set: direct server return has no connection table and no port
// allocation, so there are no state-related reasons. Both programs share
// these buckets -- a FIB or redirect failure means the same thing whichever
// direction hit it.
const (
	DropReasonEmptyBackendList uint32 = 0
	DropReasonNoEncapConfig    uint32 = 1
	DropReasonFibNoNeigh       uint32 = 2
	DropReasonFibUnreachable   uint32 = 3
	DropReasonFibFragNeeded    uint32 = 4
	DropReasonFibLookupFailed  uint32 = 5
	DropReasonAdjustHeadFailed uint32 = 6
	DropReasonNoEgressIfindex  uint32 = 7
	DropReasonRedirectFailed   uint32 = 8
	DropReasonReturnHopLimit   uint32 = 9
	DropReasonICMPRateLimited  uint32 = 10
	DropReasonIPv4Fragment     uint32 = 11
	// DropReasonICMPErrorTruncated is an ICMP error to a VIP whose quote is
	// too short to carry the reply's ports.
	DropReasonICMPErrorTruncated uint32 = 12
	// DropReasonICMPErrorNoListener is an ICMP error to a VIP whose quote is
	// not a TCP or UDP reply from that VIP to one of its listeners.
	DropReasonICMPErrorNoListener uint32 = 13
	// DropReasonLocalUnavailable is a packet whose selected backend is Local
	// on this node (edge_local_table) while its handoff is not Ready. A
	// Local backend is never encapsulated instead.
	DropReasonLocalUnavailable uint32 = 14
	// DropReasonAdjustMetaFailed is a Local handoff the kernel refused room
	// for its metadata.
	DropReasonAdjustMetaFailed uint32 = 15
	DropReasonCount            uint32 = 16
)

// DropReasonNames maps each index to a short, stable, metrics-friendly name,
// decoupling label values and any other external representation from the C
// identifier spelling.
var DropReasonNames = map[uint32]string{
	DropReasonEmptyBackendList:    "empty_backend_list",
	DropReasonNoEncapConfig:       "no_encap_config",
	DropReasonFibNoNeigh:          "fib_no_neigh",
	DropReasonFibUnreachable:      "fib_unreachable",
	DropReasonFibFragNeeded:       "fib_frag_needed",
	DropReasonFibLookupFailed:     "fib_lookup_failed",
	DropReasonAdjustHeadFailed:    "adjust_head_failed",
	DropReasonNoEgressIfindex:     "no_egress_ifindex",
	DropReasonRedirectFailed:      "redirect_failed",
	DropReasonReturnHopLimit:      "return_hop_limit",
	DropReasonICMPRateLimited:     "icmp_rate_limited",
	DropReasonIPv4Fragment:        "ipv4_fragment",
	DropReasonICMPErrorTruncated:  "icmp_error_truncated",
	DropReasonICMPErrorNoListener: "icmp_error_no_listener",
	DropReasonLocalUnavailable:    "local_unavailable",
	DropReasonAdjustMetaFailed:    "adjust_meta_failed",
}
