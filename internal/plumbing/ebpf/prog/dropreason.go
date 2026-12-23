// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

// Drop reason indices into the drop_reasons map, mirroring the datapath's own
// enum and exported for callers outside this package, notably the Prometheus
// collector, which needs a stable label per index.
//
// Hand-kept in sync with the C source, because the generator cannot produce a Go
// type for an enum used only as a literal constant. This package's own tests use
// these same constants rather than keeping a copy, so a change to the enum means
// updating both this file and those tests.
const (
	DropReasonUnknownFunction            uint32 = 0
	DropReasonUnknownArgument            uint32 = 1
	DropReasonMalformedInner             uint32 = 2
	DropReasonUnknownInnerVer            uint32 = 3
	DropReasonStripFailed                uint32 = 4
	DropReasonFibLookupFailed            uint32 = 5
	DropReasonRedirectFailed             uint32 = 6
	DropReasonFibNoNeigh                 uint32 = 7
	DropReasonFibUnreachable             uint32 = 8
	DropReasonFibFragNeeded              uint32 = 9
	DropReasonUnexpectedNextHdr          uint32 = 10
	DropReasonUnsupportedBehavior        uint32 = 11
	DropReasonEgressRouteEncapFailed     uint32 = 12
	DropReasonEgressRouteFibLookupFailed uint32 = 13
	DropReasonEgressRouteRedirectFailed  uint32 = 14
	DropReasonPublicUplinkRedirectFailed uint32 = 15
	DropReasonCount                      uint32 = 16
	DropReasonServiceRouteDenied         uint32 = 40
	DropReasonServiceRouteRedirectFailed uint32 = 41
	DropReasonVIPXlatFailed              uint32 = 42
	DropReasonVIPIPv4Fragment            uint32 = 43
	DropReasonVIPUDPNoChecksum           uint32 = 44
	DropReasonVIPIPv4Backend             uint32 = 45
	DropReasonVIPTTLExceeded             uint32 = 46
	DropReasonListenerUnmatchedEgress    uint32 = 47
	DropReasonRSRateLimited              uint32 = 48
	DropReasonServiceRouteFragment       uint32 = 49
	DropReasonEgressECMPGroupMissing     uint32 = 50
)

// DropReasonMetricIndices lists stable production counters. Diagnostic trace
// slots between DropReasonCount and the service-route counters are deliberately
// excluded from metrics.
var DropReasonMetricIndices = func() []uint32 {
	indices := make([]uint32, 0, DropReasonCount+11)
	for index := range DropReasonCount {
		indices = append(indices, index)
	}
	return append(indices,
		DropReasonServiceRouteDenied, DropReasonServiceRouteRedirectFailed,
		DropReasonVIPXlatFailed, DropReasonVIPIPv4Fragment, DropReasonVIPUDPNoChecksum,
		DropReasonVIPIPv4Backend, DropReasonVIPTTLExceeded, DropReasonListenerUnmatchedEgress,
		DropReasonRSRateLimited, DropReasonServiceRouteFragment, DropReasonEgressECMPGroupMissing)
}()

// DropReasonNames maps each index to a short, stable, metrics-friendly name,
// decoupling label values and any other external representation from the C
// identifier spelling.
var DropReasonNames = map[uint32]string{
	DropReasonUnknownFunction:            "unknown_function",
	DropReasonUnknownArgument:            "unknown_argument",
	DropReasonMalformedInner:             "malformed_inner",
	DropReasonUnknownInnerVer:            "unknown_inner_version",
	DropReasonStripFailed:                "strip_failed",
	DropReasonFibLookupFailed:            "fib_lookup_failed",
	DropReasonRedirectFailed:             "redirect_failed",
	DropReasonFibNoNeigh:                 "fib_no_neigh",
	DropReasonFibUnreachable:             "fib_unreachable",
	DropReasonFibFragNeeded:              "fib_frag_needed",
	DropReasonUnexpectedNextHdr:          "unexpected_nexthdr",
	DropReasonUnsupportedBehavior:        "unsupported_behavior",
	DropReasonEgressRouteEncapFailed:     "egress_route_encap_failed",
	DropReasonEgressRouteFibLookupFailed: "egress_route_fib_lookup_failed",
	DropReasonEgressRouteRedirectFailed:  "egress_route_redirect_failed",
	DropReasonPublicUplinkRedirectFailed: "public_uplink_redirect_failed",
	DropReasonServiceRouteDenied:         "service_route_denied",
	DropReasonServiceRouteRedirectFailed: "service_route_redirect_failed",
	DropReasonVIPXlatFailed:              "vip_xlat_failed",
	DropReasonVIPIPv4Fragment:            "vip_ipv4_fragment",
	DropReasonVIPUDPNoChecksum:           "vip_udp_no_checksum",
	DropReasonVIPIPv4Backend:             "vip_ipv4_backend",
	DropReasonVIPTTLExceeded:             "vip_ttl_exceeded",
	DropReasonListenerUnmatchedEgress:    "listener_unmatched_egress",
	DropReasonRSRateLimited:              "router_solicitation_rate_limited",
	DropReasonServiceRouteFragment:       "service_route_fragment",
	DropReasonEgressECMPGroupMissing:     "egress_ecmp_group_missing",
}
