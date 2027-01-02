// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import "time"

// PreferenceLadder is the BGP local preference of each rung of a shard's exit
// advertisements. Dedicated egress advertises a rule's prefixes from the one
// shard on the workload's node, at rung 0 only; the later rungs are unused by it
// and stay for the advertiser's interface. 100 is BGP's default.
var PreferenceLadder = []int32{200, 100, 50, 25}

// MEDLadder is the BGP MULTI_EXIT_DISC of each rung of PreferenceLadder, with
// the same index. Local preference is honored only inside one iBGP domain, so
// each advertisement also carries a MED, which a direct eBGP neighbor compares
// among paths from one AS, where lower wins. It orders the rungs the way local
// preference does, the first shard lowest, and a router never reaches it while
// the local preferences differ.
var MEDLadder = []int32{0, 100, 200, 300}

const (
	// LeaseTTL is how long an advertised exit prefix lives without renewal: three
	// renewal periods, so one missed pass does not withdraw a route, and a shard
	// whose control loop hangs loses its routes within the TTL.
	LeaseTTL = 3 * time.Minute
	// LeaseRenew is how often a healthy control loop renews them.
	LeaseRenew = time.Minute
)
