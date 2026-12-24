// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import "time"

// PreferenceLadder is the BGP local preference of each advertiser of a
// workload's exit prefixes, from the first shard of the order down. Each rung
// is strictly lower than the one above, so the underlay delivers replies to the
// best advertiser that is alive and, when that one and the next are both lost,
// to the third. A workload with more candidates than rungs advertises from the
// first len(PreferenceLadder) shards only; the rest hold nothing for it, which
// bounds the routes one workload adds to the fabric. 100 is BGP's default.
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

// Advice names the shards that advertise one workload's exit prefixes.
type Advice struct {
	// Ranked lists the advertisers in order. Ranked[i] advertises at
	// PreferenceLadder[i]. The first is the shard the nodes place the workload
	// on; the rest are the next shards of the order that are not draining.
	// Empty when no shard is a candidate. No other shard advertises.
	Ranked []string
}

// Rung returns the position of shard in a.Ranked, and false when it does not
// advertise.
func (a Advice) Rung(shard string) (int, bool) {
	for i, s := range a.Ranked {
		if s == shard {
			return i, true
		}
	}
	return 0, false
}

// Advisor decides which shards advertise a workload's exit prefixes. It orders
// the same candidate set as a node does, with Rank and the NAT64 standby rule,
// and applies the same drain deadline, but it has no node's view of
// reachability: it never skips a shard that is alive. The underlay does that,
// by withdrawing a dead shard's advertisement. See the package documentation.
//
// It is not safe for concurrent use.
type Advisor struct {
	clock      Clock
	drainLimit time.Duration
	drainSince map[string]time.Time
}

// NewAdvisor returns an Advisor. A nil clock means SystemClock. The drain limit
// is the one used for a shard that publishes no status.drainHold, and must pass
// ValidateDrainLimit.
func NewAdvisor(clock Clock, drainLimit time.Duration) (*Advisor, error) {
	if err := ValidateDrainLimit(drainLimit); err != nil {
		return nil, err
	}
	if clock == nil {
		clock = SystemClock{}
	}
	return &Advisor{clock: clock, drainLimit: drainLimit, drainSince: map[string]time.Time{}}, nil
}

// Request asks who advertises one workload's exit prefixes.
type Request struct {
	Workload Workload
	// Candidates are the shards that may: those whose published status admits
	// them (see PublishedSID) and that hold the workload's rule (see
	// RuleHolders).
	Candidates []Shard
}

// Advise returns the Advice for each request, in order. all is every shard
// that is a candidate for any request, which the drain bookkeeping covers. It
// also returns the first instant at which an answer can change with no event, a
// drain hold running out; it is zero when there is none.
//
// The first advertiser is the first shard in the order that is not draining, or
// is draining and still inside its hold, measured from the shard's published
// DrainStart. The next advertisers are the shards after it that are not
// draining, as many as the ladder has rungs. A draining shard past its hold is
// none of them, so its advertisement is withdrawn.
func (a *Advisor) Advise(reqs []Request, all []Shard) ([]Advice, time.Time) {
	now := a.clock.Now()
	observed := observeDrains(a.drainSince, all, now)
	start := make(map[string]time.Time, len(observed))
	for _, s := range observed {
		if s.Draining {
			start[s.Name] = s.DrainStart
		}
	}
	var recheck time.Time
	out := make([]Advice, len(reqs))
	for n, req := range reqs {
		ranked, settledAt := order(req.Workload, req.Candidates, now, a.drainLimit)
		if !settledAt.IsZero() && (recheck.IsZero() || settledAt.Before(recheck)) {
			recheck = settledAt
		}
		first := -1
		for i, s := range ranked {
			if !s.Draining {
				first = i
				break
			}
			from := s.DrainStart
			if from.IsZero() {
				from = start[s.Name]
			}
			if deadline := from.Add(s.holdOr(a.drainLimit)); now.Before(deadline) {
				first = i
				if recheck.IsZero() || deadline.Before(recheck) {
					recheck = deadline
				}
				break
			}
		}
		if first < 0 {
			continue
		}
		out[n].Ranked = append(out[n].Ranked, ranked[first].Name)
		for _, s := range ranked[first+1:] {
			if len(out[n].Ranked) == len(PreferenceLadder) {
				break
			}
			if !s.Draining {
				out[n].Ranked = append(out[n].Ranked, s.Name)
			}
		}
	}
	return out, recheck
}
