// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const (
	// AttachmentMissingGrace is how long a workload keeps its previous
	// placement while its attachment is missing. A VPCAttachment whose
	// reclaim policy is Delete disappears and is recreated under the same
	// name when its workload is replaced, and its block changes. Holding the
	// placement across that window keeps the workload's flows from moving to
	// ordinary placement and back.
	AttachmentMissingGrace = time.Minute

	// DefaultDrainLimit is how long a workload stays on a draining active
	// shard before it moves to its standby. It replaces the 2 h 4 min pin
	// idle time that holds an ordinary workload on a draining shard, so a
	// planned drain of a shard that serves dedicated addresses is bounded.
	DefaultDrainLimit = 5 * time.Minute

	// MaxDrainLimit is the longest drain limit accepted.
	MaxDrainLimit = time.Hour
)

// Clock tells the time. Tests supply a fake.
type Clock interface {
	Now() time.Time
}

// SystemClock is the Clock of the running process.
type SystemClock struct{}

// Now returns the current time.
func (SystemClock) Now() time.Time { return time.Now() }

// Workload identifies a workload by its VPCAttachment, the name a rule gives
// it.
type Workload struct {
	Namespace  string
	Attachment string
}

// String renders the workload as namespace/attachment.
func (w Workload) String() string { return w.Namespace + "/" + w.Attachment }

// Rule is what placement needs of an exit rule: the workload and the VPC the
// rule says it belongs to.
type Rule struct {
	Workload Workload
	// VPC is the VPC name the rule gives. The placement is refused when the
	// attachment belongs to another VPC.
	VPC string
	// Holders names the shards that hold the rule's entries: those whose entry
	// in the rule's status.shards reports it Applied (see RuleHolders). A shard
	// that has not loaded the rule, or refused it, holds no entries, so a
	// workload on it leaves from the shared address and it is not a candidate
	// for this rule. Nil means no shard holds it.
	Holders map[string]struct{}
}

// Shard is one NAT shard as the placing node sees it.
type Shard struct {
	// Name is the EgressShard's name. It is the shard's identity for ranking,
	// so a consumer that must agree with the node has to use the same names.
	Name string
	// Alive reports that this node can reach the shard over the underlay: its
	// SID resolves to an uplink neighbor. A shard this node cannot reach is
	// passed over for the next one in the order, the standby. A shard running
	// on the placing node is never Alive, since it is not reached over the
	// underlay; see Local.
	Alive bool
	// Local reports that the shard runs on the placing node. Such a shard is
	// usable for a workload only when Placer.LocalReady says the workload's VRF
	// has a ready path into it.
	Local bool
	// Draining reports spec.drain.
	Draining bool
	// DrainStart is when the drain started, as the shard's status publishes
	// it, so every reader measures the drain limit from the same instant.
	// Zero when the status has none; the Placer then uses the time it first
	// saw the drain. Only read while Draining.
	DrainStart time.Time
	// DrainHold is how long the shard says it is held after DrainStart, as it
	// publishes it in status.drainHold. Zero when the status has none, and the
	// reader's own limit applies. Reading it from the shard keeps a node and the
	// advertisement on one value without a second setting that has to match.
	DrainHold time.Duration
	// CandidateSince is when the shard last became a candidate, as its status
	// publishes it: the later of the Programmed and Ready condition transition
	// times. A shard that became one less than its hold ago is ordered after
	// every settled candidate, so the workloads that moved off it while it was
	// down return only after the hold. Zero when the status has none, and the
	// shard counts as settled.
	CandidateSince time.Time
	// Standby marks a NAT64 standby shard (spec.nat64Standby) on a node that
	// routes NAT64. It is ordered after every shard that is not a standby and
	// is used only when none of those is usable, as ordinary placement does.
	Standby bool
}

// holdOr is the shard's published drain hold, or fallback when it has none.
func (s Shard) holdOr(fallback time.Duration) time.Duration {
	if s.DrainHold > 0 {
		return s.DrainHold
	}
	return fallback
}

// recoveryEnd is the instant a shard that became a candidate at CandidateSince
// is settled again, or the zero time when it has no such instant.
func (s Shard) recoveryEnd(fallback time.Duration) time.Time {
	if s.CandidateSince.IsZero() {
		return time.Time{}
	}
	return s.CandidateSince.Add(s.holdOr(fallback))
}

// Attachment is a workload's attachment as this node resolves it.
type Attachment struct {
	// VPC is the name of the VPC the attachment belongs to.
	VPC string
	// TableID is the Linux routing table of the attachment's VRF.
	TableID uint32
	// Block is the attachment's private IPv6 block.
	Block netip.Prefix
}

// Key is the datapath's key for a workload: its VRF table and its block.
type Key struct {
	TableID uint32
	Block   netip.Prefix
}

// State says how a workload is placed.
type State string

const (
	// StatePinned means the workload is on the first shard of its ranking.
	StatePinned State = "pinned"
	// StateFailover means the workload is on a later shard of its order
	// because the earlier ones are draining or this node cannot use them.
	StateFailover State = "failover"
	// StateDraining means the workload is held on a draining active shard
	// until the drain limit passes.
	StateDraining State = "draining"
	// StateHeld means the workload's attachment is missing and its previous
	// placement is kept for AttachmentMissingGrace.
	StateHeld State = "held"
	// StateGap means no shard is a candidate, or none is one this node can
	// use. The workload's flows fall back to ordinary placement.
	StateGap State = "gap"
	// StateOutsideVPC means the attachment belongs to a VPC other than the
	// rule's.
	StateOutsideVPC State = "outside_vpc"
	// StateUnresolved means the rule's attachment is not on this node.
	StateUnresolved State = "unresolved"
)

// States lists every State, for reporting a count of each.
var States = []State{
	StatePinned, StateFailover, StateDraining, StateHeld, StateGap, StateOutsideVPC, StateUnresolved,
}

// Placement is one workload's result.
type Placement struct {
	Workload Workload
	State    State
	// Active and Standby name the shards. Active is empty for a state with no
	// entry.
	Active  string
	Standby string
	// Blocked names the head of the order, the shard the workload would be on
	// were it reachable, in StateGap. Empty when the gap is that no shard is a
	// candidate.
	Blocked string
	// Key is the datapath key, valid when Active is set.
	Key Key
}

// Plan is the result of one pass.
type Plan struct {
	// Placements has one element per rule, ordered by workload.
	Placements []Placement
	// Entries maps each datapath key to the name of the shard its workload's
	// flows go to. A workload in a state with no entry has none.
	Entries map[Key]string
	// Recheck is the earliest instant at which the plan can change with no
	// event: a drain limit or an attachment grace running out. Zero when
	// there is none.
	Recheck time.Time
}

// Rank orders shards for a workload by rendezvous hashing, highest score
// first. The order depends only on the workload and the names in the list, so
// it is the same for anything that ranks the same set of shards. NAT64
// standbys are placed after the others by the placer's own order, not here.
// Shards sharing a name are not expected; ties fall back to name order.
func Rank(w Workload, shards []Shard) []Shard {
	type scored struct {
		shard Shard
		score uint64
	}
	scoredShards := make([]scored, 0, len(shards))
	for _, s := range shards {
		scoredShards = append(scoredShards, scored{shard: s, score: score(w, s.Name)})
	}
	slices.SortFunc(scoredShards, func(a, b scored) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.shard.Name, b.shard.Name)
	})
	out := make([]Shard, len(scoredShards))
	for i, s := range scoredShards {
		out[i] = s.shard
	}
	return out
}

func score(w Workload, shard string) uint64 {
	sum := sha256.Sum256([]byte(w.Namespace + "\x00" + w.Attachment + "\x00" + shard))
	return binary.BigEndian.Uint64(sum[:8])
}

// ValidateDrainLimit refuses a drain limit that is not positive or exceeds
// MaxDrainLimit.
func ValidateDrainLimit(d time.Duration) error {
	if d < time.Second || d > MaxDrainLimit {
		return fmt.Errorf("dedicated egress drain limit must be between 1s and %s, got %s", MaxDrainLimit, d)
	}
	return nil
}

// Placer holds the state placement needs across passes: when this node first
// saw each shard draining, and each workload's attachment placement. It is not
// safe for concurrent use.
//
// The drain hold does not depend on that memory. A shard's published drain
// start, Shard.DrainStart, is what the hold is measured from, so a workload
// added during a drain, or any workload after a galactic-cni restart, is held
// until the same deadline as the rest. The time this node first saw the drain
// is only the fallback for a shard whose status carries no start.
type Placer struct {
	// LocalReady, when set, says whether the VRF routing table tableID has a
	// ready path into the shard of that name, which runs on this node. It is
	// what makes a local shard usable; without it none is.
	LocalReady func(tableID uint32, shard string) bool

	clock      Clock
	drainLimit time.Duration

	drainSince map[string]time.Time
	tracks     map[Workload]*track
}

type track struct {
	key          Key
	hasKey       bool
	missingSince time.Time
}

// NewPlacer returns a Placer. A nil clock means SystemClock. The drain limit
// must pass ValidateDrainLimit.
func NewPlacer(clock Clock, drainLimit time.Duration) (*Placer, error) {
	if err := ValidateDrainLimit(drainLimit); err != nil {
		return nil, err
	}
	if clock == nil {
		clock = SystemClock{}
	}
	return &Placer{
		clock: clock, drainLimit: drainLimit,
		drainSince: map[string]time.Time{}, tracks: map[Workload]*track{},
	}, nil
}

// Plan places every rule's workload.
//
// shards is the candidate set: the shards the caller ranks. The caller has
// already dropped a shard that the shards' own published status rules out (not
// Programmed and Ready, no SID, being deleted, cannot serve a class the node
// routes). The active shard is the first in the order, ranked with NAT64
// standbys last, that is not past its drain limit and that this node can use,
// and the standby the next one that is not Draining. A draining shard is held,
// for every workload, until its published DrainStart plus the drain limit. When no shard is usable here the
// workload is a gap on this node and its flows fall back to ordinary
// placement. A consumer that must agree with the node, such as the
// advertisement of a rule's prefixes, orders the same candidate set and
// advertises its first shards, the first at the preferred route preference;
// see the package documentation for the contract.
//
// attachments is what this node resolved for the workloads it hosts. Rules for
// the same workload after the first are ignored.
func (p *Placer) Plan(rules []Rule, shards []Shard, attachments map[Workload]Attachment) Plan {
	now := p.clock.Now()
	shards = p.observeDrains(shards, now)

	byWorkload := make(map[Workload]Rule, len(rules))
	for _, r := range rules {
		if _, dup := byWorkload[r.Workload]; !dup {
			byWorkload[r.Workload] = r
		}
	}
	for w := range p.tracks {
		if _, ok := byWorkload[w]; !ok {
			delete(p.tracks, w)
		}
	}
	workloads := make([]Workload, 0, len(byWorkload))
	for w := range byWorkload {
		workloads = append(workloads, w)
	}
	slices.SortFunc(workloads, func(a, b Workload) int {
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Attachment, b.Attachment)
	})

	plan := Plan{Entries: map[Key]string{}}
	recheck := func(t time.Time) {
		if !t.IsZero() && (plan.Recheck.IsZero() || t.Before(plan.Recheck)) {
			plan.Recheck = t
		}
	}
	for _, w := range workloads {
		pl := p.place(byWorkload[w], shards, attachments, now, recheck)
		if pl.Active != "" {
			plan.Entries[pl.Key] = pl.Active
		}
		plan.Placements = append(plan.Placements, pl)
	}
	return plan
}

// observeDrains records when each shard was first seen draining, forgets
// shards that stopped draining or left, and returns shards with every
// draining one's DrainStart set: the published one, or when the status has
// none, the time this node first saw the drain.
func (p *Placer) observeDrains(shards []Shard, now time.Time) []Shard {
	return observeDrains(p.drainSince, shards, now)
}

// observeDrains is the drain bookkeeping the Placer and the Advisor share, over
// the map each keeps.
func observeDrains(drainSince map[string]time.Time, shards []Shard, now time.Time) []Shard {
	out := append([]Shard(nil), shards...)
	seen := make(map[string]bool, len(shards))
	for i, s := range out {
		if !s.Draining {
			continue
		}
		seen[s.Name] = true
		if _, ok := drainSince[s.Name]; !ok {
			drainSince[s.Name] = now
		}
		if s.DrainStart.IsZero() {
			out[i].DrainStart = drainSince[s.Name]
		}
	}
	for name := range drainSince {
		if !seen[name] {
			delete(drainSince, name)
		}
	}
	return out
}

// holdingShards returns the shards that hold a rule's entries, in their order.
func holdingShards(shards []Shard, holders map[string]struct{}) []Shard {
	out := make([]Shard, 0, len(shards))
	for _, s := range shards {
		if _, ok := holders[s.Name]; ok {
			out = append(out, s)
		}
	}
	return out
}

func (p *Placer) place(
	rule Rule, shards []Shard, attachments map[Workload]Attachment, now time.Time, recheck func(time.Time),
) Placement {
	w := rule.Workload
	t := p.tracks[w]
	if t == nil {
		t = &track{}
		p.tracks[w] = t
	}
	result := Placement{Workload: w}

	state := StatePinned
	att, found := attachments[w]
	switch {
	case found && att.VPC != rule.VPC:
		*t = track{}
		result.State = StateOutsideVPC
		return result
	case found:
		t.missingSince = time.Time{}
		t.key = Key{TableID: att.TableID, Block: att.Block.Masked()}
		t.hasKey = true
	case t.hasKey:
		if t.missingSince.IsZero() {
			t.missingSince = now
		}
		deadline := t.missingSince.Add(AttachmentMissingGrace)
		if !now.Before(deadline) {
			*t = track{}
			result.State = StateUnresolved
			return result
		}
		recheck(deadline)
		state = StateHeld
	default:
		result.State = StateUnresolved
		return result
	}

	active, standby, blocked, picked := p.choose(w, t.key.TableID, holdingShards(shards, rule.Holders), now, recheck)
	if active == "" {
		result.State = StateGap
		result.Blocked = blocked
		return result
	}
	result.Active, result.Standby, result.Key = active, standby, t.key
	result.State = picked
	if state == StateHeld {
		result.State = StateHeld
	}
	return result
}

// usable reports whether this node can send w's flows, whose VRF routing table
// is tableID, to s.
func (p *Placer) usable(s Shard, tableID uint32) bool {
	if s.Alive {
		return true
	}
	return s.Local && p.LocalReady != nil && p.LocalReady(tableID, s.Name)
}

// order is the preference order of the candidates for w: the shards that are
// not NAT64 standbys by rendezvous rank, then the standbys by rendezvous rank.
// Ordinary placement uses a standby only when no other shard can serve, and
// the advertisement of the workload's prefixes orders the same way.
//
// Within each of those two groups a shard that became a candidate less than its
// hold ago (Shard.CandidateSince) comes after every settled one, and those
// recovering are ordered by recovery time, earliest first, then by rank. A
// group whose shards all recovered within sharedRecoveryWindow of each other
// and none of which is settled keeps rank order and settles as one, so a
// reconnect they share moves no workload.
// It is still a candidate, so it takes the workload when the settled ones are
// lost, but a workload that moved off it while it was down does not return
// until the hold has run out. The hold is a function of the published status
// and the clock alone, so a node and the advertisement that call this agree.
// The second result is the earliest instant a shard becomes settled, zero when
// no shard is recovering; the order can change then without an event.
func order(w Workload, shards []Shard, now time.Time, hold time.Duration) ([]Shard, time.Time) {
	ranked := Rank(w, shards)
	out := make([]Shard, 0, len(ranked))
	var settledAt time.Time
	note := func(end time.Time) {
		if settledAt.IsZero() || end.Before(settledAt) {
			settledAt = end
		}
	}
	for _, standby := range []bool{false, true} {
		var group, settled, recovering []Shard
		for _, s := range ranked {
			if s.Standby != standby {
				continue
			}
			group = append(group, s)
			if now.Before(s.recoveryEnd(hold)) {
				recovering = append(recovering, s)
			} else {
				settled = append(settled, s)
			}
		}
		if end, ok := sharedRecovery(group, hold); ok && now.Before(end) {
			// Every candidate recovered together, as when they all reconnected
			// after one API server outage. No shard is better settled than
			// another, so the order is the rank order the workloads were on
			// before, and the group settles as one, whichever hold ends first.
			out = append(out, group...)
			note(end)
			continue
		}
		out = append(out, settled...)
		// The recovering shards queue by recovery time, earliest first, and
		// rank breaks a tie (the sort is stable over the rank order). Ranking
		// them would let a workload bounce between shards whose holds end at
		// different times.
		slices.SortStableFunc(recovering, func(a, b Shard) int {
			return a.CandidateSince.Compare(b.CandidateSince)
		})
		for _, s := range recovering {
			note(s.recoveryEnd(hold))
		}
		out = append(out, recovering...)
	}
	return out, settledAt
}

// sharedRecoveryWindow is how far apart the recovery times of a group's
// shards may be for them to count as one recovery. An API server outage ends
// for every shard within a probe interval or so; shards that flap on their own
// are further apart.
const sharedRecoveryWindow = 30 * time.Second

// sharedRecovery reports whether every shard of a group, at least two, has a
// recovery time and all of them lie within sharedRecoveryWindow of each other.
// It returns the instant the last of their holds ends, which ends the hold for
// all of them. A group with a shard that has no recovery time, or one that
// recovered long before the rest, is not a shared recovery.
func sharedRecovery(group []Shard, hold time.Duration) (time.Time, bool) {
	if len(group) < 2 {
		return time.Time{}, false
	}
	first, last := group[0].CandidateSince, group[0].CandidateSince
	var end time.Time
	for _, s := range group {
		if s.CandidateSince.IsZero() {
			return time.Time{}, false
		}
		if s.CandidateSince.Before(first) {
			first = s.CandidateSince
		}
		if s.CandidateSince.After(last) {
			last = s.CandidateSince
		}
		if e := s.recoveryEnd(hold); e.After(end) {
			end = e
		}
	}
	return end, last.Sub(first) <= sharedRecoveryWindow
}

// choose returns the active and standby shard names for w, the shard that
// heads the order when no shard is usable, and the state the choice amounts to.
//
// The active shard is the first shard in order that is not past its drain limit
// and that this node can use, so a shard this node cannot reach is passed over for the
// next one. The advertisement of the workload's prefixes advertises the first
// shards of the same order, the first at the preferred route preference and the
// others lower, and a dead shard's advertisement is withdrawn, so replies reach
// the best shard the underlay can reach, which is normally the one chosen here.
// A NAT64 standby is taken only when no shard that is not a standby is usable.
// When no shard is usable, active is empty and blocked names the head of the
// order. A shard that is draining counts as not draining until its drain limit
// has passed since its DrainStart, for every workload alike, so one added
// during a drain, or placed after a restart, goes where the others are.
func (p *Placer) choose(
	w Workload, tableID uint32, shards []Shard, now time.Time, recheck func(time.Time),
) (active, standby, blocked string, state State) {
	ranked, settledAt := order(w, shards, now, p.drainLimit)
	if !settledAt.IsZero() {
		recheck(settledAt)
	}
	// nextAfter is the first shard after index i that is not draining.
	nextAfter := func(i int) string {
		for _, s := range ranked[i+1:] {
			if !s.Draining {
				return s.Name
			}
		}
		return ""
	}
	// pick returns the index of the shard to use among the standbys or among
	// the shards that are not, whether it is held on a drain, and -1 for none.
	pick := func(standbyGroup bool) (int, bool) {
		for i, s := range ranked {
			if s.Standby != standbyGroup || !p.usable(s, tableID) {
				continue
			}
			if !s.Draining {
				return i, false
			}
			if deadline := s.DrainStart.Add(s.holdOr(p.drainLimit)); now.Before(deadline) {
				recheck(deadline)
				return i, true
			}
		}
		return -1, false
	}
	for _, standbyGroup := range []bool{false, true} {
		i, held := pick(standbyGroup)
		if i < 0 {
			continue
		}
		switch {
		case held:
			state = StateDraining
		case i == 0:
			state = StatePinned
		default:
			state = StateFailover
		}
		return ranked[i].Name, nextAfter(i), "", state
	}
	if len(ranked) > 0 {
		blocked = ranked[0].Name
	}
	return "", "", blocked, StateGap
}
