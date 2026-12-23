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
}

// Shard is one NAT shard as the placing node sees it.
type Shard struct {
	// Name is the EgressShard's name. It is the shard's identity for ranking,
	// so a consumer that must agree with the node has to use the same names.
	Name string
	// Alive reports that this node can reach the shard: its SID resolves to
	// an uplink neighbor. A shard running on the placing node is not alive
	// for it, since it is never reached over the underlay.
	Alive bool
	// Draining reports spec.drain.
	Draining bool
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
	// StateFailover means the workload is on a later shard of its ranking
	// because the earlier ones are unreachable or unusable.
	StateFailover State = "failover"
	// StateDraining means the workload is held on a draining active shard
	// until the drain limit passes.
	StateDraining State = "draining"
	// StateHeld means the workload's attachment is missing and its previous
	// placement is kept for AttachmentMissingGrace.
	StateHeld State = "held"
	// StateGap means no shard is usable. The workload's flows fall back to
	// ordinary placement.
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
// it is the same for anything that ranks the same set of shards. It does not
// say which shard a node picks: a node skips shards it cannot use, and never
// picks one running on itself. Shards sharing a name are not expected; ties
// fall back to name order.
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

// Placer holds the state placement needs across passes: when each shard began
// draining, and each workload's last placement. It is not safe for concurrent
// use.
//
// All of it is in memory. A galactic-cni restart during a drain loses the time
// each shard began draining, so the drain limit starts again from the first
// pass after the restart. The rows already in the datapath survive, so no flow
// moves because of the restart. This is accepted.
type Placer struct {
	clock      Clock
	drainLimit time.Duration

	drainSince map[string]time.Time
	tracks     map[Workload]*track
}

type track struct {
	active       string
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
// shards is the candidate set: the shards the caller ranks, each marked Alive
// and Draining from this node's view. The caller has already dropped a shard
// that is not Programmed and Ready, has no SID or is being deleted, so such a
// shard is not ranked. Beyond that, a shard that is unreachable or draining is
// kept in the list, so this node's view of its health does not change the
// order, only which shard is picked. A consumer that must agree with the node,
// such as the advertisement of a rule's prefixes, has to rank the same
// candidate set; see the package documentation for the contract and for the
// local-shard exception.
//
// attachments is what this node resolved for the workloads it hosts. Rules for
// the same workload after the first are ignored.
func (p *Placer) Plan(rules []Rule, shards []Shard, attachments map[Workload]Attachment) Plan {
	now := p.clock.Now()
	p.observeDrains(shards, now)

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

// observeDrains records when each shard was first seen draining, and forgets
// shards that stopped draining or left.
func (p *Placer) observeDrains(shards []Shard, now time.Time) {
	seen := make(map[string]bool, len(shards))
	for _, s := range shards {
		if !s.Draining {
			continue
		}
		seen[s.Name] = true
		if _, ok := p.drainSince[s.Name]; !ok {
			p.drainSince[s.Name] = now
		}
	}
	for name := range p.drainSince {
		if !seen[name] {
			delete(p.drainSince, name)
		}
	}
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

	active, standby, picked := p.choose(w, t.active, shards, now, recheck)
	if active == "" {
		t.active = ""
		result.State = StateGap
		return result
	}
	t.active = active
	result.Active, result.Standby, result.Key = active, standby, t.key
	result.State = picked
	if state == StateHeld {
		result.State = StateHeld
	}
	return result
}

// choose returns the active and standby shard names for w, and the state the
// choice amounts to. previous is the shard w was on, which a drain holds it
// on until the drain limit passes.
func (p *Placer) choose(
	w Workload, previous string, shards []Shard, now time.Time, recheck func(time.Time),
) (active, standby string, state State) {
	ranked := Rank(w, shards)
	state = StatePinned
	draining := false
	for i, s := range ranked {
		if active == "" {
			usable := s.Alive && !s.Draining
			if s.Alive && s.Draining && s.Name == previous {
				deadline := p.drainSince[s.Name].Add(p.drainLimit)
				if now.Before(deadline) {
					usable, draining = true, true
					recheck(deadline)
				}
			}
			if !usable {
				continue
			}
			active = s.Name
			if i > 0 {
				state = StateFailover
			}
			continue
		}
		if s.Alive && !s.Draining {
			standby = s.Name
			break
		}
	}
	if draining && active != "" {
		state = StateDraining
	}
	return active, standby, state
}
