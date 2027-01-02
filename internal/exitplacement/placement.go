// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitplacement

import (
	"cmp"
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

	// DefaultDrainLimit and MaxDrainLimit bound the drain hold that the NAT
	// shard publishes (status.drainHold) for the hashed pool. Dedicated egress
	// no longer reads a drain: a draining local shard keeps serving its rules.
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

// Shard is a NAT shard that runs on the placing node. Dedicated egress places a
// workload only on such a shard, so the placing node passes no other.
type Shard struct {
	// Name is the EgressShard's name.
	Name string
	// Local reports that the shard runs on the placing node. Such a shard is
	// usable for a workload only when Placer.LocalReady says the workload's VRF
	// has a ready path into it.
	Local bool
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
	// StatePinned means the workload is on this node's own shard.
	StatePinned State = "pinned"
	// StateHeld means the workload's attachment is missing and its previous
	// placement is kept for AttachmentMissingGrace.
	StateHeld State = "held"
	// StateGap means the node has a local shard but it cannot serve the
	// workload: it is not a candidate, does not hold the rule, or the workload's
	// VRF has no ready path into it. The workload's flows fall back to ordinary
	// placement.
	StateGap State = "gap"
	// StateOutsideVPC means the attachment belongs to a VPC other than the
	// rule's.
	StateOutsideVPC State = "outside_vpc"
	// StateUnresolved means the rule's attachment is not on this node.
	StateUnresolved State = "unresolved"
	// StateNotApplicable means dedicated egress does not apply on this node: it
	// does not run ordered egress mode, or it has no local NAT shard. The
	// placement carries the reason, and no shard of another node is used.
	StateNotApplicable State = "not_applicable"
)

// States lists every State, for reporting a count of each.
var States = []State{
	StatePinned, StateHeld, StateGap, StateOutsideVPC, StateUnresolved, StateNotApplicable,
}

// Placement is one workload's result.
type Placement struct {
	Workload Workload
	State    State
	// Active names the local shard the workload is placed on. Empty for a
	// state with no entry.
	Active string
	// Blocked names the local shard that could not serve the workload, in
	// StateGap. Empty when the node has no candidate shard.
	Blocked string
	// Reason says why dedicated egress does not apply, in StateNotApplicable.
	Reason string
	// Key is the datapath key, valid when Active is set.
	Key Key
}

// Plan is the result of one pass.
type Plan struct {
	// Placements has one element per rule, ordered by workload.
	Placements []Placement
	// Entries maps each datapath key to the name of the local shard its
	// workload's flows go to. A workload in a state with no entry has none.
	Entries map[Key]string
	// Recheck is the earliest instant at which the plan can change with no
	// event: an attachment grace running out. Zero when there is none.
	Recheck time.Time
}

// ValidateDrainLimit refuses a drain limit that is not positive or exceeds
// MaxDrainLimit.
func ValidateDrainLimit(d time.Duration) error {
	if d < time.Second || d > MaxDrainLimit {
		return fmt.Errorf("dedicated egress drain limit must be between 1s and %s, got %s", MaxDrainLimit, d)
	}
	return nil
}

// Placer holds the state placement needs across passes: each workload's
// attachment placement. It is not safe for concurrent use.
type Placer struct {
	// LocalReady, when set, says whether the VRF routing table tableID has a
	// ready path into the shard of that name, which runs on this node. It is
	// what makes a local shard usable; without it none is.
	LocalReady func(tableID uint32, shard string) bool
	// NotApplicable, when not empty, says dedicated egress does not apply on
	// this node and why. The caller sets it before each Plan: the node does not
	// run ordered egress mode, or it has no local NAT shard. Every workload
	// that holds a rule and is attached here is then StateNotApplicable with
	// this text as its reason, and gets no entry.
	NotApplicable string

	clock  Clock
	tracks map[Workload]*track
}

type track struct {
	key          Key
	hasKey       bool
	missingSince time.Time
}

// NewPlacer returns a Placer. A nil clock means SystemClock.
func NewPlacer(clock Clock) *Placer {
	if clock == nil {
		clock = SystemClock{}
	}
	return &Placer{clock: clock, tracks: map[Workload]*track{}}
}

// Plan places every rule's workload.
//
// shards is the node's own shards that are candidates: the caller has already
// dropped a shard that its published status rules out (not Programmed and
// Ready, no SID, being deleted, cannot serve a class the node routes). The
// workload is placed on the first of them that holds its rule and that the
// workload's VRF has a ready path into. Drain is not read: a draining local
// shard keeps serving its rules. When none is usable the workload is a gap and
// its flows fall back to ordinary placement. No shard of another node is ever
// used.
//
// attachments is what this node resolved for the workloads it hosts. Rules for
// the same workload after the first are ignored.
func (p *Placer) Plan(rules []Rule, shards []Shard, attachments map[Workload]Attachment) Plan {
	now := p.clock.Now()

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

	if p.NotApplicable != "" {
		result.State, result.Reason = StateNotApplicable, p.NotApplicable
		return result
	}

	active, blocked := p.choose(t.key.TableID, shards, rule.Holders)
	if active == "" {
		result.State = StateGap
		result.Blocked = blocked
		return result
	}
	result.Active, result.Key = active, t.key
	result.State = StatePinned
	if state == StateHeld {
		result.State = StateHeld
	}
	return result
}

// choose returns the first local shard, in name order, that holds the rule and
// that the workload's VRF, tableID, has a ready path into. Name order makes the
// pick the same on every pass whatever order the caller lists the shards in,
// which matters when two shards run on one node. When none is usable it
// returns no active shard and, as blocked, the first local shard that holds the
// rule or else the first local shard, or empty when there is none.
func (p *Placer) choose(tableID uint32, shards []Shard, holders map[string]struct{}) (active, blocked string) {
	shards = slices.SortedFunc(slices.Values(shards), func(a, b Shard) int { return cmp.Compare(a.Name, b.Name) })
	for _, s := range shards {
		if !s.Local {
			continue
		}
		if blocked == "" {
			blocked = s.Name
		}
		if _, holds := holders[s.Name]; !holds {
			continue
		}
		if p.LocalReady != nil && p.LocalReady(tableID, s.Name) {
			return s.Name, ""
		}
		blocked = s.Name
	}
	return "", blocked
}
