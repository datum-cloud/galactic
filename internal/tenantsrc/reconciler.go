// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrc

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
)

// Reason says why an attachment is not eligible for the check, and so for a
// dedicated-egress rule. The values are metric label values.
type Reason string

const (
	// ReasonSelfManagedAddresses means the guest manages its own addresses, so
	// no block was allocated to it.
	ReasonSelfManagedAddresses Reason = "self_managed_addresses"
	// ReasonNoIPv6Block means the attachment has no IPv6 block, as an
	// IPv4-only attachment has none.
	ReasonNoIPv6Block Reason = "no_ipv6_block"
	// ReasonMultipleIPv6Blocks means the attachment advertises more than one
	// IPv6 block, and the check holds one prefix per attachment.
	ReasonMultipleIPv6Blocks Reason = "multiple_ipv6_blocks"
	// ReasonNotAttached means no attachment of that name is on this node.
	ReasonNotAttached Reason = "not_attached"
)

// Reasons lists every Reason, in a stable order.
var Reasons = []Reason{
	ReasonSelfManagedAddresses, ReasonNoIPv6Block, ReasonMultipleIPv6Blocks, ReasonNotAttached,
}

// Attachment is one workload attachment on this node, as the source reports it.
type Attachment struct {
	// VPC and VPCAttachment are the base62 identifiers a rule names the
	// workload by. They stay the same when the workload is replaced.
	VPC           string
	VPCAttachment string
	// HostIfindex is the host-side interface the datapath keys its row by.
	HostIfindex uint32
	// IPv6Blocks are the IPv6 blocks allocated to the attachment.
	IPv6Blocks []netip.Prefix
	// SelfManaged is set when the guest manages its own addresses.
	SelfManaged bool
}

// Source lists the attachments on this node. A failed listing returns an
// error and leaves the table as it was.
type Source interface {
	Attachments(ctx context.Context) ([]Attachment, error)
}

// RuleHolder says whether an attachment holds a dedicated-egress rule. Such an
// attachment is checked in enforce mode whatever the global mode.
type RuleHolder interface {
	HoldsRule(vpc, vpcAttachment string) bool
}

// NoRules is the RuleHolder for a node where no attachment holds a rule.
type NoRules struct{}

// HoldsRule reports false.
func (NoRules) HoldsRule(string, string) bool { return false }

// VPCRuleHolder is a RuleHolder that also names the VPCs a rule is for, whether
// or not the rule's own attachment exists. A rule's exit block is shared by every
// attachment of its VPC on the node, so each of them stays checked in enforce
// mode while any rule names the VPC: deleting or recreating the holder
// attachment never opens a window for the others.
type VPCRuleHolder interface {
	HoldsRuleVPC(vpc string) bool
}

// HoldSeeder is a rule holder that keeps a VPC enforced for a while after the
// last rule naming it goes, and wants to know after a restart which VPCs the
// table already enforces: the rules may have gone while it was down, and the
// shard may still hold their entries. The first pass calls SeedHold with every
// VPC that has an enforced row, and the holder starts a hold for those no rule
// names.
type HoldSeeder interface {
	SeedHold(vpcs []string)
}

// SyncedRuleHolder is a RuleHolder that can say it does not know the rules yet.
// Until it reports true the Reconciler cannot tell which VPCs are rule VPCs. It
// still runs its passes, but writes no row looser than the one the table has: an
// existing row keeps its enforce flag, and a new row follows the global mode
// unless an enforced row of its VPC shows that a rule is in effect.
type SyncedRuleHolder interface {
	RuleHolder
	Synced() bool
}

// Publisher tells the rest of the system which attachments the check covers,
// so whoever programs a dedicated-egress rule can refuse one for an attachment
// the check cannot cover. It is called after every successful pass with every
// attachment the pass saw and must be idempotent.
type Publisher interface {
	Publish(ctx context.Context, statuses []AttachmentStatus) error
}

// Table is the check's maps. *tenantsrcmap.Filter satisfies it.
type Table interface {
	ListBlocks() (map[uint32]tenantsrcmap.Block, error)
	SyncBlocksFrom(observed, desired map[uint32]tenantsrcmap.Block) (tenantsrcmap.SyncResult, error)
	Config() (tenantsrcmap.Config, error)
	SetConfig(tenantsrcmap.Config) error
}

// Eligibility is whether the check covers an attachment.
type Eligibility struct {
	Eligible bool
	// Reason is set when Eligible is false.
	Reason Reason
}

// AttachmentStatus is one attachment as the last pass saw it.
type AttachmentStatus struct {
	VPC           string
	VPCAttachment string
	HostIfindex   uint32
	Eligibility
	// HoldsRule reports the RuleHolder's answer, including for an attachment
	// that is not eligible.
	HoldsRule bool
	// RuleVPC is set when this attachment, or another attachment of its VPC on
	// this node, holds a rule. The exit block a rule's workload is matched by
	// is shared by every attachment of the VPC on the node, so each of them is
	// checked in enforce mode.
	RuleVPC bool
	// Enforced is set when the attachment has a row and the datapath checks it
	// in enforce mode: the state a dedicated-egress rule requires.
	Enforced bool
	// KeptRow is set when the attachment holds a rule and is not eligible
	// now, and the row it had is kept so its traffic stays checked.
	KeptRow bool
	// Mode is the mode the datapath checks the attachment in: the larger of the
	// global mode and enforce for a rule holder. It is off for an attachment
	// with no row.
	Mode tenantsrcmap.Mode
}

// Snapshot is the state after the last successful pass.
type Snapshot struct {
	// Running is false in the snapshot of a check that is configured but not
	// running, which a caller builds with NotRunning.
	Running bool
	// Mode is the global mode this reconciler sets.
	Mode tenantsrcmap.Mode
	// Entries is how many rows the table holds for attachments.
	Entries int
	// Attachments is every attachment the pass saw, sorted by VPC then
	// attachment.
	Attachments []AttachmentStatus
	// LateRows counts, since start, the rows with the enforce flag the pass
	// wrote for a new attachment of an already enforced VPC. galactic-bgp writes
	// them first; a count that grows means it could not, and the attachment's
	// advertisement was visible unmarked meanwhile.
	LateRows uint64
}

// NotRunning is the snapshot of a check that is configured with mode but not
// running, so its mode is still reported.
func NotRunning(mode tenantsrcmap.Mode) Snapshot { return Snapshot{Mode: mode} }

// Result is what one pass changed.
type Result struct {
	Rows        tenantsrcmap.SyncResult
	ModeSet     bool
	Attachments int
}

// Options configure a Reconciler.
type Options struct {
	Settings Settings
	Table    Table
	Source   Source
	// Rules defaults to NoRules.
	Rules RuleHolder
	// Publisher is optional.
	Publisher Publisher
}

// Reconciler keeps the check's table in step with the attachments on a node.
// Reconcile is safe to call from several goroutines, and Eligibility and
// Snapshot from any.
type Reconciler struct {
	opts Options

	passMu sync.Mutex
	// seeded is set once the first pass has told the rule holder which VPCs the
	// table already enforces.
	seeded bool
	// lateRows counts the enforced rows this reconciler wrote for a new
	// attachment of an already enforced VPC; guarded by passMu.
	lateRows uint64
	// written is the rows the last successful table write left in place, which
	// RowsLost compares the table with; guarded by passMu.
	written map[uint32]tenantsrcmap.Block

	mu   sync.RWMutex
	snap Snapshot
	byID map[attachmentID]AttachmentStatus
}

type attachmentID struct{ vpc, attachment string }

// New returns a Reconciler. Table and Source are required.
func New(opts Options) (*Reconciler, error) {
	if opts.Table == nil || opts.Source == nil {
		return nil, errors.New("tenantsrc: a table and an attachment source are required")
	}
	if opts.Rules == nil {
		opts.Rules = NoRules{}
	}
	if !opts.Settings.Mode.Valid() {
		return nil, fmt.Errorf("tenantsrc: invalid mode %s", opts.Settings.Mode)
	}
	return &Reconciler{opts: opts, snap: Snapshot{Running: true, Mode: opts.Settings.Mode}}, nil
}

// eligibility says whether the check covers a. A guest that manages its own
// addresses is never covered, whatever the advertisement carries, so that
// reason comes first.
func eligibility(a Attachment) (netip.Prefix, Eligibility) {
	switch {
	case a.SelfManaged:
		return netip.Prefix{}, Eligibility{Reason: ReasonSelfManagedAddresses}
	case len(a.IPv6Blocks) > 1:
		return netip.Prefix{}, Eligibility{Reason: ReasonMultipleIPv6Blocks}
	case len(a.IPv6Blocks) == 1:
		return a.IPv6Blocks[0], Eligibility{Eligible: true}
	default:
		return netip.Prefix{}, Eligibility{Reason: ReasonNoIPv6Block}
	}
}

// enforcedVPCs returns the VPCs with an enforced row in the table. A row's
// enforce flag is set only on a rule's account, so such a VPC has a rule in
// effect on this node, or had one when the row was written. The first call
// also tells a HoldSeeder rule holder about them.
func (r *Reconciler) enforcedVPCs(attachments []Attachment, have map[uint32]tenantsrcmap.Block) map[string]struct{} {
	vpcs := map[string]struct{}{}
	for _, a := range attachments {
		if row, ok := have[a.HostIfindex]; ok && row.Enforce {
			vpcs[a.VPC] = struct{}{}
		}
	}
	if !r.seeded {
		r.seeded = true
		if seeder, ok := r.opts.Rules.(HoldSeeder); ok {
			list := make([]string, 0, len(vpcs))
			for vpc := range vpcs {
				list = append(list, vpc)
			}
			seeder.SeedHold(list)
		}
	}
	return vpcs
}

// Reconcile runs one pass: it lists the attachments, makes the table hold one
// row per attachment, and then sets the mode if the table's differs. The mode
// comes last so that a switch to enforce finds every row already written, and
// a pass that fails to list never changes the mode.
//
// A row is written before any stale one is removed, so an attachment whose
// block changed is never without a row. An attachment that holds a rule keeps
// the row the table already has for it when it turns ineligible, as a
// BGPAdvertisement not yet written or two blocks seen for a moment do. Only
// the attachment leaving the list removes that row, since a missing row would
// deliver the rule holder's traffic unchecked.
//
// A pass that fails before the table is written leaves the previous Snapshot.
// One that fails to set the mode, or to publish eligibility, keeps its rows and
// new Snapshot and returns the error so the caller retries.
func (r *Reconciler) Reconcile(ctx context.Context) (Result, error) {
	r.passMu.Lock()
	defer r.passMu.Unlock()

	var res Result
	unsynced := false
	if s, ok := r.opts.Rules.(SyncedRuleHolder); ok {
		unsynced = !s.Synced()
	}
	attachments, err := r.opts.Source.Attachments(ctx)
	if err != nil {
		return res, fmt.Errorf("list attachments: %w", err)
	}
	res.Attachments = len(attachments)
	have, err := r.opts.Table.ListBlocks()
	if err != nil {
		return res, err
	}

	enforcedRows := r.enforcedVPCs(attachments, have)

	desired := make(map[uint32]tenantsrcmap.Block, len(attachments))
	statuses := make([]AttachmentStatus, 0, len(attachments))
	holds := make([]bool, len(attachments))
	ruleVPCs := map[string]struct{}{}
	vpcRules, _ := r.opts.Rules.(VPCRuleHolder)
	for i, a := range attachments {
		if holds[i] = r.opts.Rules.HoldsRule(a.VPC, a.VPCAttachment); holds[i] {
			ruleVPCs[a.VPC] = struct{}{}
		}
		if vpcRules != nil && vpcRules.HoldsRuleVPC(a.VPC) {
			ruleVPCs[a.VPC] = struct{}{}
		}
	}
	late := uint64(0)
	for i, a := range attachments {
		block, elig := eligibility(a)
		_, ruleVPC := ruleVPCs[a.VPC]
		old, hadRow := have[a.HostIfindex]
		// Before the rules are known no VPC is known to be a rule VPC, so a row
		// is never made looser: it keeps its flag. A row with none follows the
		// global mode, unless an enforced row of its VPC shows that a rule is in
		// effect, which this attachment must not be the exception to.
		enforce := ruleVPC
		if unsynced && !enforce {
			if hadRow {
				enforce = old.Enforce
			} else {
				_, enforce = enforcedRows[a.VPC]
			}
		}
		st := AttachmentStatus{
			VPC: a.VPC, VPCAttachment: a.VPCAttachment, HostIfindex: a.HostIfindex, Eligibility: elig,
			HoldsRule: holds[i], RuleVPC: ruleVPC,
			Mode: tenantsrcmap.ModeOff,
		}
		switch {
		case a.HostIfindex == 0:
		case elig.Eligible:
			st.Mode = r.opts.Settings.Mode
			if enforce {
				st.Mode = tenantsrcmap.ModeEnforce
			}
			desired[a.HostIfindex] = tenantsrcmap.Block{Prefix: block, Enforce: enforce}
			// An enforced VPC's new attachment that has no enforced row yet is
			// one galactic-bgp should have written before it attached the
			// egress program, as an older plugin, a failed write or a missing
			// map leaves to this pass.
			if _, vpcEnforced := enforcedRows[a.VPC]; enforce && vpcEnforced && (!hadRow || !old.Enforce) {
				late++
			}
		case enforce && hadRow:
			st.Mode = tenantsrcmap.ModeEnforce
			st.KeptRow = true
			desired[a.HostIfindex] = tenantsrcmap.Block{Prefix: old.Prefix, Enforce: true}
		}
		_, hasRow := desired[a.HostIfindex]
		st.Enforced = hasRow && st.Mode == tenantsrcmap.ModeEnforce
		statuses = append(statuses, st)
	}

	// Only rows read at the start of the pass may be removed: galactic-bgp
	// writes a new neighbour's row at any time, and a pass that decided before
	// it must not delete it.
	res.Rows, err = r.opts.Table.SyncBlocksFrom(have, desired)
	if err != nil {
		return res, err
	}

	r.written = desired

	slices.SortFunc(statuses, func(a, b AttachmentStatus) int {
		if a.VPC != b.VPC {
			return strings.Compare(a.VPC, b.VPC)
		}
		return strings.Compare(a.VPCAttachment, b.VPCAttachment)
	})
	byID := make(map[attachmentID]AttachmentStatus, len(statuses))
	for _, st := range statuses {
		byID[attachmentID{st.VPC, st.VPCAttachment}] = st
	}
	r.lateRows += late
	r.mu.Lock()
	r.snap = Snapshot{
		Running: true, Mode: r.opts.Settings.Mode, Entries: len(desired), Attachments: statuses, LateRows: r.lateRows,
	}
	r.byID = byID
	r.mu.Unlock()

	cfg, err := r.opts.Table.Config()
	if err != nil {
		return res, err
	}
	if cfg.Mode != r.opts.Settings.Mode {
		next := tenantsrcmap.Config{Mode: r.opts.Settings.Mode, Generation: cfg.Generation + 1}
		if err := r.opts.Table.SetConfig(next); err != nil {
			return res, err
		}
		res.ModeSet = true
	}

	if r.opts.Publisher != nil {
		if err := r.opts.Publisher.Publish(ctx, slices.Clone(statuses)); err != nil {
			return res, fmt.Errorf("publish eligibility: %w", err)
		}
	}
	return res, nil
}

// RowsLost reports whether the table no longer holds a row the last pass wrote,
// or holds it changed, as after a row was removed from the live map. No event
// reports that, and until a pass writes the row again the attachment's
// advertisement still says the source address is checked, so the caller probes
// with this and runs a pass when it is true. Before the first pass nothing was written, so
// nothing is lost.
func (r *Reconciler) RowsLost() (bool, error) {
	r.passMu.Lock()
	defer r.passMu.Unlock()
	if len(r.written) == 0 {
		return false, nil
	}
	have, err := r.opts.Table.ListBlocks()
	if err != nil {
		return false, err
	}
	for ifindex, want := range r.written {
		if got, ok := have[ifindex]; !ok || got != want {
			return true, nil
		}
	}
	return false, nil
}

// Eligibility reports whether the check covers the attachment, from the last
// successful pass. An attachment that pass did not see is not eligible, so a
// caller that asks before the first pass, or about a workload not on this node,
// is refused rather than let through.
func (r *Reconciler) Eligibility(vpc, vpcAttachment string) Eligibility {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if st, ok := r.byID[attachmentID{vpc, vpcAttachment}]; ok {
		return st.Eligibility
	}
	return Eligibility{Reason: ReasonNotAttached}
}

// Snapshot returns the state after the last successful pass. The caller may
// keep it.
func (r *Reconciler) Snapshot() Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.snap
	s.Attachments = slices.Clone(s.Attachments)
	return s
}
