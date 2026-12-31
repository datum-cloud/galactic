// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

// Event reasons. Each event names the tenant, the rule and the prefix.
const (
	EventAddressApplied   = "ExitAddressApplied"
	EventAddressDraining  = "ExitAddressDraining"
	EventAddressRemoved   = "ExitAddressRemoved"
	EventAddressSuspended = "ExitAddressSuspended"
)

// maxEventNote is the longest note an event can carry; the API server rejects a
// longer one. A change of more prefixes than fit lists as many as do and counts
// the rest. The log has the full list.
const maxEventNote = 1024

// Rule is one rule's entries as the control loop hands them to the table.
type Rule struct {
	ID     uint32
	Blocks []natmap.ExitBlock

	// Prefixes are the rule's allow-list prefixes and Suspended the ones an
	// operator cut off, each inside or equal to one of Prefixes. A suspended
	// prefix is written as an entry of the rule that carries the datapath's
	// suspended flag, so a flow that selects it is refused rather than sent
	// from the shared address.
	Prefixes  []netip.Prefix
	Suspended []netip.Prefix

	// IPv6Bases are the rule's /96 bases for IPv6 exit addresses, in the
	// order the spec lists them: the first whose address falls in Prefixes
	// wins. The table writes them with the rest of the rule in one Put. A rule
	// with none sends its IPv6 flows from the shared address.
	IPv6Bases []netip.Prefix
}

// Table is the part of natmap.ExitTables the control loop uses.
type Table interface {
	Put(rule Rule, drain time.Duration) error
	Remove(id uint32) error
	Reap() (int, error)
	ReapSessions() (int, error)
	Held() (map[uint32][]netip.Prefix, error)
	// HeldRules returns the blocks, suspensions and bases each rule holds, so a
	// rule adopted after a restart can be written in part.
	HeldRules() (map[uint32]natmap.HeldRule, error)
	// Draining returns the time each draining prefix has left to claim replies.
	Draining() (map[netip.Prefix]time.Duration, error)
}

// Shard is this node's EgressShard as the loop needs it.
type Shard struct {
	Name      string
	Namespace string
	// UID owns what the shard advertises, so deleting the shard deletes it.
	UID    types.UID
	Labels map[string]string

	// Programmed is set once the datapath translates with the shard's
	// identity. ServesIPv4 and ServesIPv6 say which families that identity has
	// a masquerade address for, and TenantArg is the Argument in the shard's
	// SID, the tenant_arg of packets that reach the shard over the fabric.
	Programmed bool
	// DedicatedDisabled is the shard's dedicated egress gate, from
	// spec.disableDedicatedEgress; see gate.go.
	DedicatedDisabled bool
	// Node is the node the shard runs on, spec.targetRef.name. A shard serves
	// only the rules whose workload is on this node, so the entries sit on the
	// shard the workload's own node reaches without leaving it.
	Node string
	// ClassGap is the message of the shard's NodeClassesServed condition when it
	// is False: the node routes a translation class the shard does not
	// translate, so no workload on the node is placed on the shard. Empty when
	// the condition is True or absent.
	ClassGap   string
	ServesIPv4 bool
	ServesIPv6 bool
	TenantArg  uint16
}

// ShardSource returns this node's EgressShard, and false when there is none
// yet.
type ShardSource interface {
	Shard(ctx context.Context) (Shard, bool, error)
}

// Options configures a Controller.
type Options struct {
	Client   client.Client
	Table    Table
	Shards   ShardSource
	Recorder events.EventRecorder
	// Advertiser, when set, advertises the exit prefixes the shard serves into
	// the fabric. Nil turns the advertisement off.
	Advertiser Advertiser

	// Drain is how long a removed prefix keeps claiming replies. It must not
	// exceed the table's drain limit.
	Drain time.Duration
	// Grace is how long a rule keeps its entries while its workload's
	// attachment is missing, such as between a replacement's delete and
	// create.
	Grace time.Duration
	// NodeEgressMode is the egress mode of galactic-cni on this node. In hashed
	// mode the node places no dedicated egress workload on the shard, so the
	// shard holds no rule and says so on the rules of its node's workloads.
	// Empty means ordered.
	NodeEgressMode config.EgressMode
	// Now is the clock; nil reads the system clock.
	Now func() time.Time
}

// ruleState is what this shard holds for one rule. It indexes the table by
// rule, so a change to one rule touches only that rule's entries.
type ruleState struct {
	id         uint32
	programmed bool
	obj        *bgpv1alpha1.EgressExitRule
	fp         string
	prefixes   map[netip.Prefix]struct{}
	generation int64
	v4, v6     int32
	suspended  int32
	cut        map[netip.Prefix]struct{}
	// written is set once this process wrote the rule's entries, so prefixes,
	// cut and draining describe the table and not a rule adopted after a restart
	// whose suspensions are not known yet.
	written bool
	// draining holds each prefix the operator removed from the rule, until its
	// drain deadline. The table keeps it claiming replies until then, so the
	// shard keeps advertising it.
	draining   map[netip.Prefix]time.Time
	graceUntil time.Time
	// refused is the reason the rule was last refused, by the table or by a
	// check, so a refusal is evented once and not on every retry.
	refused string
	// blocks and allow are the workload blocks and the allow-list last written
	// to the table. A held rule is updated from them while its workload is not
	// resolved.
	blocks []natmap.ExitBlock
	allow  []netip.Prefix
	// bases are the IPv6 bases last written, held with the allow-list.
	bases []netip.Prefix
	// peer is the VPC and node the rule's workload was last resolved to, which
	// the peer check keeps using while the workload's attachment is gone.
	peer peerRef
}

// drainDeadline is when a prefix the shard released stops draining and the
// table can reap it. The table stamps its own deadline from its own clock while
// Put runs, so the loop's deadline can fall just before it; a reap that finds
// nothing is tried again a few times before the deadline is dropped.
type drainDeadline struct {
	at    time.Time
	tries int
}

const (
	reapRetryAfter = time.Second
	reapRetries    = 5
)

// Controller programs a shard's exit tables from the rules that select it.
type Controller struct {
	opt Options

	states  map[types.NamespacedName]*ruleState
	ids     map[uint32]bool
	drains  []drainDeadline
	adopted bool
	synced  bool
	// unmarked is when each peer advertisement was first seen without a
	// source-check mark, which bounds the grace a new neighbour gets.
	unmarked map[string]time.Time
	// advRecheck is the next lease renewal of the advertisement.
	advRecheck time.Time
	// fence is the set of platform addresses a rule's prefixes must not overlap,
	// read at the start of each pass.
	fence *platformFence
	// advertised is set when a pass reached the advertisement. lastShard and
	// lastRanks are what the last good pass advertised, which a pass that fails
	// first renews; see renewAdvertisements.
	advertised bool
	lastShard  Shard
	lastRanks  [][]netip.Prefix

	kickCh chan struct{}
}

// New returns a Controller.
func New(opt Options) *Controller {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Recorder == nil {
		opt.Recorder = &events.FakeRecorder{}
	}
	return &Controller{
		opt: opt, states: map[types.NamespacedName]*ruleState{}, ids: map[uint32]bool{},
		unmarked: map[string]time.Time{},
		kickCh:   make(chan struct{}, 1),
	}
}

// Result is what one pass asks of its caller.
type Result struct {
	// Synced is set once the shard has processed every rule at least once.
	Synced bool
	// Retry is set when a table or API write failed, which no event reports
	// clearing.
	Retry bool
	// Next, when not zero, is the earliest grace or drain deadline.
	Next time.Time
}

// outcome is one rule's result in a pass.
type outcome struct {
	selected   bool
	applied    bool
	reason     string
	message    string
	generation int64
	v4, v6     int32
	suspended  int32
	resolved   *bgpv1alpha1.EgressExitRuleResolved
	conds      []metav1.Condition
	// node is the node the rule's workload is on, when this pass resolved it.
	node string
	// gateOff is set when every shard that selects the rule has the gate off;
	// see allSelectingGated.
	gateOff bool
	// notApplicable is the reason the rule cannot apply to its workload on any
	// shard, or empty: ReasonNoLocalShard when the workload is resolved to a
	// node and no shard the rule selects runs there (see noLocalShard), and
	// ReasonHashedEgressMode when this shard is on that node and the node runs
	// hashed egress mode.
	notApplicable string
}

func (c *Controller) alloc() (uint32, error) {
	for id := range natprog.ExitMaxRules {
		if !c.ids[id] {
			c.ids[id] = true
			return id, nil
		}
	}
	return 0, errors.New("every rule identifier of the datapath is in use")
}

// event records one change of one rule as one event that lists every prefix of
// the change. client-go folds events of the same object, reason and action into
// one series and keeps only the first note, so one event per prefix would
// record a single prefix of a multi-prefix change.
func (c *Controller) event(r *bgpv1alpha1.EgressExitRule, reason string, prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		return
	}
	sorted := slices.SortedFunc(slices.Values(prefixes), func(a, b netip.Prefix) int {
		if x := a.Addr().Compare(b.Addr()); x != 0 {
			return x
		}
		return a.Bits() - b.Bits()
	})
	list := make([]string, len(sorted))
	for i, p := range sorted {
		list[i] = p.String()
	}
	all := strings.Join(list, ",")
	sum := sha256.Sum256([]byte(all))
	digest := hex.EncodeToString(sum[:4])
	head := fmt.Sprintf("tenant=%s rule=%s/%s prefixes=", r.Spec.TenantRef.Name, r.Namespace, r.Name)
	note := all
	if room := maxEventNote - len(head); len(note) > room {
		// Cut at a whole prefix, leaving room for the count.
		suffix := fmt.Sprintf(" and %d more", len(list))
		keep := room - len(suffix)
		cut := strings.LastIndex(note[:max(keep, 0)], ",")
		if cut < 0 {
			cut = 0
		}
		shown := strings.Count(note[:cut], ",") + 1
		if cut == 0 {
			shown = 0
		}
		note = note[:cut] + fmt.Sprintf(" and %d more", len(list)-shown)
		slog.Info("Exit rule event lists more prefixes than an event note holds", "rule", r.Namespace+"/"+r.Name,
			"reason", reason, "digest", digest, "prefixes", all)
	}
	// The recorder folds events of one object, reason and action into one series
	// that keeps the first note. The digest of the whole list in the action
	// makes every different change its own event.
	action := strings.TrimPrefix(reason, "ExitAddress") + "-" + digest
	c.opt.Recorder.Eventf(r, nil, corev1.EventTypeNormal, reason, action, "%s%s", head, note)
}

func setOf(p []netip.Prefix) map[netip.Prefix]struct{} {
	m := make(map[netip.Prefix]struct{}, len(p))
	for _, x := range p {
		m[x] = struct{}{}
	}
	return m
}

func sortedKeys(m map[netip.Prefix]struct{}) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if x := out[i].Addr().Compare(out[j].Addr()); x != 0 {
			return x < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

// desiredPrefixes returns the exit prefixes to program, which are the
// allow-lists, the suspended prefixes, and the counts of IPv4 and IPv6 entries
// in the allow-lists. A suspended prefix is written as its own flagged entry.
func desiredPrefixes(r *bgpv1alpha1.EgressExitRule) (want, suspended []netip.Prefix, v4n, v6n int32) {
	for _, s := range r.Spec.SuspendedPrefixes {
		if p, err := netip.ParsePrefix(string(s)); err == nil {
			suspended = append(suspended, p.Masked())
		}
	}
	v4, v6 := allowList(r)
	set := setOf(append(slices.Clone(v4), v6...))
	for p := range set {
		if p.Addr().Is4() {
			v4n++
		} else {
			v6n++
		}
	}
	return sortedKeys(set), suspended, v4n, v6n
}

// desiredBases returns the rule's IPv6 bases in spec order. The order is part
// of the rule: the first base whose address is allowed wins, so it is never
// sorted. The API admits only masked /96 prefixes, so an entry that does not
// parse is skipped, and the table validates what is left.
func desiredBases(r *bgpv1alpha1.EgressExitRule) []netip.Prefix {
	var out []netip.Prefix
	for _, b := range r.Spec.IPv6Bases {
		if p, err := netip.ParsePrefix(string(b)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// hasIPv6 reports whether the prefixes hold one of the IPv6 family.
func hasIPv6(prefixes []netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Addr().Is6() })
}

func fingerprint(want, suspended []netip.Prefix, blocks []natmap.ExitBlock, bases []netip.Prefix) string {
	h := sha256.New()
	for _, p := range want {
		_, _ = fmt.Fprintln(h, p)
	}
	_, _ = fmt.Fprintln(h, "--")
	for _, p := range suspended {
		_, _ = fmt.Fprintln(h, "suspended", p)
	}
	_, _ = fmt.Fprintln(h, "--")
	for _, b := range blocks {
		_, _ = fmt.Fprintln(h, b.EncapSrc, b.TenantArg, b.Block)
	}
	_, _ = fmt.Fprintln(h, "--")
	for _, b := range bases {
		_, _ = fmt.Fprintln(h, "base", b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// exitBlocks returns the entries one workload needs: for each private block,
// one with the shard's own tenant argument, for packets that arrive over the
// fabric, and one with the VPC's, for packets that arrive on a pair's NAT end.
func exitBlocks(wl workload, shard Shard) []natmap.ExitBlock {
	var out []natmap.ExitBlock
	for _, b := range wl.Blocks {
		out = append(out, natmap.ExitBlock{EncapSrc: wl.EncapSrc, TenantArg: shard.TenantArg, Block: b})
		if wl.Argument != shard.TenantArg {
			out = append(out, natmap.ExitBlock{EncapSrc: wl.EncapSrc, TenantArg: wl.Argument, Block: b})
		}
	}
	return out
}

// drop removes every entry the shard holds for the rule at once, which is how
// a rule that no longer applies stops: the shard is not selected, the rule
// conflicts, its workload is gone or unchecked, or it was deleted.
func (c *Controller) drop(key types.NamespacedName, st *ruleState) error {
	if st == nil || !st.programmed {
		return nil
	}
	if err := c.opt.Table.Remove(st.id); err != nil {
		return fmt.Errorf("remove rule %s: %w", key, err)
	}
	c.event(st.obj, EventAddressRemoved, sortedKeys(st.prefixes))
	c.ids[st.id] = false
	st.programmed, st.fp, st.prefixes, st.graceUntil, st.cut = false, "", nil, time.Time{}, nil
	st.written, st.draining = false, nil
	st.blocks, st.allow, st.bases = nil, nil, nil
	st.v4, st.v6, st.suspended = 0, 0, 0
	return nil
}

func classify(err error) string {
	switch {
	case errors.Is(err, natmap.ErrExitBudgetSum):
		return ReasonBudgetExceeded
	case errors.Is(err, natmap.ErrExitConflict):
		return ReasonAddressInUse
	case errors.Is(err, natmap.ErrExitReserved):
		return ReasonCoversNodeAddress
	case errors.Is(err, errPlatformAddress):
		return ReasonCoversPlatformAddress
	}
	return ReasonWriteFailed
}

// apply writes a rule's entries as one unit and records the result in st.
func (c *Controller) apply(r *bgpv1alpha1.EgressExitRule, st *ruleState, wl workload, shard Shard,
) (out outcome, retry bool) {
	want, suspended, v4n, v6n := desiredPrefixes(r)
	out = outcome{selected: true, generation: st.generation, v4: st.v4, v6: st.v6, suspended: st.suspended}

	// The table limits the allow-list and the suspensions apart, so each is
	// counted on its own: a suspension does not use up an entry of the allow-list.
	nSuspended := len(setOf(suspended))
	if len(want) > natmap.ExitMaxPrefixes || nSuspended > natmap.ExitMaxSuspended {
		out.reason = ReasonTooManyEntries
		if len(want) > natmap.ExitMaxPrefixes {
			out.message = fmt.Sprintf("%d allowed prefixes exceed the limit of %d; the update was refused as a whole",
				len(want), natmap.ExitMaxPrefixes)
		} else {
			out.message = fmt.Sprintf("%d suspended prefixes exceed the limit of %d; the update was refused as a whole",
				nSuspended, natmap.ExitMaxSuspended)
		}
		// A refused update must not hold back what tightens the rule, so the
		// removals and the suspensions inside the entries held are written to them.
		// A later pass finds nothing left to write, so the note also follows from
		// the suspensions the table already holds.
		if note := c.holdUpdate(r, st).note(true); note != "" {
			out.v4, out.v6, out.suspended = st.v4, st.v6, st.suspended
			out.message += "; " + note
		}
		return out, false
	}

	blocks := exitBlocks(wl, shard)
	bases := desiredBases(r)
	fp := fingerprint(want, suspended, blocks, bases)
	// The fence is checked on every pass, not only when the rule changes: a shard
	// created later can come to own an address the rule already holds.
	err := c.fence.check(want)
	if err == nil && st.programmed && st.fp == fp {
		st.generation, st.graceUntil, st.refused = r.Generation, time.Time{}, ""
		return outcome{selected: true, applied: true, reason: ReasonApplied, generation: r.Generation,
			v4: st.v4, v6: st.v6, suspended: st.suspended}, false
	}

	if err == nil {
		err = c.put(r, st, blocks, want, suspended, bases, v4n, v6n)
	}
	if err != nil {
		out.reason, out.message = classify(err), err.Error()
		// The entries the shard holds stay in place and are reported with the
		// counts of out, so the shard stays a holder of the rule
		// (exitplacement.RuleHolders) although the rule is not applied.
		c.refusal(r, st, out.reason, err.Error())
		// A refused write must not hold back what tightens the rule: the
		// prefixes the operator removed or cut off are written on their own,
		// with everything else as the table holds it.
		if note := c.holdUpdate(r, st).note(false); note != "" {
			out.v4, out.v6, out.suspended = st.v4, st.v6, st.suspended
			out.message += "; " + note
		}
		return out, true
	}
	st.refused = ""
	st.fp = fp
	st.generation, st.graceUntil = r.Generation, time.Time{}
	return outcome{selected: true, applied: true, reason: ReasonApplied, generation: r.Generation,
		v4: v4n, v6: v6n, suspended: st.suspended}, false
}

// refusal raises one warning event when the table refuses a rule for a reason
// it did not refuse it for last time, so a retry loop does not repeat it.
func (c *Controller) refusal(r *bgpv1alpha1.EgressExitRule, st *ruleState, reason, msg string) {
	if st.refused != reason {
		// The message is in the action's digest, so a refusal that names other
		// attachments is its own event, not a fold into the first note.
		sum := sha256.Sum256([]byte(msg))
		c.opt.Recorder.Eventf(r, nil, corev1.EventTypeWarning, reason, "Refused-"+hex.EncodeToString(sum[:4]),
			"tenant=%s rule=%s/%s: %s", r.Spec.TenantRef.Name, r.Namespace, r.Name, msg)
	}
	st.refused = reason
}

// selectingShards returns the names of the shards that serve the rule: those
// the rule's selector matches and, once the workload is resolved to a node
// (node is not empty), that run on that node. Applied is true only when each of
// them has reported.
func selectingShards(r *bgpv1alpha1.EgressExitRule, own Shard, shards []bgpv1alpha1.EgressShard, node string) []string {
	sel, err := metav1.LabelSelectorAsSelector(&r.Spec.ShardSelector)
	if err != nil {
		return nil
	}
	set := map[string]struct{}{}
	if selects(r, own) && !own.DedicatedDisabled && (node == "" || own.Node == node) {
		set[own.Name] = struct{}{}
	}
	for i := range shards {
		// A shard with the gate off holds no rule, so the rule does not wait on it.
		if shards[i].Spec.DisableDedicatedEgress || !sel.Matches(labels.Set(shards[i].Labels)) {
			continue
		}
		if node != "" && shards[i].Spec.TargetRef.Name != node {
			continue
		}
		set[shards[i].Name] = struct{}{}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// notApplicableReason is why the rule cannot apply to its workload on this
// shard's node, or empty. A hashed-mode node, which holds no rule, says so on
// the rule of a workload on that node. A workload on a node with no shard the
// rule selects has nowhere to apply.
func (c *Controller) notApplicableReason(
	r *bgpv1alpha1.EgressExitRule, own Shard, shards []bgpv1alpha1.EgressShard, out outcome,
) string {
	if out.node == "" {
		return ""
	}
	if c.opt.NodeEgressMode == config.EgressModeHashed && out.node == own.Node && selects(r, own) &&
		!own.DedicatedDisabled {
		return ReasonHashedEgressMode
	}
	if noLocalShard(r, own, shards, out.node) {
		return ReasonNoLocalShard
	}
	return ""
}

// noLocalShard reports whether the rule's workload is on node and no shard the
// rule's selector matches runs there, so the rule has nowhere to apply.
func noLocalShard(r *bgpv1alpha1.EgressExitRule, own Shard, shards []bgpv1alpha1.EgressShard, node string) bool {
	if node == "" {
		return false
	}
	sel, err := metav1.LabelSelectorAsSelector(&r.Spec.ShardSelector)
	if err != nil {
		return false
	}
	if own.Node == node && selects(r, own) {
		return false
	}
	for i := range shards {
		if shards[i].Spec.TargetRef.Name == node && sel.Matches(labels.Set(shards[i].Labels)) {
			return false
		}
	}
	return true
}

func selects(r *bgpv1alpha1.EgressExitRule, shard Shard) bool {
	sel, err := metav1.LabelSelectorAsSelector(&r.Spec.ShardSelector)
	if err != nil {
		return false
	}
	return sel.Matches(labels.Set(shard.Labels))
}

// Sync runs one pass: it reads every rule, programs those that select this
// shard, removes what the others and the deleted ones held, and reports each
// rule's per-shard status.
func (c *Controller) Sync(ctx context.Context) (Result, error) {
	c.advertised = false
	res, err := c.syncPass(ctx)
	if err != nil && !c.advertised {
		// The pass failed on a read before it reached the advertisement: keep what
		// is advertised alive from the last good desired set.
		c.renewAdvertisements(ctx)
		res.Next = c.next()
	}
	return res, err
}

func (c *Controller) syncPass(ctx context.Context) (Result, error) {
	now := c.opt.Now()
	var res Result
	shard, ok, err := c.opt.Shards.Shard(ctx)
	if err != nil {
		return res, fmt.Errorf("read this node's EgressShard: %w", err)
	}
	if !ok || !shard.Programmed {
		c.reportSynced(ctx, shard, ok, false, bgpv1alpha1.RulesSyncedReasonSyncing,
			"this shard has no programmed identity yet")
		// A shard with no identity is no candidate, so it advertises nothing.
		c.withdrawAdvertisements(ctx, shard)
		return res, nil
	}
	// The gate is read with the shard, so a change reaches the advertisements
	// before anything that can fail below.
	var errs []error
	if shard.DedicatedDisabled {
		// A gated shard holds no rule, so no neighbour's grace is running.
		clear(c.unmarked)
		if err := c.withdrawGated(ctx, shard); err != nil {
			errs = append(errs, err)
			res.Retry = true
		}
	}
	c.reportGate(ctx, shard)
	if !c.synced {
		c.reportSynced(ctx, shard, ok, false, bgpv1alpha1.RulesSyncedReasonSyncing, "the first pass has not finished")
	}

	var list bgpv1alpha1.EgressExitRuleList
	if err := c.opt.Client.List(ctx, &list); err != nil {
		c.reportSynced(ctx, shard, ok, false, bgpv1alpha1.RulesSyncedReasonSyncFailed, err.Error())
		return res, fmt.Errorf("list EgressExitRules: %w", err)
	}
	rules := make([]*bgpv1alpha1.EgressExitRule, 0, len(list.Items))
	for i := range list.Items {
		if list.Items[i].DeletionTimestamp.IsZero() {
			rules = append(rules, &list.Items[i])
		}
	}
	sortByAge(rules)
	conflicts := findConflicts(rules)

	if !c.adopted {
		if err := c.adopt(rules); err != nil {
			c.reportSynced(ctx, shard, ok, false, bgpv1alpha1.RulesSyncedReasonSyncFailed, err.Error())
			return res, err
		}
	}

	var shardList bgpv1alpha1.EgressShardList
	if err := c.opt.Client.List(ctx, &shardList); err != nil {
		return res, fmt.Errorf("list EgressShards: %w", err)
	}
	fence, err := loadFence(ctx, c.opt.Client, shardList.Items)
	if err != nil {
		return res, err
	}
	c.fence = fence
	liveShards := map[string]bool{shard.Name: true}
	for i := range shardList.Items {
		liveShards[shardList.Items[i].Name] = true
	}

	outcomes := make(map[types.NamespacedName]outcome, len(rules))
	live := map[types.NamespacedName]bool{}
	for _, r := range rules {
		live[keyOf(r)] = true
	}
	// Deleted rules go first, so the addresses they held are free for a rule
	// that takes them over in the same pass.
	for key, st := range c.states {
		if live[key] {
			continue
		}
		if err := c.drop(key, st); err != nil {
			errs = append(errs, err)
			res.Retry = true
			continue
		}
		delete(c.states, key)
	}
	// Every drop of the pass runs before the first Put, so a rule that takes an
	// address another rule held, an older rule edited over a newer one, finds
	// it free in the same pass. Among the Puts, those that only release
	// addresses go first.
	var puts []*pending
	peers := &peerChecker{list: c.peerLister(shard.Namespace), unmarked: c.unmarked, now: now}
	for _, r := range rules {
		key := keyOf(r)
		out, p, retry := c.process(ctx, r, shard, conflicts[key], now, peers)
		res.Retry = res.Retry || retry
		outcomes[key] = out
		if p != nil {
			puts = append(puts, p)
		}
	}
	slices.SortStableFunc(puts, func(a, b *pending) int {
		switch {
		case a.shrinks == b.shrinks:
			return 0
		case a.shrinks:
			return -1
		}
		return 1
	})
	for _, p := range puts {
		key := keyOf(p.r)
		prior := outcomes[key]
		out, retry := c.apply(p.r, p.st, p.wl, shard)
		out.resolved, out.conds, out.node = prior.resolved, prior.conds, prior.node
		res.Retry = res.Retry || retry
		outcomes[key] = out
	}

	if err := c.reapDue(now); err != nil {
		errs = append(errs, err)
		res.Retry = true
	}

	for _, r := range rules {
		out := outcomes[keyOf(r)]
		selected := selectingShards(r, shard, shardList.Items, out.node)
		out.gateOff = allSelectingGated(r, shard, shardList.Items, out.node)
		out.notApplicable = c.notApplicableReason(r, shard, shardList.Items, out)
		if err := c.writeStatus(ctx, r, shard, liveShards, selected, out); err != nil {
			errs = append(errs, err)
			res.Retry = true
		}
	}

	// The advertisement follows what the shards have published, so it runs after
	// this pass's status writes; the event those writes cause runs it again once
	// they are visible.
	advRecheck, err := c.advertise(ctx, shard, rules, shardList.Items)
	if err != nil {
		errs = append(errs, err)
		res.Retry = true
	}
	c.advRecheck = advRecheck

	c.synced = true
	res.Synced = true
	c.reportSynced(ctx, shard, ok, true, bgpv1alpha1.RulesSyncedReasonSynced,
		"every rule that selects this shard has been processed")
	res.Next = c.next()
	return res, errors.Join(errs...)
}

// peerLister returns a lister of the advertisements of a VRF of a router that
// reads the namespace's advertisements once per pass, however many rules ask.
func (c *Controller) peerLister(namespace string) peerLister {
	type vrfKey struct {
		router string
		vrf    int32
	}
	var index map[vrfKey][]bgpv1alpha1.BGPAdvertisement
	return func(ctx context.Context, router string, vrf int32) ([]bgpv1alpha1.BGPAdvertisement, error) {
		if index == nil {
			var list bgpv1alpha1.BGPAdvertisementList
			if err := c.opt.Client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
				return nil, fmt.Errorf("list BGPAdvertisements: %w", err)
			}
			index = map[vrfKey][]bgpv1alpha1.BGPAdvertisement{}
			// An advertisement that is gone no longer needs its grace kept.
			present := make(map[string]struct{}, len(list.Items))
			for _, a := range list.Items {
				present[a.Name] = struct{}{}
			}
			for name := range c.unmarked {
				if _, ok := present[name]; !ok {
					delete(c.unmarked, name)
				}
			}
			for _, a := range list.Items {
				if a.Spec.VRFID != nil {
					k := vrfKey{a.Spec.RouterRef.Name, *a.Spec.VRFID}
					index[k] = append(index[k], a)
				}
			}
		}
		return index[vrfKey{router, vrf}], nil
	}
}

// processHashed is a rule's pass on a shard whose node runs hashed egress mode.
// The node places no ruled workload on its shard, so the shard holds no rule. It
// still resolves the workload, to say why on the rule of a workload that is on
// this node.
func (c *Controller) processHashed(ctx context.Context, r *bgpv1alpha1.EgressExitRule, key types.NamespacedName,
	st *ruleState, shard Shard, peers *peerChecker,
) (outcome, bool) {
	if err := c.drop(key, st); err != nil {
		return outcome{reason: ReasonWriteFailed, message: err.Error()}, true
	}
	out := outcome{reason: ReasonHashedEgressMode}
	if rs, err := resolve(ctx, c.opt.Client, r, shard.Namespace, peers); err == nil && rs.resolved {
		out.node = rs.peer.node
	}
	return out, false
}

// process decides and carries out one rule's change for this shard.
func (c *Controller) process(ctx context.Context, r *bgpv1alpha1.EgressExitRule, shard Shard, conflict string,
	now time.Time, peers *peerChecker,
) (outcome, *pending, bool) {
	key := keyOf(r)
	st := c.states[key]
	if st == nil {
		st = &ruleState{}
		c.states[key] = st
	}
	st.obj = r

	if gated := shard.DedicatedDisabled; gated || !selects(r, shard) {
		if err := c.drop(key, st); err != nil {
			return outcome{reason: ReasonWriteFailed, message: err.Error()}, nil, true
		}
		if gated {
			return outcome{reason: ReasonDedicatedEgressOff}, nil, false
		}
		return outcome{reason: ReasonNotSelected}, nil, false
	}

	if c.opt.NodeEgressMode == config.EgressModeHashed {
		out, retry := c.processHashed(ctx, r, key, st, shard, peers)
		return out, nil, retry
	}

	rs, err := resolve(ctx, c.opt.Client, r, shard.Namespace, peers)
	if err != nil {
		// A failed read leaves the rule's held entries in place and reports their
		// counts, so an apiserver blip does not take the shard out of the holders
		// of a workload it still serves.
		return outcome{selected: true, reason: ReasonWriteFailed, message: err.Error(),
			generation: st.generation, v4: st.v4, v6: st.v6, suspended: st.suspended}, nil, true
	}
	if rs.resolved {
		st.peer = rs.peer
		if rs.peer.node != shard.Node {
			// The workload's own node reaches its own shard without leaving the
			// node, so only that shard holds the rule. Another shard holds no
			// entry for it.
			if err := c.drop(key, st); err != nil {
				return outcome{reason: ReasonWriteFailed, message: err.Error(), node: rs.peer.node}, nil, true
			}
			return outcome{reason: ReasonWorkloadOnOtherNode, node: rs.peer.node}, nil, false
		}
	}
	out := outcome{selected: true, resolved: rs.status, conds: rs.conds}
	if rs.resolved {
		out.node = rs.peer.node
	}
	conflictCond := cond(bgpv1alpha1.EgressExitRuleConditionConflicting, metav1.ConditionFalse, "NoConflict",
		"no older rule holds an overlapping address")
	if conflict != "" {
		conflictCond = cond(bgpv1alpha1.EgressExitRuleConditionConflicting, metav1.ConditionTrue,
			ReasonConflicting, "an older rule holds overlapping addresses: "+conflict)
	}
	out.conds = append(out.conds, conflictCond)

	refuse := func(reason, msg string) (outcome, *pending, bool) {
		o := out
		o.reason, o.message = reason, msg
		c.refusal(r, st, reason, msg)
		if err := c.drop(key, st); err != nil {
			o.reason, o.message = ReasonWriteFailed, err.Error()
			return o, nil, true
		}
		return o, nil, false
	}

	switch {
	case conflict != "":
		return refuse(ReasonConflicting, "the rule's addresses overlap an older rule's ("+conflict+
			"); it programs nothing")
	case rs.refuse != "" && (!rs.refuseGrace || !st.programmed):
		return refuse(rs.refuse, rs.refuseMsg)
	case rs.unresolved || rs.refuse != "":
		// The workload's attachment is missing, or its recreated advertisement
		// has not been examined by the source check yet. A rule that holds
		// entries keeps them for the grace period; an explicit "not eligible"
		// never gets here.
		reason, msg := rs.unresolvedReason, rs.unresolvedMsg
		if rs.refuse != "" {
			reason, msg = rs.refuse, rs.refuseMsg
		}
		if !st.programmed {
			o := out
			o.reason, o.message = reason, msg
			if rs.refuse != "" {
				c.refusal(r, st, reason, msg)
			}
			return o, nil, false
		}
		// The grace covers a missing or recreated holder, never an unenforced
		// neighbour: the held entries match the VPC's block on the node, which
		// every attachment of the VPC there shares, so a peer that is not checked
		// sends from it. The check runs on every pass of the grace.
		if st.peer.router != "" {
			verdict, err := uncheckedPeers(ctx, peers, st.peer)
			if err != nil {
				o := out
				o.applied, o.reason, o.message, o.generation = true, ReasonWriteFailed, err.Error(), st.generation
				o.v4, o.v6, o.suspended = st.v4, st.v6, st.suspended
				return o, nil, true
			}
			if verdict.bad != "" {
				return refuse(ReasonSourceCheck, verdict.bad)
			}
		}
		if st.graceUntil.IsZero() {
			st.graceUntil = now.Add(c.opt.Grace)
		}
		if now.Before(st.graceUntil) {
			o := out
			o.applied, o.reason, o.generation = true, ReasonRebindGrace, st.generation
			note := c.holdUpdate(r, st).note(false)
			o.v4, o.v6, o.suspended = st.v4, st.v6, st.suspended
			o.message = fmt.Sprintf("%s; keeping the previous entries until %s", msg,
				st.graceUntil.UTC().Format(time.RFC3339))
			if note != "" {
				o.message += "; " + note
			}
			return o, nil, false
		}
		return refuse(reason, msg)
	case !shardServes(r, shard):
		return refuse(ReasonFamilyNotServed, familyMessage(r, shard))
	}
	return out, &pending{r: r, st: st, wl: rs.wl, shrinks: shrinks(r, st)}, false
}

// pending is a rule that passed every check and waits for its Put. Every drop
// of the pass runs before the first Put.
type pending struct {
	r       *bgpv1alpha1.EgressExitRule
	st      *ruleState
	wl      workload
	shrinks bool
}

// shrinks reports whether the rule's next entries are a subset of the ones it
// holds, so its Put only releases addresses.
func shrinks(r *bgpv1alpha1.EgressExitRule, st *ruleState) bool {
	if !st.programmed {
		return false
	}
	want, suspended, _, _ := desiredPrefixes(r)
	for _, p := range append(want, suspended...) {
		if _, ok := st.prefixes[p]; !ok {
			return false
		}
	}
	return true
}

func shardServes(r *bgpv1alpha1.EgressExitRule, shard Shard) bool {
	return (len(r.Spec.IPv4Prefixes) == 0 || shard.ServesIPv4) &&
		(len(r.Spec.IPv6Prefixes) == 0 || shard.ServesIPv6)
}

func familyMessage(r *bgpv1alpha1.EgressExitRule, shard Shard) string {
	var fams []string
	if len(r.Spec.IPv4Prefixes) > 0 && !shard.ServesIPv4 {
		fams = append(fams, "IPv4")
	}
	if len(r.Spec.IPv6Prefixes) > 0 && !shard.ServesIPv6 {
		fams = append(fams, "IPv6")
	}
	return fmt.Sprintf("shard %s has no masquerade address for %s, which the rule uses; it holds none of the "+
		"rule's entries, so a workload placed on it gets ordinary shared egress for that family, not the "+
		"rule's dedicated addresses",
		shard.Name, strings.Join(fams, " and "))
}

// adopt matches the rules the datapath already holds, from a previous process,
// to the rules now read, and removes the rest. A rule keeps its identifier
// across a restart, so its entries are replaced in place and traffic is not
// interrupted.
func (c *Controller) adopt(rules []*bgpv1alpha1.EgressExitRule) error {
	held, err := c.opt.Table.Held()
	if err != nil {
		return fmt.Errorf("read the exit tables: %w", err)
	}
	draining, err := c.opt.Table.Draining()
	if err != nil {
		return fmt.Errorf("read the draining exit prefixes: %w", err)
	}
	details, err := c.opt.Table.HeldRules()
	if err != nil {
		return fmt.Errorf("read the held exit rules: %w", err)
	}
	now := c.opt.Now()
	ids := make([]uint32, 0, len(held))
	for id := range held {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		var owner *bgpv1alpha1.EgressExitRule
		for _, r := range rules {
			if _, taken := c.states[keyOf(r)]; taken {
				continue
			}
			v4, v6 := allowList(r)
			all := append(v4, v6...)
			if slices.ContainsFunc(held[id], func(h netip.Prefix) bool {
				return slices.ContainsFunc(all, func(p netip.Prefix) bool { return p.Overlaps(h) })
			}) {
				owner = r
				break
			}
		}
		if owner == nil {
			if err := c.opt.Table.Remove(id); err != nil {
				return fmt.Errorf("remove orphaned rule %d: %w", id, err)
			}
			continue
		}
		c.ids[id] = true
		// A prefix the previous process was already draining keeps the table's own
		// deadline for its advertisement: given a fresh full drain it would be
		// advertised after the table stopped claiming it, over a rule that took
		// the address.
		st := &ruleState{id: id, obj: owner, programmed: true, prefixes: map[netip.Prefix]struct{}{}}
		for _, p := range held[id] {
			if left, drains := draining[p]; drains {
				if st.draining == nil {
					st.draining = map[netip.Prefix]time.Time{}
				}
				st.draining[p] = now.Add(left)
				c.drains = append(c.drains, drainDeadline{at: now.Add(left)})
				continue
			}
			if d, known := details[id]; known && len(d.Blocks) > 0 && !slices.Contains(d.Live, p) &&
				!slices.Contains(d.Suspended, p) {
				// Draining and past its deadline: the table no longer claims it
				// for the rule and reaps it.
				continue
			}
			st.prefixes[p] = struct{}{}
			// The entries held are reported with the status, so the shard stays a
			// holder of the rule while a refused write leaves them as they are.
			if p.Addr().Is4() {
				st.v4++
			} else {
				st.v6++
			}
		}
		// The blocks, suspensions and bases the table holds let a refused update
		// still tighten the rule before its workload is resolved. The suspensions
		// stand in st.cut but the rule stays unwritten, so the advertisements keep
		// the spec's suspensions until this process writes it.
		d := details[id]
		if len(d.Blocks) > 0 {
			st.blocks, st.bases = d.Blocks, d.Bases
			allow := setOf(d.Live)
			v4, v6 := allowList(owner)
			spec := setOf(append(v4, v6...))
			for _, p := range d.Suspended {
				if _, ok := spec[p]; ok {
					allow[p] = struct{}{}
				}
			}
			st.allow = sortedKeys(allow)
			// A suspension whose live prefix is draining is not part of what a
			// partial write may hold.
			cut := map[netip.Prefix]struct{}{}
			for _, p := range d.Suspended {
				if inside(p, allow) {
					cut[p] = struct{}{}
				}
			}
			if len(cut) > 0 {
				st.cut, st.suspended = cut, int32(len(cut))
			}
		}
		c.states[keyOf(owner)] = st
	}
	c.adopted = true
	return nil
}

// takeDue removes the drain deadlines that have passed and returns them.
func (c *Controller) takeDue(now time.Time) []drainDeadline {
	var due []drainDeadline
	kept := c.drains[:0]
	for _, d := range c.drains {
		if !now.Before(d.at) {
			due = append(due, d)
			continue
		}
		kept = append(kept, d)
	}
	c.drains = kept
	return due
}

// next is the earliest deadline the loop has to wake for.
func (c *Controller) next() time.Time {
	var next time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, d := range c.drains {
		consider(d.at)
	}
	for _, st := range c.states {
		consider(st.graceUntil)
	}
	consider(c.advRecheck)
	now := c.opt.Now()
	for _, first := range c.unmarked {
		if end := first.Add(peerGrace); end.After(now) {
			consider(end)
		}
	}
	return next
}

// reapDue reaps the prefixes whose drain deadline has passed. When the table has
// nothing ready, its deadline is a little later than the loop's, so it tries
// again shortly rather than wait for an event.
func (c *Controller) reapDue(now time.Time) error {
	due := c.takeDue(now)
	if len(due) == 0 {
		return nil
	}
	n, err := c.opt.Table.Reap()
	switch {
	case err != nil:
		return fmt.Errorf("reap expired prefixes: %w", err)
	case n == 0:
		for _, d := range due {
			if d.tries < reapRetries {
				c.drains = append(c.drains, drainDeadline{at: now.Add(reapRetryAfter), tries: d.tries + 1})
			}
		}
	}
	return nil
}

// SweepSessions removes expired dedicated sessions and gives their places
// back to their rules.
func (c *Controller) SweepSessions() (int, error) { return c.opt.Table.ReapSessions() }
