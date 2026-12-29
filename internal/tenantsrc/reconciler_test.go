// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrc

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
)

type fakeSource struct {
	mu   sync.Mutex
	list []Attachment
	err  error
}

func (s *fakeSource) set(a ...Attachment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = a
}

func (s *fakeSource) Attachments(context.Context) ([]Attachment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Attachment(nil), s.list...), s.err
}

type fakeRules map[[2]string]bool

func (f fakeRules) HoldsRule(vpc, att string) bool { return f[[2]string{vpc, att}] }

func att(vpc, name string, ifindex uint32, blocks ...string) Attachment {
	a := Attachment{VPC: vpc, VPCAttachment: name, HostIfindex: ifindex}
	for _, b := range blocks {
		a.IPv6Blocks = append(a.IPv6Blocks, netip.MustParsePrefix(b))
	}
	return a
}

type env struct {
	r      *Reconciler
	filter *tenantsrcmap.Filter
	src    *fakeSource
}

func newEnv(t *testing.T, mode tenantsrcmap.Mode, rules RuleHolder, atts ...Attachment) *env {
	t.Helper()
	filter, _ := tenantsrcmap.NewFake()
	src := &fakeSource{list: atts}
	r, err := New(Options{Settings: Settings{Mode: mode}, Table: filter, Source: src, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	return &env{r: r, filter: filter, src: src}
}

func (e *env) reconcile(t *testing.T) Result {
	t.Helper()
	res, err := e.r.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return res
}

func (e *env) blocks(t *testing.T) map[uint32]tenantsrcmap.Block {
	t.Helper()
	got, err := e.filter.ListBlocks()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

const (
	tapName   = "tap"
	ruledName = "ruled"
	blockA    = "fd20:0:7:a::/96"
	blockB    = "fd20:0:7:b::/96"
	blockC    = "fd20:0:7:c::/96"
)

func TestAttachWritesEntryChangeReplacesDetachRemoves(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeAudit, nil, att("v1", "a1", 10, blockA))
	if res := e.reconcile(t); res.Rows.Added != 1 {
		t.Fatalf("attach result = %+v, want one row added", res)
	}
	if got := e.blocks(t)[10]; got.Prefix != netip.MustParsePrefix(blockA) || got.Enforce {
		t.Fatalf("row for the attached workload = %+v", got)
	}

	// The address changes: the same row is overwritten in place, never removed
	// and re-added, so there is no instant with no row.
	e.src.set(att("v1", "a1", 10, blockB))
	if res := e.reconcile(t); res.Rows.Updated != 1 || res.Rows.Removed != 0 || res.Rows.Added != 0 {
		t.Fatalf("address change result = %+v, want one update only", res)
	}
	if got := e.blocks(t)[10]; got.Prefix != netip.MustParsePrefix(blockB) {
		t.Fatalf("row after the address change = %+v", got)
	}

	// The workload is replaced: a new interface appears and the old goes.
	e.src.set(att("v1", "a1", 11, blockB))
	res := e.reconcile(t)
	if res.Rows.Added != 1 || res.Rows.Removed != 1 {
		t.Fatalf("replacement result = %+v", res)
	}
	if got := e.blocks(t); len(got) != 1 || got[11].Prefix != netip.MustParsePrefix(blockB) {
		t.Fatalf("rows after replacement = %v", got)
	}

	e.src.set()
	e.reconcile(t)
	if got := e.blocks(t); len(got) != 0 {
		t.Fatalf("rows after detach = %v, want none", got)
	}
}

func TestTwoAttachmentsGetSeparateEntries(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil,
		att("v1", "a1", 10, blockA), att("v1", "a2", 11, blockB), att("v2", "a1", 12, blockA))
	e.reconcile(t)
	got := e.blocks(t)
	if len(got) != 3 {
		t.Fatalf("rows = %v, want 3", got)
	}
	if got[10].Prefix == got[11].Prefix {
		t.Errorf("two attachments with different blocks share a prefix: %v", got)
	}
	for ifindex, want := range map[uint32]string{10: blockA, 11: blockB, 12: blockA} {
		if got[ifindex].Prefix != netip.MustParsePrefix(want) {
			t.Errorf("row %d = %v, want %s", ifindex, got[ifindex].Prefix, want)
		}
	}
	// A different VPC that reuses a range gets its own row, keyed by its own
	// interface, so neither row covers the other's attachment.
	if _, ok := got[12]; !ok {
		t.Error("an overlapping range in another VPC lost its row")
	}
}

func TestModeOffStillEnforcesARuleHolderOnly(t *testing.T) {
	rules := fakeRules{{"v1", ruledName}: true}
	e := newEnv(t, tenantsrcmap.ModeOff, rules,
		att("v1", ruledName, 10, blockA), att("v2", "plain", 11, blockB))
	e.reconcile(t)

	got := e.blocks(t)
	if !got[10].Enforce {
		t.Errorf("rule holder row = %+v, want the enforce flag", got[10])
	}
	if got[11].Enforce {
		t.Errorf("ordinary attachment row = %+v, want no enforce flag", got[11])
	}
	cfg, _ := e.filter.Config()
	if cfg.Mode != tenantsrcmap.ModeOff {
		t.Errorf("global mode = %v, want off", cfg.Mode)
	}
	modes := map[string]tenantsrcmap.Mode{}
	for _, st := range e.r.Snapshot().Attachments {
		modes[st.VPCAttachment] = st.Mode
	}
	if modes[ruledName] != tenantsrcmap.ModeEnforce || modes["plain"] != tenantsrcmap.ModeOff {
		t.Errorf("effective modes = %v", modes)
	}
}

func TestRuleAppearingAfterAttachSetsTheFlag(t *testing.T) {
	rules := fakeRules{}
	e := newEnv(t, tenantsrcmap.ModeOff, rules, att("v1", "a1", 10, blockA))
	e.reconcile(t)
	if e.blocks(t)[10].Enforce {
		t.Fatal("enforce flag set before any rule")
	}
	rules[[2]string{"v1", "a1"}] = true
	if res := e.reconcile(t); res.Rows.Updated != 1 {
		t.Fatalf("result = %+v, want the row updated", res)
	}
	if !e.blocks(t)[10].Enforce {
		t.Fatal("enforce flag not set after a rule appeared")
	}
}

func TestIneligibleAttachmentsAreReportedWithAReason(t *testing.T) {
	selfManaged := att("v1", tapName, 10)
	selfManaged.SelfManaged = true
	e := newEnv(t, tenantsrcmap.ModeEnforce, fakeRules{{"v1", tapName}: true},
		selfManaged,
		att("v1", "v4only", 11),
		att("v1", "two", 12, blockA, blockB),
		att("v1", "ok", 13, blockC),
	)
	e.reconcile(t)

	for _, tc := range []struct {
		vpc, name string
		want      Eligibility
	}{
		{"v1", tapName, Eligibility{Reason: ReasonSelfManagedAddresses}},
		{"v1", "v4only", Eligibility{Reason: ReasonNoIPv6Block}},
		{"v1", "two", Eligibility{Reason: ReasonMultipleIPv6Blocks}},
		{"v1", "ok", Eligibility{Eligible: true}},
		{"v1", "absent", Eligibility{Reason: ReasonNotAttached}},
		{"v9", "ok", Eligibility{Reason: ReasonNotAttached}},
	} {
		if got := e.r.Eligibility(tc.vpc, tc.name); got != tc.want {
			t.Errorf("Eligibility(%s, %s) = %+v, want %+v", tc.vpc, tc.name, got, tc.want)
		}
	}
	if got := e.blocks(t); len(got) != 1 || got[13].Prefix != netip.MustParsePrefix(blockC) {
		t.Errorf("rows = %v, want only the eligible attachment", got)
	}
	for _, st := range e.r.Snapshot().Attachments {
		if st.VPCAttachment == tapName && (!st.HoldsRule || st.Mode != tenantsrcmap.ModeOff) {
			t.Errorf("self-managed rule holder status = %+v, want it reported but unchecked", st)
		}
	}
}

func TestEligibilityBeforeFirstPassRefuses(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeOff, nil, att("v1", "a1", 10, blockA))
	if got := e.r.Eligibility("v1", "a1"); got.Eligible || got.Reason != ReasonNotAttached {
		t.Errorf("Eligibility before any pass = %+v, want refused", got)
	}
}

func TestFailedListingKeepsRowsAndSnapshot(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeAudit, nil, att("v1", "a1", 10, blockA))
	e.reconcile(t)
	e.src.mu.Lock()
	e.src.err = errors.New("netlink down")
	e.src.list = nil
	e.src.mu.Unlock()
	if _, err := e.r.Reconcile(context.Background()); err == nil {
		t.Fatal("Reconcile succeeded with a failing source")
	}
	if got := e.blocks(t); len(got) != 1 {
		t.Errorf("rows after a failed listing = %v, want the old row kept", got)
	}
	if !e.r.Eligibility("v1", "a1").Eligible {
		t.Error("snapshot lost after a failed pass")
	}
}

func TestModeIsWrittenWithGenerationAndRestoredAfterAMapReset(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil)
	res := e.reconcile(t)
	if cfg, _ := e.filter.Config(); !res.ModeSet || cfg.Mode != tenantsrcmap.ModeEnforce || cfg.Generation != 1 {
		t.Fatalf("after first pass: set=%v config=%+v", res.ModeSet, cfg)
	}
	if res := e.reconcile(t); res.ModeSet {
		t.Error("an unchanged mode was written again")
	}
	// The map is recreated empty: the next pass writes the mode back.
	if err := e.filter.SetConfig(tenantsrcmap.Config{}); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	if cfg, _ := e.filter.Config(); cfg.Mode != tenantsrcmap.ModeEnforce || cfg.Generation != 1 {
		t.Errorf("config after a reset = %+v", cfg)
	}
}

func TestLoadSettings(t *testing.T) {
	get := func(v string) func(string) string {
		return func(k string) string {
			if k != config.EnvCNITenantSourceCheck {
				t.Errorf("read unexpected setting %q", k)
			}
			return v
		}
	}
	for in, want := range map[string]tenantsrcmap.Mode{
		"": tenantsrcmap.ModeOff, "off": tenantsrcmap.ModeOff, "audit": tenantsrcmap.ModeAudit,
		"enforce": tenantsrcmap.ModeEnforce,
	} {
		got, err := LoadSettings(get(in))
		if err != nil || got.Mode != want {
			t.Errorf("LoadSettings(%q) = %+v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"on", "enforced", "1", "audit enforce"} {
		if _, err := LoadSettings(get(in)); err == nil {
			t.Errorf("LoadSettings(%q) succeeded, want the unknown mode refused", in)
		}
	}
}

func TestNewRequiresTableAndSource(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("New accepted no table and no source")
	}
	filter, _ := tenantsrcmap.NewFake()
	if _, err := New(Options{Table: filter, Source: &fakeSource{}, Settings: Settings{Mode: 7}}); err == nil {
		t.Error("New accepted an invalid mode")
	}
}

func TestRuleHolderKeepsItsRowThroughTransientIneligibility(t *testing.T) {
	rules := fakeRules{{"v1", ruledName}: true}
	e := newEnv(t, tenantsrcmap.ModeOff, rules, att("v1", ruledName, 10, blockA))
	e.reconcile(t)
	want := tenantsrcmap.Block{Prefix: netip.MustParsePrefix(blockA), Enforce: true}
	if got := e.blocks(t)[10]; got != want {
		t.Fatalf("row before the transient = %+v, want %+v", got, want)
	}

	transients := map[string]Attachment{
		"advertisement not written yet": att("v1", ruledName, 10),
		"two blocks seen at once":       att("v1", ruledName, 10, blockB, blockC),
		"guest reads as self-managed":   {VPC: "v1", VPCAttachment: ruledName, HostIfindex: 10, SelfManaged: true},
	}
	for name, a := range transients {
		e.src.set(a)
		res := e.reconcile(t)
		if res.Rows.Removed != 0 || res.Rows.Updated != 0 {
			t.Errorf("%s: result = %+v, want the row untouched", name, res.Rows)
		}
		if got := e.blocks(t)[10]; got != want {
			t.Errorf("%s: row = %+v, want the enforced row kept as %+v", name, got, want)
		}
		if elig := e.r.Eligibility("v1", ruledName); elig.Eligible {
			t.Errorf("%s: reported eligible, want the reason reported", name)
		}
		st := e.r.Snapshot().Attachments[0]
		if !st.KeptRow || st.Mode != tenantsrcmap.ModeEnforce {
			t.Errorf("%s: status = %+v, want the kept row enforced", name, st)
		}
	}

	// The advertisement returns with the same block: nothing changes.
	e.src.set(att("v1", ruledName, 10, blockA))
	if res := e.reconcile(t); res.Rows.Changed() {
		t.Errorf("recovery result = %+v, want no change", res.Rows)
	}
	if st := e.r.Snapshot().Attachments[0]; st.KeptRow {
		t.Errorf("status after recovery = %+v, want the kept flag cleared", st)
	}
}

func TestDetachRemovesARuleHoldersKeptRow(t *testing.T) {
	rules := fakeRules{{"v1", ruledName}: true}
	e := newEnv(t, tenantsrcmap.ModeOff, rules, att("v1", ruledName, 10, blockA))
	e.reconcile(t)
	e.src.set(att("v1", ruledName, 10)) // ineligible for now, row kept
	e.reconcile(t)
	if len(e.blocks(t)) != 1 {
		t.Fatal("kept row missing before the detach")
	}
	e.src.set() // the interface is gone
	e.reconcile(t)
	if got := e.blocks(t); len(got) != 0 {
		t.Errorf("rows after the detach = %v, want the kept row removed", got)
	}
}

func TestOrdinaryAttachmentLosesItsRowWhenIneligible(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil, att("v1", "plain", 10, blockA))
	e.reconcile(t)
	e.src.set(att("v1", "plain", 10))
	e.reconcile(t)
	if got := e.blocks(t); len(got) != 0 {
		t.Errorf("rows = %v, want an ordinary attachment's row removed when it is not eligible", got)
	}
}

func TestReusedIfindexDoesNotInheritAKeptRow(t *testing.T) {
	rules := fakeRules{{"v1", ruledName}: true}
	e := newEnv(t, tenantsrcmap.ModeEnforce, rules, att("v1", ruledName, 10, blockA))
	e.reconcile(t)
	// The ruled workload is replaced on a new interface, and a new, ordinary
	// attachment takes interface 10.
	e.src.set(att("v1", ruledName, 11, blockA), att("v2", "other", 10, blockB))
	e.reconcile(t)
	got := e.blocks(t)
	if got[10].Prefix != netip.MustParsePrefix(blockB) || got[10].Enforce {
		t.Errorf("row 10 = %+v, want the new attachment's own block", got[10])
	}
	if !got[11].Enforce {
		t.Errorf("row 11 = %+v, want the replacement enforced", got[11])
	}
}

func TestSelfManagedWinsOverABlockOnTheAdvertisement(t *testing.T) {
	a := att("v1", "tap", 10, blockA)
	a.SelfManaged = true
	two := att("v1", "tap2", 11, blockA, blockB)
	two.SelfManaged = true
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil, a, two)
	e.reconcile(t)
	for _, name := range []string{"tap", "tap2"} {
		got := e.r.Eligibility("v1", name)
		if got.Eligible || got.Reason != ReasonSelfManagedAddresses {
			t.Errorf("Eligibility(%s) = %+v, want self_managed_addresses to win", name, got)
		}
	}
	if got := e.blocks(t); len(got) != 0 {
		t.Errorf("rows = %v, want none for a self-managed guest", got)
	}
}

// orderTable records the order of the calls a pass makes.
type orderTable struct {
	*tenantsrcmap.Filter
	calls []string
}

func (o *orderTable) ListBlocks() (map[uint32]tenantsrcmap.Block, error) {
	o.calls = append(o.calls, "list")
	return o.Filter.ListBlocks()
}

func (o *orderTable) SyncBlocksFrom(observed, d map[uint32]tenantsrcmap.Block) (tenantsrcmap.SyncResult, error) {
	o.calls = append(o.calls, "sync")
	return o.Filter.SyncBlocksFrom(observed, d)
}

func (o *orderTable) SetConfig(c tenantsrcmap.Config) error {
	o.calls = append(o.calls, "setmode")
	return o.Filter.SetConfig(c)
}

func TestModeIsSetAfterTheRowsAreWritten(t *testing.T) {
	filter, _ := tenantsrcmap.NewFake()
	tbl := &orderTable{Filter: filter}
	src := &fakeSource{list: []Attachment{att("v1", "a1", 10, blockA)}}
	r, err := New(Options{Settings: Settings{Mode: tenantsrcmap.ModeEnforce}, Table: tbl, Source: src})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	var syncAt, modeAt = -1, -1
	for i, c := range tbl.calls {
		switch c {
		case "sync":
			syncAt = i
		case "setmode":
			modeAt = i
		}
	}
	if syncAt < 0 || modeAt < 0 || modeAt < syncAt {
		t.Errorf("calls = %v, want the rows written before the mode flips to enforce", tbl.calls)
	}
}

func TestFailedListingNeverChangesTheMode(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil)
	e.src.mu.Lock()
	e.src.err = errors.New("netlink down")
	e.src.mu.Unlock()
	if _, err := e.r.Reconcile(context.Background()); err == nil {
		t.Fatal("Reconcile succeeded with a failing source")
	}
	if cfg, _ := e.filter.Config(); cfg.Mode != tenantsrcmap.ModeOff || cfg.Generation != 0 {
		t.Errorf("config after a failed listing = %+v, want it untouched", cfg)
	}
	if snap := e.r.Snapshot(); !snap.Running || len(snap.Attachments) != 0 {
		t.Errorf("snapshot = %+v", snap)
	}
}

func TestNotRunningSnapshotReportsTheMode(t *testing.T) {
	if s := NotRunning(tenantsrcmap.ModeAudit); s.Running || s.Mode != tenantsrcmap.ModeAudit {
		t.Errorf("NotRunning = %+v", s)
	}
}

// The exit block a rule's workload is matched by is shared by every attachment
// of its VPC on the node, so each of them is checked in enforce mode, and one
// the check cannot cover is reported as not enforced.
func TestEveryAttachmentOfARuleHoldersVPCIsEnforced(t *testing.T) {
	rules := fakeRules{{"v1", ruledName}: true}
	self := att("v1", "tap", 12)
	self.SelfManaged = true
	e := newEnv(t, tenantsrcmap.ModeOff, rules,
		att("v1", ruledName, 10, blockA), att("v1", "plain", 11, blockB), self, att("v2", "other", 13, blockC))
	e.reconcile(t)

	got := e.blocks(t)
	if !got[10].Enforce || !got[11].Enforce {
		t.Errorf("rows of the rule holder's VPC = %+v, %+v, want both enforced", got[10], got[11])
	}
	if got[13].Enforce {
		t.Errorf("a row of another VPC = %+v, want no enforce flag", got[13])
	}
	if _, ok := got[12]; ok {
		t.Errorf("a self-managed attachment has a row: %+v", got[12])
	}
	enforced := map[string]bool{}
	for _, st := range e.r.Snapshot().Attachments {
		enforced[st.VPCAttachment] = st.Enforced
	}
	want := map[string]bool{ruledName: true, "plain": true, "tap": false, "other": false}
	for name, w := range want {
		if enforced[name] != w {
			t.Errorf("Enforced[%s] = %v, want %v (all: %v)", name, enforced[name], w, enforced)
		}
	}
}

type unsyncedRules struct {
	fakeRules
	synced bool
}

func (u *unsyncedRules) Synced() bool { return u.synced }

// A pass before the rule holder has read the rules still runs, so the global
// mode is written and a new attachment gets a row. No row is made looser than it
// was: an existing row keeps its enforce flag, and a row with none is written in
// enforce mode, the safe default, until the rules say otherwise.
func TestPassBeforeTheRuleHolderSyncsNeverLoosensARow(t *testing.T) {
	rules := &unsyncedRules{fakeRules: fakeRules{{"v1", ruledName}: true}}
	e := newEnv(t, tenantsrcmap.ModeAudit, rules,
		att("v1", ruledName, 10, blockA), att("v2", "plain", 11, blockB), att("v3", "fresh", 12, blockC))
	// Rows the previous process wrote: one in enforce mode, one without.
	if _, err := e.filter.SyncBlocks(map[uint32]tenantsrcmap.Block{
		10: {Prefix: netip.MustParsePrefix(blockA), Enforce: true},
		11: {Prefix: netip.MustParsePrefix(blockB)},
	}); err != nil {
		t.Fatal(err)
	}
	res := e.reconcile(t)
	got := e.blocks(t)
	if !got[10].Enforce {
		t.Errorf("an enforced row was loosened before the rules were known: %+v", got[10])
	}
	if got[11].Enforce {
		t.Errorf("a row that never enforced was tightened by a guess: %+v", got[11])
	}
	// A new attachment of a VPC with no enforced row follows the global mode,
	// which is audit here: no rule can apply to it, as far as the table shows.
	if row, ok := got[12]; !ok || row.Enforce {
		t.Errorf("a new attachment's row = %+v (%v), want one in the global mode", row, ok)
	}
	if !res.ModeSet {
		t.Error("the global mode was not written before the rules were known")
	}
	if cfg, err := e.filter.Config(); err != nil || cfg.Mode != tenantsrcmap.ModeAudit {
		t.Errorf("global mode = %+v, %v", cfg, err)
	}

	// Once the holder has synced the rules decide: the plain row stays loose and
	// the new one, in no rule's VPC, is written as the global mode says.
	rules.synced = true
	e.reconcile(t)
	got = e.blocks(t)
	if !got[10].Enforce || got[11].Enforce || got[12].Enforce {
		t.Errorf("rows after the holder synced = %+v", got)
	}
}

// Before the rules are known, a new attachment of a VPC that already has an
// enforced row on this node is enforced too, since a rule is in effect for the
// VPC; one in a VPC with none follows the global mode.
func TestNewAttachmentBeforeTheRuleHolderSyncsFollowsTheVPC(t *testing.T) {
	rules := &unsyncedRules{fakeRules: fakeRules{}}
	e := newEnv(t, tenantsrcmap.ModeAudit, rules,
		att("v1", "old", 10, blockA), att("v1", "new", 11, blockB), att("v2", "other", 12, blockC))
	if _, err := e.filter.SyncBlocks(map[uint32]tenantsrcmap.Block{
		10: {Prefix: netip.MustParsePrefix(blockA), Enforce: true},
	}); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	got := e.blocks(t)
	if !got[11].Enforce {
		t.Errorf("a new attachment beside an enforced row = %+v, want enforce", got[11])
	}
	if row, ok := got[12]; !ok || row.Enforce {
		t.Errorf("a new attachment in another VPC = %+v (%v), want the global mode", row, ok)
	}
}

// seedRules records what the first pass reports.
type seedRules struct {
	fakeRules
	seeded [][]string
}

func (s *seedRules) SeedHold(vpcs []string) {
	slices.Sort(vpcs)
	s.seeded = append(s.seeded, vpcs)
}

// The first pass tells a holder that keeps a release hold which VPCs the table
// already enforces, once; a restart must not forget a hold that was running.
func TestFirstPassSeedsTheHoldWithTheVPCsThatHaveEnforcedRows(t *testing.T) {
	rules := &seedRules{fakeRules: fakeRules{}}
	e := newEnv(t, tenantsrcmap.ModeAudit, rules,
		att("v1", "a", 10, blockA), att("v2", "b", 11, blockB), att("v3", "c", 12, blockC))
	if _, err := e.filter.SyncBlocks(map[uint32]tenantsrcmap.Block{
		10: {Prefix: netip.MustParsePrefix(blockA), Enforce: true},
		11: {Prefix: netip.MustParsePrefix(blockB)},
		12: {Prefix: netip.MustParsePrefix(blockC), Enforce: true},
	}); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	e.reconcile(t)
	if len(rules.seeded) != 1 || !slices.Equal(rules.seeded[0], []string{"v1", "v3"}) {
		t.Errorf("seeded = %v, want one call with the VPCs of the enforced rows", rules.seeded)
	}
}

type vpcRules struct {
	fakeRules
	vpcs map[string]bool
}

func (v vpcRules) HoldsRuleVPC(vpc string) bool { return v.vpcs[vpc] }

// A rule names its VPC whether or not its own attachment still exists: with the
// holder attachment gone, every other attachment of the VPC stays enforced.
func TestRuleVPCStaysEnforcedWhenTheHolderAttachmentIsGone(t *testing.T) {
	rules := vpcRules{fakeRules: fakeRules{}, vpcs: map[string]bool{"v1": true}}
	e := newEnv(t, tenantsrcmap.ModeOff, rules,
		att("v1", "a", 10, blockA), att("v1", "b", 11, blockB), att("v2", "c", 12, blockC))
	e.reconcile(t)
	got := e.blocks(t)
	if !got[10].Enforce || !got[11].Enforce || got[12].Enforce {
		t.Fatalf("rows = %+v, want the VPC the rule names enforced and no other", got)
	}
	for _, a := range e.r.Snapshot().Attachments {
		if a.VPC == "v1" && (!a.RuleVPC || !a.Enforced) {
			t.Errorf("%s = %+v", a.VPCAttachment, a)
		}
	}
	// The rule goes: the VPC is loosened to the global mode again.
	rules.vpcs["v1"] = false
	e.reconcile(t)
	if got := e.blocks(t); got[10].Enforce || got[11].Enforce {
		t.Errorf("rows = %+v after the rule went", got)
	}
}

func TestRowsLostReportsARowTheLastPassWroteThatIsGone(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil, att("v1", "a1", 10, blockA))
	if lost, err := e.r.RowsLost(); err != nil || lost {
		t.Fatalf("before the first pass RowsLost = %v, %v; nothing was written yet", lost, err)
	}
	e.reconcile(t)
	if lost, err := e.r.RowsLost(); err != nil || lost {
		t.Fatalf("after a pass RowsLost = %v, %v; the row is in place", lost, err)
	}

	if err := e.filter.DeleteBlock(10); err != nil {
		t.Fatal(err)
	}
	if lost, err := e.r.RowsLost(); err != nil || !lost {
		t.Fatalf("after the row was deleted RowsLost = %v, %v, want true", lost, err)
	}

	e.reconcile(t)
	if lost, err := e.r.RowsLost(); err != nil || lost {
		t.Fatalf("after the pass restored the row RowsLost = %v, %v", lost, err)
	}

	// An attachment that leaves has its row removed by the pass, which is not a loss.
	e.src.set()
	e.reconcile(t)
	if lost, err := e.r.RowsLost(); err != nil || lost {
		t.Fatalf("after a detach RowsLost = %v, %v; the pass removed the row on purpose", lost, err)
	}
}

func TestRowsLostReportsARowThatIsPresentButChanged(t *testing.T) {
	e := newEnv(t, tenantsrcmap.ModeEnforce, nil, att("v1", "a1", 10, blockA))
	e.reconcile(t)

	if err := e.filter.PutBlock(10, tenantsrcmap.Block{Prefix: netip.MustParsePrefix(blockB)}); err != nil {
		t.Fatal(err)
	}
	if lost, err := e.r.RowsLost(); err != nil || !lost {
		t.Fatalf("with the row's block changed RowsLost = %v, %v, want true", lost, err)
	}
	e.reconcile(t)
	if got := e.blocks(t)[10]; got.Prefix != netip.MustParsePrefix(blockA) {
		t.Fatalf("row after the pass = %+v, want the block restored", got)
	}
}
