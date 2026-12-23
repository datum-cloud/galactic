// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrc

import (
	"context"
	"errors"
	"net/netip"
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
	tapName = "tap"
	blockA  = "fd20:0:7:a::/96"
	blockB  = "fd20:0:7:b::/96"
	blockC  = "fd20:0:7:c::/96"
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
	rules := fakeRules{{"v1", "ruled"}: true}
	e := newEnv(t, tenantsrcmap.ModeOff, rules,
		att("v1", "ruled", 10, blockA), att("v1", "plain", 11, blockB))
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
	if modes["ruled"] != tenantsrcmap.ModeEnforce || modes["plain"] != tenantsrcmap.ModeOff {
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
