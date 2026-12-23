// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natmap

import (
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

// requireRoot skips the test unless it runs as root, which loading BPF maps
// needs, and lifts the locked-memory limit.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root to load BPF maps; re-run via sudo")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("rlimit.RemoveMemlock: %v", err)
	}
}

// TestExitTablesOverLoadedMaps drives ExitTables over the real maps and reads
// the result back through the datapath's own lookups, so the Go key layouts
// and the C ones cannot drift apart.
func TestExitTablesOverLoadedMaps(t *testing.T) {
	requireRoot(t)
	var objs natprog.NatObjects
	if err := natprog.LoadNatObjects(&objs, nil); err != nil {
		t.Fatalf("load objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	tables := &ExitTables{
		Block:       KernelTable{Map: objs.NatExitBlock},
		Addr:        KernelTable{Map: objs.NatExitAddr},
		Rules:       KernelTable{Map: objs.NatExitRule},
		Conns:       KernelTable{Map: objs.NatExitConnTable},
		Sessions:    KernelTable{Map: objs.NatExitSessions},
		Refused:     KernelTable{Map: objs.NatExitRefused},
		RefusedFull: KernelTable{Map: objs.NatExitRefusedFull},
		Settings:    DefaultExitSettings(),
		Grace:       time.Millisecond,
	}
	rule := ExitRule{
		ID: 3, Blocks: oneBlock(netip.MustParseAddr("fc00:1::5"), 0x1234, netip.MustParsePrefix("fd00:3::/96")),
		Prefixes: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.9/32"),
			netip.MustParsePrefix("2001:db8:3::/48"),
		},
	}
	if err := tables.Put(rule, 0); err != nil {
		t.Fatalf("Put: %v", err)
	}

	probe := func(args natprog.NatExitProbeArgs) natprog.NatExitProbeArgs {
		t.Helper()
		if err := objs.NatExitProbeArgs.Put(uint32(0), args); err != nil {
			t.Fatal(err)
		}
		if _, _, err := objs.NatExitProbe.Test(make([]byte, 64)); err != nil {
			t.Fatal(err)
		}
		var out natprog.NatExitProbeArgs
		if err := objs.NatExitProbeArgs.Lookup(uint32(0), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	tenant := natprog.NatExitProbeArgs{
		Op: natprog.ExitProbeBlock, EncapSrc: netip.MustParseAddr("fc00:1::5").As16(), TenantArg: 0x1234,
		Addr: netip.MustParseAddr("fd00:3::c000:209").As16(),
	}
	out := probe(tenant)
	if out.Status != 1 || out.RuleId != 3 {
		t.Errorf("datapath block lookup = %+v, want rule 3", out)
	}
	for _, wrong := range []func(*natprog.NatExitProbeArgs){
		func(a *natprog.NatExitProbeArgs) { a.TenantArg = 0x9999 },
		func(a *natprog.NatExitProbeArgs) { a.EncapSrc = netip.MustParseAddr("fc00:1::6").As16() },
	} {
		a := tenant
		wrong(&a)
		if out := probe(a); out.Status != 0 {
			t.Error("datapath block lookup from the wrong tenant found a rule")
		}
	}

	v4 := natprog.NatExitProbeArgs{Op: natprog.ExitProbeAddr, Family: natprog.ExitFamilyV4}
	copy(v4.Addr[:], []byte{192, 0, 2, 9})
	if out := probe(v4); out.Status != 1 || out.RuleId != 3 {
		t.Errorf("datapath exit lookup of 192.0.2.9 = %+v, want rule 3", out)
	}
	m, ok, err := tables.LookupExit(netip.MustParseAddr("192.0.2.9"))
	if err != nil || !ok || m.RuleID != 3 {
		t.Errorf("LookupExit(192.0.2.9) = %+v, %v, %v; want rule 3", m, ok, err)
	}
	if _, ok, _ := tables.LookupExit(netip.MustParseAddr("::ffff:192.0.2.9")); ok {
		t.Error("an IPv4-mapped address matched an IPv4 entry")
	}

	counts, err := tables.Counts(3)
	if err != nil || counts.Live != 3 || counts.Blocks != 1 {
		t.Errorf("Counts = %+v, %v; want 3 live, 1 block", counts, err)
	}

	// A session of the rule goes with it, and the identifier starts clean.
	fwd := natprog.NatConnKey{Family: 4, Proto: 17, Sport: 1, Dport: 443}
	rev := natprog.NatConnKey{Family: 4, Proto: 17, Sport: 443, Dport: 1}
	admit := natprog.NatExitProbeArgs{Op: natprog.ExitProbeAdmit, RuleId: 3, NowNs: 1, Fwd: fwd, Rev: rev}
	admit.Val.ExpiresNs = 1 << 60
	if out := probe(admit); out.Status != natprog.ExitAdmitOK {
		t.Fatalf("admit = %d, want ok", out.Status)
	}
	if err := tables.Remove(3); err != nil {
		t.Fatal(err)
	}
	if out := probe(v4); out.Status != 0 {
		t.Error("datapath still finds an exit address after Remove")
	}
	var row natprog.NatExitConnValue
	if err := objs.NatExitConnTable.Lookup(fwd, &row); err == nil {
		t.Error("a session row of the removed rule is still in the table")
	}
	if c, err := tables.Counts(3); err != nil || c.Sessions != 0 {
		t.Errorf("Counts after Remove = %+v, %v; want no sessions", c, err)
	}
	rule.Budget = 1
	if err := tables.Put(rule, 0); err != nil {
		t.Fatal(err)
	}
	if out := probe(admit); out.Status != natprog.ExitAdmitOK {
		t.Errorf("admit under the reused identifier = %d, want ok with a clean budget", out.Status)
	}
}

// TestExitPut4096PrefixesOverLoadedMaps puts one rule of 4,096 host prefixes
// through the table and resolves each of them in the datapath.
func TestExitPut4096PrefixesOverLoadedMaps(t *testing.T) {
	requireRoot(t)
	var objs natprog.NatObjects
	if err := natprog.LoadNatObjects(&objs, nil); err != nil {
		t.Fatalf("load objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	tables := &ExitTables{
		Block:    KernelTable{Map: objs.NatExitBlock},
		Addr:     KernelTable{Map: objs.NatExitAddr},
		Rules:    KernelTable{Map: objs.NatExitRule},
		Settings: DefaultExitSettings(),
	}

	ps := make([]netip.Prefix, 0, 4096)
	for i := range 2048 {
		ps = append(ps, netip.MustParsePrefix(fmt.Sprintf("203.0.%d.%d/32", i/256, i%256)))
		ps = append(ps, netip.MustParsePrefix(fmt.Sprintf("2001:db8:5::%x/128", i)))
	}
	rule := ExitRule{ID: 9, Blocks: oneBlock(netip.MustParseAddr("fc00:1::9"), 0, netip.MustParsePrefix("fd00:9::/96")),
		Prefixes: ps}
	if err := tables.Put(rule, 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if c, err := tables.Counts(9); err != nil || c.Live != 4096 {
		t.Fatalf("Counts = %+v, %v; want 4096 live", c, err)
	}
	for _, p := range ps {
		m, ok, err := tables.LookupExit(p.Addr())
		if err != nil || !ok || m.RuleID != 9 {
			t.Fatalf("LookupExit(%s) = %+v, %v, %v; want rule 9", p.Addr(), m, ok, err)
		}
	}
}

// TestExitReapSessionsOverLoadedMaps fills a rule's budget with short flows on
// new ports, and checks that the sweep gives their places back and leaves a
// live session alone, against the datapath's own admission.
func TestExitReapSessionsOverLoadedMaps(t *testing.T) {
	requireRoot(t)
	var objs natprog.NatObjects
	if err := natprog.LoadNatObjects(&objs, nil); err != nil {
		t.Fatalf("load objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	tables := &ExitTables{
		Block:    KernelTable{Map: objs.NatExitBlock},
		Addr:     KernelTable{Map: objs.NatExitAddr},
		Rules:    KernelTable{Map: objs.NatExitRule},
		Conns:    KernelTable{Map: objs.NatExitConnTable},
		Sessions: KernelTable{Map: objs.NatExitSessions},
		Settings: DefaultExitSettings(),
		Now:      func() (uint64, error) { return 5000, nil },
	}
	rule := ExitRule{ID: 5, Budget: 4, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		Blocks: oneBlock(netip.MustParseAddr("fc00:1::5"), 0, netip.MustParsePrefix("fd00:5::/96"))}
	if err := tables.Put(rule, 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
	admit := func(n int, now, expires uint64) uint32 {
		t.Helper()
		fwd := natprog.NatConnKey{Family: 4, Proto: 17, Sport: uint16(n), Dport: 443}
		fwd.Saddr[15] = byte(n)
		rev := natprog.NatConnKey{Family: 4, Proto: 17, Sport: 443, Dport: uint16(n)}
		rev.Daddr[15] = byte(n)
		args := natprog.NatExitProbeArgs{Op: natprog.ExitProbeAdmit, RuleId: 5, NowNs: now, Fwd: fwd, Rev: rev}
		args.Val.ExpiresNs = expires
		if err := objs.NatExitProbeArgs.Put(uint32(0), args); err != nil {
			t.Fatal(err)
		}
		if _, _, err := objs.NatExitProbe.Test(make([]byte, 64)); err != nil {
			t.Fatal(err)
		}
		var out natprog.NatExitProbeArgs
		if err := objs.NatExitProbeArgs.Lookup(uint32(0), &out); err != nil {
			t.Fatal(err)
		}
		return out.Status
	}

	for n := 1; n <= 3; n++ {
		if got := admit(n, 1000, 2000); got != natprog.ExitAdmitOK {
			t.Fatalf("admit %d = %d, want ok", n, got)
		}
	}
	if got := admit(4, 1000, 1<<60); got != natprog.ExitAdmitOK {
		t.Fatalf("admit of the live session = %d, want ok", got)
	}
	if got := admit(5, 1000, 2000); got != natprog.ExitAdmitBudget {
		t.Fatalf("admit past the budget = %d, want the budget refusal", got)
	}

	freed, err := tables.ReapSessions()
	if err != nil || freed != 3 {
		t.Fatalf("ReapSessions = %d, %v; want 3 freed", freed, err)
	}
	c, err := tables.Counts(5)
	if err != nil || c.Sessions != 1 {
		t.Fatalf("Counts after the sweep = %+v, %v; want 1 session", c, err)
	}
	if got := admit(5, 5000, 1<<60); got != natprog.ExitAdmitOK {
		t.Errorf("admit after the sweep = %d, want ok", got)
	}
	if freed, err := tables.ReapSessions(); err != nil || freed != 0 {
		t.Errorf("a second sweep freed %d, %v; want 0", freed, err)
	}
}
