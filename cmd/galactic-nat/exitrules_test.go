package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"slices"
	"testing"

	ctrl "sigs.k8s.io/controller-runtime"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/controller"
	"go.datum.net/galactic/internal/exitrule"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
)

func TestReservedAddrsHoldTheNodeAndTheShardAddresses(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	identity := controller.EgressShardIdentity{
		ShardAddressIPv4: netip.MustParseAddr("198.51.100.7"),
		ShardAddressIPv6: netip.MustParseAddr("2001:db8:ff::7"),
	}

	got := reservedAddrs(identity, true, local)
	for _, want := range append(slices.Clone(local), identity.ShardAddressIPv4, identity.ShardAddressIPv6) {
		if !slices.Contains(got, want) {
			t.Errorf("reserved %v lacks %s", got, want)
		}
	}

	// Before the shard is programmed its identity is empty; the node's own
	// addresses are still reserved.
	if got := reservedAddrs(identity, false, local); !slices.Equal(got, local) {
		t.Errorf("unprogrammed reserved = %v, want %v", got, local)
	}
	// The caller's list is not modified.
	if len(local) != 2 {
		t.Errorf("local addresses were modified: %v", local)
	}
}

func TestPutReservesTheNodeAndShardAddressesBeforeTheTableSeesThem(t *testing.T) {
	nodeAddr := netip.MustParseAddr("192.0.2.1")
	shardAddr := netip.MustParseAddr("198.51.100.7")
	tbl := &reservedExitTable{
		ExitTables: &natmap.ExitTables{},
		datapath: fakeShard{programmed: true, identity: controller.EgressShardIdentity{
			ShardAddressIPv4: shardAddr,
		}},
		localAddrs: func() ([]netip.Addr, error) { return []netip.Addr{nodeAddr}, nil },
	}
	if err := tbl.prepare(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []netip.Addr{nodeAddr, shardAddr} {
		if !slices.Contains(tbl.Reserved, want) {
			t.Errorf("Reserved = %v, lacks %s", tbl.Reserved, want)
		}
	}

	tbl.localAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no netlink") }
	if err := tbl.prepare(); err == nil {
		t.Error("a node address read that failed let the write go on")
	}
}

func TestExitRulesStartOnlyWithTheDatapath(t *testing.T) {
	var calls int
	orig := startExitRulesFn
	t.Cleanup(func() { startExitRulesFn = orig })
	startExitRulesFn = func(context.Context, ctrl.Manager, *config.NATConfig, controller.EgressDatapath) error {
		calls++
		return errors.New("boom")
	}
	ctx := context.Background()
	if err := startExitRulesIfEnabled(ctx, nil, &config.NATConfig{}, fakeShard{}); err != nil || calls != 0 {
		t.Fatalf("a disabled datapath started the loop: err=%v calls=%d", err, calls)
	}
	if err := startExitRulesIfEnabled(ctx, nil, &config.NATConfig{DatapathEnabled: true}, fakeShard{}); err == nil ||
		calls != 1 {
		t.Fatalf("an enabled datapath: err=%v calls=%d, want the start error after one call", err, calls)
	}
}

// root.go must reach the loop only through startExitRulesIfEnabled.
func TestRootStartsTheExitRuleLoop(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "root.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found, direct bool
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok {
				found = found || id.Name == "startExitRulesIfEnabled"
				direct = direct || id.Name == "startExitRules"
			}
		}
		return true
	})
	if !found || direct {
		t.Errorf("root.go: startExitRulesIfEnabled called=%v, startExitRules called directly=%v", found, direct)
	}
}

// An IPv6 exit prefix over an address of the node is refused the way an IPv4
// one is, whether the address is the node's or the shard's own.
func TestPutRefusesAnIPv6PrefixOverANodeOrShardAddress(t *testing.T) {
	block := []natmap.ExitBlock{{
		EncapSrc: netip.MustParseAddr("2001:db8:ff::1"), TenantArg: 7, Block: netip.MustParsePrefix("fd00:aa:1::/96"),
	}}
	tbl := &reservedExitTable{
		ExitTables: &natmap.ExitTables{},
		datapath:   fakeShard{},
		localAddrs: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("2001:db8:1::5")}, nil },
	}
	rule := exitrule.Rule{ID: 1, Blocks: block, Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}}
	if err := tbl.Put(rule, 0); !errors.Is(err, natmap.ErrExitReserved) {
		t.Fatalf("Put over a node IPv6 address = %v, want natmap.ErrExitReserved", err)
	}
	got := reservedAddrs(controller.EgressShardIdentity{ShardAddressIPv6: netip.MustParseAddr("2001:db8:2::9")}, true, nil)
	if len(got) != 1 || got[0] != netip.MustParseAddr("2001:db8:2::9") {
		t.Fatalf("reservedAddrs = %v, want the shard's IPv6 address", got)
	}
}

// Put reads the node's addresses and the shard's identity before it writes: a
// prefix over a node address is refused with the sentinel. A Put that skipped
// that step would reach the nil tables and panic.
func TestPutRefusesAPrefixOverANodeAddress(t *testing.T) {
	tbl := &reservedExitTable{
		ExitTables: &natmap.ExitTables{},
		datapath:   fakeShard{},
		localAddrs: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil },
	}
	rule := exitrule.Rule{
		ID: 1,
		Blocks: []natmap.ExitBlock{{
			EncapSrc: netip.MustParseAddr("2001:db8:ff::1"), TenantArg: 7, Block: netip.MustParsePrefix("fd00:aa:1::/96"),
		}},
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("Put reached the tables without reading the node's addresses: %v", p)
		}
	}()
	if err := tbl.Put(rule, 0); !errors.Is(err, natmap.ErrExitReserved) {
		t.Fatalf("Put over a node address = %v, want natmap.ErrExitReserved", err)
	}

	tbl.localAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no netlink") }
	if err := tbl.Put(rule, 0); err == nil || errors.Is(err, natmap.ErrExitReserved) {
		t.Fatalf("Put with no node addresses = %v, want the read error", err)
	}
}
