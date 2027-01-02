// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package natprog

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

// exitProbe runs nat_exit_probe once with args and returns the arguments the
// program left behind.
func exitProbe(t *testing.T, objs *NatObjects, args NatExitProbeArgs) NatExitProbeArgs {
	t.Helper()
	if err := objs.NatExitProbeArgs.Put(uint32(0), args); err != nil {
		t.Fatalf("write nat_exit_probe_args: %v", err)
	}
	ret, _, err := objs.NatExitProbe.Test(make([]byte, 64))
	if err != nil {
		t.Fatalf("run nat_exit_probe: %v", err)
	}
	if ret != xdpPass {
		t.Fatalf("nat_exit_probe returned %d, want XDP_PASS", ret)
	}
	var out NatExitProbeArgs
	if err := objs.NatExitProbeArgs.Lookup(uint32(0), &out); err != nil {
		t.Fatalf("read nat_exit_probe_args: %v", err)
	}
	return out
}

// exitTenant names a tenant the way the datapath's session key does.
type exitTenant struct {
	encapSrc  string
	tenantArg uint16
}

func putExitBlock(t *testing.T, objs *NatObjects, tenant exitTenant, block string, rule uint32) {
	t.Helper()
	p := netip.MustParsePrefix(block)
	key := NatExitBlockKey{
		Prefixlen: 8*(16+2) + uint32(p.Bits()),
		EncapSrc:  netip.MustParseAddr(tenant.encapSrc).As16(),
		TenantArg: [2]uint8{byte(tenant.tenantArg >> 8), byte(tenant.tenantArg)},
		Block:     p.Addr().As16(),
	}
	if err := objs.NatExitBlock.Put(key, NatExitBlockValue{RuleId: rule}); err != nil {
		t.Fatalf("populate nat_exit_block %s: %v", block, err)
	}
}

func exitAddrKey(p netip.Prefix) NatExitAddrKey {
	key := NatExitAddrKey{Prefixlen: 8 + uint32(p.Bits())}
	if p.Addr().Is4() {
		key.Family = ExitFamilyV4
		a := p.Addr().As4()
		copy(key.Addr[:], a[:])
	} else {
		key.Family = ExitFamilyV6
		key.Addr = p.Addr().As16()
	}
	return key
}

func putExitAddr(t *testing.T, objs *NatObjects, prefix string, rule uint32, flags uint32, deadline uint64) {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	v := NatExitAddrValue{RuleId: rule, Flags: flags, DeadlineNs: deadline}
	if err := objs.NatExitAddr.Put(exitAddrKey(p), v); err != nil {
		t.Fatalf("populate nat_exit_addr %s: %v", prefix, err)
	}
}

func putExitRule(t *testing.T, objs *NatObjects, rule, budget uint32) {
	t.Helper()
	if err := objs.NatExitRule.Put(rule, NatExitRule{Budget: budget, Flags: ExitRuleFlagActive}); err != nil {
		t.Fatalf("populate nat_exit_rule %d: %v", rule, err)
	}
}

func probeBlock(t *testing.T, objs *NatObjects, tenant exitTenant, src string) (uint32, bool) {
	t.Helper()
	out := exitProbe(t, objs, NatExitProbeArgs{
		Op: ExitProbeBlock, EncapSrc: netip.MustParseAddr(tenant.encapSrc).As16(),
		TenantArg: tenant.tenantArg, Addr: netip.MustParseAddr(src).As16(),
	})
	return out.RuleId, out.Status == 1
}

func probeAddr(t *testing.T, objs *NatObjects, addr string, now uint64) (rule, flags uint32, found bool) {
	t.Helper()
	a := netip.MustParseAddr(addr)
	args := NatExitProbeArgs{Op: ExitProbeAddr, NowNs: now}
	if a.Is4() {
		args.Family = ExitFamilyV4
		b := a.As4()
		copy(args.Addr[:], b[:])
	} else {
		args.Family = ExitFamilyV6
		args.Addr = a.As16()
	}
	out := exitProbe(t, objs, args)
	return out.RuleId, out.Flags, out.Status == 1
}

func exitKeys(n int) (fwd, rev NatConnKey) {
	fwd = NatConnKey{Family: 4, Proto: ipprotoUDP, Sport: uint16(n), Dport: 443}
	fwd.Saddr[15] = byte(n)
	rev = NatConnKey{Family: 4, Proto: ipprotoUDP, Sport: 443, Dport: uint16(n)}
	rev.Daddr[15] = byte(n)
	return fwd, rev
}

func admit(t *testing.T, objs *NatObjects, rule uint32, n int, now, expires uint64) uint32 {
	t.Helper()
	fwd, rev := exitKeys(n)
	args := NatExitProbeArgs{Op: ExitProbeAdmit, RuleId: rule, NowNs: now, Fwd: fwd, Rev: rev}
	args.Val.ExpiresNs = expires
	return exitProbe(t, objs, args).Status
}

func exitSessions(t *testing.T, objs *NatObjects, rule uint32) uint32 {
	t.Helper()
	var n uint32
	if err := objs.NatExitSessions.Lookup(rule, &n); err != nil {
		t.Fatalf("read nat_exit_sessions %d: %v", rule, err)
	}
	return n
}

func exitRefused(t *testing.T, objs *NatObjects, rule uint32) (total uint64) {
	t.Helper()
	var perCPU []uint64
	if err := objs.NatExitRefused.Lookup(rule, &perCPU); err != nil {
		t.Fatalf("read nat_exit_refused %d: %v", rule, err)
	}
	for _, v := range perCPU {
		total += v
	}
	return total
}

// exitTestSrc is a private source address inside the fd00:1::/96 test block.
const exitTestSrc = "fd00:1::c000:205"

// exitNodeA is the outer source address of one test tenant node.
const exitNodeA = "fc00:1::a"

func TestExitBlockLookupIsPerTenant(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	nodeA := exitTenant{exitNodeA, 5}
	nodeB := exitTenant{"fc00:1::b", 5}
	argOther := exitTenant{exitNodeA, 6}

	// Three tenants choose the same block and hold different rules.
	putExitBlock(t, objs, nodeA, "fd00:1::/96", 1)
	putExitBlock(t, objs, nodeB, "fd00:1::/96", 2)
	putExitBlock(t, objs, argOther, "fd00:1::/96", 4)
	putExitBlock(t, objs, nodeA, "fd00:2::/64", 3)

	tests := []struct {
		name   string
		tenant exitTenant
		src    string
		rule   uint32
		ok     bool
	}{
		{"FirstTenant", nodeA, exitTestSrc, 1, true},
		{"OtherNodeSameArgument", nodeB, exitTestSrc, 2, true},
		{"SameNodeOtherArgument", argOther, exitTestSrc, 4, true},
		{"WiderBlock", nodeA, "fd00:2::1:0:7", 3, true},
		{"UnknownNode", exitTenant{"fc00:1::c", 5}, exitTestSrc, 0, false},
		{"UnknownArgument", exitTenant{exitNodeA, 9}, exitTestSrc, 0, false},
		{"OutsideEveryBlock", nodeA, "fd00:9::1", 0, false},
		{"BlockOfAnotherTenant", nodeB, "fd00:2::1", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, ok := probeBlock(t, objs, tt.tenant, tt.src)
			if ok != tt.ok || (ok && rule != tt.rule) {
				t.Errorf("lookup(%+v, %s) = rule %d, found %v; want rule %d, found %v",
					tt.tenant, tt.src, rule, ok, tt.rule, tt.ok)
			}
		})
	}
}

func TestExitAddrLookupFamiliesAndHosts(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	putExitAddr(t, objs, "192.0.2.0/24", 1, 0, 0)
	putExitAddr(t, objs, "192.0.2.77/32", 2, 0, 0)
	putExitAddr(t, objs, "2001:db8:1::/48", 3, 0, 0)
	putExitAddr(t, objs, "2001:db8:1::99/128", 4, 0, 0)

	tests := []struct {
		name string
		addr string
		rule uint32
		ok   bool
	}{
		{"V4Subnet", "192.0.2.5", 1, true},
		{"V4HostOverridesSubnet", "192.0.2.77", 2, true},
		{"V6Subnet", "2001:db8:1::5", 3, true},
		{"V6HostOverridesSubnet", "2001:db8:1::99", 4, true},
		{"V4Outside", "198.51.100.1", 0, false},
		{"V6Outside", "2001:db8:2::1", 0, false},
		// 192.0.2.5 as an IPv4-mapped IPv6 address is an IPv6 address.
		{"V4MappedNeverMatchesV4Entry", "::ffff:192.0.2.5", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, _, ok := probeAddr(t, objs, tt.addr, 0)
			if ok != tt.ok || (ok && rule != tt.rule) {
				t.Errorf("lookup(%s) = rule %d, found %v; want rule %d, found %v",
					tt.addr, rule, ok, tt.rule, tt.ok)
			}
		})
	}
}

func TestExitAddrDraining(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const deadline = 10_000
	putExitAddr(t, objs, "192.0.2.0/24", 1, ExitAddrFlagDraining, deadline)
	putExitAddr(t, objs, "2001:db8:1::/48", 1, ExitAddrFlagDraining, deadline)

	for _, addr := range []string{"192.0.2.9", "2001:db8:1::9"} {
		t.Run(addr, func(t *testing.T) {
			if rule, flags, ok := probeAddr(t, objs, addr, deadline-1); !ok || rule != 1 || flags&ExitAddrFlagDraining == 0 {
				t.Errorf("before the deadline: rule %d flags %#x found %v, want rule 1 draining", rule, flags, ok)
			}
			if _, _, ok := probeAddr(t, objs, addr, deadline); ok {
				t.Error("at the deadline the draining entry is still found")
			}
			if _, _, ok := probeAddr(t, objs, addr, deadline+1); ok {
				t.Error("after the deadline the draining entry is still found")
			}
		})
	}
}

func TestExitAddr4096PrefixesOfOneRule(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const rule = 7
	hosts := make([]string, 0, 4096)
	for i := range 2048 {
		hosts = append(hosts, fmt.Sprintf("203.0.%d.%d/32", i/256, i%256))
		hosts = append(hosts, fmt.Sprintf("2001:db8:5::%x/128", i))
	}
	for _, h := range hosts {
		putExitAddr(t, objs, h, rule, 0, 0)
	}

	n := 0
	var key NatExitAddrKey
	var val NatExitAddrValue
	it := objs.NatExitAddr.Iterate()
	for it.Next(&key, &val) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate nat_exit_addr: %v", err)
	}
	if n != 4096 {
		t.Fatalf("nat_exit_addr holds %d entries, want 4096", n)
	}
	for _, h := range hosts {
		addr := netip.MustParsePrefix(h).Addr().String()
		if got, _, ok := probeAddr(t, objs, addr, 0); !ok || got != rule {
			t.Fatalf("lookup(%s) = rule %d, found %v; want rule %d", addr, got, ok, uint32(rule))
		}
	}
}

func TestExitSessionBudgetIsPerRule(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const far = uint64(1) << 60
	putExitRule(t, objs, 1, 2)
	putExitRule(t, objs, 2, 2)

	// A shared session that must stay as it is.
	sharedKey := NatConnKey{Family: 6, Proto: ipprotoUDP, Sport: 1, Dport: 2}
	if err := objs.NatConnTable.Put(sharedKey, NatConnValue{DestPort: 9}); err != nil {
		t.Fatalf("populate nat_conn_table: %v", err)
	}

	if got := admit(t, objs, 1, 1, 0, far); got != ExitAdmitOK {
		t.Fatalf("first session of rule 1 = %d, want ok", got)
	}
	if got := admit(t, objs, 1, 2, 0, far); got != ExitAdmitOK {
		t.Fatalf("second session of rule 1 = %d, want ok", got)
	}
	if got := admit(t, objs, 2, 3, 0, far); got != ExitAdmitOK {
		t.Fatalf("first session of rule 2 = %d, want ok", got)
	}

	if got := admit(t, objs, 1, 4, 0, far); got != ExitAdmitBudget {
		t.Fatalf("third session of rule 1 = %d, want budget refusal", got)
	}
	if got := exitRefused(t, objs, 1); got != 1 {
		t.Errorf("refused[rule 1] = %d, want 1", got)
	}
	if got := exitRefused(t, objs, 2); got != 0 {
		t.Errorf("refused[rule 2] = %d, want 0", got)
	}
	var perCPU []uint64
	if err := objs.DropReasons.Lookup(DropReasonNatExitBudget, &perCPU); err != nil {
		t.Fatalf("read drop_reasons: %v", err)
	}
	var drops uint64
	for _, v := range perCPU {
		drops += v
	}
	if drops != 1 {
		t.Errorf("drop reason exit_budget = %d, want 1", drops)
	}

	if got := exitSessions(t, objs, 1); got != 2 {
		t.Errorf("rule 1 sessions = %d, want 2 (the refused one is not counted)", got)
	}
	if got := exitSessions(t, objs, 2); got != 1 {
		t.Errorf("rule 2 sessions = %d, want 1", got)
	}

	// Rule 2 is unaffected by rule 1 being full, and the shared session is
	// unchanged.
	if got := admit(t, objs, 2, 5, 0, far); got != ExitAdmitOK {
		t.Errorf("second session of rule 2 = %d, want ok", got)
	}
	var shared NatConnValue
	if err := objs.NatConnTable.Lookup(sharedKey, &shared); err != nil || shared.DestPort != 9 {
		t.Errorf("shared session = %+v, err %v; want it unchanged", shared, err)
	}

	// Releasing a session frees its budget.
	fwd, rev := exitKeys(1)
	exitProbe(t, objs, NatExitProbeArgs{Op: ExitProbeRelease, Fwd: fwd, Rev: rev})
	if got := exitSessions(t, objs, 1); got != 1 {
		t.Errorf("rule 1 sessions after release = %d, want 1", got)
	}
	if got := admit(t, objs, 1, 6, 0, far); got != ExitAdmitOK {
		t.Errorf("session after a release = %d, want ok", got)
	}
}

func TestExitSessionNeedsActiveRule(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	if got := admit(t, objs, 5, 1, 0, 1<<60); got != ExitAdmitNoRule {
		t.Errorf("session for an unknown rule = %d, want no-rule", got)
	}
	if err := objs.NatExitRule.Put(uint32(5), NatExitRule{Budget: 10}); err != nil {
		t.Fatal(err)
	}
	if got := admit(t, objs, 5, 1, 0, 1<<60); got != ExitAdmitNoRule {
		t.Errorf("session for an inactive rule = %d, want no-rule", got)
	}
	if got := exitSessions(t, objs, 5); got != 0 {
		t.Errorf("sessions = %d, want 0", got)
	}
}

func TestExitSessionExpiry(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	putExitRule(t, objs, 1, 1)

	if got := admit(t, objs, 1, 1, 100, 1000); got != ExitAdmitOK {
		t.Fatalf("admit = %d, want ok", got)
	}
	if got := admit(t, objs, 1, 2, 200, 1000); got != ExitAdmitBudget {
		t.Fatalf("a second session at budget = %d, want budget refusal", got)
	}

	fwd, _ := exitKeys(1)
	live := exitProbe(t, objs, NatExitProbeArgs{Op: ExitProbeLookup, NowNs: 999, Fwd: fwd})
	if live.Status != 1 {
		t.Error("session expiring at 1000 is not live at 999")
	}
	gone := exitProbe(t, objs, NatExitProbeArgs{Op: ExitProbeLookup, NowNs: 1000, Fwd: fwd})
	if gone.Status != 0 {
		t.Error("session expiring at 1000 is still live at 1000")
	}
	if got := exitSessions(t, objs, 1); got != 0 {
		t.Errorf("sessions after the expired row was found = %d, want 0", got)
	}
	if got := admit(t, objs, 1, 2, 1001, 5000); got != ExitAdmitOK {
		t.Errorf("session after expiry freed the budget = %d, want ok", got)
	}
}

func TestExitSessionReplacesExpiredRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	putExitRule(t, objs, 1, 5)

	if got := admit(t, objs, 1, 1, 0, 1000); got != ExitAdmitOK {
		t.Fatalf("admit = %d, want ok", got)
	}
	if got := admit(t, objs, 1, 1, 500, 5000); got != ExitAdmitExists {
		t.Errorf("the same live flow = %d, want exists", got)
	}
	if got := exitSessions(t, objs, 1); got != 1 {
		t.Errorf("sessions after a refused duplicate = %d, want 1", got)
	}
	if got := admit(t, objs, 1, 1, 2000, 9000); got != ExitAdmitOK {
		t.Errorf("the same flow after its row expired = %d, want ok", got)
	}
	if got := exitSessions(t, objs, 1); got != 1 {
		t.Errorf("sessions after replacing an expired row = %d, want 1", got)
	}
}

func TestExitReapRemovesExpiredRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)
	putExitRule(t, objs, 1, 5)
	if got := admit(t, objs, 1, 1, 0, 1000); got != ExitAdmitOK {
		t.Fatalf("admit = %d, want ok", got)
	}
	fwd, rev := exitKeys(1)
	if out := exitProbe(t, objs, NatExitProbeArgs{Op: ExitProbeReap, NowNs: 999, Fwd: fwd}); out.Status != 0 {
		t.Error("a live row was reaped")
	}
	if out := exitProbe(t, objs, NatExitProbeArgs{Op: ExitProbeReap, NowNs: 1000, Fwd: fwd}); out.Status != 1 {
		t.Error("an expired row was not reaped")
	}
	if got := exitSessions(t, objs, 1); got != 0 {
		t.Errorf("sessions after the reap = %d, want 0", got)
	}
	// The reverse row has no budget of its own; reaping it frees only the row.
	if out := exitProbe(t, objs, NatExitProbeArgs{Op: ExitProbeReap, NowNs: 1000, Fwd: rev}); out.Status != 1 {
		t.Error("the expired reverse row was not reaped")
	}
	if got := exitSessions(t, objs, 1); got != 0 {
		t.Errorf("sessions after reaping the reverse row = %d, want 0", got)
	}
}

// fillExitConnTable adds filler rows to nat_exit_conn_table until it refuses
// one, and returns the filler keys in the order they were added. The filler
// rows belong to no rule, never expire and are not sessions.
func fillExitConnTable(t *testing.T, objs *NatObjects) []NatConnKey {
	t.Helper()
	var keys []NatConnKey
	for i := uint32(0); ; i++ {
		key := NatConnKey{Family: 9, Proto: ipprotoUDP}
		key.Saddr[0], key.Saddr[1], key.Saddr[2], key.Saddr[3] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		err := objs.NatExitConnTable.Update(key, NatExitConnValue{ExpiresNs: ^uint64(0)}, ebpf.UpdateNoExist)
		if err != nil {
			break
		}
		keys = append(keys, key)
		if uint32(len(keys)) > ExitConnEntries {
			t.Fatalf("nat_exit_conn_table took more than its %d entries", ExitConnEntries)
		}
	}
	if len(keys) == 0 {
		t.Fatal("nat_exit_conn_table refused its first row")
	}
	return keys
}

func exitRefusedFull(t *testing.T, objs *NatObjects, rule uint32) (total uint64) {
	t.Helper()
	var perCPU []uint64
	if err := objs.NatExitRefusedFull.Lookup(rule, &perCPU); err != nil {
		t.Fatalf("read nat_exit_refused_full %d: %v", rule, err)
	}
	for _, v := range perCPU {
		total += v
	}
	return total
}

func dropReason(t *testing.T, objs *NatObjects, reason uint32) (total uint64) {
	t.Helper()
	var perCPU []uint64
	if err := objs.DropReasons.Lookup(reason, &perCPU); err != nil {
		t.Fatalf("read drop_reasons[%d]: %v", reason, err)
	}
	for _, v := range perCPU {
		total += v
	}
	return total
}

func hasRow(objs *NatObjects, key NatConnKey) bool {
	var v NatExitConnValue
	return objs.NatExitConnTable.Lookup(key, &v) == nil
}

func TestExitSessionRefusedWhenTableFull(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const far = uint64(1) << 60
	putExitRule(t, objs, 1, 100)
	putExitRule(t, objs, 2, 100)
	if got := admit(t, objs, 2, 1, 0, far); got != ExitAdmitOK {
		t.Fatalf("session of rule 2 = %d, want ok", got)
	}
	if got := admit(t, objs, 1, 2, 0, far); got != ExitAdmitOK {
		t.Fatalf("first session of rule 1 = %d, want ok", got)
	}

	fillers := fillExitConnTable(t, objs)

	// The table is full: the forward row is refused.
	if got := admit(t, objs, 1, 3, 0, far); got != ExitAdmitFull {
		t.Fatalf("session into a full table = %d, want table-full refusal", got)
	}
	fwd3, _ := exitKeys(3)
	if hasRow(objs, fwd3) {
		t.Error("a refused session left its forward row")
	}
	if got := exitSessions(t, objs, 1); got != 1 {
		t.Errorf("rule 1 sessions after a refusal = %d, want 1", got)
	}
	if got := exitRefusedFull(t, objs, 1); got != 1 {
		t.Errorf("refused_full[rule 1] = %d, want 1", got)
	}
	if got := exitRefused(t, objs, 1); got != 0 {
		t.Errorf("budget refusals of rule 1 = %d, want 0", got)
	}
	if got := dropReason(t, objs, DropReasonNatExitTableFull); got != 1 {
		t.Errorf("drop reason exit_table_full = %d, want 1", got)
	}
	if got := dropReason(t, objs, DropReasonNatExitBudget); got != 0 {
		t.Errorf("drop reason exit_budget = %d, want 0", got)
	}

	// One slot is free: the forward row fits and the reverse row does not, so
	// the forward row is taken back out.
	if err := objs.NatExitConnTable.Delete(fillers[len(fillers)-1]); err != nil {
		t.Fatal(err)
	}
	if got := admit(t, objs, 1, 4, 0, far); got != ExitAdmitFull {
		t.Fatalf("session with one free slot = %d, want table-full refusal", got)
	}
	fwd4, rev4 := exitKeys(4)
	if hasRow(objs, fwd4) || hasRow(objs, rev4) {
		t.Error("a session whose reverse row did not fit left a row behind")
	}
	if got := exitSessions(t, objs, 1); got != 1 {
		t.Errorf("rule 1 sessions after a rolled-back session = %d, want 1", got)
	}
	if got := exitRefusedFull(t, objs, 1); got != 2 {
		t.Errorf("refused_full[rule 1] = %d, want 2", got)
	}
	// The freed slot is still free, so nothing was leaked.
	if err := objs.NatExitConnTable.Update(fillers[len(fillers)-1],
		NatExitConnValue{ExpiresNs: ^uint64(0)}, ebpf.UpdateNoExist); err != nil {
		t.Errorf("the slot freed by the rollback is not free: %v", err)
	}

	// The sessions that were there are intact, and their rules unchanged.
	for rule, n := range map[uint32]int{1: 2, 2: 1} {
		fwd, _ := exitKeys(n)
		if !hasRow(objs, fwd) {
			t.Errorf("rule %d lost its session", rule)
		}
	}
	if got := exitSessions(t, objs, 2); got != 1 {
		t.Errorf("rule 2 sessions = %d, want 1", got)
	}
	if got := exitRefusedFull(t, objs, 2); got != 0 {
		t.Errorf("refused_full[rule 2] = %d, want 0", got)
	}
}

func TestExitSessionNeverOverwritesALiveRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	const far = uint64(1) << 60
	putExitRule(t, objs, 1, 10)
	putExitRule(t, objs, 2, 10)
	if got := admit(t, objs, 1, 1, 0, far); got != ExitAdmitOK {
		t.Fatalf("session of rule 1 = %d, want ok", got)
	}
	fwd1, rev1 := exitKeys(1)

	// Rule 2 offers a session whose reverse key is rule 1's live reverse row.
	fwd9, _ := exitKeys(9)
	args := NatExitProbeArgs{Op: ExitProbeAdmit, RuleId: 2, NowNs: 10, Fwd: fwd9, Rev: rev1}
	args.Val.ExpiresNs = far
	if got := exitProbe(t, objs, args).Status; got != ExitAdmitExists {
		t.Fatalf("session over a live reverse row = %d, want exists", got)
	}
	if hasRow(objs, fwd9) {
		t.Error("the refused session left its forward row")
	}
	if got := exitSessions(t, objs, 2); got != 0 {
		t.Errorf("rule 2 sessions = %d, want 0", got)
	}
	var row NatExitConnValue
	if err := objs.NatExitConnTable.Lookup(rev1, &row); err != nil || row.RuleId != 1 {
		t.Errorf("rule 1's reverse row = %+v, %v; want it untouched and owned by rule 1", row, err)
	}
	if !hasRow(objs, fwd1) {
		t.Error("rule 1 lost its forward row")
	}
}

func TestExitSessionReplacesAnExpiredReverseRow(t *testing.T) {
	requireRoot(t)
	objs := loadObjects(t)

	putExitRule(t, objs, 1, 10)
	putExitRule(t, objs, 2, 10)
	if got := admit(t, objs, 1, 1, 0, 1000); got != ExitAdmitOK {
		t.Fatalf("session of rule 1 = %d, want ok", got)
	}
	_, rev1 := exitKeys(1)
	fwd9, _ := exitKeys(9)
	args := NatExitProbeArgs{Op: ExitProbeAdmit, RuleId: 2, NowNs: 2000, Fwd: fwd9, Rev: rev1}
	args.Val.ExpiresNs = 1 << 60
	if got := exitProbe(t, objs, args).Status; got != ExitAdmitOK {
		t.Fatalf("session over an expired reverse row = %d, want ok", got)
	}
	var row NatExitConnValue
	if err := objs.NatExitConnTable.Lookup(rev1, &row); err != nil || row.RuleId != 2 {
		t.Errorf("the reverse row = %+v, %v; want it replaced and owned by rule 2", row, err)
	}
	if got := exitSessions(t, objs, 2); got != 1 {
		t.Errorf("rule 2 sessions = %d, want 1", got)
	}
}
