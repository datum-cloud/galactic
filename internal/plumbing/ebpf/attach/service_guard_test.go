// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

func serviceFilter(name string, id int) *netlink.BpfFilter {
	return &netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{Priority: 7}, Name: name, Id: id}
}

func stubIngressFilters(t *testing.T, filters ...netlink.Filter) {
	t.Helper()
	oldLinkByName, oldFilterList := linkByNameFn, filterListFn
	t.Cleanup(func() { linkByNameFn, filterListFn = oldLinkByName, oldFilterList })
	linkByNameFn = func(string) (netlink.Link, error) { return &netlink.Veth{}, nil }
	filterListFn = func(_ netlink.Link, parent uint32) ([]netlink.Filter, error) {
		if parent != netlink.HANDLE_MIN_INGRESS {
			t.Fatalf("listed filters under parent %#x, want ingress", parent)
		}
		return filters, nil
	}
}

func TestServiceEgressFilterID(t *testing.T) {
	tests := []struct {
		name    string
		filters []netlink.Filter
		wantID  uint32
		wantOK  bool
	}{
		{"none", nil, 0, false},
		{"legacy continuation only", []netlink.Filter{serviceFilter(egressFilterName, 12)}, 0, false},
		{"one service filter", []netlink.Filter{
			serviceFilter(serviceEgressFilterName, 77), serviceFilter(egressFilterName, 12),
		}, 77, true},
		{"two service filters", []netlink.Filter{
			serviceFilter(serviceEgressFilterName, 77), serviceFilter(serviceEgressFilterName, 78),
		}, 0, false},
		{"no program id", []netlink.Filter{serviceFilter(serviceEgressFilterName, 0)}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubIngressFilters(t, tt.filters...)
			id, ok, err := serviceEgressFilterID("edge0")
			if err != nil || id != tt.wantID || ok != tt.wantOK {
				t.Fatalf("serviceEgressFilterID = %d, %t, %v; want %d, %t, nil", id, ok, err, tt.wantID, tt.wantOK)
			}
		})
	}
}

func TestServiceEgressGuardedLooksUpTheLinksProgram(t *testing.T) {
	oldLookup := serviceGuardLookupFn
	t.Cleanup(func() { serviceGuardLookupFn = oldLookup })
	recorded := map[uint32]bool{77: true}
	serviceGuardLookupFn = func(pinDir string, id uint32) (bool, error) {
		if pinDir != "/pins" {
			t.Fatalf("pinDir = %q, want /pins", pinDir)
		}
		return recorded[id], nil
	}

	stubIngressFilters(t, serviceFilter(serviceEgressFilterName, 77))
	if ok, err := ServiceEgressGuarded("/pins", "edge0"); err != nil || !ok {
		t.Fatalf("recorded program: ServiceEgressGuarded = %t, %v; want true, nil", ok, err)
	}
	stubIngressFilters(t, serviceFilter(serviceEgressFilterName, 76))
	if ok, err := ServiceEgressGuarded("/pins", "edge0"); err != nil || ok {
		t.Fatalf("older program: ServiceEgressGuarded = %t, %v; want false, nil", ok, err)
	}
	stubIngressFilters(t)
	if ok, err := ServiceEgressGuarded("/pins", "edge0"); err != nil || ok {
		t.Fatalf("no classifier: ServiceEgressGuarded = %t, %v; want false, nil", ok, err)
	}

	listFailure := errors.New("netlink dump interrupted")
	filterListFn = func(netlink.Link, uint32) ([]netlink.Filter, error) { return nil, listFailure }
	if ok, err := ServiceEgressGuarded("/pins", "edge0"); !errors.Is(err, listFailure) || ok {
		t.Fatalf("list failure: ServiceEgressGuarded = %t, %v; want false, %v", ok, err, listFailure)
	}
}

func TestRecordServiceGuardKeepsOnlyLivePrograms(t *testing.T) {
	requireRoot(t)
	guards, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.Hash, KeySize: 4, ValueSize: 1, MaxEntries: 8,
	})
	if err != nil {
		t.Fatalf("create guard map: %v", err)
	}
	defer func() { _ = guards.Close() }()
	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.SchedCLS,
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	if err != nil {
		t.Fatalf("load program: %v", err)
	}
	defer func() { _ = program.Close() }()
	id, err := egressProgramID(program, "test")
	if err != nil {
		t.Fatal(err)
	}

	const gone, kept, unreadable = uint32(1), uint32(2), uint32(3)
	for _, stale := range []uint32{gone, kept, unreadable} {
		if err := guards.Put(stale, serviceGuarded); err != nil {
			t.Fatal(err)
		}
	}
	oldLive := liveProgramFn
	t.Cleanup(func() { liveProgramFn = oldLive })
	unreadableErr := errors.New("program lookup failed")
	liveProgramFn = func(candidate uint32) (bool, error) {
		if candidate == unreadable {
			return false, unreadableErr
		}
		return candidate != gone, nil
	}

	// One row it cannot judge must not stop the loaded program's row.
	if err := recordServiceGuard(guards, program); !errors.Is(err, unreadableErr) {
		t.Fatalf("recordServiceGuard error = %v, want %v", err, unreadableErr)
	}
	if err := guards.Lookup(unreadable, new(uint8)); err != nil {
		t.Fatalf("row it could not judge was removed: %v", err)
	}
	var value uint8
	if err := guards.Lookup(id, &value); err != nil || value != serviceGuarded {
		t.Fatalf("loaded program row = %d, %v; want %d", value, err, serviceGuarded)
	}
	if err := guards.Lookup(kept, &value); err != nil {
		t.Fatalf("live program's row removed: %v", err)
	}
	if err := guards.Lookup(gone, &value); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("gone program's row lookup = %v, want ErrKeyNotExist", err)
	}
}

// serviceGuardLookupFn is what keeps an edge link on an older hook from a
// grant, so it is checked against a real pinned table.
func TestServiceGuardLookupReadsPinnedTable(t *testing.T) {
	requireRoot(t)
	pinDir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-test-guard-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		t.Fatalf("create pin dir: %v", err)
	}
	const guardedID, zeroID, absentID = uint32(7), uint32(8), uint32(9)

	if ok, err := serviceGuardLookupFn(pinDir, guardedID); err != nil || ok {
		t.Fatalf("no table: lookup = %t, %v; want false, nil", ok, err)
	}

	guards, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "service_guard", Type: ebpf.Hash, KeySize: 4, ValueSize: 1, MaxEntries: 8,
	})
	if err != nil {
		t.Fatalf("create guard map: %v", err)
	}
	defer func() { _ = guards.Close() }()
	if err := guards.Pin(filepath.Join(pinDir, prog.UsidMapServiceGuardProgTable)); err != nil {
		t.Fatalf("pin guard map: %v", err)
	}
	if err := guards.Put(guardedID, serviceGuarded); err != nil {
		t.Fatal(err)
	}
	if err := guards.Put(zeroID, uint8(0)); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name string
		id   uint32
		want bool
	}{
		{"guarded row", guardedID, true},
		{"zero row", zeroID, false},
		{"no row", absentID, false},
	} {
		if ok, err := serviceGuardLookupFn(pinDir, tt.id); err != nil || ok != tt.want {
			t.Errorf("%s: lookup = %t, %v; want %t, nil", tt.name, ok, err, tt.want)
		}
	}
}

// Load records the usid_service_egress program it pins, so a link attached
// from that pin is guarded.
func TestLoad_RecordsPinnedServiceEgressProgram(t *testing.T) {
	requireRoot(t)
	pinDir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-test-guard-load-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		t.Fatalf("create pin dir: %v", err)
	}
	objs, err := Load(pinDir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = objs.Close() }()

	pinned, err := ebpf.LoadPinnedProgram(filepath.Join(pinDir, UsidServiceEgressPinName), nil)
	if err != nil {
		t.Fatalf("load pinned usid_service_egress: %v", err)
	}
	defer func() { _ = pinned.Close() }()
	id, err := egressProgramID(pinned, "usid_service_egress")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := serviceGuardLookupFn(pinDir, id); err != nil || !ok {
		t.Fatalf("pinned program %d: lookup = %t, %v; want true, nil", id, ok, err)
	}
}
