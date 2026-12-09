// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// Every row of service_guard_prog_table holds this value. The key's presence
// is the flag.
const serviceGuarded = uint8(1)

// recordServiceGuard writes program's ID into guards, the
// service_guard_prog_table this build's usid_service_egress came with, so the
// router may grant edge links running program a private service. It first
// deletes the rows of programs the kernel no longer holds, which every link
// running them has given up, so the table holds only live programs. Pruning is
// best effort: a row it cannot judge stays, and its error is returned with the
// record's, but never stops program's row from being written.
func recordServiceGuard(guards *ebpf.Map, program *ebpf.Program) error {
	if guards == nil {
		return errors.New("attach: service guard map is nil")
	}
	id, err := egressProgramID(program, "usid_service_egress")
	if err != nil {
		return err
	}
	pruneErr := pruneServiceGuards(guards, liveProgramFn)
	if err := guards.Put(id, serviceGuarded); err != nil {
		return errors.Join(fmt.Errorf("attach: record usid_service_egress program %d as guarded: %w", id, err),
			pruneErr)
	}
	return pruneErr
}

// liveProgramFn reports whether the kernel still holds the program with id.
var liveProgramFn = func(id uint32) (bool, error) {
	program, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_ = program.Close()
	return true, nil
}

// pruneServiceGuards deletes the rows of programs live reports gone. A row it
// cannot judge or delete stays, and pruning goes on with the next one; the
// errors come back together.
func pruneServiceGuards(guards *ebpf.Map, live func(uint32) (bool, error)) error {
	var (
		id    uint32
		value uint8
		gone  []uint32
		errs  []error
	)
	entries := guards.Iterate()
	for entries.Next(&id, &value) {
		ok, err := live(id)
		if err != nil {
			errs = append(errs, fmt.Errorf("attach: look up guarded program %d: %w", id, err))
			continue
		}
		if !ok {
			gone = append(gone, id)
		}
	}
	if err := entries.Err(); err != nil {
		errs = append(errs, fmt.Errorf("attach: list guarded programs: %w", err))
	}
	for _, id := range gone {
		if err := guards.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("attach: forget gone program %d: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// ServiceEgressGuarded reports whether the usid_service_egress program on
// ifaceName's tc ingress is one the node daemon recorded in the
// service_guard_prog_table pinned under pinDir: one that enforces the edge
// source and public listener checks. It reports false, with no error, when
// the datapath has no such table, the link carries no single service filter,
// or the program on it has no row.
func ServiceEgressGuarded(pinDir, ifaceName string) (bool, error) {
	id, ok, err := serviceEgressFilterID(ifaceName)
	if err != nil || !ok {
		return false, err
	}
	return serviceGuardLookupFn(pinDir, id)
}

// serviceEgressFilterID returns the program ID of the one
// galactic_usid_service_egress filter on ifaceName's tc ingress. ok is false
// when the link carries none, or more than one.
func serviceEgressFilterID(ifaceName string) (id uint32, ok bool, err error) {
	link, err := linkByNameFn(ifaceName)
	if err != nil {
		return 0, false, err
	}
	filters, err := filterListFn(link, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return 0, false, fmt.Errorf("attach: list %s ingress filters: %w", ifaceName, err)
	}
	found := 0
	for _, filter := range filters {
		bpfFilter, isBPF := filter.(*netlink.BpfFilter)
		if !isBPF || bpfFilter.Name != serviceEgressFilterName {
			continue
		}
		found++
		id = uint32(bpfFilter.Id)
	}
	if found != 1 || id == 0 {
		return 0, false, nil
	}
	return id, true, nil
}

// serviceGuardLookupFn reports whether the pinned service_guard_prog_table
// has a row for id. A missing table is an older datapath and reports false.
var serviceGuardLookupFn = func(pinDir string, id uint32) (bool, error) {
	guards, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, prog.UsidMapServiceGuardProgTable), nil)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("attach: open %s: %w", prog.UsidMapServiceGuardProgTable, err)
	}
	defer func() { _ = guards.Close() }()
	var value uint8
	err = guards.Lookup(id, &value)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("attach: look up guarded program %d: %w", id, err)
	}
	return value == serviceGuarded, nil
}
