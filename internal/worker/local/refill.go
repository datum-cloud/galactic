// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
)

// mapRef is a map a loaded program uses.
type mapRef struct {
	name string
	id   ebpf.MapID
}

// readsStaleMap reports whether maps holds a Local map (lt_*) that is not one
// of current: the program was loaded against a map this build has since
// replaced, so the rows it reads are not the ones the Worker writes.
func readsStaleMap(maps []mapRef, current map[ebpf.MapID]struct{}) bool {
	for _, m := range maps {
		if !strings.HasPrefix(m.name, "lt_") {
			continue
		}
		if _, ok := current[m.id]; !ok {
			return true
		}
	}
	return false
}

// pinnedLocalMapIDs returns the IDs of the Local maps pinned under dir.
func pinnedLocalMapIDs(dir string) (map[ebpf.MapID]struct{}, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("local: read the Local map pin directory: %w", err)
	}
	ids := map[ebpf.MapID]struct{}{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "lt_") {
			continue
		}
		m, err := ebpf.LoadPinnedMap(filepath.Join(dir, e.Name()), nil)
		if err != nil {
			return nil, fmt.Errorf("local: open the pinned %s: %w", e.Name(), err)
		}
		info, err := m.Info()
		_ = m.Close()
		if err != nil {
			return nil, fmt.Errorf("local: read the pinned %s: %w", e.Name(), err)
		}
		id, _ := info.ID()
		ids[id] = struct{}{}
	}
	return ids, nil
}

// programMaps returns the maps the loaded program id uses.
func programMaps(id ebpf.ProgramID) ([]mapRef, error) {
	p, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return nil, fmt.Errorf("local: open program %d: %w", id, err)
	}
	defer p.Close() //nolint:errcheck // our own descriptor
	info, err := p.Info()
	if err != nil {
		return nil, fmt.Errorf("local: read program %d: %w", id, err)
	}
	ids, _ := info.MapIDs()
	out := make([]mapRef, 0, len(ids))
	for _, mid := range ids {
		m, err := ebpf.NewMapFromID(mid)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("local: open map %d: %w", mid, err)
		}
		mi, err := m.Info()
		_ = m.Close()
		if err != nil {
			return nil, fmt.Errorf("local: read map %d: %w", mid, err)
		}
		out = append(out, mapRef{name: mi.Name, id: mid})
	}
	return out, nil
}

// refillHoldMax is the longest Local holds running programs after it finds
// a replaced map, whether or not the Worker settles. The Worker's periodic
// resync then swaps them in.
const refillHoldMax = 5 * time.Minute

// refillPending reports whether a Local filter already on the host runs a
// program that reads a Local map this build replaced. Each such program keeps
// forwarding from its old rows until Local swaps it for this build's, which
// reads the new, still empty map. A failed look counts as pending, since
// holding a swap back is safe and swapping early is not, and is returned.
func (k *Kernel) refillPending(progIDs map[string]ebpf.ProgramID) (bool, error) {
	current, err := pinnedLocalMapIDs(k.LocalPinDir)
	if err != nil {
		return true, err
	}
	h, err := readHost()
	if err != nil {
		return true, err
	}
	seen := map[ebpf.ProgramID]bool{}
	for _, l := range h.all {
		name, id, ok, err := attach.LocalFilter(l.Attrs().Index)
		if err != nil {
			return true, err
		}
		if !ok || id == progIDs[name] {
			continue
		}
		stale, done := seen[id]
		if !done {
			maps, err := programMaps(id)
			if err != nil {
				return true, err
			}
			stale = readsStaleMap(maps, current)
			seen[id] = stale
		}
		if stale {
			return true, nil
		}
	}
	return false, nil
}

// noteRefill records, as the Kernel loads, whether Local holds running
// programs back until the Worker settles.
func (k *Kernel) noteRefill(progIDs map[string]ebpf.ProgramID) {
	pending, err := k.refillPending(progIDs)
	log := k.Log
	if log == nil {
		log = slog.Default()
	}
	if err != nil {
		log.Warn("could not tell whether a running Local program reads a replaced map; holding programs back",
			"error", err)
	}
	k.refill = pending
	if pending {
		k.holdUntil = k.clock().Add(refillHoldMax)
		log.Info("a running Local program reads a Local map this build replaced; " +
			"holding programs back until every scope has reconciled")
	}
}

func (k *Kernel) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

// refilled reports whether Local found a replaced map as it loaded.
func (k *Kernel) refilled() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.refill
}

// holding reports whether Local still holds back the swap of programs already
// running on the host: a Local map was replaced empty and neither has the
// Worker reconciled every scope to refill it nor has the hold run out.
func (k *Kernel) holding() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.refill && !k.settled && k.clock().Before(k.holdUntil)
}

// Settle ends the hold on swapping running programs. The Worker calls it once
// every scope has reconciled after a start. Before the Kernel has loaded the
// scopes wrote no rows, so it changes nothing then and the hold runs out on
// its own.
func (k *Kernel) Settle() {
	k.mu.Lock()
	if k.objs != nil {
		k.settled = true
	}
	k.mu.Unlock()
}

// holdsFilter reports whether ensureFilter leaves the filter running on
// ifindex alone: Local is holding swaps back and a Local filter is attached.
func (k *Kernel) holdsFilter(ifindex int) (bool, error) {
	if !k.holding() {
		return false, nil
	}
	_, _, ok, err := attach.LocalFilter(ifindex)
	return ok, err
}
