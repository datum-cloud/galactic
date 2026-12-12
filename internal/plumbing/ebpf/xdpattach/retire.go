// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpattach

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// RetireRole takes role off every interface outside keep in the node's XDP
// dispatcher, and detaches the dispatcher from every interface outside keep
// that no Galactic role uses any more. It is how a datapath stops claiming
// frames on an interface it no longer selects: an earlier process's bond
// members after the side moved to a VLAN netdevice, or an interface an
// earlier auto-detection picked. The dispatcher's links are pinned, so
// without this they outlive the process that attached them.
//
// Only the role bits in role are removed. Another datapath's bits and every
// slot are left alone, and an interface that still carries any role keeps the
// dispatcher, since some datapath still runs there.
//
// Detaching bounces the interface as attaching does, so a bond member is
// detached through the same guards as an attach: one whose bounce would leave
// its bond with no member carrying traffic is left attached, and after each
// detach the member is waited back into its aggregate before the next. An
// interface left attached is returned, roleless, and tried again on the next
// call. Everything runs under the dispatch lock, so no other process attaches
// or bounces in between.
func RetireRole(ctx context.Context, d *xdpdispatch.Dispatcher, role xdpdispatch.Role, keep []string,
) ([]string, error) {
	if d == nil {
		return nil, errors.New("xdpattach: dispatcher is nil")
	}
	keepIdx := keepIfindexes(keep)
	lock, err := d.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Unlock()
	if _, err := lock.PruneDefunct(); err != nil {
		slog.Warn("xdpattach: cannot prune dispatcher links of removed interfaces", "err", err)
	}
	return retire(lockedRetire{d: d, l: lock}, role, keepIdx)
}

// ReleaseDispatcherRoles is RetireRole with nothing kept, for a datapath that
// runs without the dispatcher: it takes role off every interface of the
// node's dispatcher under pinDir, and detaches the dispatcher wherever no
// Galactic role is left. It does nothing on a node that never ran the
// dispatcher. mode is the host's XDP attach mode.
func ReleaseDispatcherRoles(ctx context.Context, pinDir string, mode xdpmode.Mode, role xdpdispatch.Role,
) ([]string, error) {
	if _, err := os.Stat(filepath.Join(pinDir, "links")); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	dispatcher, err := xdpdispatch.Open(ctx, pinDir, mode)
	if err != nil {
		return nil, fmt.Errorf("xdpattach: open the node's XDP dispatcher to retire roles: %w", err)
	}
	defer dispatcher.Close() //nolint:errcheck // our own descriptors; the pins are what matter
	return RetireRole(ctx, dispatcher, role, nil)
}

// keepIfindexes resolves names to their ifindexes. A name that does not
// resolve keeps nothing: no pinned link can hold an interface that is not
// there.
func keepIfindexes(names []string) []int {
	out := make([]int, 0, len(names))
	for _, name := range names {
		if l, err := linkByNameFn(name); err == nil {
			out = append(out, l.Attrs().Index)
		}
	}
	return out
}

// retireBackend is what retire needs from the dispatcher, with the dispatch
// lock held, so its tests run without a kernel.
type retireBackend interface {
	roleRows() (map[int]xdpdispatch.Role, error)
	pinnedLinks() ([]int, error)
	removeRole(ifindex int, role xdpdispatch.Role) error
	release(ifindex int) error
}

// retire is RetireRole's policy over b, keeping the ifindexes in keep.
func retire(b retireBackend, role xdpdispatch.Role, keep []int) ([]string, error) {
	rows, err := b.roleRows()
	if err != nil {
		return nil, err
	}
	var errs []error
	for ifindex, roles := range rows {
		if roles&role == 0 || slices.Contains(keep, ifindex) {
			continue
		}
		if err := b.removeRole(ifindex, role); err != nil {
			errs = append(errs, err)
			continue
		}
		rows[ifindex] = roles &^ role
		slog.Info("xdpattach: took the datapath's role off an interface it no longer selects",
			"ifindex", ifindex, "role", uint32(role))
	}

	pinned, err := b.pinnedLinks()
	if err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	var (
		pending []string
		blocked bool
	)
	for _, ifindex := range pinned {
		if slices.Contains(keep, ifindex) || rows[ifindex] != 0 {
			continue
		}
		l, err := linkByIndexFn(ifindex)
		if err != nil {
			// Gone, or unreadable for now: PruneDefunct releases a pin whose
			// interface is gone, and the next call tries the rest again.
			continue
		}
		name := l.Attrs().Name
		if blocked {
			pending = append(pending, name)
			continue
		}
		isolates, err := bounceIsolatesBond(name)
		if err == nil && isolates {
			err = fmt.Errorf("xdpattach: %q is the only member of its bond carrying traffic; "+
				"detaching now would take the bond down", name)
		}
		if err == nil {
			err = b.release(ifindex)
		}
		if err != nil {
			slog.Warn("xdpattach: cannot detach the XDP dispatcher from an interface no datapath selects yet, "+
				"will retry", "interface", name, "err", err)
			pending = append(pending, name)
			continue
		}
		slog.Info("xdpattach: detached the XDP dispatcher from an interface no datapath selects any more",
			"interface", name)
		if err := waitBondSlaveReady(name, BondReadyTimeout); err != nil {
			slog.Warn("xdpattach: detached interface has not rejoined its bond; deferring the rest",
				"interface", name, "err", err)
			blocked = true
		}
	}
	return pending, errors.Join(errs...)
}

// lockedRetire is retireBackend over the pinned dispatcher, with its lock
// held.
type lockedRetire struct {
	d *xdpdispatch.Dispatcher
	l *xdpdispatch.Locked
}

func (k lockedRetire) roleRows() (map[int]xdpdispatch.Role, error) { return k.d.RoleRows() }
func (k lockedRetire) pinnedLinks() ([]int, error)                 { return k.d.PinnedLinks() }
func (k lockedRetire) removeRole(ifindex int, role xdpdispatch.Role) error {
	return k.l.RemoveRole(ifindex, role)
}
func (k lockedRetire) release(ifindex int) error { return k.l.Release(ifindex) }
