// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpmode

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ClaimDir is where every Galactic XDP component on a host records the mode it
// attaches in. It sits beside the shared XDP dispatcher's pins, on the bpffs
// mount every such component already has, so the record lives exactly as long
// as the host's boot.
const ClaimDir = "/sys/fs/bpf/galactic-xdp/modes"

// ErrHostModeConflict is Claim's error when another live Galactic XDP
// component on the host attaches in a different mode.
var ErrHostModeConflict = errors.New("another Galactic XDP component on this host attaches in a different XDP mode")

// claimRetryInterval is how often Claim tries again while a lock it needs is
// held.
const claimRetryInterval = 100 * time.Millisecond

// HostClaim is a component's live claim on the host's attach mode. It holds an
// exclusive flock on the component's directory under the claim directory
// until Release or until the process exits, when the kernel drops it. Other
// components read a claim whose lock is held as live, and one whose lock is
// free as stale.
type HostClaim struct {
	fd int
}

// Release drops the claim. Its record stays behind, stale, until the
// component claims again.
func (c *HostClaim) Release() error {
	if c == nil || c.fd < 0 {
		return nil
	}
	err := unix.Close(c.fd)
	c.fd = -1
	return err
}

// Claim records d's mode for component under dir (ClaimDir) and keeps the
// claim for the life of the process, after checking that every other
// component with a live claim there attaches in the same mode. A live claim in
// another mode fails with ErrHostModeConflict, naming both sides, so two
// components on one host never attach in mixed modes. This holds whatever
// either decision came from, forced or driver-based.
//
// A claim whose holder has exited is stale and ignored, so a component that
// restarts in a new mode is not blocked by its own old claim or by a peer that
// is down. A component that writes no claim at all, as a release older than
// claims does, is not seen and blocks nothing.
//
// Claim waits, until ctx is done, for an earlier process of the same component
// still holding its claim, as while an old pod terminates. The caller keeps
// the returned claim reachable for as long as it attaches; the descriptor has
// no finalizer, so dropping the value does not release it.
func Claim(ctx context.Context, dir, component string, d Decision) (*HostClaim, error) {
	if component == "" || strings.ContainsAny(component, "/.") {
		return nil, fmt.Errorf("xdpmode: invalid component name %q", component)
	}
	own := filepath.Join(dir, component)
	if err := os.MkdirAll(own, 0o755); err != nil {
		return nil, fmt.Errorf("xdpmode: create claim directory: %w", err)
	}

	unlock, fd, err := lockOwn(ctx, dir, own)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := checkPeers(dir, component, d); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if err := writeRecord(own, d); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &HostClaim{fd: fd}, nil
}

// lockOwn takes dir's lock, which serializes claims on the host, and then the
// exclusive lock on own, the component's directory. While another process of
// the component holds own, it drops dir's lock and tries again, so that
// process's peers can still claim. It returns dir's unlock and own's
// descriptor, which holds the claim.
func lockOwn(ctx context.Context, dir, own string) (func(), int, error) {
	for {
		unlock, err := lockDir(ctx, dir)
		if err != nil {
			return nil, -1, err
		}
		fd, err := unix.Open(own, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			unlock()
			return nil, -1, fmt.Errorf("xdpmode: open claim directory %q: %w", own, err)
		}
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return unlock, fd, nil
		}
		_ = unix.Close(fd)
		unlock()
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return nil, -1, fmt.Errorf("xdpmode: lock claim directory %q: %w", own, err)
		}
		select {
		case <-ctx.Done():
			return nil, -1, fmt.Errorf("xdpmode: waiting for an earlier process of this component to "+
				"release its claim on %q: %w", own, ctx.Err())
		case <-time.After(claimRetryInterval):
		}
	}
}

// checkPeers returns ErrHostModeConflict, wrapped with every disagreeing
// component, when a live claim under dir other than component's holds a
// different mode from d's. The caller holds dir's lock.
func checkPeers(dir, component string, d Decision) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("xdpmode: list claims in %q: %w", dir, err)
	}
	var conflicts []string
	for _, e := range entries {
		if !e.IsDir() || e.Name() == component {
			continue
		}
		peer := filepath.Join(dir, e.Name())
		live, err := claimLive(peer)
		if err != nil {
			return err
		}
		if !live {
			continue
		}
		mode, source, err := readRecord(peer)
		if err != nil {
			return fmt.Errorf("xdpmode: %s holds a live claim on this host's XDP mode: %w", e.Name(), err)
		}
		if mode != d.Mode {
			conflicts = append(conflicts, fmt.Sprintf("%s attaches in %s mode (%s)", e.Name(), mode, source))
		}
	}
	if len(conflicts) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s, but %s resolved %s mode (%s: %s). Set %s to the same value for every "+
		"Galactic XDP component on this host, and restart them together after adding or removing a NIC",
		ErrHostModeConflict, strings.Join(conflicts, "; "), component, d.Mode, d.Source, d.Reason, SettingEnv)
}

// claimLive reports whether a process holds the claim in dir, which is when
// dir's exclusive lock is taken.
func claimLive(dir string) (bool, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, fmt.Errorf("xdpmode: open claim directory %q: %w", dir, err)
	}
	defer unix.Close(fd) //nolint:errcheck // read-only probe
	err = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, unix.EWOULDBLOCK):
		return true, nil
	default:
		return false, fmt.Errorf("xdpmode: probe claim directory %q: %w", dir, err)
	}
}

// A claim's record is one subdirectory of the component's directory named
// <mode>_<source>, such as generic_forced. bpffs holds only directories and
// pins, and a name is all a reader needs. bpffs refuses a name with a dot in
// it, so neither the record nor a component name may have one.

// recordSep separates a record's mode from its source.
const recordSep = "_"

// writeRecord replaces the record in own with d's mode and source.
func writeRecord(own string, d Decision) error {
	entries, err := os.ReadDir(own)
	if err != nil {
		return fmt.Errorf("xdpmode: list claim record in %q: %w", own, err)
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(own, e.Name())); err != nil {
			return fmt.Errorf("xdpmode: remove old claim record: %w", err)
		}
	}
	if err := os.Mkdir(filepath.Join(own, d.Mode.String()+recordSep+string(d.Source)), 0o755); err != nil {
		return fmt.Errorf("xdpmode: write claim record: %w", err)
	}
	return nil
}

// readRecord returns the mode and source recorded in dir.
func readRecord(dir string) (Mode, Source, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, "", fmt.Errorf("list its record: %w", err)
	}
	if len(entries) != 1 {
		return 0, "", fmt.Errorf("its record has %d entries, want 1", len(entries))
	}
	name, source, _ := strings.Cut(entries[0].Name(), recordSep)
	switch name {
	case Native.String():
		return Native, Source(source), nil
	case Generic.String():
		return Generic, Source(source), nil
	default:
		return 0, "", fmt.Errorf("its record names unknown mode %q", entries[0].Name())
	}
}

// lockDir locks dir, waiting until ctx is done.
func lockDir(ctx context.Context, dir string) (func(), error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("xdpmode: open %q for locking: %w", dir, err)
	}
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() {
				_ = unix.Flock(fd, unix.LOCK_UN)
				_ = unix.Close(fd)
			}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("xdpmode: lock %q: %w", dir, err)
		}
		select {
		case <-ctx.Done():
			_ = unix.Close(fd)
			return nil, fmt.Errorf("xdpmode: waiting for the claim lock on %q: %w", dir, ctx.Err())
		case <-time.After(claimRetryInterval):
		}
	}
}
