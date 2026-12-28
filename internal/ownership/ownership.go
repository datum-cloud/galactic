// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ownership serializes and fences every write to a node's shared
// datapath state for one scope, typically one VPC's canonical host table and
// SID, across all the processes that write it.
//
// Each scope has a durable record: its owner, an ownership generation and a
// revision. A writer obtains a Ticket, prepares its change without holding
// anything, then commits through Commit, which takes the scope's exclusive
// file lock, checks the ticket against the record and runs the mutation while
// still holding the lock. A ticket from an earlier generation or revision is
// refused at that point, so work paused between preparing and committing, a
// maintenance snapshot taken before another write, or a writer that lost
// ownership, can never land. Checking a generation before a netlink or map
// call outside the lock would not fence that call; holding the lock through
// it does.
//
// Ownership moves through a barrier. Fence marks the scope transitioning and
// advances the generation, invalidating every outstanding ticket at once.
// Adopt then names the new owner, who must reconcile its complete desired
// state with CommitSnapshot before incremental commits are accepted again.
// A commit whose mutation fails, or whose process dies mid-mutation, leaves
// the scope in the same resync-required state, because a partly applied
// change cannot be assumed either done or undone.
//
// A writer that does not own a scope, such as garbage collection, writes it
// with Exclusive: under the same lock, never while ownership moves, without
// taking ownership, and making every outstanding ticket stale, so the owner
// prepares its next change from the state that write left.
//
// Owner IDs must be unique to a writer incarnation; process restarts use new IDs
// and the fence/adopt barrier. Reusing an ID lets an old process obtain current
// tickets. All writers share the same durable state and lock files, which must
// outlive every writer and outstanding ticket. Never delete, replace or restore
// that directory while writers are alive: generations and flock inodes would no
// longer fence them. Recovery from state loss requires stopping all writers and
// reconciling host state before establishing a fresh authority.
//
// Mutations are synchronous and bounded by their callers. Every side effect must
// finish before the callback returns; detached work runs outside the fence.
// A hung callback holds the lock and blocks Fence indefinitely. A timeout must
// never release that lock while a mutation can still run; process supervision
// and independent forwarding expiry provide recovery and packet safety.
package ownership

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var (
	// ErrStale is returned when a ticket's generation, owner or revision no
	// longer matches the scope's record.
	ErrStale = errors.New("ownership: stale ticket")
	// ErrNotOwner is returned when the caller does not own the scope.
	ErrNotOwner = errors.New("ownership: caller does not own the scope")
	// ErrTransitioning is returned while ownership of the scope is moving.
	ErrTransitioning = errors.New("ownership: scope is transitioning between owners")
	// ErrResyncRequired is returned for an incremental commit while the scope
	// needs its complete desired state reconciled first.
	ErrResyncRequired = errors.New("ownership: scope requires a complete snapshot commit")
	// ErrNoOwner is returned when a caller names no owner. An unowned
	// scope may be claimed by anyone, so an empty owner would open the
	// barrier.
	ErrNoOwner = errors.New("ownership: owner must not be empty")
)

var scopeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Record is a scope's durable ownership state.
type Record struct {
	Owner         string `json:"owner"`
	Generation    uint64 `json:"generation"`
	Revision      uint64 `json:"revision"`
	Transitioning bool   `json:"transitioning"`
	// Pending is set while a commit's mutation runs and cleared when it
	// succeeds. Finding it set means a mutation may be partly applied.
	Pending bool `json:"pending"`
}

func (r Record) resync() bool { return r.Pending }

// Ticket authorizes one commit against the scope state it was issued for.
type Ticket struct {
	Scope      string
	Owner      string
	Generation uint64
	Revision   uint64
	// Resync reports that only CommitSnapshot is accepted with this ticket.
	Resync bool
}

// Authority keeps the records of every scope under one directory, which every
// writer process on the node must share.
type Authority struct {
	dir string
}

// DefaultDir is the host directory every writer on a node shares.
const DefaultDir = "/var/lib/galactic-edge/ownership"

// VPCScope is the scope of one VPC's canonical host VRF and its shared
// datapath state on the node. vpc is the VPC's base62 identifier, with or
// without the zero padding of a VRF interface name; both name one scope.
func VPCScope(vpc string) string {
	if trimmed := strings.TrimLeft(vpc, "0"); trimmed != "" {
		vpc = trimmed
	} else if vpc != "" {
		vpc = "0"
	}
	return "vpc-" + vpc
}

// New returns an authority over dir, creating it if needed.
func New(dir string) (*Authority, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ownership: create %s: %w", dir, err)
	}
	return &Authority{dir: dir}, nil
}

// Open returns an authority over dir, which must already exist. Writers that
// share a directory another process or the host provides use it, so a missing
// mount fails instead of fencing against a private, empty directory.
func Open(dir string) (*Authority, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("ownership: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("ownership: %s is not a directory", dir)
	}
	return &Authority{dir: dir}, nil
}

// Claim makes owner the owner of an unowned scope and returns its first
// ticket, which requires a snapshot commit: state may already exist in the
// kernel from before the scope had a record. Claiming a scope owner already holds returns a current ticket; a
// scope owned by anyone else is ErrNotOwner, which only Fence and Adopt can
// change.
func (a *Authority) Claim(scope, owner string) (Ticket, error) {
	if owner == "" {
		return Ticket{}, ErrNoOwner
	}
	var t Ticket
	err := a.locked(scope, func(r *Record) (bool, error) {
		switch {
		case r.Owner == "" && !r.Transitioning:
			r.Owner, r.Generation, r.Pending = owner, r.Generation+1, true
			t = ticket(scope, *r)
			return true, nil
		case r.Owner == owner && !r.Transitioning:
			t = ticket(scope, *r)
			return false, nil
		case r.Transitioning:
			return false, ErrTransitioning
		default:
			return false, fmt.Errorf("%w: %q owns %q", ErrNotOwner, r.Owner, scope)
		}
	})
	return t, err
}

// Begin returns a ticket for owner's next commit to scope.
func (a *Authority) Begin(scope, owner string) (Ticket, error) {
	if owner == "" {
		return Ticket{}, ErrNoOwner
	}
	var t Ticket
	err := a.locked(scope, func(r *Record) (bool, error) {
		if err := checkOwner(scope, owner, *r); err != nil {
			return false, err
		}
		t = ticket(scope, *r)
		return false, nil
	})
	return t, err
}

// Commit runs mutate with the scope's lock held, provided t still matches the
// record, and returns the ticket for the next commit. If mutate fails the
// scope requires a snapshot commit before any further incremental one.
//
// mutate must not call the authority for the same scope: the lock is a file
// lock, which conflicts across open files even within one process, so such a
// call deadlocks. It must complete all writes synchronously before returning;
// callers must bound operations and must not leave asynchronous writes running.
func (a *Authority) Commit(t Ticket, mutate func() error) (Ticket, error) {
	return a.commit(t, false, mutate)
}

// CommitSnapshot is Commit for a mutation that reconciles the scope's
// complete desired state, replacing whatever is there. It is accepted whether
// or not the scope requires a resync, and clears that requirement on success.
func (a *Authority) CommitSnapshot(t Ticket, mutate func() error) (Ticket, error) {
	return a.commit(t, true, mutate)
}

func (a *Authority) commit(t Ticket, snapshot bool, mutate func() error) (Ticket, error) {
	if t.Owner == "" {
		return Ticket{}, ErrNoOwner
	}
	var next Ticket
	err := a.lockedStaged(t.Scope, func(r *Record, persist func() error) error {
		if err := checkOwner(t.Scope, t.Owner, *r); err != nil {
			return err
		}
		if r.Generation != t.Generation || r.Revision != t.Revision {
			return fmt.Errorf("%w: ticket generation %d revision %d, scope at generation %d revision %d",
				ErrStale, t.Generation, t.Revision, r.Generation, r.Revision)
		}
		if r.resync() && !snapshot {
			return ErrResyncRequired
		}
		r.Pending = true
		if err := persist(); err != nil {
			return err
		}
		if err := mutate(); err != nil {
			return err
		}
		r.Pending = false
		r.Revision++
		if err := persist(); err != nil {
			return err
		}
		next = ticket(t.Scope, *r)
		return nil
	})
	return next, err
}

// Exclusive runs check and then mutate with the scope's lock held, on behalf
// of a writer that does not own the scope, such as garbage collection.
//
// check reads what decides whether to write, and must not write: what it reads
// under the lock is current. If it fails, Exclusive returns its error and
// leaves the scope's record as it was. Otherwise mutate runs. Exclusive changes
// no owner, but advances the revision, so every ticket issued before it is
// stale: an owner that prepared a change before this write must read the
// state again. If mutate fails, the owner's next commit must be a snapshot.
//
// A scope between Fence and Adopt is ErrTransitioning: no writer begins while
// ownership moves.
//
// The same rules as Commit apply to check and mutate: neither may call the
// authority for the same scope, and mutate must finish every write before it
// returns.
func (a *Authority) Exclusive(scope string, check, mutate func() error) error {
	return a.ExclusiveIf(scope, func(Record) error { return check() }, mutate)
}

// transitionPoll is how often ExclusiveWait retries a scope whose ownership
// is moving.
const transitionPoll = 50 * time.Millisecond

// ExclusiveWait is ExclusiveIf, retried while ownership of the scope moves
// until ctx is done, when it returns the last ErrTransitioning joined with
// ctx's error.
func (a *Authority) ExclusiveWait(ctx context.Context, scope string, check func(Record) error,
	mutate func() error) error {
	for {
		err := a.ExclusiveIf(scope, check, mutate)
		if !errors.Is(err, ErrTransitioning) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(transitionPoll):
		}
	}
}

// ExclusiveIf is Exclusive with a check that also reads the scope's record as
// it stands under the lock, so a writer can refuse a scope by its owner
// without a window in which the owner changes.
func (a *Authority) ExclusiveIf(scope string, check func(Record) error, mutate func() error) error {
	return a.lockedStaged(scope, func(r *Record, persist func() error) error {
		if r.Transitioning {
			return ErrTransitioning
		}
		if err := check(*r); err != nil {
			return err
		}
		pending := r.Pending
		r.Pending = true
		if err := persist(); err != nil {
			return err
		}
		if err := mutate(); err != nil {
			return err
		}
		r.Pending = pending
		r.Revision++
		return persist()
	})
}

// Fence starts a transfer: it marks the scope transitioning and advances its
// generation, so no ticket issued before it can commit, and no writer can
// begin, until Adopt. It returns the new generation, which Adopt requires.
// Fence returns only after any commit in progress has finished, because that
// commit holds the lock Fence waits for.
func (a *Authority) Fence(scope string) (uint64, error) {
	var gen uint64
	err := a.locked(scope, func(r *Record) (bool, error) {
		r.Transitioning = true
		r.Generation++
		gen = r.Generation
		return true, nil
	})
	return gen, err
}

// Adopt completes the transfer Fence started at generation, naming owner. The
// returned ticket requires a snapshot commit, since the new owner must
// reconcile the complete state before writing incrementally.
func (a *Authority) Adopt(scope, owner string, generation uint64) (Ticket, error) {
	if owner == "" {
		return Ticket{}, ErrNoOwner
	}
	var t Ticket
	err := a.locked(scope, func(r *Record) (bool, error) {
		if !r.Transitioning || r.Generation != generation {
			return false, fmt.Errorf("%w: no transfer at generation %d (scope at %d, transitioning %t)",
				ErrStale, generation, r.Generation, r.Transitioning)
		}
		r.Owner, r.Transitioning, r.Pending = owner, false, true
		t = ticket(scope, *r)
		return true, nil
	})
	return t, err
}

// Takeover moves scope to owner in one step under the scope's lock: it
// advances the generation, so no ticket issued before it can commit, names
// owner, and returns a ticket that requires a snapshot commit. from decides,
// from the record as it stands, whether the current owner may be replaced;
// when it refuses, Takeover returns ErrNotOwner and changes nothing.
//
// Takeover leaves no window between fencing and adopting, so a process that
// dies during the transfer cannot leave the scope transitioning and refuse
// every Exclusive writer until it returns. It also completes a transfer an
// earlier Fence left open.
func (a *Authority) Takeover(scope, owner string, from func(Record) bool) (Ticket, error) {
	if owner == "" {
		return Ticket{}, ErrNoOwner
	}
	var t Ticket
	err := a.locked(scope, func(r *Record) (bool, error) {
		if !from(*r) {
			return false, fmt.Errorf("%w: %q owns %q", ErrNotOwner, r.Owner, scope)
		}
		r.Owner, r.Generation, r.Transitioning, r.Pending = owner, r.Generation+1, false, true
		t = ticket(scope, *r)
		return true, nil
	})
	return t, err
}

// Relinquish gives scope up in one step under the scope's lock, for an owner
// that hands its scope to a writer it cannot name, such as galactic-edge
// handing a VPC scope to whichever Worker incarnation runs, or a Worker
// handback after its process is gone. from decides, from the record as it
// stands, whether the current owner may be replaced; when it refuses,
// Relinquish returns ErrNotOwner and changes nothing.
//
// It advances the generation, so no ticket issued before it can commit, and
// names to as the owner. An empty to leaves the scope unowned, so the next
// writer takes it with Claim. A non-empty to is a label that no writer uses
// as its owner ID, such as one under HandbackOwnerPrefix; a writer then
// takes the scope with Takeover, accepting that label. Either way the scope
// requires a snapshot commit from its next owner, because the state the
// previous owner left is only what it last committed. It returns the new
// generation.
func (a *Authority) Relinquish(scope string, from func(Record) bool, to string) (uint64, error) {
	var gen uint64
	err := a.locked(scope, func(r *Record) (bool, error) {
		if !from(*r) {
			return false, fmt.Errorf("%w: %q owns %q", ErrNotOwner, r.Owner, scope)
		}
		r.Owner, r.Generation, r.Transitioning, r.Pending = to, r.Generation+1, false, true
		gen = r.Generation
		return true, nil
	})
	return gen, err
}

// Forget deletes scope's record when from accepts it and no commit or transfer
// is open on it, and reports whether the record is gone. A scope without a
// record reads as unowned at generation 0, which is what a VPC that never had
// one starts as, so a later writer claims it afresh. A missing record is
// forgotten already.
func (a *Authority) Forget(scope string, from func(Record) bool) (bool, error) {
	forgot := false
	err := a.lockedStaged(scope, func(r *Record, _ func() error) error {
		if r.Pending || r.Transitioning || !from(*r) {
			return nil
		}
		path := filepath.Join(a.dir, scope+".json")
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("ownership: remove %s: %w", path, err)
		}
		forgot = true
		return nil
	})
	return forgot, err
}

// HandbackOwnerPrefix starts the label a Worker handback leaves as the owner
// of each scope it gives up: a neutral owner no writer uses as its ID, which
// a legacy writer takes over with Takeover.
const HandbackOwnerPrefix = "galactic-handback:"

// HandedBack reports whether owner is a handback label.
func HandedBack(owner string) bool { return strings.HasPrefix(owner, HandbackOwnerPrefix) }

// WorkerOwnerPrefix starts the owner ID of every galactic-worker
// incarnation.
const WorkerOwnerPrefix = "galactic-worker:"

// WorkerOwned reports whether owner is a galactic-worker incarnation.
func WorkerOwned(owner string) bool { return strings.HasPrefix(owner, WorkerOwnerPrefix) }

// ErrWorkerOwned is returned by a writer that leaves a scope alone because a
// galactic-worker incarnation owns it and does that writer's work there.
var ErrWorkerOwned = errors.New("ownership: a galactic-worker incarnation owns the scope")

// RefuseWorkerOwned is an ExclusiveIf check that refuses a scope a
// galactic-worker incarnation owns with ErrWorkerOwned.
func RefuseWorkerOwned(r Record) error {
	if WorkerOwned(r.Owner) {
		return fmt.Errorf("%w: %q", ErrWorkerOwned, r.Owner)
	}
	return nil
}

// Scopes returns the name of every scope with a record.
func (a *Authority) Scopes() ([]string, error) {
	entries, err := os.ReadDir(a.dir)
	if err != nil {
		return nil, fmt.Errorf("ownership: list %s: %w", a.dir, err)
	}
	var out []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".json"); ok && scopeName.MatchString(name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// Read returns the scope's record.
func (a *Authority) Read(scope string) (Record, error) {
	var out Record
	err := a.locked(scope, func(r *Record) (bool, error) {
		out = *r
		return false, nil
	})
	return out, err
}

// Peek returns scope's record as last written, without taking the scope's
// lock, for diagnostics that must never delay a writer. Records are replaced
// atomically, so Peek sees a whole record, which may be stale by the time it
// returns. A writer decides only with Read or under the lock.
func (a *Authority) Peek(scope string) (Record, error) {
	var r Record
	if !scopeName.MatchString(scope) {
		return r, fmt.Errorf("ownership: invalid scope name %q", scope)
	}
	b, err := os.ReadFile(filepath.Join(a.dir, scope+".json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return r, nil
	case err != nil:
		return r, fmt.Errorf("ownership: read %s: %w", scope, err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("ownership: decode %s: %w", scope, err)
	}
	return r, nil
}

func ticket(scope string, r Record) Ticket {
	return Ticket{Scope: scope, Owner: r.Owner, Generation: r.Generation, Revision: r.Revision, Resync: r.resync()}
}

func checkOwner(scope, owner string, r Record) error {
	if r.Transitioning {
		return ErrTransitioning
	}
	if r.Owner != owner {
		return fmt.Errorf("%w: %q owns %q, not %q", ErrNotOwner, r.Owner, scope, owner)
	}
	return nil
}

// locked runs fn with the scope's exclusive lock held and writes the record
// back when fn reports a change.
func (a *Authority) locked(scope string, fn func(r *Record) (bool, error)) error {
	return a.lockedStaged(scope, func(r *Record, persist func() error) error {
		changed, err := fn(r)
		if err != nil || !changed {
			return err
		}
		return persist()
	})
}

// lockedStaged runs fn with the scope's exclusive lock held, giving it a
// persist function that durably writes the record as it stands.
func (a *Authority) lockedStaged(scope string, fn func(r *Record, persist func() error) error) error {
	if !scopeName.MatchString(scope) {
		return fmt.Errorf("ownership: invalid scope name %q", scope)
	}
	lockPath := filepath.Join(a.dir, scope+".lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("ownership: open %s: %w", lockPath, err)
	}
	defer func() { _ = lock.Close() }()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("ownership: lock %s: %w", lockPath, err)
	}
	defer func() { _ = unix.Flock(int(lock.Fd()), unix.LOCK_UN) }()

	statePath := filepath.Join(a.dir, scope+".json")
	var r Record
	switch b, err := os.ReadFile(statePath); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("ownership: read %s: %w", statePath, err)
	default:
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("ownership: decode %s: %w", statePath, err)
		}
	}
	return fn(&r, func() error { return writeRecord(statePath, r) })
}

// writeRecord replaces the record file atomically and durably.
func writeRecord(path string, r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("ownership: write %s: %w", tmp, err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("ownership: write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("ownership: sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("ownership: close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("ownership: replace %s: %w", path, err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("ownership: open %s: %w", filepath.Dir(path), err)
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
