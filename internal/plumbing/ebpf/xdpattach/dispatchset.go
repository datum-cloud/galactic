// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpattach

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// DispatchSet keeps one datapath's slot reachable on a set of interfaces
// through the node's shared XDP dispatcher (xdpdispatch), in place of the
// datapath's own attachments. It is Set's counterpart for a datapath that
// shares the hook.
//
// It never attaches the datapath's program to an interface. It makes sure the
// dispatcher's root is there, and that the interface carries the datapath's
// role, and reads coverage back from the pinned state. The datapath fills its
// slot and renews the slot's lease itself.
//
// Unlike Set, nothing here is all-or-nothing, and Reconcile never detaches: an
// interface the dispatcher cannot hold yet is reported missing and tried again
// on the next Reconcile, and an interface that leaves the set keeps the root
// and its role until the caller calls Retire. A caller whose selection can
// shrink only for a moment, such as an auto-detected uplink set while routing
// converges, retires on startup alone.
//
// An attach that bounced the interface and still failed is not tried again on
// the next Reconcile but after a back-off, so a driver that refuses the attach
// the same way each time does not take the interface down on every pass.
type DispatchSet struct {
	backend dispatchBackend
	// mode is the dispatcher's attach mode, which decides the pre-attach
	// support check.
	mode xdpmode.Mode
	// now is the clock the attach back-off reads; nil means time.Now.
	now func() time.Time

	mu      sync.Mutex
	missing []string
	// backoff holds, by interface name, the attaches that bounced the
	// interface and failed.
	backoff map[string]attachRetry
}

// The back-off after an attach that bounced its interface and failed starts at
// attachBackoffMin and doubles with each further failure up to
// attachBackoffMax, as the dispatcher's own back-off for a failed mode
// migration does.
const (
	attachBackoffMin = 30 * time.Second
	attachBackoffMax = 10 * time.Minute
)

// attachRetry is one interface's attach back-off.
type attachRetry struct {
	// ifindex is the interface the failure happened on. An interface
	// recreated under the same name starts without a back-off.
	ifindex int
	delay   time.Duration
	next    time.Time
}

// dispatchBackend is what DispatchSet needs from the dispatcher, so its tests
// can run without loading anything into the kernel.
type dispatchBackend interface {
	// linked reports whether the root already holds ifindex in the
	// dispatcher's mode.
	linked(ifindex int) (bool, error)
	// ensure, under the dispatch lock, attaches the root to ifindex if it is
	// not there and adds the datapath's role. It calls guard first, under the
	// lock, when the root is not there yet, and gives up if guard fails. When
	// it attached, it calls afterBounce before releasing the lock, even if a
	// later step failed, since the interface bounced either way.
	ensure(ctx context.Context, ifindex int, guard, afterBounce func() error) (bounced bool, err error)
	// coverage is nil when the datapath's slot sees ifindex's traffic.
	coverage(ifindex int) error
	// prune releases pinned links whose interface is gone.
	prune(ctx context.Context) error
	// retire takes the datapath's role off every interface outside keep and
	// detaches the dispatcher where no role is left (RetireRole).
	retire(ctx context.Context, keep []string) ([]string, error)
}

// NewDispatchSet returns a DispatchSet putting program's slot on interfaces
// with role.
func NewDispatchSet(d *xdpdispatch.Dispatcher, slot xdpdispatch.Slot,
	role xdpdispatch.Role, program *ebpf.Program,
) (*DispatchSet, error) {
	if d == nil {
		return nil, errors.New("xdpattach: dispatcher is nil")
	}
	if program == nil {
		return nil, errors.New("xdpattach: program is nil")
	}
	return &DispatchSet{
		backend: &kernelDispatch{d: d, slot: slot, role: role, program: program},
		mode:    d.Mode(),
	}, nil
}

// Reconcile brings every interface in desired under the dispatcher with this
// datapath's role, and returns the ones its slot does not cover afterwards.
//
// The guards Set applies before an attach apply here too, and only when the
// root is not on the interface in the dispatcher's mode yet, since nothing
// else bounces it: in native mode a definite lack of native XDP support
// leaves the interface missing, and in either mode so does a bond member whose
// bounce would take the bond down. A root linked in the other mode is
// migrated, which bounces the interface like a first attach. The guards, the
// attach, and the wait for a bounced bond member to rejoin its aggregate all
// run under the dispatch lock, so no other process bounces a second member of
// the same bond in between.
//
// An attach that bounced the interface and failed puts the interface in a
// back-off. Until it ends, a Reconcile leaves the interface missing without
// trying to attach again, so the netlink change the bounce caused does not
// start the next bounce. A caller that reconciles on a timer as well as on
// netlink changes, as OnNetlinkChange does, retries once the back-off ends.
// The back-off does not hold back an interface the root is already on, since
// adding the role there bounces nothing.
func (s *DispatchSet) Reconcile(ctx context.Context, desired []string) []string {
	if err := s.backend.prune(ctx); err != nil {
		slog.Warn("xdpattach: cannot prune dispatcher links of removed interfaces", "err", err)
	}

	var missing []string
	blocked := false
	for _, name := range desired {
		l, err := linkByNameFn(name)
		if err != nil {
			slog.Warn("xdpattach: cannot find interface for the XDP dispatcher, will retry", "interface", name, "err", err)
			missing = append(missing, name)
			continue
		}
		ifindex := l.Attrs().Index

		linked, err := s.backend.linked(ifindex)
		if err != nil {
			slog.Warn("xdpattach: cannot read the XDP dispatcher link, will retry", "interface", name, "err", err)
			missing = append(missing, name)
			continue
		}
		if !linked && blocked {
			missing = append(missing, name)
			continue
		}
		if !linked {
			if next, ok := s.backingOff(name, ifindex); ok {
				slog.Debug("xdpattach: XDP dispatcher attach to interface is backing off after a failure",
					"interface", name, "retryAfter", next)
				missing = append(missing, name)
				continue
			}
		}

		var bondErr error
		bounced, err := s.backend.ensure(ctx, ifindex,
			func() error { return s.attachable(name) },
			func() error {
				bondErr = waitBondSlaveReady(name, BondReadyTimeout)
				return nil
			})
		if bondErr != nil {
			slog.Warn("xdpattach: dispatcher interface has not rejoined its bond; deferring the rest",
				"interface", name, "err", bondErr)
			blocked = true
		}
		if err != nil {
			if bounced {
				delay, next := s.recordFailure(name, ifindex)
				slog.Warn("xdpattach: attaching the XDP dispatcher bounced the interface and failed; "+
					"backing off before trying it again",
					"interface", name, "err", err, "backoff", delay, "retryAfter", next)
			} else {
				slog.Warn("xdpattach: cannot put the XDP dispatcher on interface yet, will retry",
					"interface", name, "err", err)
			}
			missing = append(missing, name)
			continue
		}
		s.clearBackoff(name)
		if bounced {
			slog.Info("xdpattach: attached the XDP dispatcher to interface", "interface", name)
		}
	}

	for _, name := range desired {
		if slices.Contains(missing, name) {
			continue
		}
		l, err := linkByNameFn(name)
		if err != nil {
			missing = append(missing, name)
			continue
		}
		if err := s.backend.coverage(l.Attrs().Index); err != nil {
			slog.Warn("xdpattach: datapath does not see this interface's traffic through the XDP dispatcher",
				"interface", name, "reason", err)
			missing = append(missing, name)
		}
	}

	s.mu.Lock()
	s.missing = slices.Clone(missing)
	s.mu.Unlock()
	return missing
}

// clock returns the current time from s.now, or time.Now when it is unset.
func (s *DispatchSet) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// backingOff reports whether an attach to name, now at ifindex, waits out a
// back-off, and until when. A back-off recorded for another ifindex belonged
// to an interface since removed, and is dropped.
func (s *DispatchSet) backingOff(name string, ifindex int) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.backoff[name]
	if !ok {
		return time.Time{}, false
	}
	if r.ifindex != ifindex {
		delete(s.backoff, name)
		return time.Time{}, false
	}
	return r.next, s.clock().Before(r.next)
}

// recordFailure starts or doubles name's back-off after an attach that bounced
// it and failed, and returns the new delay and when it ends.
func (s *DispatchSet) recordFailure(name string, ifindex int) (time.Duration, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delay := attachBackoffMin
	if r, ok := s.backoff[name]; ok && r.ifindex == ifindex {
		delay = min(2*r.delay, attachBackoffMax)
	}
	next := s.clock().Add(delay)
	if s.backoff == nil {
		s.backoff = map[string]attachRetry{}
	}
	s.backoff[name] = attachRetry{ifindex: ifindex, delay: delay, next: next}
	return delay, next
}

// clearBackoff forgets name's back-off after an attach that succeeded.
func (s *DispatchSet) clearBackoff(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.backoff, name)
}

// attachable applies the pre-attach guards to name.
func (s *DispatchSet) attachable(name string) error {
	if err := checkModeSupport([]string{name}, s.mode); err != nil {
		return err
	}
	isolates, err := bounceIsolatesBond(name)
	if err != nil {
		return err
	}
	if isolates {
		return fmt.Errorf("xdpattach: %q is the only member of its bond carrying traffic; "+
			"attaching now would take the bond down", name)
	}
	return nil
}

// Retire takes this datapath's role off every interface outside keep, and
// detaches the dispatcher from every interface outside keep that no Galactic
// role uses any more (RetireRole). Reconcile never does either, so a caller
// retires once the interfaces it now selects are covered, on startup and after
// each change to its selection. It returns the interfaces still holding the
// dispatcher that it could not detach yet; none of them carries this
// datapath's role.
func (s *DispatchSet) Retire(ctx context.Context, keep []string) []string {
	pending, err := s.backend.retire(ctx, keep)
	if err != nil {
		slog.Warn("xdpattach: cannot retire the datapath from every interface it no longer selects, will retry",
			"err", err)
	}
	if len(pending) > 0 {
		slog.Warn("xdpattach: the XDP dispatcher is still attached to interfaces no datapath selects",
			"interfaces", pending)
	}
	return pending
}

// Missing returns what the last Reconcile reported missing.
func (s *DispatchSet) Missing() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.missing)
}

// kernelDispatch is dispatchBackend over the pinned dispatcher.
type kernelDispatch struct {
	d       *xdpdispatch.Dispatcher
	slot    xdpdispatch.Slot
	role    xdpdispatch.Role
	program *ebpf.Program
}

func (k *kernelDispatch) linked(ifindex int) (bool, error) { return k.d.Linked(ifindex) }

func (k *kernelDispatch) ensure(ctx context.Context, ifindex int, guard, afterBounce func() error) (bool, error) {
	// Nothing to do, and no reason to contend for the node-wide lock, when the
	// root is there and the interface already carries the role.
	if linked, err := k.d.Linked(ifindex); err == nil && linked {
		if roles, err := k.d.Roles(ifindex); err == nil && roles&k.role == k.role {
			return false, nil
		}
	}

	l, err := k.d.Lock(ctx)
	if err != nil {
		return false, err
	}
	defer l.Unlock()

	linked, err := k.d.Linked(ifindex)
	if err != nil {
		return false, err
	}
	if !linked {
		if err := guard(); err != nil {
			return false, err
		}
	}
	bounced, err := l.EnsureLink(ifindex)
	if bounced {
		if bounceErr := afterBounce(); bounceErr != nil && err == nil {
			err = bounceErr
		}
	}
	if err != nil {
		return bounced, err
	}
	if err := l.SetRole(ifindex, k.role); err != nil {
		return bounced, err
	}
	return bounced, nil
}

func (k *kernelDispatch) coverage(ifindex int) error { return k.d.Coverage(ifindex, k.slot, k.program) }

func (k *kernelDispatch) retire(ctx context.Context, keep []string) ([]string, error) {
	return RetireRole(ctx, k.d, k.role, keep)
}

func (k *kernelDispatch) prune(ctx context.Context) error {
	l, err := k.d.Lock(ctx)
	if err != nil {
		return err
	}
	defer l.Unlock()
	_, err = l.PruneDefunct()
	return err
}
