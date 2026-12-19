// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package xdpattach

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/edgepreflight"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
)

// fakeDispatch is a dispatchBackend over in-memory state.
type fakeDispatch struct {
	linkedIdx map[int]bool
	ensureErr map[int]error
	// afterAttachErr fails ensure after the attach, as a failed pin does.
	afterAttachErr map[int]error
	coverageErr    map[int]error
	// bounceErr fails the attach after it bounced the interface, leaving no
	// root there, as a driver that takes the port down before refusing the
	// program does.
	bounceErr map[int]error
	// onBounce, when set, runs whenever an attach bounces an interface.
	onBounce func(ifindex int)
	// attempts counts the attaches that bounced an interface, failed or not.
	attempts map[int]int
	ensured  []int
	prunes   int
	retired  [][]string
}

func newFakeDispatch() *fakeDispatch {
	return &fakeDispatch{
		linkedIdx: map[int]bool{}, ensureErr: map[int]error{}, afterAttachErr: map[int]error{},
		coverageErr: map[int]error{}, bounceErr: map[int]error{}, attempts: map[int]int{},
	}
}

func (f *fakeDispatch) linked(ifindex int) (bool, error) { return f.linkedIdx[ifindex], nil }

func (f *fakeDispatch) ensure(_ context.Context, ifindex int, guard, afterBounce func() error) (bool, error) {
	if !f.linkedIdx[ifindex] {
		if err := guard(); err != nil {
			return false, err
		}
	}
	if err := f.bounceErr[ifindex]; err != nil && !f.linkedIdx[ifindex] {
		f.attempts[ifindex]++
		if f.onBounce != nil {
			f.onBounce(ifindex)
		}
		_ = afterBounce()
		return true, err
	}
	if err := f.ensureErr[ifindex]; err != nil {
		return false, err
	}
	f.ensured = append(f.ensured, ifindex)
	if f.linkedIdx[ifindex] {
		return false, nil
	}
	f.linkedIdx[ifindex] = true
	f.attempts[ifindex]++
	if f.onBounce != nil {
		f.onBounce(ifindex)
	}
	bounceErr := afterBounce()
	if err := f.afterAttachErr[ifindex]; err != nil {
		return true, err
	}
	return true, bounceErr
}

func (f *fakeDispatch) coverage(ifindex int) error {
	if !f.linkedIdx[ifindex] {
		return xdpdispatch.ErrNoLink
	}
	return f.coverageErr[ifindex]
}

func (f *fakeDispatch) prune(context.Context) error {
	f.prunes++
	return nil
}

func (f *fakeDispatch) retire(_ context.Context, keep []string) ([]string, error) {
	f.retired = append(f.retired, keep)
	return nil, nil
}

func TestDispatchSet_PutsTheDispatcherOnEveryInterface(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 10), plainLink(testUplink1, 11))
	fake := newFakeDispatch()
	s := &DispatchSet{backend: fake}

	if missing := s.Reconcile(context.Background(), []string{testUplink0, testUplink1}); len(missing) != 0 {
		t.Fatalf("missing = %v, want none", missing)
	}
	if !slices.Equal(fake.ensured, []int{10, 11}) {
		t.Errorf("ensured %v, want [10 11]", fake.ensured)
	}
	if fake.prunes != 1 {
		t.Errorf("pruned %d times, want once per Reconcile", fake.prunes)
	}
}

// TestDispatchSet_ALinkedInterfaceSkipsTheAttachGuards: another datapath
// already put the root there, so nothing bounces and the native-support check
// has nothing to protect.
func TestDispatchSet_ALinkedInterfaceSkipsTheAttachGuards(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 10))
	edgepreflight.InterfaceXDPFn = func(string) (bool, error) {
		t.Fatal("native support checked for an interface the root already holds")
		return false, nil
	}
	fake := newFakeDispatch()
	fake.linkedIdx[10] = true
	s := &DispatchSet{backend: fake}

	if missing := s.Reconcile(context.Background(), []string{testUplink0}); len(missing) != 0 {
		t.Errorf("missing = %v, want none", missing)
	}
}

func TestDispatchSet_NoNativeSupportIsMissingAndUntouched(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 10))
	edgepreflight.InterfaceXDPFn = func(string) (bool, error) { return false, nil }
	fake := newFakeDispatch()
	s := &DispatchSet{backend: fake}

	if missing := s.Reconcile(context.Background(), []string{testUplink0}); !slices.Equal(missing, []string{testUplink0}) {
		t.Errorf("missing = %v, want [%s]", missing, testUplink0)
	}
	if len(fake.ensured) != 0 || fake.linkedIdx[10] {
		t.Errorf("ensured %v on an interface with no native XDP support", fake.ensured)
	}
}

// TestDispatchSet_AForeignProgramIsMissingUntilItGoes is issue #717's
// coverage case at this layer: an interface another XDP program holds is
// reported, then covered once that program is gone.
func TestDispatchSet_AForeignProgramIsMissingUntilItGoes(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 10))
	fake := newFakeDispatch()
	fake.ensureErr[10] = xdpdispatch.ErrForeignProgram
	s := &DispatchSet{backend: fake}

	if missing := s.Reconcile(context.Background(), []string{testUplink0}); !slices.Equal(missing, []string{testUplink0}) {
		t.Fatalf("missing = %v under a foreign program, want [%s]", missing, testUplink0)
	}
	if got := s.Missing(); !slices.Equal(got, []string{testUplink0}) {
		t.Errorf("Missing() = %v, want [%s]", got, testUplink0)
	}

	delete(fake.ensureErr, 10)
	if missing := s.Reconcile(context.Background(), []string{testUplink0}); len(missing) != 0 {
		t.Errorf("missing = %v after the foreign program went, want none", missing)
	}
}

func TestDispatchSet_UncoveredSlotIsMissing(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 10))
	fake := newFakeDispatch()
	fake.coverageErr[10] = xdpdispatch.ErrLeaseExpired
	s := &DispatchSet{backend: fake}

	if missing := s.Reconcile(context.Background(), []string{testUplink0}); !slices.Equal(missing, []string{testUplink0}) {
		t.Errorf("missing = %v with the slot's lease expired, want [%s]", missing, testUplink0)
	}
}

// TestDispatchSet_WaitsForABondMemberBeforeTheNext: the first member the root
// is attached to never rejoins its aggregate, so the second is left alone
// rather than bounced too.
func TestDispatchSet_WaitsForABondMemberBeforeTheNext(t *testing.T) {
	first := slaveLink(gateSlave, netlink.BondLinkUp, lacpSyncOnly)
	first.Attrs().Index = 20
	second := slaveLink(gateSlaveSib, netlink.BondLinkUp, lacpCarrying)
	second.Attrs().Index = 21
	newSetHost(t, lacpMaster(), first, second)
	orig := BondReadyTimeout
	BondReadyTimeout = 0
	t.Cleanup(func() { BondReadyTimeout = orig })

	fake := newFakeDispatch()
	s := &DispatchSet{backend: fake}
	missing := s.Reconcile(context.Background(), []string{gateSlave, gateSlaveSib})

	if !slices.Equal(fake.ensured, []int{20}) {
		t.Errorf("ensured %v, want only the first member [20]", fake.ensured)
	}
	if !slices.Equal(missing, []string{gateSlaveSib}) {
		t.Errorf("missing = %v, want the deferred member [%s]", missing, gateSlaveSib)
	}
}

func TestNewDispatchSet_RejectsNil(t *testing.T) {
	if _, err := NewDispatchSet(nil, xdpdispatch.SlotNAT, xdpdispatch.RoleEgress, nil); err == nil {
		t.Error("NewDispatchSet(nil dispatcher) succeeded")
	}
}

// TestDispatchSet_AFailedPinStillWaitsForTheBond: the attach bounced the
// member even though pinning then failed, so the bond wait must still gate
// the next member.
func TestDispatchSet_AFailedPinStillWaitsForTheBond(t *testing.T) {
	first := slaveLink(gateSlave, netlink.BondLinkUp, lacpSyncOnly)
	first.Attrs().Index = 20
	second := slaveLink(gateSlaveSib, netlink.BondLinkUp, lacpCarrying)
	second.Attrs().Index = 21
	newSetHost(t, lacpMaster(), first, second)
	orig := BondReadyTimeout
	BondReadyTimeout = 0
	t.Cleanup(func() { BondReadyTimeout = orig })

	fake := newFakeDispatch()
	fake.afterAttachErr[20] = errors.New("pin link: permission denied")
	s := &DispatchSet{backend: fake}
	missing := s.Reconcile(context.Background(), []string{gateSlave, gateSlaveSib})

	if !slices.Equal(fake.ensured, []int{20}) {
		t.Errorf("ensured %v, want only the first member [20]", fake.ensured)
	}
	if !slices.Equal(missing, []string{gateSlave, gateSlaveSib}) {
		t.Errorf("missing = %v, want both members", missing)
	}
}

// errNoTxForXDP stands in for a driver that takes the port down, finds too few
// free Tx queues for XDP, and brings the port back up without the program.
var errNoTxForXDP = errors.New("attach dispatcher in native mode: cannot allocate memory")

// testClock is a settable clock for the attach back-off.
type testClock struct{ t time.Time }

func (c *testClock) now() time.Time          { return c.t }
func (c *testClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// bouncingFailure returns a DispatchSet on one uplink, at ifindex 10, whose
// attach always bounces the interface and fails.
func bouncingFailure(t *testing.T) (*DispatchSet, *fakeDispatch, *testClock, *setHost) {
	t.Helper()
	h := newSetHost(t, plainLink(testUplink0, 10))
	fake := newFakeDispatch()
	fake.bounceErr[10] = errNoTxForXDP
	clock := &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	return &DispatchSet{backend: fake, now: clock.now}, fake, clock, h
}

// TestDispatchSet_AFailedBouncingAttachBacksOff is issue #1826's loop at this
// layer: an attach that bounces the interface and fails is not tried again on
// every Reconcile, only once the back-off has passed, and the interface stays
// missing the whole time.
func TestDispatchSet_AFailedBouncingAttachBacksOff(t *testing.T) {
	s, fake, clock, _ := bouncingFailure(t)
	ctx := context.Background()
	want := []string{testUplink0}

	if missing := s.Reconcile(ctx, want); !slices.Equal(missing, want) {
		t.Fatalf("missing = %v after the failed attach, want %v", missing, want)
	}
	if fake.attempts[10] != 1 {
		t.Fatalf("attempts = %d after the first Reconcile, want 1", fake.attempts[10])
	}

	for _, step := range []time.Duration{0, time.Second, 10 * time.Second, 18 * time.Second} {
		clock.advance(step)
		if missing := s.Reconcile(ctx, want); !slices.Equal(missing, want) {
			t.Errorf("missing = %v inside the back-off, want %v", missing, want)
		}
		if got := s.Missing(); !slices.Equal(got, want) {
			t.Errorf("Missing() = %v inside the back-off, want %v", got, want)
		}
	}
	if fake.attempts[10] != 1 {
		t.Fatalf("attempts = %d inside the back-off, want 1", fake.attempts[10])
	}

	clock.advance(attachBackoffMin)
	if missing := s.Reconcile(ctx, want); !slices.Equal(missing, want) {
		t.Errorf("missing = %v after the retry failed again, want %v", missing, want)
	}
	if fake.attempts[10] != 2 {
		t.Errorf("attempts = %d once the back-off passed, want 2", fake.attempts[10])
	}
}

// TestDispatchSet_AttachBackoffGrowsToACapAndClearsOnSuccess: each failure
// doubles the back-off up to attachBackoffMax, and an attach that succeeds
// clears it, so a later failure starts from attachBackoffMin again.
func TestDispatchSet_AttachBackoffGrowsToACapAndClearsOnSuccess(t *testing.T) {
	s, fake, clock, _ := bouncingFailure(t)
	ctx := context.Background()
	want := []string{testUplink0}

	wantDelays := []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute,
		attachBackoffMax, attachBackoffMax,
	}
	for i, wantDelay := range wantDelays {
		s.Reconcile(ctx, want)
		if fake.attempts[10] != i+1 {
			t.Fatalf("attempts = %d after failure %d, want %d", fake.attempts[10], i+1, i+1)
		}
		r := s.backoff[testUplink0]
		if r.delay != wantDelay {
			t.Errorf("back-off after failure %d = %v, want %v", i+1, r.delay, wantDelay)
		}
		if !r.next.Equal(clock.now().Add(wantDelay)) {
			t.Errorf("retry after failure %d at %v, want %v", i+1, r.next, clock.now().Add(wantDelay))
		}
		clock.advance(wantDelay)
	}

	delete(fake.bounceErr, 10)
	if missing := s.Reconcile(ctx, want); len(missing) != 0 {
		t.Fatalf("missing = %v once the attach succeeds, want none", missing)
	}
	if _, ok := s.backoff[testUplink0]; ok {
		t.Fatal("the back-off survived a successful attach")
	}

	// The root comes off again and the next attach fails: the back-off
	// starts over from its minimum.
	fake.linkedIdx[10] = false
	fake.bounceErr[10] = errNoTxForXDP
	s.Reconcile(ctx, want)
	if got := s.backoff[testUplink0].delay; got != attachBackoffMin {
		t.Errorf("back-off after a new failure = %v, want %v", got, attachBackoffMin)
	}
}

// TestDispatchSet_ARefusedGuardDoesNotBackOff: a guard that refuses bounces
// nothing, so the next Reconcile tries again at once.
func TestDispatchSet_ARefusedGuardDoesNotBackOff(t *testing.T) {
	newSetHost(t, plainLink(testUplink0, 10))
	supported := false
	edgepreflight.InterfaceXDPFn = func(string) (bool, error) { return supported, nil }
	fake := newFakeDispatch()
	s := &DispatchSet{backend: fake}

	if missing := s.Reconcile(context.Background(), []string{testUplink0}); len(missing) != 1 {
		t.Fatalf("missing = %v without native support, want [%s]", missing, testUplink0)
	}
	if len(s.backoff) != 0 {
		t.Fatalf("a refused guard started a back-off: %v", s.backoff)
	}
	supported = true
	if missing := s.Reconcile(context.Background(), []string{testUplink0}); len(missing) != 0 {
		t.Errorf("missing = %v once native support shows up, want none", missing)
	}
}

// TestDispatchSet_ARecreatedInterfaceDropsTheBackoff: the back-off belongs to
// the interface that failed, not to its name.
func TestDispatchSet_ARecreatedInterfaceDropsTheBackoff(t *testing.T) {
	s, fake, _, h := bouncingFailure(t)
	ctx := context.Background()

	s.Reconcile(ctx, []string{testUplink0})
	h.links[testUplink0] = plainLink(testUplink0, 12)
	if missing := s.Reconcile(ctx, []string{testUplink0}); len(missing) != 0 {
		t.Errorf("missing = %v for the recreated interface, want none", missing)
	}
	if fake.attempts[12] != 1 {
		t.Errorf("attempts on the recreated interface = %d, want 1", fake.attempts[12])
	}
}

// TestDispatchSet_ABackingOffInterfaceIsNotHeldBackOnceLinked: another
// process put the root on the interface, so adding the role bounces nothing
// and need not wait.
func TestDispatchSet_ABackingOffInterfaceIsNotHeldBackOnceLinked(t *testing.T) {
	s, fake, _, _ := bouncingFailure(t)
	ctx := context.Background()

	s.Reconcile(ctx, []string{testUplink0})
	fake.linkedIdx[10] = true
	if missing := s.Reconcile(ctx, []string{testUplink0}); len(missing) != 0 {
		t.Errorf("missing = %v with the root already there, want none", missing)
	}
	if _, ok := s.backoff[testUplink0]; ok {
		t.Error("the back-off survived adding the role to a linked interface")
	}
}

// TestOnNetlinkChange_ABounceDoesNotStartTheNextAttach drives issue #1826's
// loop through OnNetlinkChange and DispatchSet.Reconcile, the pair
// galactic-nat's watchUplinks runs: every bounce raises a netlink event, as a
// port going down and up does, and the pass that event starts leaves the
// backing-off interface alone.
func TestOnNetlinkChange_ABounceDoesNotStartTheNextAttach(t *testing.T) {
	pushRoute := stubSubscriptions(t)
	s, fake, _, _ := bouncingFailure(t)
	fake.onBounce = func(int) { go pushRoute() }

	passes := make(chan int, 16)
	runLoop(t, func() {
		s.Reconcile(context.Background(), []string{testUplink0})
		passes <- fake.attempts[10]
	})

	// The first pass bounces the interface, and the event it raises starts a
	// second pass. Without the back-off, that pass bounces it again.
	for pass := 1; pass <= 2; pass++ {
		select {
		case attempts := <-passes:
			if attempts != 1 {
				t.Fatalf("pass %d: attempts = %d, want 1", pass, attempts)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for pass %d", pass)
		}
	}
	if got := s.Missing(); !slices.Equal(got, []string{testUplink0}) {
		t.Errorf("Missing() = %v, want [%s]", got, testUplink0)
	}
}
