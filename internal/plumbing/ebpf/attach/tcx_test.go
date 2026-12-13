// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestMain points tcx link pins at a directory of this run's own, so no test
// touches the pins a node's galactic-cni keeps under IngressLinkDir. Root runs
// need a bpffs directory; others get a plain one, where nothing is ever
// pinned.
func TestMain(m *testing.M) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("galactic-attach-test-links-%d", os.Getpid()))
	if os.Geteuid() == 0 {
		dir = filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-attach-test-links-%d", os.Getpid()))
	}
	ingressLinkDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// fakeChain holds the tcx ingress chains and the bpffs pins, as the fakes
// below see them.
type fakeChain struct {
	t        *testing.T
	nextID   link.ID
	chain    map[int][]link.ID // ifindex -> link IDs in run order
	pins     map[string]*fakeTCXLink
	attached []int // ifindexes attachTCXIngressFn attached to
}

type fakeTCXLink struct {
	c       *fakeChain
	id      link.ID
	ifindex int
	program *ebpf.Program
	path    string
}

func (l *fakeTCXLink) Update(p *ebpf.Program) error { l.program = p; return nil }

func (l *fakeTCXLink) Pin(path string) error {
	if err := bpffsName(path); err != nil {
		return err
	}
	l.c.pins[path] = l
	l.path = path
	return nil
}

func (l *fakeTCXLink) Unpin() error {
	delete(l.c.pins, l.path)
	l.path = ""
	return nil
}

func (l *fakeTCXLink) Detach() error {
	l.c.chain[l.ifindex] = slices.DeleteFunc(l.c.chain[l.ifindex], func(id link.ID) bool { return id == l.id })
	return nil
}

func (l *fakeTCXLink) Close() error { return nil }

func (l *fakeTCXLink) target() (link.ID, int, error) { return l.id, l.ifindex, nil }

// bpffsName fails the way bpffs does for a path whose last component contains
// a dot: bpf_lookup returns EPERM, so neither a lookup nor a pin succeeds.
func bpffsName(path string) error {
	if strings.Contains(filepath.Base(path), ".") {
		return &fs.PathError{Op: "lstat", Path: path, Err: unix.EPERM}
	}
	return nil
}

// newFakeChain installs the tcx fakes for one test.
func newFakeChain(t *testing.T) *fakeChain {
	c := &fakeChain{t: t, nextID: 100, chain: map[int][]link.ID{}, pins: map[string]*fakeTCXLink{}}

	prevAttach, prevLoad, prevIDs, prevNetns := attachTCXIngressFn, loadIngressLinkFn, tcxIngressLinkIDsFn, netnsInodeFn
	prevReadDir, prevDir, prevRename := readIngressLinkDirFn, ingressLinkDir, renameIngressPinFn
	t.Cleanup(func() {
		attachTCXIngressFn, loadIngressLinkFn, tcxIngressLinkIDsFn, netnsInodeFn = prevAttach, prevLoad, prevIDs, prevNetns
		readIngressLinkDirFn, ingressLinkDir, renameIngressPinFn = prevReadDir, prevDir, prevRename
	})
	renameIngressPinFn = func(from, to string) error {
		if err := errors.Join(bpffsName(from), bpffsName(to)); err != nil {
			return err
		}
		l, ok := c.pins[from]
		if !ok {
			return os.ErrNotExist
		}
		delete(c.pins, from)
		c.pins[to] = l
		l.path = to
		return nil
	}

	ingressLinkDir = t.TempDir()
	netnsInodeFn = func() (uint64, error) { return 4026531840, nil }
	attachTCXIngressFn = func(p *ebpf.Program, ifindex int) (ingressLink, error) {
		c.nextID++
		l := &fakeTCXLink{c: c, id: c.nextID, ifindex: ifindex, program: p}
		c.chain[ifindex] = append([]link.ID{l.id}, c.chain[ifindex]...) // link.Head()
		c.attached = append(c.attached, ifindex)
		return l, nil
	}
	loadIngressLinkFn = func(path string) (ingressLink, error) {
		if err := bpffsName(path); err != nil {
			return nil, err
		}
		if l, ok := c.pins[path]; ok {
			return l, nil
		}
		return nil, errNoIngressLink
	}
	tcxIngressLinkIDsFn = func(ifindex int) ([]link.ID, error) { return slices.Clone(c.chain[ifindex]), nil }
	readIngressLinkDirFn = func(string) ([]fs.DirEntry, error) {
		out := make([]fs.DirEntry, 0, len(c.pins))
		for path := range c.pins {
			out = append(out, fakeDirEntry(filepath.Base(path)))
		}
		return out, nil
	}
	return c
}

// addForeign puts another program's link at the tail of the test interface's
// chain, as Cilium attaches its own.
func (c *fakeChain) addForeign() link.ID {
	c.nextID++
	c.chain[tcxTestIfindex] = append(c.chain[tcxTestIfindex], c.nextID)
	return c.nextID
}

// addForeignAtHead puts another program's link at the head of the test
// interface's chain, ahead of ours.
func (c *fakeChain) addForeignAtHead() link.ID {
	c.nextID++
	c.chain[tcxTestIfindex] = append([]link.ID{c.nextID}, c.chain[tcxTestIfindex]...)
	return c.nextID
}

// pinned returns the link pinned for the test interface, failing the test if
// there is none.
func (c *fakeChain) pinned() *fakeTCXLink {
	c.t.Helper()
	path, err := ingressLinkPath(testIfaceEth0)
	if err != nil {
		c.t.Fatal(err)
	}
	l, ok := c.pins[path]
	if !ok {
		c.t.Fatalf("no tcx link pinned for %q", testIfaceEth0)
	}
	return l
}

type fakeDirEntry string

func (e fakeDirEntry) Name() string               { return string(e) }
func (e fakeDirEntry) IsDir() bool                { return false }
func (e fakeDirEntry) Type() fs.FileMode          { return 0 }
func (e fakeDirEntry) Info() (fs.FileInfo, error) { return nil, errors.New("not implemented") }

// fakeFilters fakes one interface's classic ingress filters and records which
// were attached.
type fakeFilters struct {
	filters  []netlink.Filter
	attached []string
}

func installFakeFilters(t *testing.T, ff *fakeFilters, iface netlink.Link) {
	prevByName, prevList, prevDelete := linkByNameFn, filterListFn, filterDeleteFn
	prevReplace, prevClassic := replaceFilterFn, attachClassicIngressFn
	t.Cleanup(func() {
		linkByNameFn, filterListFn, filterDeleteFn = prevByName, prevList, prevDelete
		replaceFilterFn, attachClassicIngressFn = prevReplace, prevClassic
	})
	add := func(name string) {
		ff.attached = append(ff.attached, name)
		ff.filters = append(ff.filters, &netlink.BpfFilter{Name: name})
	}
	linkByNameFn = func(name string) (netlink.Link, error) {
		if name == iface.Attrs().Name {
			return iface, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	filterListFn = func(netlink.Link, uint32) ([]netlink.Filter, error) { return slices.Clone(ff.filters), nil }
	filterDeleteFn = func(f netlink.Filter) error {
		ff.filters = slices.DeleteFunc(ff.filters, func(g netlink.Filter) bool { return g == f })
		return nil
	}
	replaceFilterFn = func(_ *ebpf.Program, _ netlink.Link, name string, _ uint32, _ uint16, _ uint32) error {
		add(name)
		return nil
	}
	attachClassicIngressFn = func(_ *ebpf.Program, _ string) error {
		add(filterName)
		return nil
	}
}

func (ff *fakeFilters) hasClassic() bool {
	return slices.ContainsFunc(ff.filters, func(f netlink.Filter) bool {
		b, ok := f.(*netlink.BpfFilter)
		return ok && b.Name == filterName
	})
}

const tcxTestIfindex = 7

func tcxTestIface() netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: testIfaceEth0, Index: tcxTestIfindex}}
}

// TestAttachIngressTCX_UpgradesClassicFilter covers the first attach after an
// upgrade: the tcx link goes in at the head, ahead of a Cilium link already
// there, and the classic filter left by the earlier version comes out.
func TestAttachIngressTCX_UpgradesClassicFilter(t *testing.T) {
	c := newFakeChain(t)
	ff := &fakeFilters{filters: []netlink.Filter{&netlink.BpfFilter{Name: filterName}}}
	installFakeFilters(t, ff, tcxTestIface())
	foreign := c.addForeign()

	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attachIngressTCX() = %v", err)
	}

	ours := c.pinned()
	if want := []link.ID{ours.id, foreign}; !slices.Equal(c.chain[tcxTestIfindex], want) {
		t.Errorf("chain = %v, want %v (ours at the head)", c.chain[tcxTestIfindex], want)
	}
	if ff.hasClassic() {
		t.Error("classic filter still attached after the tcx link took over")
	}
}

// TestAttachIngressTCX_UpdatesPinnedLinkInPlace covers a restart: the pinned
// link already at the head gets the new program, and nothing is re-attached,
// even with a Cilium link added behind it since.
func TestAttachIngressTCX_UpdatesPinnedLinkInPlace(t *testing.T) {
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("first attach: %v", err)
	}
	first := c.pinned()
	c.addForeign()

	next := &ebpf.Program{}
	if err := attachIngressTCX(next, testIfaceEth0); err != nil {
		t.Fatalf("second attach: %v", err)
	}

	if got := c.pinned(); got != first || got.program != next {
		t.Error("second attach did not update the pinned link in place")
	}
	if len(c.attached) != 1 {
		t.Errorf("attachTCXIngressFn called %d times, want 1", len(c.attached))
	}
}

// TestAttachIngressTCX_MovesLinkAheadOfForeignHeadLink covers another agent
// putting its tcx link at the head after galactic-cni attached: the next
// attach moves ours back to the head, holding the classic filter in place
// while it does, and removes the filter once the move is done.
func TestAttachIngressTCX_MovesLinkAheadOfForeignHeadLink(t *testing.T) {
	c := newFakeChain(t)
	ff := &fakeFilters{}
	installFakeFilters(t, ff, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("first attach: %v", err)
	}
	old := c.pinned()
	foreign := c.addForeignAtHead()

	if !ingressLinkMisplaced(testIfaceEth0) {
		t.Fatal("ingressLinkMisplaced() = false with a foreign link ahead of ours")
	}
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("second attach: %v", err)
	}

	ours := c.pinned()
	if ours == old {
		t.Fatal("link was not re-created")
	}
	if want := []link.ID{ours.id, foreign}; !slices.Equal(c.chain[tcxTestIfindex], want) {
		t.Errorf("chain = %v, want %v", c.chain[tcxTestIfindex], want)
	}
	if !slices.Equal(ff.attached, []string{filterName}) {
		t.Errorf("classic filters attached during the move = %v, want [%s]", ff.attached, filterName)
	}
	if ff.hasClassic() {
		t.Error("classic filter still attached after the move")
	}
	if ingressLinkMisplaced(testIfaceEth0) {
		t.Error("ingressLinkMisplaced() = true after the move")
	}
}

// TestAttachIngressTCX_KeepsClassicFilterWhenMoveFails covers a move that
// drops the old link and then fails to attach the new one: the classic filter
// is the only attachment left, so the attach must not remove it.
func TestAttachIngressTCX_KeepsClassicFilterWhenMoveFails(t *testing.T) {
	c := newFakeChain(t)
	ff := &fakeFilters{}
	installFakeFilters(t, ff, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("first attach: %v", err)
	}
	c.addForeignAtHead()

	attachTCXIngressFn = func(*ebpf.Program, int) (ingressLink, error) {
		return nil, errors.New("attach refused")
	}
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("second attach = %v, want nil", err)
	}
	if !ff.hasClassic() {
		t.Error("classic filter removed although the move failed and no tcx link carries the program")
	}
}

// TestAttachIngressTCX_ReplacesPinForRecreatedInterface covers an interface
// deleted and created again under the same name: the old pin points at a
// device that is gone, so it is dropped and a fresh link attached.
func TestAttachIngressTCX_ReplacesPinForRecreatedInterface(t *testing.T) {
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, tcxTestIface())
	path, err := ingressLinkPath(testIfaceEth0)
	if err != nil {
		t.Fatal(err)
	}
	stale := &fakeTCXLink{c: c, id: 5, ifindex: 0}
	if err := stale.Pin(path); err != nil {
		t.Fatal(err)
	}

	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attachIngressTCX() = %v", err)
	}
	if got := c.pinned(); got == stale || got.ifindex != tcxTestIfindex {
		t.Errorf("pinned link = %+v, want a new link on ifindex %d", got, tcxTestIfindex)
	}
}

// TestAttachIngressTCX_AdoptsRenamedInterfacePin covers a device renamed
// while attached: its link stays on the device under the old name's pin, and
// the kernel would refuse a second link with the same program, so the attach
// under the new name takes over the old pin instead of attaching again.
func TestAttachIngressTCX_AdoptsRenamedInterfacePin(t *testing.T) {
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, tcxTestIface())
	ino, _ := netnsInodeFn()
	renamed := &fakeTCXLink{c: c, id: 9, ifindex: tcxTestIfindex}
	c.chain[tcxTestIfindex] = []link.ID{renamed.id}
	if err := renamed.Pin(filepath.Join(ingressLinkDir, fmt.Sprintf("%d_oldname", ino))); err != nil {
		t.Fatal(err)
	}

	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attachIngressTCX() = %v", err)
	}
	if got := c.pinned(); got != renamed {
		t.Error("attach under the new name did not adopt the renamed device's link")
	}
	if len(c.attached) != 0 {
		t.Errorf("attachTCXIngressFn called %d times, want 0", len(c.attached))
	}
	if len(c.pins) != 1 {
		t.Errorf("%d pins after adopting, want 1", len(c.pins))
	}
}

// TestAttachIngressTCX_OrderingFailureIsNotFatal covers a chain query failing
// after the pinned link already carries the new program. Start treats an
// attach error as fatal, so this must not become one.
func TestAttachIngressTCX_OrderingFailureIsNotFatal(t *testing.T) {
	newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("first attach: %v", err)
	}
	tcxIngressLinkIDsFn = func(int) ([]link.ID, error) { return nil, errors.New("simulated ENOSPC") }

	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Errorf("attachIngressTCX() with a failing chain query = %v, want nil", err)
	}
}

// TestDetachIngressLink covers Detach through the tcx path: the link leaves
// the chain and its pin goes, and a pin this process cannot read is reported
// rather than taken as absent, since the link would stay attached.
func TestDetachIngressLink(t *testing.T) {
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attach: %v", err)
	}

	if err := detachIngressLink(testIfaceEth0); err != nil {
		t.Fatalf("detachIngressLink() = %v", err)
	}
	if len(c.chain[tcxTestIfindex]) != 0 || len(c.pins) != 0 {
		t.Errorf("after detach: chain %v, %d pins, want both empty", c.chain[tcxTestIfindex], len(c.pins))
	}

	loadIngressLinkFn = func(string) (ingressLink, error) {
		return nil, fmt.Errorf("simulated: %w", os.ErrPermission)
	}
	if err := detachIngressLink(testIfaceEth0); err == nil {
		t.Error("detachIngressLink() with an unreadable pin = nil, want an error")
	}
}

// TestAttachIngressOne_FallsBackWithoutTCX covers a kernel without tcx: the
// classic filter is attached as before, and nothing is pinned.
func TestAttachIngressOne_FallsBackWithoutTCX(t *testing.T) {
	c := newFakeChain(t)
	ff := &fakeFilters{}
	installFakeFilters(t, ff, tcxTestIface())
	attachTCXIngressFn = func(*ebpf.Program, int) (ingressLink, error) {
		return nil, fmt.Errorf("simulated old kernel: %w", ebpf.ErrNotSupported)
	}

	if err := attachIngressOne(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attachIngressOne() = %v", err)
	}
	if !slices.Equal(ff.attached, []string{filterName}) {
		t.Errorf("classic filters attached = %v, want [%s]", ff.attached, filterName)
	}
	if len(c.pins) != 0 {
		t.Errorf("%d tcx links pinned on a kernel without tcx, want 0", len(c.pins))
	}
}

// TestCheckAttachedOne_TCX covers the health check against a tcx attachment:
// a link on the chain passes with no classic filter at all, which is the state
// Cilium leaves after deleting every filter, and a pinned link that has left
// the chain fails.
func TestCheckAttachedOne_TCX(t *testing.T) {
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attach: %v", err)
	}

	if err := checkAttachedOne(testIfaceEth0); err != nil {
		t.Errorf("checkAttachedOne() with the tcx link on the chain = %v, want nil", err)
	}

	c.chain[tcxTestIfindex] = nil
	err := checkAttachedOne(testIfaceEth0)
	if err == nil || !strings.Contains(err.Error(), "not attached") {
		t.Errorf("checkAttachedOne() with the link off the chain = %v, want a not-attached error", err)
	}
}

// TestCheckReceivesOne_RequiresHeadOfChain covers the gateway's delivery
// check: usid_ingress counts as receiving traffic only when nothing runs ahead
// of it, so a link behind another program's head link fails until the
// reconcile moves it back, and so does a classic filter behind any tcx link.
func TestCheckReceivesOne_RequiresHeadOfChain(t *testing.T) {
	c := newFakeChain(t)
	ff := &fakeFilters{}
	installFakeFilters(t, ff, tcxTestIface())
	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("attach: %v", err)
	}
	c.addForeign() // Cilium, at the tail

	if err := checkReceivesOne(testIfaceEth0); err != nil {
		t.Errorf("checkReceivesOne() at the head = %v, want nil", err)
	}

	c.addForeignAtHead()
	err := checkReceivesOne(testIfaceEth0)
	if err == nil || !strings.Contains(err.Error(), "run ahead of it") {
		t.Errorf("checkReceivesOne() behind a foreign head link = %v, want a run-ahead error", err)
	}
	if err := checkAttachedOne(testIfaceEth0); err != nil {
		t.Errorf("checkAttachedOne() behind a foreign head link = %v, want nil: the CNI is still attached", err)
	}

	if err := attachIngressTCX(&ebpf.Program{}, testIfaceEth0); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if err := checkReceivesOne(testIfaceEth0); err != nil {
		t.Errorf("checkReceivesOne() after the reconcile moved the link back = %v, want nil", err)
	}
}

// TestCheckReceivesOne_ClassicFilter covers the classic filter: it receives
// traffic with no tcx chain, or no tcx at all, and not behind a tcx link.
func TestCheckReceivesOne_ClassicFilter(t *testing.T) {
	c := newFakeChain(t)
	ff := &fakeFilters{filters: []netlink.Filter{&netlink.BpfFilter{Name: filterName}}}
	installFakeFilters(t, ff, tcxTestIface())

	if err := checkReceivesOne(testIfaceEth0); err != nil {
		t.Errorf("checkReceivesOne() with an empty tcx chain = %v, want nil", err)
	}

	c.addForeign()
	err := checkReceivesOne(testIfaceEth0)
	if err == nil || !strings.Contains(err.Error(), "classic tc filter") {
		t.Errorf("checkReceivesOne() behind a tcx link = %v, want a classic-filter error", err)
	}

	tcxIngressLinkIDsFn = func(int) ([]link.ID, error) { return nil, ebpf.ErrNotSupported }
	if err := checkReceivesOne(testIfaceEth0); err != nil {
		t.Errorf("checkReceivesOne() without tcx = %v, want nil", err)
	}

	ff.filters = nil
	err = checkReceivesOne(testIfaceEth0)
	if err == nil || !strings.Contains(err.Error(), "not attached") {
		t.Errorf("checkReceivesOne() with nothing attached = %v, want a not-attached error", err)
	}
}

// TestSweepIngressLinks_DropsOnlyDefunctPins covers the pin sweep: a link
// whose device is gone loses its pin, a live one keeps it.
func TestSweepIngressLinks_DropsOnlyDefunctPins(t *testing.T) {
	c := newFakeChain(t)
	live := &fakeTCXLink{c: c, id: 1, ifindex: tcxTestIfindex}
	gone := &fakeTCXLink{c: c, id: 2, ifindex: 0}
	for name, l := range map[string]*fakeTCXLink{"1_live": live, "1_gone": gone} {
		if err := l.Pin(filepath.Join(ingressLinkDir, name)); err != nil {
			t.Fatal(err)
		}
	}

	sweepIngressLinks()

	if _, ok := c.pins[filepath.Join(ingressLinkDir, "1_live")]; !ok {
		t.Error("sweep removed a live link's pin")
	}
	if _, ok := c.pins[filepath.Join(ingressLinkDir, "1_gone")]; ok {
		t.Error("sweep kept the pin of a link whose device is gone")
	}
}

// TestAttachIngressTCX_DottedVLANName covers a VLAN device named
// <parent>.<vid>: bpffs refuses a dot in a pin name, so the attach, the
// re-attach that finds the pin again, and the detach must all work through
// the escaped name.
func TestAttachIngressTCX_DottedVLANName(t *testing.T) {
	const name = "bond0.100"
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: name, Index: tcxTestIfindex}, VlanId: 100,
	})

	if err := attachIngressTCX(&ebpf.Program{}, name); err != nil {
		t.Fatalf("attachIngressTCX(%q) = %v", name, err)
	}
	path, err := ingressLinkPath(name)
	if err != nil {
		t.Fatal(err)
	}
	if want := "4026531840_bond0%2E100"; filepath.Base(path) != want {
		t.Errorf("pin name = %q, want %q", filepath.Base(path), want)
	}
	first, ok := c.pins[path]
	if !ok {
		t.Fatalf("no tcx link pinned at %s", path)
	}

	next := &ebpf.Program{}
	if err := attachIngressTCX(next, name); err != nil {
		t.Fatalf("second attachIngressTCX(%q) = %v", name, err)
	}
	if c.pins[path] != first || first.program != next || len(c.attached) != 1 {
		t.Error("second attach did not find and update the pinned link in place")
	}
	if attached, err := tcxIngressAttached(name, tcxTestIfindex); err != nil || !attached {
		t.Errorf("tcxIngressAttached(%q) = %v, %v; want true, nil", name, attached, err)
	}

	if err := detachIngressLink(name); err != nil {
		t.Fatalf("detachIngressLink(%q) = %v", name, err)
	}
	if len(c.chain[tcxTestIfindex]) != 0 || len(c.pins) != 0 {
		t.Errorf("after detach: chain %v, %d pins, want both empty", c.chain[tcxTestIfindex], len(c.pins))
	}
}

// unescapeIngressPinName inverts ingressPinName, to show it loses nothing.
func unescapeIngressPinName(s string) string {
	return strings.NewReplacer("%25", "%", "%2E", ".").Replace(s)
}

// validIfnameBytes returns every byte the kernel accepts in an interface
// name: dev_valid_name refuses NUL, '/', ':' and whitespace.
func validIfnameBytes() []byte {
	var out []byte
	for b := 1; b < 256; b++ {
		switch b {
		case '/', ':', ' ', '\t', '\n', '\v', '\f', '\r':
			continue
		}
		out = append(out, byte(b))
	}
	return out
}

// TestIngressPinName_RoundTrips covers the pin-name encoding: for every
// interface name the kernel accepts, up to IFNAMSIZ-1 bytes, the encoded name
// has no dot or slash, fits a bpffs name, decodes back to the original, and
// collides with no other; names without '.' or '%' are unchanged, so pins
// from before the encoding are found where they are.
func TestIngressPinName_RoundTrips(t *testing.T) {
	const maxIfname = unix.IFNAMSIZ - 1
	names := []string{
		"eth0", attachedBond, "bondpub", "bond0.100", "bondpub.101", "eth0.4094",
		"a.b.c", "...", strings.Repeat(".", maxIfname), strings.Repeat("%", maxIfname),
		"%", "%2E", "%25", "%2e", ".%", "%.", "a_b", "vlan-7", "ens1f0np0.12",
		strings.Repeat("x", maxIfname),
	}
	for _, b := range validIfnameBytes() {
		s := string([]byte{b})
		names = append(names, "a"+s+"b", strings.Repeat(s, maxIfname))
		if s != "." { // "." alone is refused
			names = append(names, s)
		}
	}
	const longestPrefix = len("18446744073709551615_") // max uint64 inode
	seen := map[string]string{}
	for _, name := range names {
		got := ingressPinName(name)
		if strings.ContainsAny(got, "./") {
			t.Errorf("ingressPinName(%q) = %q, contains '.' or '/'", name, got)
		}
		if longestPrefix+len(got) > unix.NAME_MAX {
			t.Errorf("ingressPinName(%q) = %q, too long for a bpffs name", name, got)
		}
		if back := unescapeIngressPinName(got); back != name {
			t.Errorf("ingressPinName(%q) = %q, decodes to %q", name, got, back)
		}
		if prev, ok := seen[got]; ok && prev != name {
			t.Errorf("ingressPinName(%q) = ingressPinName(%q) = %q", name, prev, got)
		}
		seen[got] = name
		if !strings.ContainsAny(name, ".%") && got != name {
			t.Errorf("ingressPinName(%q) = %q, want it unchanged", name, got)
		}
	}
}

// TestAttachIngressTCX_MigratesUnescapedPin is a migration check rather than
// a regression test: a pin written before the encoding for a name containing
// '%', whose pin path has changed, is adopted under the escaped name rather
// than attached a second time, which the kernel would refuse.
func TestAttachIngressTCX_MigratesUnescapedPin(t *testing.T) {
	const name = "pub%1"
	c := newFakeChain(t)
	installFakeFilters(t, &fakeFilters{}, &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: tcxTestIfindex}})
	ino, _ := netnsInodeFn()
	legacy := &fakeTCXLink{c: c, id: 9, ifindex: tcxTestIfindex}
	c.chain[tcxTestIfindex] = []link.ID{legacy.id}
	if err := legacy.Pin(filepath.Join(ingressLinkDir, fmt.Sprintf("%d_%s", ino, name))); err != nil {
		t.Fatal(err)
	}

	if err := attachIngressTCX(&ebpf.Program{}, name); err != nil {
		t.Fatalf("attachIngressTCX(%q) = %v", name, err)
	}
	path, err := ingressLinkPath(name)
	if err != nil {
		t.Fatal(err)
	}
	if c.pins[path] != legacy || len(c.pins) != 1 || len(c.attached) != 0 {
		t.Errorf("%d pins, %d attaches; want only the legacy link, moved to %s", len(c.pins), len(c.attached), path)
	}
}

// TestSweepIngressLinks_DropsEscapedPin covers the sweep over a pin whose
// name carries an escaped dot: it is read like any other, and dropped once its
// device is gone.
func TestSweepIngressLinks_DropsEscapedPin(t *testing.T) {
	c := newFakeChain(t)
	gone := &fakeTCXLink{c: c, id: 2, ifindex: 0}
	path := filepath.Join(ingressLinkDir, "1_"+ingressPinName("bond0.100"))
	if err := gone.Pin(path); err != nil {
		t.Fatal(err)
	}

	sweepIngressLinks()

	if _, ok := c.pins[path]; ok {
		t.Error("sweep kept an escaped pin whose device is gone")
	}
}
