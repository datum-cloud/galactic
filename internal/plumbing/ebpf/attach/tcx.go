// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/bond"
)

// usid_ingress runs a second time, ahead of every other program, on the
// interfaces where a cluster CNI's own program can stand in its way.
//
// The kernel runs a hook's tcx programs before its clsact filters, and a tcx
// program that returns TC_ACT_OK ends classification there. A cluster CNI
// such as Cilium attaches its host program through tcx to each interface that
// holds an address, and passes traffic that is not its own with TC_ACT_OK, so
// usid_ingress's clsact filter on such an interface never runs. On a bond that
// is harmless: the claim happens on the members, which hold no address and
// carry no CNI program. On a VLAN netdevice or a plain NIC it is not: a frame
// that is only ever classified there, as edge_lb's same-node hand-up on a
// tagged public side is, reaches the node's own locator and is discarded.
//
// So on each selected interface that is neither a bond nor a bond member,
// usid_ingress is also attached as a tcx program at the head of the chain.
// Traffic it does not claim it returns as TC_ACT_UNSPEC, which tcx reads as
// "next", so every later program, the CNI's included, still sees it. With no
// other tcx program present the clsact filter runs it again and again does
// not claim it. The tcx link is pinned, like the filter it backs up, so it
// outlives the process that attached it.

// tcxPinDirFn returns the bpffs directory the head links are pinned under. An
// override point so tests can pin under their own directory.
var tcxPinDirFn = func() string { return filepath.Join(PinDir, "ingress_tcx") }

// tcxAttachFn and tcxProgramsFn are override points so the head link's tests
// can run without a kernel.
var (
	tcxAttachFn   = link.AttachTCX
	tcxProgramsFn = func(ifindex int) ([]ebpf.ProgramID, error) { return tcxQueryFn(ifindex) }
)

// headLinks holds this process's head links by pin path, for a node where
// bpffs cannot pin them: the link stays attached while its descriptor is open.
var (
	headLinksMu sync.Mutex
	headLinks   = map[string]link.Link{}
)

// wantsHeadLink reports whether usid_ingress also needs a tcx head link on l:
// whether l is neither a bond nor a bond member.
func wantsHeadLink(l netlink.Link) bool {
	if bond.IsMaster(l) {
		return false
	}
	if m := l.Attrs().MasterIndex; m != 0 {
		if master, err := linkByIndexFn(m); err == nil && bond.IsMaster(master) {
			return false
		}
	}
	return true
}

// headPinPath names l's head link pin: its network namespace and ifindex, so
// links in different namespaces never share a pin.
func headPinPath(l netlink.Link) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
		return "", fmt.Errorf("identify network namespace: %w", err)
	}
	return filepath.Join(tcxPinDirFn(), fmt.Sprintf("usid_ingress_%d_%d", st.Ino, l.Attrs().Index)), nil
}

// attachHead puts program at the head of name's tcx ingress chain, where an
// interface wants one. An existing head link of this package is updated in
// place while it is still first; one something else has since moved ahead of
// is replaced at the head. A kernel without tcx needs none: nothing can run
// ahead of clsact there.
func attachHead(program *ebpf.Program, name string) error {
	l, err := linkByNameFn(name)
	if err != nil {
		return fmt.Errorf("find link: %w", err)
	}
	if !wantsHeadLink(l) {
		return nil
	}
	pin, err := headPinPath(l)
	if err != nil {
		return err
	}
	headLinksMu.Lock()
	defer headLinksMu.Unlock()

	if existing := loadHeadLink(pin); existing != nil {
		if err := existing.Update(program); err == nil && headIsOurs(l.Attrs().Index, program) {
			keepHeadLink(pin, existing)
			return nil
		}
		_ = existing.Unpin()
		_ = existing.Close()
		dropHeadLink(pin)
	}

	created, err := tcxAttachFn(link.TCXOptions{Program: program, Attach: ebpf.AttachTCXIngress,
		Interface: l.Attrs().Index, Anchor: link.Head()})
	if errors.Is(err, ebpf.ErrNotSupported) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("attach tcx head link: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(pin), 0o755); err == nil {
		_ = os.Remove(pin)
		err = created.Pin(pin)
		if err != nil {
			slog.Warn("attach: cannot pin usid_ingress's tcx head link; it lasts as long as this process",
				"interface", name, "err", err)
		}
	}
	keepHeadLink(pin, created)
	return nil
}

// attachHeadLogged is attachHead whose failure is logged rather than returned:
// the clsact filter is attached, and IngressAttachedTo reports an interface
// where another program still runs ahead of it.
func attachHeadLogged(program *ebpf.Program, name string) {
	if err := attachHead(program, name); err != nil {
		slog.Warn("attach: cannot put usid_ingress at the head of the tcx chain; "+
			"a cluster CNI's tcx program on this interface may keep packets from it",
			"interface", name, "err", err)
	}
}

// loadHeadLink returns the head link pinned or held at pin, or nil.
func loadHeadLink(pin string) link.Link {
	if held, ok := headLinks[pin]; ok {
		return held
	}
	pinned, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(pin)
		}
		return nil
	}
	return pinned
}

func keepHeadLink(pin string, l link.Link) {
	if held, ok := headLinks[pin]; ok && held != l {
		_ = held.Close()
	}
	headLinks[pin] = l
}

func dropHeadLink(pin string) { delete(headLinks, pin) }

// headIsOurs reports whether program is first in ifindex's tcx ingress chain.
func headIsOurs(ifindex int, program *ebpf.Program) bool {
	ids, err := tcxProgramsFn(ifindex)
	if err != nil || len(ids) == 0 {
		return false
	}
	info, err := program.Info()
	if err != nil {
		return false
	}
	id, ok := info.ID()
	return ok && ids[0] == id
}

// detachHead removes name's head link, if this package holds one. A missing
// interface or link is not an error.
func detachHead(name string) error {
	l, err := linkByNameFn(name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return fmt.Errorf("find link: %w", err)
	}
	pin, err := headPinPath(l)
	if err != nil {
		return err
	}
	headLinksMu.Lock()
	defer headLinksMu.Unlock()
	existing := loadHeadLink(pin)
	if existing == nil {
		return nil
	}
	dropHeadLink(pin)
	_ = existing.Unpin()
	if err := existing.Close(); err != nil {
		return fmt.Errorf("close tcx head link: %w", err)
	}
	return nil
}

// usidIngressProgramName is usid_ingress's kernel program name.
const usidIngressProgramName = "usid_ingress"

// checkReached reports whether a packet classified on name reaches
// usid_ingress: whether no other program runs ahead of it in name's tcx
// ingress chain. An interface that wants no head link, a bond or a bond
// member, passes: the claim happens on the members, which no cluster CNI
// attaches to.
func checkReached(name string) error {
	l, err := linkByNameFn(name)
	if err != nil {
		return fmt.Errorf("find link: %w", err)
	}
	if !wantsHeadLink(l) {
		return nil
	}
	ids, err := tcxProgramsFn(l.Attrs().Index)
	if errors.Is(err, ebpf.ErrNotSupported) || (err == nil && len(ids) == 0) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list tcx programs: %w", err)
	}
	// The head link galactic-cni pinned names usid_ingress's program ID, which
	// needs no more than CAP_BPF to read. Opening a program by ID to read its
	// name needs CAP_SYS_ADMIN, which galactic-gateway does not hold, so the
	// name is only the fallback.
	if id, ok := headProgramIDFn(l); ok && id == ids[0] {
		return nil
	}
	if got, err := programNameFn(ids[0]); err == nil && got == usidIngressProgramName {
		return nil
	}
	return fmt.Errorf("tc program id %d runs ahead of usid_ingress (tcx precedes clsact), "+
		"so a packet it passes never reaches usid_ingress", ids[0])
}

// headProgramIDFn returns the program ID of the head link pinned for l, and
// whether one is pinned and readable. An override point for tests.
var headProgramIDFn = func(l netlink.Link) (ebpf.ProgramID, bool) {
	pin, err := headPinPath(l)
	if err != nil {
		return 0, false
	}
	pinned, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		return 0, false
	}
	defer pinned.Close() //nolint:errcheck // read-only query of our own pin
	info, err := pinned.Info()
	if err != nil {
		return 0, false
	}
	return info.Program, true
}
