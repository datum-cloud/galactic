// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// tcxRootFixture is a dummy interface in its own network namespace with
// usid_ingress loaded and attached to it.
type tcxRootFixture struct {
	netns ns.NetNS
	iface string
	objs  *prog.UsidObjects
}

func newTCXRootFixture(t *testing.T, iface string) *tcxRootFixture {
	t.Helper()
	requireRoot(t)

	pinDir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-tcx-test-%s-%d", iface, os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	netns, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	t.Cleanup(func() { _ = netns.Close() })

	f := &tcxRootFixture{netns: netns, iface: iface}
	f.do(t, func() error {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: iface}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return fmt.Errorf("add dummy link: %w", err)
		}
		if err := netlink.LinkSetUp(dummy); err != nil {
			return err
		}
		objs, err := Load(pinDir)
		if err != nil {
			return fmt.Errorf("load: %w", err)
		}
		f.objs = objs
		return Attach(objs.UsidIngress, []string{iface})
	})
	t.Cleanup(func() {
		_ = netns.Do(func(ns.NetNS) error { return Detach([]string{iface}) })
		if f.objs != nil {
			_ = f.objs.Close()
		}
	})

	f.do(t, func() error {
		if _, err := tcxIngressIDs(iface); errors.Is(err, ebpf.ErrNotSupported) {
			return errSkipNoTCX
		}
		return nil
	})
	return f
}

var errSkipNoTCX = errors.New("kernel has no tcx")

func (f *tcxRootFixture) do(t *testing.T, fn func() error) {
	t.Helper()
	if err := f.netns.Do(func(ns.NetNS) error { return fn() }); err != nil {
		if errors.Is(err, errSkipNoTCX) {
			t.Skip("kernel has no tcx; the classic filter path is covered by the other root tests")
		}
		t.Fatal(err)
	}
}

// tcxIngressIDs returns the program IDs on iface's tcx ingress chain in run
// order.
func tcxIngressIDs(iface string) ([]ebpf.ProgramID, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return nil, err
	}
	res, err := link.QueryPrograms(link.QueryOptions{Target: l.Attrs().Index, Attach: ebpf.AttachTCXIngress})
	if err != nil {
		return nil, err
	}
	ids := make([]ebpf.ProgramID, 0, len(res.Programs))
	for _, p := range res.Programs {
		ids = append(ids, p.ID)
	}
	return ids, nil
}

func programID(t *testing.T, p *ebpf.Program) ebpf.ProgramID {
	t.Helper()
	info, err := p.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, ok := info.ID()
	if !ok {
		t.Fatal("kernel reports no program ID")
	}
	return id
}

// ingressAttachmentCount counts the programs on iface's ingress: classic
// filters plus tcx links. Tests that predate tcx counted filters alone.
func ingressAttachmentCount(iface string) (int, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return 0, err
	}
	filters, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return 0, err
	}
	ids, err := tcxIngressIDs(iface)
	if err != nil && !errors.Is(err, ebpf.ErrNotSupported) {
		return 0, err
	}
	return len(filters) + len(ids), nil
}

// ingressProgID returns the ID of the program usid_ingress runs as on iface,
// from its tcx link or its classic filter, or 0 if it has neither.
func ingressProgID(t *testing.T, iface string) uint32 {
	t.Helper()
	path, err := ingressLinkPath(iface)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := link.LoadPinnedLink(path, nil); err == nil {
		defer l.Close() //nolint:errcheck // the pin holds the link
		info, err := l.Info()
		if err != nil {
			t.Fatalf("tcx link info: %v", err)
		}
		return uint32(info.Program)
	}
	return filterProgID(t, iface, filterName)
}

// clearIngressAttachment removes usid_ingress from iface the way something
// outside this package would. It deletes the classic filter, and detaches
// the tcx link through its pin but leaves the pin, which then names a
// detached link the next attach has to notice and replace.
func clearIngressAttachment(iface string) error {
	if err := deleteEveryIngressFilter(iface); err != nil {
		return err
	}
	path, err := ingressLinkPath(iface)
	if err != nil {
		return err
	}
	l, err := link.LoadPinnedLink(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer l.Close() //nolint:errcheck // the pin stays on purpose
	return l.Detach()
}

// deleteEveryIngressFilter does what Cilium's removeTCFilters does after each
// tcx reload: it lists every classic ingress filter on iface and deletes each,
// without checking whose it is.
func deleteEveryIngressFilter(iface string) error {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	filters, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return err
	}
	for _, f := range filters {
		if err := netlink.FilterDel(f); err != nil {
			return err
		}
	}
	return nil
}

// TestAttach_SurvivesForeignClassicFilterDeletion is the regression test for
// Cilium deleting every classic tc filter on an uplink it reloads on. Before
// usid_ingress moved to tcx, this left it detached until the next reconcile.
func TestAttach_SurvivesForeignClassicFilterDeletion(t *testing.T) {
	f := newTCXRootFixture(t, "usidtcx0")
	ours := programID(t, f.objs.UsidIngress)

	f.do(t, func() error {
		if err := deleteEveryIngressFilter(f.iface); err != nil {
			return fmt.Errorf("delete every ingress filter: %w", err)
		}
		if err := IngressAttachedTo(f.iface); err != nil {
			return fmt.Errorf("IngressAttachedTo after a foreign filter purge = %w, want nil", err)
		}
		ids, err := tcxIngressIDs(f.iface)
		if err != nil {
			return err
		}
		if !slices.Equal(ids, []ebpf.ProgramID{ours}) {
			return fmt.Errorf("tcx ingress chain = %v, want [%d]", ids, ours)
		}
		return nil
	})
}

// TestAttach_RestartUpdatesPinnedLink covers a galactic-cni restart: a second
// Load and Attach in a new process finds the pinned link and updates it, so
// the chain still holds exactly one usid_ingress and no classic filter.
func TestAttach_RestartUpdatesPinnedLink(t *testing.T) {
	f := newTCXRootFixture(t, "usidtcx1")
	f.do(t, func() error {
		if err := Attach(f.objs.UsidIngress, []string{f.iface}); err != nil {
			return fmt.Errorf("re-attach: %w", err)
		}
		ids, err := tcxIngressIDs(f.iface)
		if err != nil {
			return err
		}
		if len(ids) != 1 {
			return fmt.Errorf("tcx ingress chain after re-attach = %v, want one program", ids)
		}
		l, err := netlink.LinkByName(f.iface)
		if err != nil {
			return err
		}
		filters, err := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS)
		if err != nil {
			return err
		}
		if len(filters) != 0 {
			return fmt.Errorf("%d classic ingress filters after re-attach, want 0", len(filters))
		}
		return nil
	})
}

// TestAttach_MovesAheadOfForeignHeadTCXLink covers another program's tcx link
// put at the head after ours. Until the next attach puts usid_ingress back at
// the head, leaving the other program attached, the gateway's delivery check
// fails while the CNI health check still passes.
func TestAttach_MovesAheadOfForeignHeadTCXLink(t *testing.T) {
	f := newTCXRootFixture(t, "usidtcx2")
	ours := programID(t, f.objs.UsidIngress)

	foreign, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.SchedCLS,
		License:      "Apache-2.0",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, -1), asm.Return()},
	})
	if err != nil {
		t.Fatalf("load foreign program: %v", err)
	}
	t.Cleanup(func() { _ = foreign.Close() })
	theirs := programID(t, foreign)

	f.do(t, func() error {
		l, err := netlink.LinkByName(f.iface)
		if err != nil {
			return err
		}
		fl, err := link.AttachTCX(link.TCXOptions{
			Program: foreign, Attach: ebpf.AttachTCXIngress, Interface: l.Attrs().Index, Anchor: link.Head(),
		})
		if err != nil {
			return fmt.Errorf("attach foreign tcx link: %w", err)
		}
		t.Cleanup(func() { _ = fl.Close() })

		if !ingressLinkMisplaced(f.iface) {
			return errors.New("ingressLinkMisplaced() = false with a foreign link ahead of ours")
		}
		if IngressAttachedTo(f.iface) == nil {
			return errors.New("IngressAttachedTo() = nil with a foreign link ahead of ours, want an error")
		}
		if err := Health(f.objs, []string{f.iface}); err != nil {
			return fmt.Errorf("Health() with a foreign link ahead of ours = %w, want nil: still attached", err)
		}
		if err := Attach(f.objs.UsidIngress, []string{f.iface}); err != nil {
			return fmt.Errorf("re-attach: %w", err)
		}
		ids, err := tcxIngressIDs(f.iface)
		if err != nil {
			return err
		}
		if want := []ebpf.ProgramID{ours, theirs}; !slices.Equal(ids, want) {
			return fmt.Errorf("tcx ingress chain = %v, want %v", ids, want)
		}
		return IngressAttachedTo(f.iface)
	})
}

// TestDetach_RemovesTCXLink covers Detach on a tcx attachment: the link
// leaves the chain and its pin goes with it.
func TestDetach_RemovesTCXLink(t *testing.T) {
	f := newTCXRootFixture(t, "usidtcx3")
	f.do(t, func() error {
		path, err := ingressLinkPath(f.iface)
		if err != nil {
			return err
		}
		if err := Detach([]string{f.iface}); err != nil {
			return fmt.Errorf("detach: %w", err)
		}
		ids, err := tcxIngressIDs(f.iface)
		if err != nil {
			return err
		}
		if len(ids) != 0 {
			return fmt.Errorf("tcx ingress chain after detach = %v, want empty", ids)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("pin %s after detach: stat err = %w, want not exist", path, err)
		}
		if IngressAttachedTo(f.iface) == nil {
			return errors.New("IngressAttachedTo after detach = nil, want an error")
		}
		return nil
	})
}
