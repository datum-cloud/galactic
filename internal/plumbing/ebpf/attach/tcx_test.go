// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestAttach_HeadOfTCXAheadOfClusterCNI attaches usid_ingress to an interface
// where a cluster CNI's tcx program already passes every packet, as Cilium's
// cil_from_netdev does. usid_ingress ends up first in the tcx chain, once,
// however often it is re-attached, and IngressAttachedTo passes; Detach takes
// it out again, and IngressAttachedTo then fails on the CNI program alone.
func TestAttach_HeadOfTCXAheadOfClusterCNI(t *testing.T) {
	requireRoot(t)
	pinDir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-tcx-test-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	prevPin := tcxPinDirFn
	tcxPinDirFn = func() string { return filepath.Join(pinDir, "ingress_tcx") }
	t.Cleanup(func() { tcxPinDirFn = prevPin })

	const iface = "tcxtest0"
	nsObj, err := ns.TempNetNS()
	if err != nil {
		t.Fatalf("create test netns: %v", err)
	}
	t.Cleanup(func() { _ = nsObj.Close() })

	cni, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatalf("load the cluster CNI stand-in: %v", err)
	}
	t.Cleanup(func() { _ = cni.Close() })

	err = nsObj.Do(func(ns.NetNS) error {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: iface}}
		if err := netlink.LinkAdd(dummy); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(dummy); err != nil {
			return err
		}
		l, err := netlink.LinkByName(iface)
		if err != nil {
			return err
		}
		cniLink, err := link.AttachTCX(link.TCXOptions{Program: cni, Attach: ebpf.AttachTCXIngress,
			Interface: l.Attrs().Index, Anchor: link.Tail()})
		if err != nil {
			return fmt.Errorf("attach the cluster CNI stand-in: %w", err)
		}
		defer cniLink.Close() //nolint:errcheck // test link

		objs, err := Load(pinDir)
		if err != nil {
			return fmt.Errorf("load: %w", err)
		}
		defer objs.Close() //nolint:errcheck // test objects

		for range 2 {
			if err := Attach(objs.UsidIngress, []string{iface}); err != nil {
				return fmt.Errorf("attach: %w", err)
			}
		}
		names, err := tcxNames(l.Attrs().Index)
		if err != nil {
			return err
		}
		if len(names) != 2 || names[0] != usidIngressProgramName {
			return fmt.Errorf("tcx ingress chain %v, want usid_ingress once and first", names)
		}
		if err := IngressAttachedTo(iface); err != nil {
			return fmt.Errorf("IngressAttachedTo after Attach: %w", err)
		}
		// galactic-gateway cannot read a program's name, which needs
		// CAP_SYS_ADMIN; the pinned head link alone has to identify it.
		prevName := programNameFn
		programNameFn = func(ebpf.ProgramID) (string, error) { return "", unix.EPERM }
		reachedErr := IngressAttachedTo(iface)
		programNameFn = prevName
		if reachedErr != nil {
			return fmt.Errorf("IngressAttachedTo without program names: %w", reachedErr)
		}

		if err := Detach([]string{iface}); err != nil {
			return fmt.Errorf("detach: %w", err)
		}
		if names, err = tcxNames(l.Attrs().Index); err != nil {
			return err
		}
		if len(names) != 1 || names[0] == usidIngressProgramName {
			return fmt.Errorf("tcx ingress chain after Detach %v, want only the CNI program", names)
		}
		if err := IngressAttachedTo(iface); err == nil {
			return errors.New("IngressAttachedTo after Detach passed, want an error")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// tcxNames returns ifindex's tcx ingress programs' names, in run order.
func tcxNames(ifindex int) ([]string, error) {
	ids, err := tcxQueryFn(ifindex)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		name, err := programNameFn(id)
		if err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, nil
}
