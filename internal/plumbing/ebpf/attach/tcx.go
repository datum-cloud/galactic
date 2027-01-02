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
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// usid_ingress reaches an uplink through a tcx link where the kernel has tcx,
// and through the classic clsact filter filterName where it does not.
//
// The reason is a cluster CNI sharing the uplink. Cilium, on a device it
// attaches to through tcx, deletes every classic tc filter on that device
// after each of its own program reloads, without checking whose they are, and
// it reloads whenever links or pods change on the node. A classic filter
// therefore vanished for about a second at a time until the watch loop put it
// back. Nothing outside this package deletes another program's tcx link that
// way.
//
// The link goes at the head of the tcx chain, ahead of Cilium's. Cilium
// v1.20.4 attaches its own tcx links with Anchor: link.Tail() and updates an
// existing link in place (pkg/datapath/loader/tcx.go, line 63,
// https://github.com/cilium/cilium/blob/v1.20.4/pkg/datapath/loader/tcx.go#L63),
// so it does not move ahead of this one. tcx runs the
// next program only after a TC_ACT_UNSPEC verdict, and Cilium's
// cil_from_netdev returns TC_ACT_OK for the packets it passes, so anything
// behind it, the classic filter included, never sees them. usid_ingress
// returns TC_ACT_UNSPEC for every packet it does not handle, so the programs
// behind it still see all other traffic. The SRv6 packets it decapsulates for
// galactic locators no longer reach Cilium in their outer form.
//
// Each link is pinned, so it outlives the process that created it the way a
// classic filter does, and so galactic-gateway can find it from its own
// process. The pin name carries the network namespace's inode as well as the
// interface name, because one bpffs serves every namespace on a host. The
// interface name is escaped (ingressPinName), since bpffs refuses dots.

// IngressLinkDir is the bpffs directory usid_ingress's tcx links are pinned in.
const IngressLinkDir = PinDir + "/links/usid_ingress"

// ingressLinkDir is IngressLinkDir, a variable so tests pin somewhere of their
// own.
var ingressLinkDir = IngressLinkDir

// errNoIngressLink reports that no tcx link is pinned for an interface.
var errNoIngressLink = errors.New("no usid_ingress tcx link pinned")

// ingressLink is the part of a tcx link this package uses. It exists so tests
// can fake a link, since link.Info cannot be built outside its package.
type ingressLink interface {
	Update(*ebpf.Program) error
	Pin(string) error
	Unpin() error
	Detach() error
	Close() error
	// target returns the link's ID and the ifindex of the device it is
	// attached to, which the kernel reports as 0 once that device is gone.
	target() (link.ID, int, error)
}

type tcxLink struct{ link.Link }

func (l tcxLink) target() (link.ID, int, error) {
	info, err := l.Info()
	if err != nil {
		return 0, 0, err
	}
	tcx := info.TCX()
	if tcx == nil {
		return 0, 0, fmt.Errorf("link %d is not a tcx link", info.ID)
	}
	return info.ID, int(tcx.Ifindex), nil
}

// Override points, so tests need neither root nor a tcx kernel.
var (
	attachTCXIngressFn = func(program *ebpf.Program, ifindex int) (ingressLink, error) {
		l, err := link.AttachTCX(link.TCXOptions{
			Program:   program,
			Attach:    ebpf.AttachTCXIngress,
			Interface: ifindex,
			Anchor:    link.Head(),
		})
		if err != nil {
			return nil, err
		}
		return tcxLink{l}, nil
	}

	loadIngressLinkFn = func(path string) (ingressLink, error) {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil, errNoIngressLink
		} else if err != nil {
			return nil, err
		}
		l, err := link.LoadPinnedLink(path, nil)
		if err != nil {
			return nil, err
		}
		return tcxLink{l}, nil
	}

	// tcxIngressLinkIDsFn returns the link IDs on ifindex's tcx ingress
	// chain, in the order the kernel runs them. A program attached without a
	// link reads as ID 0.
	tcxIngressLinkIDsFn = func(ifindex int) ([]link.ID, error) {
		res, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: ebpf.AttachTCXIngress})
		if err != nil {
			return nil, err
		}
		ids := make([]link.ID, 0, len(res.Programs))
		for _, p := range res.Programs {
			id, _ := p.LinkID()
			ids = append(ids, id)
		}
		return ids, nil
	}

	netnsInodeFn = func() (uint64, error) {
		// thread-self, not self: a test switches namespaces on one locked
		// thread, and self reports the thread group leader's.
		var st unix.Stat_t
		if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
			return 0, err
		}
		return st.Ino, nil
	}

	readIngressLinkDirFn = os.ReadDir
	renameIngressPinFn   = os.Rename

	replaceFilterFn        = replaceFilter
	attachClassicIngressFn = func(program *ebpf.Program, name string) error {
		return attachOne(program, name, filterName, netlink.HANDLE_MIN_INGRESS)
	}
)

// ingressLinkPath returns where name's tcx link is pinned in the calling
// thread's network namespace.
func ingressLinkPath(name string) (string, error) {
	ino, err := netnsInodeFn()
	if err != nil {
		return "", fmt.Errorf("read network namespace: %w", err)
	}
	return filepath.Join(ingressLinkDir, fmt.Sprintf("%d_%s", ino, ingressPinName(name))), nil
}

// ingressPinEscaper encodes an interface name for use in a bpffs pin name.
// bpffs refuses any name containing a dot (bpf_lookup returns EPERM, the dot
// being reserved for the kernel), and a VLAN device is usually named
// <parent>.<vid>. A dot becomes %2E, and % becomes %25 so the encoding stays
// one-to-one. Names with neither character, every name pinned before this
// encoding existed, are unchanged, so their pins are still found where they
// are. A pin from before the encoding for a device literally named with %2E,
// such as x%2Ey, sits where x.y now pins; the two can collide only with both
// devices in one namespace, which is accepted.
var ingressPinEscaper = strings.NewReplacer("%", "%25", ".", "%2E")

// ingressPinName returns the pin name component for interface name.
func ingressPinName(name string) string {
	return ingressPinEscaper.Replace(name)
}

var tcxFallbackOnce sync.Once

// attachIngressOne attaches usid_ingress to name's ingress through a pinned
// tcx link, or through the classic filter where the kernel has no tcx.
func attachIngressOne(program *ebpf.Program, name string) error {
	err := attachIngressTCX(program, name)
	if errors.Is(err, ebpf.ErrNotSupported) {
		tcxFallbackOnce.Do(func() {
			slog.Info("attach: kernel has no tcx, attaching usid_ingress as a classic tc filter")
		})
		return attachClassicIngressFn(program, name)
	}
	attachHook(name, err)
	return err
}

func attachIngressTCX(program *ebpf.Program, name string) error {
	iface, err := linkByNameFn(name)
	if err != nil {
		return fmt.Errorf("find link: %w", err)
	}
	ifindex := iface.Attrs().Index
	path, err := ingressLinkPath(name)
	if err != nil {
		return err
	}

	current, err := openIngressLink(path, ifindex)
	if err != nil {
		return err
	}
	if current == nil {
		if err := pinNewIngressLink(program, ifindex, path); err != nil {
			return err
		}
	} else {
		defer current.Close() //nolint:errcheck // the pin holds the link
		if err := current.Update(program); err != nil {
			return fmt.Errorf("update tcx link program: %w", err)
		}
		// The link carries the new program from here on, so an ordering
		// failure is logged rather than returned: Start treats any attach
		// error as fatal, and the health check asks for another reconcile
		// while the link stays out of place.
		if err := ensureIngressLinkFirst(program, iface, path, current); err != nil {
			slog.Warn("attach: usid_ingress tcx link is attached but could not be moved to the head of the chain",
				"interface", name, "err", err)
			// A failed move may have dropped the old link before the new
			// one was pinned, leaving the classic filter as the only
			// attachment, so it stays until a later attach succeeds.
			return nil
		}
	}

	// The link now carries usid_ingress, so a classic filter left by an
	// earlier version or by the fallback is redundant. It is harmless while
	// it stays, since usid_ingress hands on every packet it does not handle,
	// so a failure to remove it is logged and retried on the next attach.
	if err := deleteFilters(iface, filterName, netlink.HANDLE_MIN_INGRESS); err != nil {
		slog.Warn("attach: could not remove the classic usid_ingress filter after attaching through tcx",
			"interface", name, "err", err)
	}
	return nil
}

func ensureIngressLinkFirst(program *ebpf.Program, iface netlink.Link, path string, l ingressLink) error {
	first, err := ingressLinkIsFirst(l, iface.Attrs().Index)
	if err != nil || first {
		return err
	}
	return moveIngressLinkToHead(program, iface, path, l)
}

// openIngressLink loads the link pinned at path when it is still attached to
// ifindex. With no pin at path it adopts one this namespace pinned for the
// same device under another name. It returns nil when there is neither, and
// drops a pin whose device is gone or whose name now belongs to a different
// interface.
func openIngressLink(path string, ifindex int) (ingressLink, error) {
	l, err := loadIngressLinkFn(path)
	if errors.Is(err, errNoIngressLink) {
		return adoptRenamedIngressLink(path, ifindex)
	}
	if err != nil {
		return nil, fmt.Errorf("load pinned tcx link: %w", err)
	}
	_, idx, err := l.target()
	if err == nil && idx == ifindex {
		return l, nil
	}
	slog.Info("attach: dropping a usid_ingress tcx link pinned for an interface that is gone",
		"pin", path, "ifindex", idx, "want", ifindex, "err", err)
	if err := dropIngressLink(l); err != nil {
		return nil, fmt.Errorf("drop stale tcx link: %w", err)
	}
	return nil, nil
}

// adoptRenamedIngressLink looks, in the calling thread's namespace, for a pin
// whose link is attached to ifindex, and moves that pin to path. A renamed
// device keeps its link, and the kernel would refuse a second one carrying
// the same program, so without this the attach under the new name fails until
// the old name is detached.
func adoptRenamedIngressLink(path string, ifindex int) (ingressLink, error) {
	entries, err := readIngressLinkDirFn(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list tcx link pins: %w", err)
	}
	prefix, _, _ := strings.Cut(filepath.Base(path), "_")
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix+"_") {
			continue
		}
		old := filepath.Join(filepath.Dir(path), e.Name())
		if old == path {
			continue
		}
		l, err := loadIngressLinkFn(old)
		if err != nil {
			continue
		}
		if _, idx, err := l.target(); err != nil || idx != ifindex {
			_ = l.Close()
			continue
		}
		_ = l.Close()
		if err := renameIngressPinFn(old, path); err != nil {
			return nil, fmt.Errorf("move tcx link pin from %s: %w", old, err)
		}
		slog.Info("attach: adopted the usid_ingress tcx link of a renamed interface", "from", old, "to", path)
		return loadIngressLinkFn(path)
	}
	return nil, nil
}

// pinNewIngressLink attaches program at the head of ifindex's tcx ingress
// chain and pins the link at path. Errors wrap ebpf.ErrNotSupported on a
// kernel without tcx.
func pinNewIngressLink(program *ebpf.Program, ifindex int, path string) error {
	l, err := attachTCXIngressFn(program, ifindex)
	if err != nil {
		return fmt.Errorf("attach tcx link: %w", err)
	}
	defer l.Close() //nolint:errcheck // the pin holds the link
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		_ = l.Detach()
		return fmt.Errorf("create tcx link pin directory: %w", err)
	}
	if err := l.Pin(path); err != nil {
		_ = l.Detach()
		return fmt.Errorf("pin tcx link: %w", err)
	}
	return nil
}

// ingressLinkIsFirst reports whether l is the first link on ifindex's tcx
// ingress chain.
func ingressLinkIsFirst(l ingressLink, ifindex int) (bool, error) {
	id, _, err := l.target()
	if err != nil {
		return false, fmt.Errorf("read tcx link: %w", err)
	}
	ids, err := tcxIngressLinkIDsFn(ifindex)
	if err != nil {
		return false, fmt.Errorf("query tcx ingress chain: %w", err)
	}
	if !slices.Contains(ids, id) {
		return false, fmt.Errorf("tcx link %d is missing from the ingress chain", id)
	}
	return ids[0] == id, nil
}

// moveIngressLinkToHead re-creates old at the head of the chain. That happens
// when another program's link was put ahead of this one. Cilium v1.20.4
// attaches at link.Tail() and updates existing links in place
// (https://github.com/cilium/cilium/blob/v1.20.4/pkg/datapath/loader/tcx.go#L63),
// so it never does this, but another agent anchoring at the head would.
//
// The kernel refuses one program twice on the same hook, so the new link
// cannot go in before the old one leaves. The classic filter stands in for
// the few syscalls between: it reaches the packets the remaining tcx programs
// hand on. Those a program returning TC_ACT_OK keeps, and those arriving after
// a Cilium reload deletes the filter, miss usid_ingress until the new link is
// in. Nothing closes that window short of loading a second copy of the
// program.
//
// Two agents that both insist on the head would keep moving each other. This
// one moves only when a health check or a netlink event asks for a reconcile,
// which bounds how often.
func moveIngressLinkToHead(program *ebpf.Program, iface netlink.Link, path string, old ingressLink) error {
	name := iface.Attrs().Name
	if err := replaceFilterFn(program, iface, filterName, netlink.HANDLE_MIN_INGRESS,
		filterPriorityFn(), netlink.MakeHandle(0, 1)); err != nil {
		return fmt.Errorf("attach classic filter before moving the tcx link: %w", err)
	}
	if err := dropIngressLink(old); err != nil {
		return fmt.Errorf("detach tcx link to move it: %w", err)
	}
	if err := pinNewIngressLink(program, iface.Attrs().Index, path); err != nil {
		return err
	}
	slog.Info("attach: moved usid_ingress to the head of the tcx ingress chain", "interface", name)
	return nil
}

// dropIngressLink detaches l and removes its pin.
func dropIngressLink(l ingressLink) error {
	defer l.Close() //nolint:errcheck // nothing left to release
	// Detach explicitly rather than relying on the last reference going away:
	// another process, such as galactic-gateway checking attachment, may hold
	// the link open for a moment.
	detachErr := l.Detach()
	if errors.Is(detachErr, unix.ENOLINK) || errors.Is(detachErr, unix.EINVAL) {
		detachErr = nil // already detached, its device gone
	}
	return errors.Join(detachErr, l.Unpin())
}

// detachIngressLink removes name's tcx link, if one is pinned.
func detachIngressLink(name string) error {
	path, err := ingressLinkPath(name)
	if err != nil {
		return err
	}
	l, err := loadIngressLinkFn(path)
	if errors.Is(err, errNoIngressLink) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load pinned tcx link: %w", err)
	}
	if err := dropIngressLink(l); err != nil {
		return fmt.Errorf("detach tcx link: %w", err)
	}
	return nil
}

// tcxIngressAttached reports whether name's pinned tcx link is on the tcx
// ingress chain of the interface with ifindex.
func tcxIngressAttached(name string, ifindex int) (bool, error) {
	id, ok, err := pinnedIngressLinkID(name, ifindex)
	if err != nil || !ok {
		return false, err
	}
	ids, err := tcxIngressLinkIDsFn(ifindex)
	if err != nil {
		return false, fmt.Errorf("query tcx ingress chain: %w", err)
	}
	return slices.Contains(ids, id), nil
}

// pinnedIngressLinkID returns the ID of the tcx link pinned for name. It
// reports false when no link is pinned, or the pinned one targets an interface
// other than ifindex.
func pinnedIngressLinkID(name string, ifindex int) (link.ID, bool, error) {
	path, err := ingressLinkPath(name)
	if err != nil {
		return 0, false, err
	}
	l, err := loadIngressLinkFn(path)
	if errors.Is(err, errNoIngressLink) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("load pinned tcx link: %w", err)
	}
	defer l.Close() //nolint:errcheck // the pin holds the link
	id, idx, err := l.target()
	if err != nil {
		return 0, false, fmt.Errorf("read tcx link: %w", err)
	}
	return id, idx == ifindex, nil
}

// ingressLinkMisplaced reports whether name carries this package's tcx link
// somewhere other than the head of its chain. Any failure to tell reads as
// false: the caller only uses a true answer, to ask for a reconcile.
func ingressLinkMisplaced(name string) bool {
	iface, err := linkByNameFn(name)
	if err != nil {
		return false
	}
	path, err := ingressLinkPath(name)
	if err != nil {
		return false
	}
	l, err := loadIngressLinkFn(path)
	if err != nil {
		return false
	}
	defer l.Close() //nolint:errcheck // the pin holds the link
	if _, idx, err := l.target(); err != nil || idx != iface.Attrs().Index {
		return false
	}
	first, err := ingressLinkIsFirst(l, iface.Attrs().Index)
	return err == nil && !first
}

// sweepIngressLinks removes the pins of links whose device is gone, which the
// kernel has already detached. Without it, every deleted interface, and every
// test namespace, would leave its pin behind.
func sweepIngressLinks() {
	entries, err := readIngressLinkDirFn(ingressLinkDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			slog.Warn("attach: could not list usid_ingress tcx link pins", "dir", ingressLinkDir, "err", err)
		}
		return
	}
	for _, e := range entries {
		path := filepath.Join(ingressLinkDir, e.Name())
		l, err := loadIngressLinkFn(path)
		if err != nil {
			continue
		}
		if _, idx, err := l.target(); err == nil && idx == 0 {
			if err := dropIngressLink(l); err != nil {
				slog.Warn("attach: could not remove a usid_ingress tcx link pin for a deleted interface",
					"pin", path, "err", err)
			}
			continue
		}
		_ = l.Close()
	}
}
