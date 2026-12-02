// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package hostattach

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The target tests run on a real node, not in CI. TestTargetProvisioner runs
// in a privileged pod with the host's network and PID namespaces; it finds a
// consumer pod by UID, attaches it to a fixture VRF and checks traffic.
// TestTargetConsumer runs in that unprivileged consumer pod; it receives its
// TUN device as a file descriptor and answers on it and on a VRF-bound socket.
// Both skip unless GALACTIC_EDGE_TARGET names their role.
//
// Every name they create starts with edgefx and matches none of the patterns
// galactic's garbage collection and repair act on, and they register nothing
// in the shared eBPF maps.
const (
	targetRoleEnv   = "GALACTIC_EDGE_TARGET"
	targetBPFCNIEnv = "GALACTIC_EDGE_TARGET_BPF_CNI"
	targetServeEnv  = "GALACTIC_EDGE_TARGET_SERVE"
	targetPrefix    = "edgefx"
	targetVRF       = "edgefx-vrf"
	targetTable     = 0x7EDC0001
	targetHostLink  = "edgefx-h1"
	targetPodLink   = "edgefx0"
	targetTUN       = "edgefx-tun"
	targetWorkload  = "edgefx-wl"
	targetSocket    = "consumer.sock"
	targetSiteMTU   = 1400

	// targetTeardownMargin is how long before the test deadline the consumer
	// stops serving, leaving time for its cleanup to run.
	targetTeardownMargin = time.Minute
	// targetMinServe is the shortest time the deadline may leave the consumer
	// to serve in.
	targetMinServe = time.Minute
	// targetDefaultServe is how long the consumer serves when the test has
	// no deadline and GALACTIC_EDGE_TARGET_SERVE is unset.
	targetDefaultServe = 10 * time.Minute
)

func targetRole(t *testing.T, role string) {
	t.Helper()
	if os.Getenv(targetRoleEnv) != role {
		t.Skipf("skipping: set %s=%s on a target node", targetRoleEnv, role)
	}
}

func targetDir() string {
	if d := os.Getenv("GALACTIC_EDGE_TARGET_DIR"); d != "" {
		return d
	}
	return "/run/edgefx"
}

// findPodProcess returns a process of the pod with uid, identified by the
// kernel-maintained cgroup path the kubelet places every container of the pod
// under. The path cannot be forged by the pod, unlike any value it reports.
func findPodProcess(uid string) (int, error) {
	marker := "pod" + uid
	alt := "pod" + strings.ReplaceAll(uid, "-", "_")
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ok, _ := processInPod(pid, marker, alt); ok {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("no process in pod %s", uid)
}

// processInPod reports whether the process's cgroup path names one of
// markers as a whole path element, as the cgroupfs driver writes it
// (".../pod<uid>/...") or the systemd driver does
// (".../kubepods-besteffort-pod<uid_with_underscores>.slice/...").
func processInPod(pid int, markers ...string) (bool, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		for _, elem := range strings.Split(line, "/") {
			for _, m := range markers {
				if elem == m || strings.HasSuffix(elem, "-"+m+".slice") {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// openPodNamespace opens the network namespace of the pod with uid and
// confirms afterwards that the process it came from still belongs to the pod,
// so a PID reused between the lookup and the open is detected.
func openPodNamespace(t *testing.T, uid string) (*Namespace, int) {
	t.Helper()
	pid, err := findPodProcess(uid)
	if err != nil {
		t.Fatal(err)
	}
	h, err := OpenNamespace(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := processInPod(pid, "pod"+uid, "pod"+strings.ReplaceAll(uid, "-", "_")); !ok {
		t.Fatalf("process %d left pod %s while its namespace was opened (%v)", pid, uid, errors.Join(err, h.Close()))
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Errorf("close the pod namespace: %v", err)
		}
	})
	return h, pid
}

// sendFD passes fd to the consumer listening on path, waiting up to 30
// seconds for the consumer to start listening.
func sendFD(path string, fd int) error {
	var c *net.UnixConn
	var err error
	for range 60 {
		if c, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"}); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_, _, err = c.WriteMsgUnix([]byte("tun"), unix.UnixRights(fd), nil)
	return err
}

// openTUNIn opens the named TUN device inside h's namespace and returns its
// descriptor.
func openTUNIn(h *Namespace, name string) (int, error) {
	var fd int
	err := h.do(func() error {
		var err error
		fd, err = unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		ifr, err := unix.NewIfreq(name)
		if err != nil {
			_ = unix.Close(fd)
			return err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			_ = unix.Close(fd)
			return err
		}
		return nil
	})
	return fd, err
}

// attachedPrograms lists every BPF program and tc filter attached to the link
// named name in the calling thread's namespace: classic tc filters, tcx
// programs, which classic filter listings do not show, and XDP. A failed
// lookup or listing is an error, never an empty result.
func attachedPrograms(name string) ([]string, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("look up link %q: %w", name, err)
	}
	var out []string
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := netlink.FilterList(l, parent)
		if err != nil {
			return nil, fmt.Errorf("list tc filters under %#x on %q: %w", parent, name, err)
		}
		for _, f := range filters {
			if b, ok := f.(*netlink.BpfFilter); ok {
				out = append(out, "tc:"+b.Name)
			} else {
				out = append(out, "tc:"+f.Type())
			}
		}
	}
	for _, attach := range []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress} {
		res, err := link.QueryPrograms(link.QueryOptions{Target: l.Attrs().Index, Attach: attach})
		if err != nil {
			return nil, fmt.Errorf("query %v programs on %q: %w", attach, name, err)
		}
		for _, p := range res.Programs {
			out = append(out, fmt.Sprintf("%v:%d", attach, p.ID))
		}
	}
	if xdp := l.Attrs().Xdp; xdp != nil && xdp.Attached {
		out = append(out, fmt.Sprintf("xdp:%d", xdp.ProgId))
	}
	return out, nil
}

// TestTargetProvisioner attaches a running consumer pod to a fixture VRF on
// the node it runs on and checks that the attachment works with the node's
// real CNI, kernel and runtime. Set GALACTIC_EDGE_TARGET_POD_UID to the
// consumer pod's UID and GALACTIC_EDGE_TARGET_UID to its user. Set
// GALACTIC_EDGE_TARGET_BPF_CNI on a node whose CNI attaches BPF programs to
// the pod's interface: without them the attachment program check has no
// positive control and skips, and with the variable set their absence fails.
func TestTargetProvisioner(t *testing.T) {
	targetRole(t, "provision")
	requireRoot(t)
	uid := os.Getenv("GALACTIC_EDGE_TARGET_POD_UID")
	owner, err := strconv.ParseUint(os.Getenv("GALACTIC_EDGE_TARGET_UID"), 10, 32)
	if uid == "" || err != nil {
		t.Fatal("GALACTIC_EDGE_TARGET_POD_UID and GALACTIC_EDGE_TARGET_UID are required")
	}
	host, err := OpenNamespace("/proc/1/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := host.Close(); err != nil {
			t.Errorf("close the host namespace: %v", err)
		}
	})
	pod, pid := openPodNamespace(t, uid)
	t.Logf("pod %s: process %d, namespace %s", uid, pid, pod.Path())

	setupTargetVRF(t, pod)
	current, err := ns.GetCurrentNS()
	if err != nil {
		t.Fatal(err)
	}
	workload := newWorkload(t, testNS{current}, targetVRF, targetWorkload, workloadAddr.String())

	att := Attachment{
		ID: "edgefx-" + uid, HostVRF: targetVRF, HostLink: targetHostLink, PodVRF: targetVRF, PodTable: podTable,
		PodLink: targetPodLink, MTU: tenantMTU, Address: netip.MustParseAddr("fd00:aa::1"),
		Prefixes: []netip.Prefix{sitePrefix},
		TUN:      &TUN{Name: targetTUN, Owner: uint32(owner), Group: uint32(owner), MTU: targetSiteMTU},
	}
	// Registered before provisioning, so a provisioning failure part way
	// through still removes what was created.
	t.Cleanup(func() {
		if err := Release(host, pod, att); err != nil {
			t.Errorf("release the attachment: %v", err)
		}
	})
	start := time.Now()
	res, err := Provision(host, pod, att)
	if err != nil {
		t.Fatalf("provision into pod %s: %v", uid, err)
	}
	t.Logf("provisioned in %v: host ifindex %d, pod ifindex %d", time.Since(start), res.HostIndex, res.PodIndex)

	fd, err := openTUNIn(pod, targetTUN)
	if err != nil {
		t.Fatalf("open TUN in the pod: %v", err)
	}
	if err := sendFD(filepath.Join(targetDir(), targetSocket), fd); err != nil {
		t.Fatalf("pass TUN to the consumer: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Errorf("close the TUN descriptor: %v", err)
	}

	t.Run("CNILeavesAttachmentLinksAlone", func(t *testing.T) { checkCNILeavesAttachmentLinksAlone(t, pod) })
	t.Run("PacketConsumerOverPassedDescriptor", func(t *testing.T) {
		if err := retryPing(workload, siteHost, 128); err != nil {
			t.Fatalf("ping to the site behind the consumer's TUN: %v", err)
		}
	})
	t.Run("PacketTooBigFromNarrowerTUN", func(t *testing.T) {
		err := ping(workload, siteHost, targetSiteMTU+50)
		var tooBig *packetTooBigError
		if !errors.As(err, &tooBig) || tooBig.MTU != targetSiteMTU {
			t.Fatalf("oversized ping = %v, want Packet Too Big %d", err, targetSiteMTU)
		}
		if err := ping(workload, siteHost, targetSiteMTU); err != nil {
			t.Fatalf("%d-byte ping: %v", targetSiteMTU, err)
		}
	})
	t.Run("UnprivilegedVRFBoundSocket", func(t *testing.T) {
		// The consumer binds once it sees the pod VRF, so allow it a moment.
		var got string
		var err error
		for range 20 {
			if got, err = dialIdentity(workload, "", netip.MustParseAddrPort("[fd00:aa::1]:8000")); err == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err != nil || got != "consumer" {
			t.Fatalf("dial the consumer's VRF-bound socket = %q, %v", got, err)
		}
	})
	t.Run("MissingRouteFailsInsideVRF", func(t *testing.T) {
		if err := netlink.RouteDel(&netlink.Route{Table: targetTable, Dst: prefixNet(sitePrefix)}); err != nil {
			t.Fatal(err)
		}
		if err := ping(workload, siteHost, 128); !errors.Is(err, errUnreachable) {
			t.Fatalf("ping with the site route removed = %v, want unreachable", err)
		}
		if _, err := Provision(host, pod, att); err != nil {
			t.Fatal(err)
		}
		if err := ping(workload, siteHost, 128); err != nil {
			t.Fatalf("ping after repair: %v", err)
		}
	})
	if wait := os.Getenv("GALACTIC_EDGE_TARGET_REPLACE_WAIT"); wait != "" {
		t.Run("ReplacedSandboxIsRejected", func(t *testing.T) {
			d, err := time.ParseDuration(wait)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("delete the consumer pod within %v", d)
			deadline := time.Now().Add(d)
			for {
				err := pod.Verify()
				if errors.Is(err, ErrNamespaceReplaced) {
					break
				}
				if err != nil {
					t.Fatalf("verify the consumer pod while waiting for its replacement: %v", err)
				}
				if time.Now().After(deadline) {
					t.Fatal("the consumer pod was not replaced")
				}
				time.Sleep(time.Second)
			}
			if _, err := Provision(host, pod, att); !errors.Is(err, ErrNamespaceReplaced) {
				t.Fatalf("provision into the replaced sandbox = %v, want ErrNamespaceReplaced", err)
			}
		})
	}
}

// setupTargetVRF creates the fixture's stand-in for a canonical host VRF,
// refusing to start on a node that already has a link with the fixture's
// prefix, routes in its table or rules that use it: none of it would be the
// fixture's to remove. Its cleanup removes the VRF, the workload's host link
// and the table's routes, and runs after every cleanup registered later, such
// as releasing the attachment, so it then asserts that none of the fixture's
// state is left on the node or in pod, apart from the pod VRF and its
// unreachable defaults, which Release leaves to the pod.
func setupTargetVRF(t *testing.T, pod *Namespace) {
	t.Helper()
	left, err := targetLeftovers()
	if err != nil {
		t.Fatalf("check the node for the fixture's state: %v", err)
	}
	if len(left) > 0 {
		t.Fatalf("refusing to start, this node already has: %s", strings.Join(left, "; "))
	}
	t.Cleanup(func() {
		left, err := targetLeftovers()
		if err != nil {
			t.Errorf("check the node after teardown: %v", err)
		} else if len(left) > 0 {
			t.Errorf("teardown left on the node: %s", strings.Join(left, "; "))
		}
		switch err := pod.Verify(); {
		case errors.Is(err, ErrNamespaceReplaced):
			// A replaced sandbox's devices are not Release's to remove.
			t.Logf("not checking the pod after teardown: %v", err)
			return
		case err != nil:
			// Any other failure would leave the pod unchecked.
			t.Errorf("verify the pod after teardown: %v", err)
			return
		}
		if err := pod.do(func() error {
			links, err := targetLeftovers(targetVRF)
			if err != nil {
				return err
			}
			routes, err := podTableLeftovers()
			left = append(links, routes...)
			return err
		}); err != nil {
			t.Errorf("check the pod after teardown: %v", err)
		} else if len(left) > 0 {
			t.Errorf("teardown left in the pod: %s", strings.Join(left, "; "))
		}
	})
	vrfDev := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: targetVRF}, Table: targetTable}
	if err := netlink.LinkAdd(vrfDev); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := teardownTargetVRF(); err != nil {
			t.Errorf("tear down the fixture VRF: %v", err)
		}
	})
	for _, dst := range []string{"0.0.0.0/0", "::/0"} {
		_, n, _ := net.ParseCIDR(dst)
		if err := netlink.RouteReplace(&netlink.Route{
			Dst: n, Table: targetTable, Type: unix.RTN_UNREACHABLE, Priority: UnreachableDefaultMetric,
		}); err != nil {
			t.Fatal(err)
		}
	}
	vrfLink, err := netlink.LinkByName(targetVRF)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(vrfLink); err != nil {
		t.Fatal(err)
	}
}

// targetLeftovers describes the fixture's state in the calling thread's
// namespace: every link whose name starts with targetPrefix, other than those
// named in keep, and every route in targetTable and rule that looks it up, in
// both address families.
func targetLeftovers(keep ...string) ([]string, error) {
	var out []string
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	for _, l := range links {
		if name := l.Attrs().Name; strings.HasPrefix(name, targetPrefix) && !slices.Contains(keep, name) {
			out = append(out, fmt.Sprintf("link %q", l.Attrs().Name))
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: targetTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("list routes in table %#x: %w", targetTable, err)
		}
		for _, r := range routes {
			out = append(out, fmt.Sprintf("route %s type %d in table %#x", r.Dst, r.Type, targetTable))
		}
		rules, err := netlink.RuleListFiltered(family, &netlink.Rule{Table: targetTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("list rules for table %#x: %w", targetTable, err)
		}
		for _, r := range rules {
			out = append(out, fmt.Sprintf("rule %s for table %#x", r, targetTable))
		}
	}
	return out, nil
}

// podTableLeftovers describes, in the calling thread's namespace, every route
// in podTable through a link other than the pod VRF, and every rule that
// looks podTable up, in both address families. Release removes the
// attachment's links and with them every route through them; the pod VRF and
// its unreachable defaults stay with the pod and are not reported.
func podTableLeftovers() ([]string, error) {
	vrfIndex := 0
	if l, err := netlink.LinkByName(targetVRF); err == nil {
		vrfIndex = l.Attrs().Index
	} else if !linkMissing(err) {
		return nil, fmt.Errorf("look up the pod VRF %q: %w", targetVRF, err)
	}
	var out []string
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: podTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("list routes in pod table %d: %w", podTable, err)
		}
		for _, r := range routes {
			if r.LinkIndex != 0 && r.LinkIndex != vrfIndex {
				out = append(out, fmt.Sprintf("route %s via link %d in pod table %d", r.Dst, r.LinkIndex, podTable))
			}
		}
		rules, err := netlink.RuleListFiltered(family, &netlink.Rule{Table: podTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, fmt.Errorf("list rules for pod table %d: %w", podTable, err)
		}
		for _, r := range rules {
			out = append(out, fmt.Sprintf("rule %s for pod table %d", r, podTable))
		}
	}
	return out, nil
}

// teardownTargetVRF removes the workload's host link and the fixture VRF and
// flushes the VRF's table. The workload's link is deleted here rather than
// left to its namespace's asynchronous destruction. A link already gone is
// not an error.
func teardownTargetVRF() error {
	var errs []error
	for _, name := range []string{targetWorkload, targetVRF} {
		if err := deleteLinkIfPresent(name); err != nil {
			errs = append(errs, err)
		}
	}
	if err := flushTable(targetTable); err != nil {
		errs = append(errs, fmt.Errorf("flush table %#x: %w", targetTable, err))
	}
	return errors.Join(errs...)
}

// deleteLinkIfPresent deletes the link named name, if there is one.
func deleteLinkIfPresent(name string) error {
	l, err := netlink.LinkByName(name)
	if linkMissing(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up link %q: %w", name, err)
	}
	if err := netlink.LinkDel(l); err != nil && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("delete link %q: %w", name, err)
	}
	return nil
}

// checkCNILeavesAttachmentLinksAlone checks that no program or tc filter is
// attached to the attachment's host and pod links. It first runs the control:
// the pod's own interface is the CNI's, so the listing must find the CNI's
// programs on its host side, or an empty listing for the attachment links
// proves nothing. Without them, or without a host-side peer to list, the
// check skips, or fails when
// GALACTIC_EDGE_TARGET_BPF_CNI says the CNI attaches programs.
func checkCNILeavesAttachmentLinksAlone(t *testing.T, pod *Namespace) {
	t.Helper()
	cniLink, cniProgs, err := cniHostPrograms(pod)
	if errors.Is(err, errNoCNIPeer) && os.Getenv(targetBPFCNIEnv) == "" {
		t.Skipf("skipping: %v, so the attachment links' listing has no positive control; "+
			"set %s=1 on a node whose CNI attaches BPF programs to a veth", err, targetBPFCNIEnv)
	}
	if err != nil {
		t.Fatalf("list the programs on the CNI's host link: %v", err)
	}
	if len(cniProgs) == 0 {
		if os.Getenv(targetBPFCNIEnv) != "" {
			t.Fatalf("no programs found on the CNI's host link %q, but %s says the CNI attaches them",
				cniLink, targetBPFCNIEnv)
		}
		t.Skipf("skipping: the CNI's host link %q carries no programs, so the attachment links' listing "+
			"has no positive control; set %s=1 on a node whose CNI attaches BPF programs", cniLink, targetBPFCNIEnv)
	}
	t.Logf("CNI host link %q carries %v", cniLink, cniProgs)

	p, err := attachedPrograms(targetHostLink)
	if err != nil {
		t.Fatalf("list the programs on the host link: %v", err)
	}
	if len(p) > 0 {
		t.Errorf("programs attached to the host link: %v", p)
	}
	if err := pod.do(func() error {
		var err error
		p, err = attachedPrograms(targetPodLink)
		return err
	}); err != nil {
		t.Fatalf("list the programs on the pod link: %v", err)
	}
	if len(p) > 0 {
		t.Errorf("programs attached to the pod link: %v", p)
	}
}

// errNoCNIPeer reports that the pod's own interface has no host-side peer
// link, as with a CNI that does not use a veth pair.
var errNoCNIPeer = errors.New("the pod's " + podEth0 + " has no host-side peer")

// cniHostPrograms returns the name of the host side of the pod's own
// interface, which the pod's CNI created, and the programs attachedPrograms
// finds on it. It returns errNoCNIPeer when the interface has no peer.
func cniHostPrograms(pod *Namespace) (string, []string, error) {
	var peer int
	if err := pod.do(func() error {
		l, err := netlink.LinkByName(podEth0)
		if err != nil {
			return fmt.Errorf("look up the pod's %s: %w", podEth0, err)
		}
		peer = l.Attrs().ParentIndex
		return nil
	}); err != nil {
		return "", nil, err
	}
	if peer == 0 {
		return "", nil, errNoCNIPeer
	}
	l, err := netlink.LinkByIndex(peer)
	if err != nil {
		return "", nil, fmt.Errorf("look up the CNI's host link %d: %w", peer, err)
	}
	p, err := attachedPrograms(l.Attrs().Name)
	return l.Attrs().Name, p, err
}

func retryPing(n testNS, dst netip.Addr, size int) error {
	var err error
	for range 20 {
		if err = ping(n, dst, size); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

// flushTable deletes every route in table, in both address families. A route
// that disappears between listing and deletion is not an error.
func flushTable(table int) error {
	var errs []error
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			errs = append(errs, fmt.Errorf("list routes: %w", err))
			continue
		}
		for i := range routes {
			if err := netlink.RouteDel(&routes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
				errs = append(errs, fmt.Errorf("delete route %s: %w", routes[i].Dst, err))
			}
		}
	}
	return errors.Join(errs...)
}

// TestTargetConsumer is the consumer side: it runs unprivileged in the pod
// the provisioner attaches, receives the TUN descriptor over a Unix socket,
// answers echo requests on it, and serves its identity on a socket bound to
// the pod VRF. It waits for the descriptor until targetTeardownMargin before
// the test deadline and serves until then, or for GALACTIC_EDGE_TARGET_SERVE
// after receiving the descriptor if that ends sooner.
func TestTargetConsumer(t *testing.T) {
	targetRole(t, "consumer")
	limit, serve := consumerServeWindow(t)
	path := filepath.Join(targetDir(), targetSocket)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove a stale descriptor socket: %v", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Errorf("close the descriptor socket: %v", err)
		}
	})
	if err := ln.SetDeadline(limit); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		serveVRFBound(ctx, t)
	}()
	t.Cleanup(func() {
		cancel()
		<-served
	})

	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatalf("wait for the provisioner to pass the TUN descriptor: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("close the provisioner's connection: %v", err)
		}
	})
	if err := c.SetDeadline(limit); err != nil {
		t.Fatal(err)
	}
	buf, oob := make([]byte, 16), make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	stop := consumerServeUntil(t, time.Now(), limit, serve)
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("control message: %v", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("descriptor: %v", err)
	}
	t.Logf("received TUN descriptor as uid %d", os.Getuid())
	if err := unix.SetNonblock(fds[0], true); err != nil {
		t.Fatal(err)
	}
	r := &tunResponder{f: os.NewFile(uintptr(fds[0]), targetTUN)}
	go r.run()
	t.Logf("serving until %v", stop.Format(time.RFC3339))
	time.Sleep(time.Until(stop))
	t.Logf("answered %d echo requests, largest %d bytes", r.echoes.Load(), r.largest.Load())
}

// consumerServeWindow returns the latest time the consumer may serve until,
// targetTeardownMargin before the test deadline, or the zero time when the
// test has no deadline; and the GALACTIC_EDGE_TARGET_SERVE duration, or zero
// when it is unset. It fails the test when the variable is not a positive
// duration or the deadline already leaves less than targetMinServe.
func consumerServeWindow(t *testing.T) (time.Time, time.Duration) {
	t.Helper()
	var serve time.Duration
	if v := os.Getenv(targetServeEnv); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			t.Fatalf("%s=%q is not a positive duration (%v)", targetServeEnv, v, err)
		}
		serve = d
	}
	deadline, ok := t.Deadline()
	if !ok {
		return time.Time{}, serve
	}
	limit := deadline.Add(-targetTeardownMargin)
	checkServeLeft(t, time.Now(), limit)
	return limit, serve
}

// consumerServeUntil returns when a consumer that received its descriptor at
// received stops serving: serve after received, or targetDefaultServe when
// serve is zero and the test has no deadline, and no later than limit when
// limit is set. It fails the test when limit leaves less than targetMinServe
// after received.
func consumerServeUntil(t *testing.T, received, limit time.Time, serve time.Duration) time.Time {
	t.Helper()
	if limit.IsZero() {
		if serve == 0 {
			serve = targetDefaultServe
		}
		return received.Add(serve)
	}
	checkServeLeft(t, received, limit)
	if serve == 0 {
		return limit
	}
	if want := received.Add(serve); want.Before(limit) {
		return want
	}
	t.Logf("%s=%v runs past the test deadline less its teardown margin; serving %v",
		targetServeEnv, serve, limit.Sub(received).Round(time.Second))
	return limit
}

// checkServeLeft fails the test when limit leaves less than targetMinServe
// after from.
func checkServeLeft(t *testing.T, from, limit time.Time) {
	t.Helper()
	if left := limit.Sub(from); left < targetMinServe {
		t.Fatalf("the test deadline leaves %v to serve after a %v teardown margin, want at least %v; raise -timeout",
			left.Round(time.Second), targetTeardownMargin, targetMinServe)
	}
}

// serveVRFBound binds to the pod VRF once it exists and answers every
// connection with the consumer's identity until ctx is done.
func serveVRFBound(ctx context.Context, t *testing.T) {
	lc := net.ListenConfig{Control: bindToDevice(targetVRF)}
	var ln net.Listener
	var err error
	for ctx.Err() == nil {
		if ln, err = lc.Listen(ctx, "tcp6", "[::]:8000"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		t.Logf("VRF-bound listen failed as uid %d: %v", os.Getuid(), err)
		return
	}
	t.Logf("listening on %s bound to %s as uid %d", ln.Addr(), targetVRF, os.Getuid())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "consumer")
		_ = c.Close()
	}
}
