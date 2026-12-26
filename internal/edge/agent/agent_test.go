// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/diag"
	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/plumbing/ebpf/forwardgatemap"
)

const (
	addr     = "fd00:aa::1"
	pod1UID  = "11111111-0000-0000-0000-000000000001"
	pod2UID  = "11111111-0000-0000-0000-000000000002"
	attA     = "22222222-0000-0000-0000-00000000000a"
	attB     = "22222222-0000-0000-0000-00000000000b"
	attP     = "22222222-0000-0000-0000-00000000000c"
	attAgain = "22222222-0000-0000-0000-00000000000d"
)

// routeVia returns the host-table route to dst in table, and the link it
// leaves through.
func (f *fixture) routeVia(table uint32, dst string) int {
	f.t.Helper()
	var index int
	in(f.t, f.host, func() error {
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: int(table)},
			netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Dst != nil && r.Dst.IP.Equal(net.ParseIP(dst)) {
				index = r.LinkIndex
			}
		}
		return nil
	})
	return index
}

// TestAttachDetach programs overlapping tenants, one pod holding both, then
// releases them. Each VPC's host table routes the shared address only to its
// own attachment, and each host link is registered under its own VPC's table.
func TestAttachDetach(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.pod(pod2UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.attach("b", attB, pod1UID, vpcB, addr, false)
	f.attach("p", attP, pod2UID, vpcA, "fd00:aa::2", true)
	f.reconcile(a)

	for name, vpc := range map[string]string{"a": vpcA, "b": vpcB, "p": vpcA} {
		f.programmed(name)
		link := f.hostLink(name)
		if got, ok := f.dp.table(link.Attrs().Index); !ok || got != vrfTables[vpc] {
			t.Errorf("%s registered under table %d (%t), want %d", name, got, ok, vrfTables[vpc])
		}
	}
	if s := f.get("p").Status; s.PacketDevice == "" || f.get("a").Status.PacketDevice != "" {
		t.Errorf("packet devices: p %q, a %q", s.PacketDevice, f.get("a").Status.PacketDevice)
	}
	if f.get("a").Status.PodVRF == f.get("b").Status.PodVRF {
		t.Error("two attachments in one pod share a pod VRF")
	}
	linkA, linkB := f.hostLink("a").Attrs().Index, f.hostLink("b").Attrs().Index
	if got := f.routeVia(vrfTables[vpcA], addr); got != linkA {
		t.Errorf("VPC A routes %s via ifindex %d, want its own attachment %d", addr, got, linkA)
	}
	if got := f.routeVia(vrfTables[vpcB], addr); got != linkB {
		t.Errorf("VPC B routes %s via ifindex %d, want its own attachment %d", addr, got, linkB)
	}
	// Each VPC's workloads on the node reach its own attachments' addresses.
	f.expectLocal(vpcA, addr+"/128", "fd00:aa::2/128")
	f.expectLocal(vpcB, addr+"/128")

	// Repeated passes change nothing: no link is recreated, no status is
	// rewritten.
	rv := map[string]string{}
	for _, n := range []string{"a", "b", "p"} {
		rv[n] = f.get(n).ResourceVersion
	}
	for range 3 {
		f.reconcile(a)
	}
	for _, n := range []string{"a", "b", "p"} {
		if got := f.get(n).ResourceVersion; got != rv[n] {
			t.Errorf("%s status rewritten by an unchanged pass", n)
		}
	}
	if got := f.hostLink("a").Attrs().Index; got != linkA {
		t.Errorf("a's host link recreated: %d -> %d", linkA, got)
	}

	// Detach: deleting releases the host state and the datapath rows of
	// exactly the deleted attachments.
	ctx := context.Background()
	registered := len(f.dp.unregistered)
	for _, n := range []string{"a", "p"} {
		if err := f.client.Delete(ctx, f.get(n)); err != nil {
			t.Fatal(err)
		}
	}
	f.reconcile(a)
	for _, n := range []string{"a", "p"} {
		if c := f.condition(n, galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
			t.Errorf("%s not released: %+v", n, c)
		}
	}
	if l := f.links(); len(l) != 1 || l[0].HostIndex != linkB {
		t.Fatalf("links after detach %+v, want only b's", l)
	}
	if slices.Contains(f.dp.unregistered[registered:], uint32(linkB)) {
		t.Error("b's datapath rows removed")
	}
	if _, ok := f.dp.table(linkA); ok {
		t.Error("a's datapath rows left behind")
	}
	f.expectLocal(vpcA)
	f.expectLocal(vpcB, addr+"/128")
}

// TestListenerLinks: an attachment against an EdgeService that grants
// PublicListener registers its host link as a listener's, one against a
// service that does not as not, and one whose service is not found as a
// listener's, failing closed. The mark follows the service's grant from one
// pass to the next.
func TestListenerLinks(t *testing.T) {
	const socketAccess = "SocketAccess"
	f := newFixture(t)
	ctx := context.Background()
	service := func(name, uid string, caps ...string) *galacticv1alpha1.EdgeService {
		s := &galacticv1alpha1.EdgeService{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: edgeNS, UID: types.UID(uid)},
			Spec:       galacticv1alpha1.EdgeServiceSpec{Capabilities: caps},
		}
		if err := f.client.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	refer := func(name string, s galacticv1alpha1.EdgeServiceReference) {
		att := f.get(name)
		att.Spec.ServiceRef = s
		if err := f.client.Update(ctx, att); err != nil {
			t.Fatal(err)
		}
	}
	svc := service("listener", "33333333-0000-0000-0000-000000000001", socketAccess, capabilityPublicListener)
	plain := service("plain", "33333333-0000-0000-0000-000000000002", socketAccess)
	a := f.agent()
	f.pod(pod1UID)
	f.pod(pod2UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.attach("b", attB, pod1UID, vpcB, addr, false)
	f.attach("p", attP, pod2UID, vpcA, "fd00:aa::2", false)
	refer("a", galacticv1alpha1.EdgeServiceReference{Namespace: edgeNS, Name: svc.Name, UID: string(svc.UID)})
	refer("b", galacticv1alpha1.EdgeServiceReference{Namespace: edgeNS, Name: plain.Name, UID: string(plain.UID)})
	refer("p", galacticv1alpha1.EdgeServiceReference{Namespace: edgeNS, Name: "gone",
		UID: "33333333-0000-0000-0000-000000000009"})
	f.reconcile(a)
	for _, n := range []string{"a", "b", "p"} {
		f.programmed(n)
	}
	linkA, linkB := uint32(f.hostLink("a").Attrs().Index), uint32(f.hostLink("b").Attrs().Index)
	if !f.dp.listener(linkA) {
		t.Error("a's host link is not registered as a listener's")
	}
	if f.dp.listener(linkB) {
		t.Error("b's host link is registered as a listener's")
	}
	if !f.dp.listener(uint32(f.hostLink("p").Attrs().Index)) {
		t.Error("p's host link, whose service is not found, is not registered as a listener's")
	}

	if err := f.client.Get(ctx, client.ObjectKeyFromObject(svc), svc); err != nil {
		t.Fatal(err)
	}
	svc.Spec.Capabilities = []string{socketAccess}
	if err := f.client.Update(ctx, svc); err != nil {
		t.Fatal(err)
	}
	f.reconcile(a)
	if f.dp.listener(linkA) {
		t.Error("a's host link is still a listener's after its service stopped granting PublicListener")
	}
}

// TestNewLinkClearsStaleRows: a link the agent creates is registered with no
// rows left on its ifindex by a link a pod's deletion took with it, whatever
// number the kernel gives it, while a link it finds already registered, as
// after a restart, keeps its gates.
func TestNewLinkClearsStaleRows(t *testing.T) {
	f := newFixture(t)
	stale := netip.MustParsePrefix("fd00:dead::/64")
	const seeded = 512
	for i := uint32(1); i <= seeded; i++ {
		f.gates.setLink(i, netip.MustParseAddr("fd00:dead::1"))
		if err := f.gates.Set(i, stale, forwardgatemap.Gate{Deadline: time.Hour, Epoch: 1}); err != nil {
			t.Fatal(err)
		}
	}
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.reconcile(a)
	f.programmed("a")
	index := f.hostLink("a").Attrs().Index
	if index > seeded {
		t.Fatalf("host link got ifindex %d, past the %d seeded", index, seeded)
	}
	if _, ok := f.gates.row(index, stale); ok {
		t.Fatalf("new link %d inherited a stale gate", index)
	}
	if got, ok, _ := f.gates.Link(uint32(index)); !ok || got != netip.MustParseAddr(addr) {
		t.Fatalf("new link %d registered with address %v (%t), want %s", index, got, ok, addr)
	}
	if _, ok := f.gates.row(seeded, stale); !ok && index != seeded {
		t.Fatal("an ifindex no link holds lost its rows outside the sweep")
	}

	live := netip.MustParsePrefix("fd00:aa:0:f::/64")
	if err := f.gates.Set(uint32(index), live, forwardgatemap.Gate{Deadline: time.Hour, Epoch: 1}); err != nil {
		t.Fatal(err)
	}
	f.reconcile(f.agent())
	if _, ok := f.gates.row(index, live); !ok {
		t.Fatal("a restarted agent dropped a live gate of a link it found")
	}
}

// TestRegisterBeforeLinkUp registers a new host link with the datapath while
// it is still down, so no packet crosses it before its traffic policy and
// gate are in place, and leaves it down when registration fails.
func TestRegisterBeforeLinkUp(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	up := map[uint32]bool{}
	f.dp.onRegister = func(ifindex uint32) {
		in(t, f.host, func() error {
			l, err := netlink.LinkByIndex(int(ifindex))
			if err != nil {
				return err
			}
			if _, seen := up[ifindex]; !seen {
				up[ifindex] = l.Attrs().Flags&net.FlagUp != 0
			}
			return nil
		})
	}
	f.dp.failRegister = errors.New("enforcement unavailable")
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.reconcile(a)
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentProgrammed); c == nil ||
		c.Status != metav1.ConditionFalse || c.Reason != ReasonDatapathFailed {
		t.Fatalf("Programmed after a failed registration = %+v, want False/%s", c, ReasonDatapathFailed)
	}
	f.reconcile(a)
	failed := f.events.Find(diag.StageProgramming, ReasonDatapathFailed)
	if len(failed) != 1 || !strings.Contains(failed[0].Note, "enforcement unavailable") {
		t.Fatalf("programming failure events %+v, want one naming the error", failed)
	}
	att := f.get("a")
	corr := failed[0].Correlation()
	if corr["attachment"] != att.Namespace+"/a" || corr["attachmentUID"] != string(att.UID) ||
		corr["podUID"] != pod1UID || corr["node"] != node {
		t.Fatalf("programming failure correlation %v", corr)
	}
	if got := f.counter("galactic_edge_foundation_failures_total",
		map[string]string{"stage": "Programming", "reason": ReasonDatapathFailed}); got != 1 {
		t.Fatalf("programming failures counted %v, want 1", got)
	}
	links := f.links()
	if len(links) != 1 {
		t.Fatalf("links after a failed registration = %+v, want the attachment's", links)
	}
	in(t, f.host, func() error {
		l, err := netlink.LinkByIndex(links[0].HostIndex)
		if err == nil && l.Attrs().Flags&net.FlagUp != 0 {
			err = errors.New("the host link is up although its registration failed")
		}
		return err
	})

	f.dp.failRegister = nil
	f.reconcile(a)
	f.programmed("a")
	index := uint32(f.hostLink("a").Attrs().Index) //nolint:gosec // a kernel ifindex
	if wasUp, ok := up[index]; !ok || wasUp {
		t.Fatalf("host link %d up at its first registration: %v (registered %v)", index, wasUp, ok)
	}
	if l := f.hostLink("a"); l.Attrs().Flags&net.FlagUp == 0 {
		t.Fatal("the host link is down after a successful registration")
	}
}

// TestRestartAndFencing restarts the agent with live attachments: the new
// process takes the scopes over and keeps every link, and the old process,
// fenced, can no longer write.
func TestRestartAndFencing(t *testing.T) {
	f := newFixture(t)
	old := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.reconcile(old)
	index := f.hostLink("a").Attrs().Index

	restarted := f.agent()
	f.reconcile(restarted)
	if got := f.hostLink("a").Attrs().Index; got != index {
		t.Errorf("restart recreated the host link: %d -> %d", index, got)
	}
	f.programmed("a")

	// The old process's pass, delayed past the restart, is refused before it
	// touches the node.
	if err := f.client.Delete(context.Background(), f.get("a")); err != nil {
		t.Fatal(err)
	}
	if err := old.Reconcile(context.Background()); !errors.Is(err, ownership.ErrStale) &&
		!errors.Is(err, ownership.ErrNotOwner) {
		t.Fatalf("fenced process's pass = %v, want a stale ticket", err)
	}
	if len(f.links()) != 1 {
		t.Fatal("fenced process changed the node")
	}
	f.reconcile(restarted)
	if len(f.links()) != 0 {
		t.Fatal("current process did not release")
	}
	if old.Healthy(nil) == nil {
		t.Error("a fenced process reports healthy")
	}
	if restarted.Healthy(nil) != nil {
		t.Error("the current process reports unhealthy")
	}
}

// TestPartialProvisionRecovers leaves a provision half done, as a crash or a
// failed step would, and checks the next pass finishes it and that a link
// left by an attachment that is gone altogether is released.
func TestPartialProvisionRecovers(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	podPath := f.pod(pod1UID)
	att := f.attach("p", attP, pod1UID, vpcA, addr, true)
	spec, err := desired(att, mtu)
	if err != nil {
		t.Fatal(err)
	}
	// A foreign device holds the TUN's name, so provisioning fails after the
	// host link exists.
	in(t, podPath, func() error {
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: spec.TUN.Name}})
	})
	f.reconcile(a)
	if c := f.condition("p", galacticv1alpha1.EdgeAttachmentProgrammed); c == nil || c.Status != metav1.ConditionFalse ||
		c.Reason != ReasonProvisionFailed {
		t.Fatalf("failed provision reported %+v", c)
	}
	if l := f.links(); len(l) != 1 {
		t.Fatalf("partial link not left discoverable: %+v", l)
	}
	in(t, podPath, func() error {
		l, err := netlink.LinkByName(spec.TUN.Name)
		if err != nil {
			return err
		}
		return netlink.LinkDel(l)
	})
	f.reconcile(a)
	f.programmed("p")

	// The attachment disappears without a release, as when its object was
	// removed by hand: the stamped link is still released.
	obj := f.get("p")
	obj.Finalizers = nil
	if err := f.client.Update(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
	if err := f.client.Delete(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
	f.reconcile(a)
	if l := f.links(); len(l) != 0 {
		t.Fatalf("orphaned link not released: %+v", l)
	}
}

// TestFailedRepairLinkState fails a pass's repair of a programmed
// attachment. The attachment leaves Programmed with the step's reason and
// error, and keeps its host link, with the same ifindex and datapath rows. A
// failed host-state step leaves the link up. A failed datapath registration
// takes it down, so it carries nothing its traffic policy has not checked.
// The next pass without the fault programs it again, with the link up.
func TestFailedRepairLinkState(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	podPath := f.pod(pod1UID)
	att := f.attach("p", attP, pod1UID, vpcA, addr, true)
	spec, err := desired(att, mtu)
	if err != nil {
		t.Fatal(err)
	}
	f.reconcile(a)
	f.programmed("p")
	index := f.hostLink("p").Attrs().Index

	for _, tc := range []struct {
		name    string
		inject  func()
		reason  string
		message string
		wantUp  bool
		recover func()
	}{
		{
			name:    "RegisterFails",
			inject:  func() { f.dp.failRegister = errors.New("datapath maps unavailable") },
			reason:  ReasonDatapathFailed,
			message: "datapath maps unavailable",
			wantUp:  false,
			recover: func() { f.dp.failRegister = nil },
		},
		{
			name: "ForeignLinkAtTUNName",
			inject: func() {
				in(t, podPath, func() error {
					tun, err := netlink.LinkByName(spec.TUN.Name)
					if err != nil {
						return err
					}
					if err := netlink.LinkDel(tun); err != nil {
						return err
					}
					return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: spec.TUN.Name}})
				})
			},
			reason:  ReasonProvisionFailed,
			message: "not a TUN",
			wantUp:  true,
			recover: func() {
				in(t, podPath, func() error {
					l, err := netlink.LinkByName(spec.TUN.Name)
					if err != nil {
						return err
					}
					return netlink.LinkDel(l)
				})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.inject()
			f.reconcile(a)
			c := f.condition("p", galacticv1alpha1.EdgeAttachmentProgrammed)
			if c == nil || c.Status != metav1.ConditionFalse || c.Reason != tc.reason ||
				!strings.Contains(c.Message, tc.message) {
				t.Fatalf("Programmed after a failed repair = %+v, want False/%s naming %q", c, tc.reason, tc.message)
			}
			link := f.hostLink("p")
			if link.Attrs().Index != index {
				t.Fatalf("a failed repair replaced the host link: %d -> %d", index, link.Attrs().Index)
			}
			if up := link.Attrs().Flags&net.FlagUp != 0; up != tc.wantUp {
				t.Fatalf("host link up after the failed repair = %t, want %t", up, tc.wantUp)
			}
			if _, ok := f.dp.table(index); !ok {
				t.Fatal("a failed repair removed the live link's datapath rows")
			}

			tc.recover()
			f.reconcile(a)
			f.programmed("p")
			link = f.hostLink("p")
			if link.Attrs().Index != index {
				t.Fatalf("repair replaced the host link: %d -> %d", index, link.Attrs().Index)
			}
			if link.Attrs().Flags&net.FlagUp == 0 {
				t.Fatal("the host link is down after a clean pass")
			}
		})
	}
}

// TestFailedRepairConfinesNewListener grants PublicListener to the service of
// a programmed attachment in the same pass whose repair fails on an MTU the
// kernel rejects. The link stays up, so the pass registers it as a
// listener's before that step: it is never left up without the confinement
// its service now requires.
func TestFailedRepairConfinesNewListener(t *testing.T) {
	const socketAccess = "SocketAccess"
	f := newFixture(t)
	ctx := context.Background()
	svc := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: edgeNS, UID: "33333333-0000-0000-0000-000000000003"},
		Spec:       galacticv1alpha1.EdgeServiceSpec{Capabilities: []string{socketAccess}},
	}
	if err := f.client.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	att := f.get("a")
	att.Spec.ServiceRef = galacticv1alpha1.EdgeServiceReference{Namespace: edgeNS, Name: svc.Name, UID: string(svc.UID)}
	if err := f.client.Update(ctx, att); err != nil {
		t.Fatal(err)
	}
	f.reconcile(a)
	f.programmed("a")
	index := f.hostLink("a").Attrs().Index
	if f.dp.listener(uint32(index)) {
		t.Fatal("precondition: the link is registered as a listener's before its service grants it")
	}

	svc.Spec.Capabilities = []string{socketAccess, capabilityPublicListener}
	if err := f.client.Update(ctx, svc); err != nil {
		t.Fatal(err)
	}
	a.MTU = 70000
	f.reconcile(a)
	c := f.condition("a", galacticv1alpha1.EdgeAttachmentProgrammed)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != ReasonProvisionFailed ||
		!strings.Contains(c.Message, "MTU") {
		t.Fatalf("Programmed after a rejected MTU = %+v, want False/%s naming the MTU", c, ReasonProvisionFailed)
	}
	link := f.hostLink("a")
	if link.Attrs().Index != index || link.Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("host link after the failed repair: index %d up %t, want index %d up",
			link.Attrs().Index, link.Attrs().Flags&net.FlagUp != 0, index)
	}
	if !f.dp.listener(uint32(index)) {
		t.Fatal("a failed repair left the link up without the listener mark its service now grants")
	}

	a.MTU = mtu
	f.reconcile(a)
	f.programmed("a")
}

// TestNamespaceReplacement replaces a pod's sandbox: the attachment moves to
// the new namespace. A pod with no sandbox fails closed.
func TestNamespaceReplacement(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.reconcile(a)
	old := f.hostLink("a").Attrs().Index

	f.pods.set(pod1UID, "")
	f.reconcile(a)
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentProgrammed); c.Status != metav1.ConditionFalse ||
		c.Reason != ReasonNamespaceUnavailable {
		t.Fatalf("pod without sandbox reported %+v", c)
	}

	f.pod(pod1UID)
	f.reconcile(a)
	f.programmed("a")
	if got := f.hostLink("a").Attrs().Index; got == old {
		t.Error("attachment still on the replaced sandbox's link")
	}
	if l := f.links(); len(l) != 1 {
		t.Fatalf("links after replacement %+v", l)
	}

	// Missing tenant state: no canonical VRF for the VPC on this node.
	f.attach("orphan", attB, pod1UID, "00000000c", "fd00:aa::3", false)
	f.reconcile(a)
	if c := f.condition("orphan", galacticv1alpha1.EdgeAttachmentProgrammed); c.Status != metav1.ConditionFalse {
		t.Fatalf("attachment without a host VRF reported %+v", c)
	}
	if l := f.links(); len(l) != 1 {
		t.Fatalf("attachment without a host VRF left a link: %+v", l)
	}
}

// TestStaleDeletionPreservesReplacement deletes an attachment while its
// replacement, on the same pod and VPC, is created: releasing the old one
// leaves the replacement's link and datapath rows alone, and the workload
// link sharing the VRF too.
func TestStaleDeletionPreservesReplacement(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	var workload int
	in(t, f.host, func() error {
		vrf, err := netlink.LinkByName("G" + vpcA + "V")
		if err != nil {
			return err
		}
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "G" + vpcA + "001H", MasterIndex: vrf.Attrs().Index},
			PeerName:  "workload",
		}); err != nil {
			return err
		}
		l, err := netlink.LinkByName("G" + vpcA + "001H")
		workload = l.Attrs().Index
		return err
	})
	f.attach("old", attA, pod1UID, vpcA, addr, false)
	f.reconcile(a)
	oldIndex := f.hostLink("old").Attrs().Index
	before := len(f.dp.unregistered)

	if err := f.client.Delete(context.Background(), f.get("old")); err != nil {
		t.Fatal(err)
	}
	f.attach("new", attAgain, pod1UID, vpcA, "fd00:aa::2", false)
	f.reconcile(a)
	f.programmed("new")
	if c := f.condition("old", galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("old not released: %+v", c)
	}
	newIndex := f.hostLink("new").Attrs().Index
	if _, ok := f.dp.table(newIndex); !ok {
		t.Error("replacement's datapath rows removed")
	}
	// The replacement's number is cleared once, before its new link is
	// registered; the old attachment's release removes only its own.
	got := slices.Clone(f.dp.unregistered[before:])
	slices.Sort(got)
	want := []uint32{uint32(oldIndex), uint32(newIndex)}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("unregistered %v, want the old link %d and the new link's clear %d", got, oldIndex, newIndex)
	}
	in(t, f.host, func() error {
		_, err := netlink.LinkByIndex(workload)
		return err
	})

	// The old attachment's release, run again from a late event, finds
	// nothing of its own and leaves the replacement alone.
	f.reconcile(a)
	f.programmed("new")
	if got := f.hostLink("new").Attrs().Index; got != newIndex {
		t.Errorf("replacement recreated: %d -> %d", newIndex, got)
	}
}

// TestMaintenanceWriteKeepsScope runs a write by a writer that does not own
// the scope, as garbage collection does, between two passes: the agent's
// ticket from before it is refused, and the agent takes a fresh one and keeps
// the scope instead of giving it up.
func TestMaintenanceWriteKeepsScope(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.reconcile(a)
	f.programmed("a")
	index := f.hostLink("a").Attrs().Index

	auth, err := ownership.Open(f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	write := func(mutate func() error) error {
		return auth.Exclusive(ownership.VPCScope(vpcA), func() error { return nil }, mutate)
	}
	if err := write(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.reconcile(a)
	f.programmed("a")
	if got := f.hostLink("a").Attrs().Index; got != index {
		t.Errorf("attachment link recreated after a maintenance write: %d -> %d", index, got)
	}
	rec, err := auth.Read(ownership.VPCScope(vpcA))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Owner != a.Owner || rec.Pending {
		t.Fatalf("scope after the agent's next pass = %+v, want owned by %q and not pending", rec, a.Owner)
	}

	// A maintenance write that failed part way leaves the scope requiring a
	// snapshot, which the agent's next pass is.
	if err := write(func() error { return errors.New("partial") }); err == nil {
		t.Fatal("failed exclusive write reported success")
	}
	f.reconcile(a)
	f.programmed("a")
	if rec, err = auth.Read(ownership.VPCScope(vpcA)); err != nil || rec.Pending {
		t.Fatalf("scope after the agent's snapshot = %+v, %v; want not pending", rec, err)
	}
}

// TestFailedReleaseIsRetried fails a release, first in the datapath and then
// in the runtime: the attachment is not reported Released, its link and
// datapath rows stay, and a later pass finishes the release.
func TestFailedReleaseIsRetried(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, true)
	f.reconcile(a)
	index := f.hostLink("a").Attrs().Index
	if err := f.client.Delete(context.Background(), f.get("a")); err != nil {
		t.Fatal(err)
	}

	f.dp.failUnregister = 1
	f.attach("b", attB, pod1UID, vpcA, "fd00:aa::2", false)
	if err := a.Reconcile(context.Background()); err == nil {
		t.Fatal("pass with a failed release reported no error")
	}
	if c := f.condition("b", galacticv1alpha1.EdgeAttachmentProgrammed); c != nil && c.Status == metav1.ConditionTrue {
		t.Fatal("reported Programmed from a snapshot that did not complete")
	}
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c != nil {
		t.Fatalf("released after a failed unregister: %+v", c)
	}
	if _, ok := f.dp.table(index); !ok || f.hostLink("a").Attrs().Index != index {
		t.Fatal("link or datapath rows removed after a failed unregister")
	}

	f.pods.down = true
	if err := a.Reconcile(context.Background()); err == nil {
		t.Fatal("pass with an unreachable runtime reported no error")
	}
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c != nil {
		t.Fatalf("released without reaching the pod's runtime: %+v", c)
	}

	if got := f.counter("galactic_edge_foundation_cleanup_failures_total", nil); got != 2 {
		t.Fatalf("cleanup failures counted %v, want 2", got)
	}

	f.pods.down = false
	f.reconcile(a)
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("not released once the failures cleared: %+v", c)
	}
	f.programmed("b")
	if _, ok := f.dp.table(index); ok || len(f.links()) != 1 {
		t.Fatal("release left the link or its rows")
	}
}

// TestScopeOwnership keeps a fenced process fenced, and never takes a scope
// from a writer that is not galactic-edge.
func TestScopeOwnership(t *testing.T) {
	f := newFixture(t)
	old, current := f.agent(), f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, false)
	f.reconcile(current)
	for range 2 {
		if err := old.Reconcile(context.Background()); err == nil {
			t.Fatal("an older process took the scope from a newer one")
		}
	}
	f.reconcile(current)
	f.programmed("a")

	auth, err := ownership.New(f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Claim(ownership.VPCScope(vpcB), "galactic-cni/test"); err != nil {
		t.Fatal(err)
	}
	f.attach("b", attB, pod1UID, vpcB, addr, false)
	if err := current.Reconcile(context.Background()); !errors.Is(err, ownership.ErrNotOwner) {
		t.Fatalf("pass over another writer's scope = %v", err)
	}
	if c := f.condition("b", galacticv1alpha1.EdgeAttachmentProgrammed); c == nil ||
		c.Reason != ReasonOwnershipUnavailable {
		t.Fatalf("attachment in another writer's scope reported %+v", c)
	}
	if rec, _ := auth.Read(ownership.VPCScope(vpcB)); rec.Owner != "galactic-cni/test" || rec.Transitioning {
		t.Fatalf("another writer's scope was taken: %+v", rec)
	}
}

// workerOwnScope gives vpc's scope to a galactic-worker incarnation, as
// Worker's adoption of a node's VPC scope does.
func (f *fixture) workerOwnScope(vpc string) {
	f.t.Helper()
	auth, err := ownership.New(f.stateDir)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := auth.Relinquish(ownership.VPCScope(vpc), func(ownership.Record) bool { return true },
		ownership.WorkerOwnerPrefix+"test"); err != nil {
		f.t.Fatal(err)
	}
}

// TestWorkerOwnedScopeReleases releases a deleted attachment's link, device
// and gate rows from a process without --worker-socket when Galactic Worker
// owns the VPC's scope, reports Released, and fails the process's health
// with a message that names the flag until the scope stops being Worker's.
func TestWorkerOwnedScopeReleases(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, true)
	f.attach("b", attB, pod1UID, vpcA, "fd00:aa::2", false)
	f.reconcile(a)
	f.programmed("a")
	f.programmed("b")
	index := f.hostLink("a").Attrs().Index
	bIndex := f.hostLink("b").Attrs().Index
	if a.Healthy(nil) != nil {
		t.Fatal("a process that owns its scopes is unhealthy")
	}

	f.workerOwnScope(vpcA)
	if err := f.client.Delete(context.Background(), f.get("a")); err != nil {
		t.Fatal(err)
	}
	err := a.Reconcile(context.Background())
	if !errors.Is(err, ownership.ErrNotOwner) || !strings.Contains(err.Error(), "--worker-socket") {
		t.Fatalf("pass over a Worker-owned scope = %v, want ErrNotOwner naming --worker-socket", err)
	}
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("deleted attachment in a Worker-owned scope not released: %+v", c)
	}
	if _, ok := f.dp.table(index); ok {
		t.Fatal("release left the link's datapath rows")
	}
	if len(f.links()) != 1 || f.hostLink("b").Attrs().Index != bIndex {
		t.Fatal("release touched the live attachment's link")
	}
	if _, ok := f.dp.table(bIndex); !ok {
		t.Fatal("release removed the live attachment's datapath rows")
	}
	if c := f.condition("b", galacticv1alpha1.EdgeAttachmentProgrammed); c == nil ||
		c.Reason != ReasonOwnershipUnavailable || !strings.Contains(c.Message, "--worker-socket") {
		t.Fatalf("live attachment in a Worker-owned scope reported %+v", c)
	}
	herr := a.Ready(nil)
	if herr == nil || !strings.Contains(herr.Error(), "--worker-socket") {
		t.Fatalf("readiness with a Worker-owned scope = %v, want an error naming --worker-socket", herr)
	}
	if err := a.Healthy(nil); err != nil {
		t.Fatalf("liveness with a Worker-owned scope = %v, want healthy so the agent is not restarted", err)
	}
}

// TestWorkerOwnedReleaseRemovesRoutedAddress removes a deleted attachment's
// routed address from its VRF table before the attachment reports Released,
// while the scope stays Worker's and its live attachment keeps its address.
func TestWorkerOwnedReleaseRemovesRoutedAddress(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, true)
	f.attach("b", attB, pod1UID, vpcA, "fd00:aa::2", false)
	f.reconcile(a)
	f.programmed("a")
	f.programmed("b")
	f.expectLocal(vpcA, addr+"/128", "fd00:aa::2/128")

	f.workerOwnScope(vpcA)
	if err := f.client.Delete(context.Background(), f.get("a")); err != nil {
		t.Fatal(err)
	}
	if err := a.Reconcile(context.Background()); !errors.Is(err, ownership.ErrNotOwner) {
		t.Fatalf("pass over a Worker-owned scope = %v, want ErrNotOwner", err)
	}
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("deleted attachment not released: %+v", c)
	}
	f.expectLocal(vpcA, "fd00:aa::2/128")
}

// TestWorkerOwnedFailedReleaseRetriesOnce retries a failed release once per
// pass with its attachment, and does not release the same link again as an
// orphan without the attachment and pod.
func TestWorkerOwnedFailedReleaseRetriesOnce(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	f.pod(pod1UID)
	f.attach("a", attA, pod1UID, vpcA, addr, true)
	f.attach("b", attB, pod1UID, vpcA, "fd00:aa::2", false)
	f.reconcile(a)
	f.programmed("a")
	f.programmed("b")
	index := f.hostLink("a").Attrs().Index

	f.workerOwnScope(vpcA)
	if err := f.client.Delete(context.Background(), f.get("a")); err != nil {
		t.Fatal(err)
	}
	f.dp.failUnregister = 2
	if err := a.Reconcile(context.Background()); !errors.Is(err, ownership.ErrNotOwner) {
		t.Fatalf("pass over a Worker-owned scope = %v, want ErrNotOwner", err)
	}
	if got := f.dp.failUnregister; got != 1 {
		t.Fatalf("failed release attempted Unregister %d times in one pass, want 1", 2-got)
	}
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c != nil && c.Status == metav1.ConditionTrue {
		t.Fatalf("attachment whose release failed reported Released: %+v", c)
	}
	if len(f.links()) != 2 {
		t.Fatal("failed release removed the link")
	}
	f.dp.failUnregister = 0
	_ = a.Reconcile(context.Background())
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("retried release not reported: %+v", c)
	}
	if _, ok := f.dp.table(index); ok {
		t.Fatal("retried release left the link's datapath rows")
	}
}

// TestWorkerOwnedReadinessClears clears a Worker-owned scope from the process's
// readiness once the scope stops being Worker's, or has no attachment left.
func TestWorkerOwnedReadinessClears(t *testing.T) {
	a := &Agent{}
	a.setWorkerOwned(ownership.VPCScope(vpcA), true)
	if err := a.Ready(nil); err == nil || !strings.Contains(err.Error(), "--worker-socket") {
		t.Fatalf("readiness with a Worker-owned scope = %v, want an error naming --worker-socket", err)
	}
	a.setWorkerOwned(ownership.VPCScope(vpcA), false)
	if err := a.Ready(nil); err != nil {
		t.Fatalf("readiness after the scope stopped being Worker's = %v", err)
	}
	a.setWorkerOwned(ownership.VPCScope(vpcA), true)
	a.keepWorkerScopes(map[string]bool{vpcB: true})
	if err := a.Ready(nil); err != nil {
		t.Fatalf("readiness after the scope's last attachment went = %v", err)
	}
	a.setWorkerOwned(ownership.VPCScope(vpcA), true)
	if err := a.Healthy(nil); err != nil {
		t.Fatalf("liveness with a Worker-owned scope = %v, want healthy", err)
	}
	a.keepWorkerScopes(map[string]bool{vpcA: true})
	if a.Ready(nil) == nil {
		t.Fatal("readiness cleared while the Worker-owned scope still has an attachment")
	}
}

// TestUnstampedLinkOfAGonePod leaves the pair a provision interrupted before
// stamping creates. While the pod's namespace exists but its sandbox cannot
// be found, the link cannot be proven the attachment's and the release is
// retried; once the namespace is gone, so is the pair, and the release
// completes.
func TestUnstampedLinkOfAGonePod(t *testing.T) {
	f := newFixture(t)
	a := f.agent()
	podPath := f.pod(pod1UID)
	att := f.attach("a", attA, pod1UID, vpcA, addr, false)
	spec, err := desired(att, mtu)
	if err != nil {
		t.Fatal(err)
	}
	host, err := netns.GetFromPath(f.host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	in(t, podPath, func() error {
		return netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: spec.PodLink}, PeerName: spec.HostLink,
			PeerNamespace: netlink.NsFd(int(host)),
		})
	})
	if err := f.client.Delete(context.Background(), f.get("a")); err != nil {
		t.Fatal(err)
	}
	f.pods.set(pod1UID, "")
	if err := a.Reconcile(context.Background()); err == nil {
		t.Fatal("released an unstamped link it could not prove")
	}
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c != nil {
		t.Fatalf("reported released with the link still there: %+v", c)
	}
	if err := netns.DeleteNamed(filepath.Base(podPath)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the pod's link to go with its namespace", func() bool {
		var gone bool
		in(t, f.host, func() error {
			_, err := netlink.LinkByName(spec.HostLink)
			gone = err != nil
			return nil
		})
		return gone
	})
	f.reconcile(a)
	if c := f.condition("a", galacticv1alpha1.EdgeAttachmentReleased); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("not released once the pod's namespace was gone: %+v", c)
	}
}

// eventually polls cond for up to five seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
