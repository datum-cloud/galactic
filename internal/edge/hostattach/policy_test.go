// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package hostattach

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attachreg"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tpmap"
	"go.datum.net/galactic/internal/plumbing/vrf"
	"go.datum.net/galactic/internal/trafficpolicy"
	"go.datum.net/galactic/internal/trafficpolicy/node"
)

const (
	policyNode     = "node-x"
	policyProvider = "connect"
	providerNS     = "provider"
	tenantA        = "tenant-a"
	tenantB        = "tenant-b"
	tenantService  = "svc"
)

// policyFixture is node X's datapath enforcing traffic policy, with each
// attachment link registered by galactic-edge's registration and its
// snapshots published by galactic-router's EdgeAttachment reconciler, from
// the EdgeServices and TrafficPolicies of two tenants whose VPCs reuse every
// address.
type policyFixture struct {
	*datapathFixture
	c    client.Client
	r    *node.Reconciler
	maps *tpmap.Maps
	// links maps each attachment's name to its host link's ifindex.
	links map[string]uint32
}

func newPolicyFixture(t *testing.T) *policyFixture {
	t.Helper()
	f := &policyFixture{datapathFixture: newDatapathFixture(t), links: map[string]uint32{}}
	maps, err := tpmap.OpenPinned(f.pinDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(maps.Close)
	f.maps = maps
	// What galactic-cni does on a node with policy enforced, and what it and
	// galactic-router leave on X's ordinary workloads: a row each, bound to a
	// policy that admits everything, so only the attachments' policies decide.
	enforce := tpmap.State{Mode: tpmap.ModeEnforce, Mark: config.DefaultPolicyMark, Capable: true}
	if err := maps.SetState(enforce); err != nil {
		t.Fatal(err)
	}
	all, err := trafficpolicy.Compile(trafficpolicy.Policy{Rules: []trafficpolicy.Rule{{Name: "all", Allow: true}}})
	if err != nil {
		t.Fatal(err)
	}
	row := uint32(0)
	for ifindex, key := range f.hostKeys {
		if !strings.HasSuffix(key, "/"+dpWorkloadAtt) {
			continue
		}
		token, err := tpmap.NewPolicyToken()
		if err != nil {
			t.Fatal(err)
		}
		if err := maps.PutInterface(ifindex, token, tpmap.KindTenant); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []uint32{tpmap.DirIngress, tpmap.DirEgress} {
			if err := maps.Publish(ifindex, dir, token, row, all); err != nil {
				t.Fatal(err)
			}
			row++
		}
	}

	scheme := runtime.NewScheme()
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	var objs []client.Object
	for _, s := range []struct{ ns, vpc string }{{tenantA, vpcA}, {tenantB, vpcB}} {
		objs = append(objs, &galacticv1alpha1.EdgeService{
			ObjectMeta: metav1.ObjectMeta{Name: tenantService, Namespace: s.ns, UID: types.UID("svc-" + s.ns)},
			Spec: galacticv1alpha1.EdgeServiceSpec{
				ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: policyProvider},
				VPCRef:      galacticv1alpha1.EdgeVPCReference{Name: s.vpc, UID: "vpc-" + s.ns},
			},
		})
	}
	for _, a := range []struct{ name, key, tenant string }{
		{"pod1-a", pod1A, tenantA}, {"pod1-b", pod1B, tenantB}, {"pod3-a", pod3A, tenantA},
	} {
		att := f.atts[a.key]
		f.links[a.name] = uint32(f.results[a.key].HostIndex) //nolint:gosec // a kernel ifindex
		// galactic-edge registers the link before it comes up; the
		// fixture's links are up already, which this test does not rely on.
		f.x.do(t, func() error {
			table, err := vrf.TableID(map[string]string{vrfA: vpcA, vrfB: vpcB}[att.HostVRF])
			if err != nil {
				return err
			}
			return attachreg.RegisterHostLink(f.pinDir, table, f.links[a.name], att.HostLink, att.Address)
		})
		objs = append(objs, &galacticv1alpha1.EdgeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: a.name, Namespace: providerNS, UID: types.UID("uid-" + a.name)},
			Spec: galacticv1alpha1.EdgeAttachmentSpec{
				ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: policyProvider},
				ServiceRef: galacticv1alpha1.EdgeServiceReference{
					Namespace: a.tenant, Name: tenantService, UID: "svc-" + a.tenant,
				},
			},
			Status: galacticv1alpha1.EdgeAttachmentStatus{
				NodeName: policyNode, HostLink: att.HostLink, Address: att.Address.String(),
				Conditions: []metav1.Condition{{
					Type: galacticv1alpha1.EdgeAttachmentAdmitted, Status: metav1.ConditionTrue, Reason: "Admitted",
				}},
			},
		})
	}
	f.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	f.r = &node.Reconciler{Client: f.c, NodeName: policyNode, PinDir: f.pinDir}
	return f
}

// reconcile runs galactic-router's EdgeAttachment reconcile for each named
// attachment in node X's namespace, as galactic-router runs there.
func (f *policyFixture) reconcile(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		f.x.do(t, func() error {
			_, err := f.r.ReconcileEdge(context.Background(),
				ctrl.Request{NamespacedName: types.NamespacedName{Namespace: providerNS, Name: name}})
			return err
		})
	}
}

// setPolicy creates or replaces TrafficPolicy name in ns with rules, a JSON
// array.
func (f *policyFixture) setPolicy(t *testing.T, ns, name, rules string) {
	t.Helper()
	ctx := context.Background()
	p := &galacticv1alpha1.TrafficPolicy{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	exists := f.c.Get(ctx, client.ObjectKeyFromObject(p), p) == nil
	p.Spec = galacticv1alpha1.TrafficPolicySpec{}
	if err := json.Unmarshal([]byte(`{"rules":`+rules+`}`), &p.Spec); err != nil {
		t.Fatal(err)
	}
	var err error
	if exists {
		p.Generation++
		err = f.c.Update(ctx, p)
	} else {
		p.UID, p.Generation = types.UID(fmt.Sprintf("%s-%s-uid", ns, name)), 1
		err = f.c.Create(ctx, p)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// bind sets the policies tenant's EdgeService selects.
func (f *policyFixture) bind(t *testing.T, tenant, ingress, egress string) {
	t.Helper()
	ctx := context.Background()
	var svc galacticv1alpha1.EdgeService
	if err := f.c.Get(ctx, client.ObjectKey{Namespace: tenant, Name: tenantService}, &svc); err != nil {
		t.Fatal(err)
	}
	svc.Spec.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{}
	if ingress != "" {
		svc.Spec.TrafficPolicy.IngressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: ingress}
	}
	if egress != "" {
		svc.Spec.TrafficPolicy.EgressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: egress}
	}
	if err := f.c.Update(ctx, &svc); err != nil {
		t.Fatal(err)
	}
}

// unavailable is the link's count of packets denied on their way to the
// attachment for want of a bound policy.
func (f *policyFixture) unavailable(t *testing.T, link uint32) uint64 {
	t.Helper()
	return f.fallback(t, link, tpmap.ReasonPolicyUnavailable)
}

// fallback is the link's count of packets denied on their way to the
// attachment without a winning rule, for reason.
func (f *policyFixture) fallback(t *testing.T, link uint32, reason uint8) uint64 {
	t.Helper()
	var row prog.UsidTpIfaceValue
	if err := f.maps.Interfaces.Lookup(link, &row); err != nil {
		t.Fatalf("policy row of ifindex %d: %v", link, err)
	}
	pkts, _, err := f.maps.FallbackCounter(link, row.PolicyToken, tpmap.DirIngress, reason)
	if err != nil {
		t.Fatal(err)
	}
	return pkts
}

// withinHostSlack reports whether got, the growth of a counter that denies
// everything sent to a link, accounts for each of sent packets with at most
// two more. The node itself sends the link multicast listener reports, which
// such a counter also denies and counts.
func withinHostSlack(got, sent uint64) bool {
	return got >= sent && got <= sent+2
}

// denyHits is the packet count of the counter row of model's first rule in
// the ingress snapshot bound to link. model is the policy the reconciler
// installs there. The reconciler rewrites each entry's rule index to the
// counter row it allocated, so the row is found by matching what model
// compiles to against the snapshot, as the reconciler itself does when it
// adopts one. It fails the test unless the snapshot holds exactly model and
// its first rule denies.
func (f *policyFixture) denyHits(t *testing.T, link uint32, model trafficpolicy.Policy) uint64 {
	t.Helper()
	if len(model.Rules) == 0 || model.Rules[0].Allow {
		t.Fatalf("the first rule of %+v does not deny", model)
	}
	entries, err := trafficpolicy.Compile(model)
	if err != nil {
		t.Fatal(err)
	}
	snap, ok, err := f.maps.ReadSnapshot(link, tpmap.DirIngress)
	if err != nil || !ok {
		t.Fatalf("ingress snapshot of ifindex %d = %v, %v", link, ok, err)
	}
	rows, ok := node.RuleRows(entries, snap, len(model.Rules))
	if !ok || rows[0] == node.NoRow {
		t.Fatalf("ingress snapshot of ifindex %d does not hold the expected policy's first rule (rows %v, %v)",
			link, rows, ok)
	}
	pkts, _, err := f.maps.RuleCounter(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	return pkts
}

// policyModel is the model the reconciler installs for a TrafficPolicy with
// rules, a JSON array.
func policyModel(t *testing.T, rules string) trafficpolicy.Policy {
	t.Helper()
	var spec galacticv1alpha1.TrafficPolicySpec
	if err := json.Unmarshal([]byte(`{"rules":`+rules+`}`), &spec); err != nil {
		t.Fatal(err)
	}
	model, errs := trafficpolicy.FromAPI(spec, field.NewPath("spec"))
	if len(errs) > 0 {
		t.Fatal(errs.ToAggregate())
	}
	return model
}

var (
	remoteCIDR = remoteWorkloadAddr.String() + "/128"
	inboundTCP = fmt.Sprintf(`[{"name":"tcp","action":"Allow","match":{"protocol":"TCP",`+
		`"sourceCIDRs":[%q],"destinationCIDRs":["fd00:aa::1/128"],"destinationPorts":[{"start":%d,"end":%d}]}}]`,
		remoteCIDR, podPort, podPort)
	outboundTCP = fmt.Sprintf(`[{"name":"tcp","action":"Allow","match":{"protocol":"TCP",`+
		`"sourceCIDRs":["fd00:aa::1/128"],"destinationCIDRs":[%q],"sourcePorts":[{"start":%d,"end":%d}]}}]`,
		remoteCIDR, podPort, podPort)
	echoRequest = `[{"name":"echo","action":"Allow","match":{"protocol":"ICMPv6","icmp":{"type":128}}}]`
	echoReply   = `[{"name":"echo","action":"Allow","match":{"protocol":"ICMPv6","icmp":{"type":129}}}]`
	denyEcho    = `[{"name":"no-echo","action":"Deny","match":{"protocol":"ICMPv6","icmp":{"type":128}}}]`
	allowAll    = `[{"name":"all","action":"Allow"}]`
)

// TestHostAttachmentTrafficPolicy enforces gVPC traffic policy on host-owned
// attachment links on a real kernel, through what production runs: the
// registration galactic-edge performs writes each link's policy row and
// attaches its programs, and galactic-router's EdgeAttachment reconciler binds
// the policies each attachment's EdgeService selects, in both directions, as
// they change under live traffic. VPC A and VPC B reuse every address, so
// every check is also one of tenant isolation.
func TestHostAttachmentTrafficPolicy(t *testing.T) {
	requireRoot(t)
	f := newPolicyFixture(t)
	socket := f.links["pod1-a"]
	dst := netip.MustParseAddrPort("[fd00:aa::1]:8000")
	attAddr := dst.Addr()

	t.Run("RegisteredLinkDeniesUntilBound", func(t *testing.T) {
		before := f.unavailable(t, socket)
		if _, err := dialIdentity(f.wlYA, "", dst); err == nil {
			t.Fatal("dial to an attachment with no policy bound succeeded")
		}
		if got := f.unavailable(t, socket); got <= before {
			t.Fatalf("policy_unavailable ingress count %d -> %d, want it to grow", before, got)
		}
	})

	t.Run("ServiceWithoutPolicyDeniesEverything", func(t *testing.T) {
		f.reconcile(t, "pod1-a", "pod1-b", "pod3-a")
		for _, dir := range []uint32{tpmap.DirIngress, tpmap.DirEgress} {
			if _, ok, err := f.maps.ReadSnapshot(socket, dir); err != nil || !ok {
				t.Fatalf("direction %d: no snapshot bound (%v)", dir, err)
			}
		}
		if _, err := dialIdentity(f.wlYA, "", dst); err == nil {
			t.Fatal("dial succeeded under the built-in default")
		}
		if err := ping(f.wlYA, siteHost, 128); !errors.Is(err, errNoReply) {
			t.Fatalf("ping to the packet attachment's site under the built-in default = %v, want no reply", err)
		}
	})

	t.Run("ServicePolicyAdmitsBothDirections", func(t *testing.T) {
		f.setPolicy(t, tenantA, "inbound", inboundTCP)
		f.setPolicy(t, tenantA, "outbound", outboundTCP)
		f.bind(t, tenantA, "inbound", "outbound")
		f.reconcile(t, "pod1-a")
		expectIdentity(t, f.wlYA, "", dst, "pod1-A")
		// Each direction is needed: the reply alone is denied.
		f.bind(t, tenantA, "inbound", "")
		f.reconcile(t, "pod1-a")
		if _, err := dialIdentity(f.wlYA, "", dst); err == nil {
			t.Fatal("dial succeeded with the attachment's replies denied")
		}
		f.bind(t, tenantA, "", "outbound")
		f.reconcile(t, "pod1-a")
		if _, err := dialIdentity(f.wlYA, "", dst); err == nil {
			t.Fatal("dial succeeded with requests to the attachment denied")
		}
		f.bind(t, tenantA, "inbound", "outbound")
		f.reconcile(t, "pod1-a")
		expectIdentity(t, f.wlYA, "", dst, "pod1-A")
	})

	t.Run("OverlappingTenantStaysIsolated", func(t *testing.T) { f.testOverlappingTenantStaysIsolated(t, dst) })

	t.Run("UpdateUnderLiveTraffic", func(t *testing.T) { f.testUpdateUnderLiveTraffic(t, dst) })

	t.Run("MissingPolicyDeniesAllButLinkOperations", func(t *testing.T) {
		f.setPolicy(t, tenantA, "inbound", inboundTCP)
		f.setPolicy(t, tenantA, "outbound", outboundTCP)
		f.reconcile(t, "pod1-a")
		expectIdentity(t, f.wlYA, "", dst, "pod1-A")
		if err := f.c.Delete(context.Background(), &galacticv1alpha1.TrafficPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "inbound", Namespace: tenantA},
		}); err != nil {
			t.Fatal(err)
		}
		f.reconcile(t, "pod1-a")
		if _, ok, err := f.maps.ReadSnapshot(socket, tpmap.DirIngress); err != nil || ok {
			t.Fatalf("ingress still bound after its policy was deleted (%v)", err)
		}
		before := f.unavailable(t, socket)
		if _, err := dialIdentity(f.wlYA, "", dst); err == nil {
			t.Fatal("dial succeeded with the ingress policy missing")
		}
		if got := f.unavailable(t, socket); got <= before {
			t.Fatalf("policy_unavailable ingress count %d -> %d, want it to grow", before, got)
		}

		// Neighbor discovery is a link operation, outside the rules: with
		// the node's entry for the attachment gone, a same-node workload's
		// packet makes the node resolve it again, its solicitation passing
		// the link's ingress check and the pod's advertisement, sent from
		// the attachment's own address, its egress check.
		link := f.atts[pod1A].HostLink
		f.x.do(t, func() error {
			l, err := netlink.LinkByName(link)
			if err != nil {
				return err
			}
			return netlink.NeighDel(&netlink.Neigh{LinkIndex: l.Attrs().Index, Family: unix.AF_INET6,
				IP: attAddr.AsSlice()})
		})
		if err := ping(f.wlXA, attAddr, 128); !errors.Is(err, errNoReply) {
			t.Fatalf("ping with the ingress policy missing = %v, want no reply", err)
		}
		resolved := false
		for range 20 {
			state, ok := neighborsOn(t, f.x, link)[attAddr]
			if ok && state&(netlink.NUD_REACHABLE|netlink.NUD_STALE|netlink.NUD_DELAY|netlink.NUD_PROBE) != 0 {
				resolved = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !resolved {
			t.Fatalf("the node did not resolve %s on %s: %v", attAddr, link, neighborsOn(t, f.x, link))
		}
	})
}

// testOverlappingTenantStaysIsolated dials tenant B's attachment, which has
// tenant A's address dst, from a client with tenant A's client's address. It
// checks each denied SYN is counted against tenant B's link and that none
// reaches the attachment, while tenant A's admitted connection does.
func (f *policyFixture) testOverlappingTenantStaysIsolated(t *testing.T, dst netip.AddrPort) {
	linkB := f.links["pod1-b"]
	podA, podB := f.atts[pod1A].PodLink, f.atts[pod1B].PodLink
	arrivals := watchFlow(t, f.pods["pod1"], false, tcpTo(dst, false), podA, podB)
	syns := watchFlow(t, f.wlYB, true, tcpTo(dst, true), podEth0)
	// VPC B's attachment has the same address as A's and is reached
	// from a client with the same address as A's, but its service
	// selects nothing, so the built-in default's one rule denies each
	// of the client's SYNs.
	deny := trafficpolicy.Default()
	hits := f.denyHits(t, linkB, deny)
	if _, err := dialIdentity(f.wlYB, "", dst); err == nil {
		t.Fatal("tenant B's attachment admitted traffic under tenant A's policy")
	}
	sent := syns.counts(t)[podEth0]
	if sent == 0 {
		t.Fatal("tenant B's client sent no SYN")
	}
	// The deny-all rule also denies what the node sends the link, such as
	// its multicast listener reports, so allow a little more than the SYNs.
	if got := f.denyHits(t, linkB, deny) - hits; !withinHostSlack(got, sent) {
		t.Errorf("default deny rule hits grew by %d for %d SYNs sent, want %d to %d", got, sent, sent, sent+2)
	}
	// Tenant B naming tenant A's policies, and the provider holding
	// policies of those names that admit everything, grant nothing:
	// a service's references resolve only in its own namespace.
	f.setPolicy(t, providerNS, "inbound", allowAll)
	f.setPolicy(t, providerNS, "outbound", allowAll)
	f.bind(t, tenantB, "inbound", "outbound")
	f.reconcile(t, "pod1-b")
	for _, dir := range []uint32{tpmap.DirIngress, tpmap.DirEgress} {
		if _, ok, err := f.maps.ReadSnapshot(linkB, dir); err != nil || ok {
			t.Fatalf("tenant B direction %d bound to a policy outside its namespace (%v)", dir, err)
		}
	}
	unavailable := f.unavailable(t, linkB)
	if _, err := dialIdentity(f.wlYB, "", dst); err == nil {
		t.Fatal("tenant B's attachment admitted traffic through another namespace's policy")
	}
	sent = syns.counts(t)[podEth0] - sent
	if got := f.unavailable(t, linkB) - unavailable; !withinHostSlack(got, sent) {
		t.Errorf("policy_unavailable ingress count grew by %d for %d SYNs sent, want %d to %d", got, sent, sent,
			sent+2)
	}
	expectIdentity(t, f.wlYA, "", dst, "pod1-A")
	// The capture at the destination saw tenant A's admitted
	// connection, and none of the segments denied to tenant B.
	got := arrivals.counts(t)
	if got[podB] != 0 {
		t.Errorf("%d of tenant B's denied TCP segments reached %s", got[podB], podB)
	}
	if got[podA] == 0 {
		t.Errorf("control: the capture saw none of tenant A's admitted segments on %s", podA)
	}
}

// testUpdateUnderLiveTraffic replaces tenant A's ingress policy under a live
// echo stream to dst, first with one that has no rule for the echoes and then
// with one whose rule denies them. It checks each denial takes effect and is
// counted, by the no_match fallback and by the denying rule, and that no
// denied echo reaches the attachment.
func (f *policyFixture) testUpdateUnderLiveTraffic(t *testing.T, dst netip.AddrPort) {
	socket, attAddr := f.links["pod1-a"], dst.Addr()
	f.setPolicy(t, tenantA, "inbound", echoRequest)
	f.setPolicy(t, tenantA, "outbound", echoReply)
	f.reconcile(t, "pod1-a")
	p := startPinger(f.wlYA, attAddr)
	defer p.stop()
	p.waitAnswered(t, time.Now(), "echo allowed both ways")

	// A policy that only admits TCP has no rule for the echoes: each is
	// denied for want of a match.
	f.setPolicy(t, tenantA, "inbound", inboundTCP)
	f.reconcile(t, "pod1-a")
	noMatch := f.fallback(t, socket, tpmap.ReasonNoMatch)
	unmatched := time.Now()
	time.Sleep(time.Second)
	if n := p.answeredAfter(unmatched); n != 0 {
		t.Fatalf("%d echoes sent after the TCP-only policy was published were answered", n)
	}
	if n := p.sentAfter(unmatched); n < 5 {
		t.Fatalf("only %d echoes sent after the TCP-only policy, want a live stream", n)
	}
	if got := f.fallback(t, socket, tpmap.ReasonNoMatch) - noMatch; got < 1 {
		t.Errorf("no_match ingress count did not grow while echoes matched no rule")
	}
	f.setPolicy(t, tenantA, "inbound", echoRequest)
	f.reconcile(t, "pod1-a")
	p.waitAnswered(t, time.Now(), "echo allowed after the TCP-only policy")

	// An explicit deny rule counts each echo it denies.
	deny := policyModel(t, denyEcho)
	f.setPolicy(t, tenantA, "inbound", denyEcho)
	f.reconcile(t, "pod1-a")
	hits := f.denyHits(t, socket, deny)
	denied := time.Now()
	time.Sleep(time.Second)
	if n := p.answeredAfter(denied); n != 0 {
		t.Fatalf("%d echoes sent after the deny was published were answered", n)
	}
	if n := p.sentAfter(denied); n < 5 {
		t.Fatalf("only %d echoes sent after the deny, want a live stream", n)
	}
	// Every echo the pinger has recorded was evaluated, so the rule
	// counts at least those. It counts at most two more: the echo in
	// flight when hits was read, and the one in flight now.
	low := p.sentAfter(denied)
	got := f.denyHits(t, socket, deny) - hits
	high := p.sentAfter(denied) + 2
	if got < uint64(low) || got > uint64(high) { //nolint:gosec // small non-negative counts
		t.Errorf("deny rule hits grew by %d under live traffic, want %d to %d", got, low, high)
	}

	f.setPolicy(t, tenantA, "inbound", echoRequest)
	f.reconcile(t, "pod1-a")
	p.waitAnswered(t, time.Now(), "echo allowed again")
	p.stop()

	// With the stream stopped, a burst of denied echoes is counted
	// exactly, and a capture on the attachment's pod link sees none of
	// them but every echo of an admitted burst after it.
	podA := f.atts[pod1A].PodLink
	arrivals := watchFlow(t, f.pods["pod1"], false, echoRequestTo(attAddr), podA)
	const burst = 5
	f.setPolicy(t, tenantA, "inbound", denyEcho)
	f.reconcile(t, "pod1-a")
	hits = f.denyHits(t, socket, deny)
	for i := range burst {
		if err := probe(f.wlYA, attAddr, 200*time.Millisecond); !errors.Is(err, errNoReply) {
			t.Fatalf("denied echo %d = %v, want no reply", i, err)
		}
	}
	if got := f.denyHits(t, socket, deny) - hits; got != burst {
		t.Errorf("deny rule hits grew by %d for %d denied echoes", got, burst)
	}
	if n := arrivals.counts(t)[podA]; n != 0 {
		t.Errorf("%d denied echo requests reached %s", n, podA)
	}
	f.setPolicy(t, tenantA, "inbound", echoRequest)
	f.reconcile(t, "pod1-a")
	for i := range burst {
		if err := probe(f.wlYA, attAddr, 2*time.Second); err != nil {
			t.Fatalf("control: admitted echo %d = %v", i, err)
		}
	}
	if n := arrivals.counts(t)[podA]; n != burst {
		t.Errorf("control: the capture saw %d of %d admitted echo requests on %s", n, burst, podA)
	}
}

// pinger sends one echo request every 50 ms from n to dst and records when
// each was sent and whether it was answered.
type pinger struct {
	mu      sync.Mutex
	sent    []time.Time
	ok      []bool
	done    chan struct{}
	ended   chan struct{}
	stopped sync.Once
}

func startPinger(n testNS, dst netip.Addr) *pinger {
	p := &pinger{done: make(chan struct{}), ended: make(chan struct{})}
	go func() {
		defer close(p.ended)
		for {
			select {
			case <-p.done:
				return
			default:
			}
			at := time.Now()
			err := probe(n, dst, 50*time.Millisecond)
			p.mu.Lock()
			p.sent, p.ok = append(p.sent, at), append(p.ok, err == nil)
			p.mu.Unlock()
		}
	}()
	return p
}

// stop ends the stream once every echo sent has been answered or timed out.
// Calling it again does nothing.
func (p *pinger) stop() {
	p.stopped.Do(func() { close(p.done) })
	<-p.ended
}

func (p *pinger) answeredAfter(t0 time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for i, at := range p.sent {
		if at.After(t0) && p.ok[i] {
			n++
		}
	}
	return n
}

func (p *pinger) sentAfter(t0 time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, at := range p.sent {
		if at.After(t0) {
			n++
		}
	}
	return n
}

func (p *pinger) waitAnswered(t *testing.T, t0 time.Time, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for p.answeredAfter(t0) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%s: no echo sent after %s was answered", what, t0.Format(time.RFC3339Nano))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// flowWatch counts, per link of one namespace, the IPv6 packets of one flow
// that the link received, or with outgoing set, transmitted. Packets queue on
// its socket until counts reads them, so a count never lags a packet that has
// already crossed the link, and counts fails the test if the socket dropped
// any.
type flowWatch struct {
	fd       int
	outgoing bool
	match    func(pkt []byte) bool
	links    map[int]string
	seen     map[string]uint64
}

// watchFlow starts capturing, inside n, the packets on links that match
// reports true for. The capture ends with the test.
func watchFlow(t *testing.T, n testNS, outgoing bool, match func(pkt []byte) bool, links ...string) *flowWatch {
	t.Helper()
	w := &flowWatch{fd: -1, outgoing: outgoing, match: match, links: map[int]string{}, seen: map[string]uint64{}}
	// Transmitted packets reach only ETH_P_ALL packet sockets, so IPv6 is
	// filtered in counts.
	proto := int(htons(unix.ETH_P_ALL))
	n.do(t, func() error {
		for _, name := range links {
			l, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}
			w.links[l.Attrs().Index] = name
		}
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, proto)
		if err != nil {
			return err
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(proto)}); err != nil {
			_ = unix.Close(fd)
			return err
		}
		w.fd = fd
		return nil
	})
	t.Cleanup(func() { _ = unix.Close(w.fd) })
	return w
}

// counts reads every packet captured so far and returns the running count of
// matching packets on each watched link.
func (w *flowWatch) counts(t *testing.T) map[string]uint64 {
	t.Helper()
	buf := make([]byte, 65536)
	for {
		n, from, err := unix.Recvfrom(w.fd, buf, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatalf("read capture: %v", err)
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || ll.Protocol != htons(unix.ETH_P_IPV6) || (ll.Pkttype == unix.PACKET_OUTGOING) != w.outgoing {
			continue
		}
		if name, ok := w.links[ll.Ifindex]; ok && w.match(buf[:n]) {
			w.seen[name]++
		}
	}
	// A packet the socket dropped could be one the caller expects never to
	// arrive, so a lossy capture proves nothing. Reading the statistics
	// resets them.
	stats, err := unix.GetsockoptTpacketStats(w.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		t.Fatalf("read capture statistics: %v", err)
	}
	if stats.Drops != 0 {
		t.Fatalf("the capture dropped %d packets", stats.Drops)
	}
	out := make(map[string]uint64, len(w.seen))
	for k, v := range w.seen {
		out[k] = v
	}
	return out
}

// ip6To reports whether pkt is an IPv6 packet to dst whose next header, with
// no extension headers, is proto, and returns its payload.
func ip6To(pkt []byte, dst netip.Addr, proto uint8) ([]byte, bool) {
	if len(pkt) < 40 || pkt[0]>>4 != 6 || pkt[6] != proto {
		return nil, false
	}
	if a, ok := netip.AddrFromSlice(pkt[24:40]); !ok || a != dst {
		return nil, false
	}
	return pkt[40:], true
}

// tcpTo matches TCP segments to dst, or with synOnly set, only those with
// SYN set.
func tcpTo(dst netip.AddrPort, synOnly bool) func([]byte) bool {
	return func(pkt []byte) bool {
		tcp, ok := ip6To(pkt, dst.Addr(), unix.IPPROTO_TCP)
		if !ok || len(tcp) < 20 || binary.BigEndian.Uint16(tcp[2:4]) != dst.Port() {
			return false
		}
		return !synOnly || tcp[13]&0x02 != 0
	}
}

// echoRequestTo matches ICMPv6 echo requests to dst.
func echoRequestTo(dst netip.Addr) func([]byte) bool {
	return func(pkt []byte) bool {
		icmp6, ok := ip6To(pkt, dst, unix.IPPROTO_ICMPV6)
		return ok && len(icmp6) >= 8 && icmp6[0] == 128
	}
}
