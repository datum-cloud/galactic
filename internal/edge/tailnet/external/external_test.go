// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"net/netip"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
)

const (
	testNetwork   = "2001:db8:1::/48"
	topPool       = "2001:db8:1:ffff:ffff:ffff:ffff:ff00/120"
	smallNetwork  = "2001:db8:1::100/120"
	network112    = "2001:db8:1::/112"
	testNamespace = "tenant"
	testService   = "et-office"
	egressPolicy  = "egress"
	svcUID        = "svc-uid"
	reasonPending = galacticv1alpha1.ExternalTailnetReasonPending

	condRegistered = galacticv1alpha1.ExternalTailnetRegistered
	condApproved   = galacticv1alpha1.ExternalTailnetRoutesApproved
	condRoute      = galacticv1alpha1.ExternalTailnetRouteAccepted
	condReady      = galacticv1alpha1.ExternalTailnetReady
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

func TestChoosePool(t *testing.T) {
	for _, tc := range []struct {
		name, network string
		taken         []string
		want          string
	}{
		{name: "top of the network", network: testNetwork, want: topPool},
		{name: "skips taken pools", network: testNetwork,
			taken: []string{topPool, "2001:db8:1:ffff:ffff:ffff:ffff:fe80/121"},
			want:  "2001:db8:1:ffff:ffff:ffff:ffff:fd00/120"},
		{name: "skips a subnet covering the top", network: testNetwork, taken: []string{"2001:db8:1:ffff::/64"},
			want: "2001:db8:1:fffe:ffff:ffff:ffff:ff00/120"},
		{name: "a /64 network", network: "2001:db8:1:5::/64", want: "2001:db8:1:5:ffff:ffff:ffff:ff00/120"},
		{name: "crosses the 64-bit boundary", network: "2001:db8:1:4::/63", taken: []string{"2001:db8:1:5::/64"},
			want: "2001:db8:1:4:ffff:ffff:ffff:ff00/120"},
		{name: "jumps several taken ranges", network: testNetwork,
			taken: []string{"2001:db8:1:ffff::/64", "2001:db8:1:fffe:8000::/65", "2001:db8:1:fffe::/66"},
			want:  "2001:db8:1:fffe:7fff:ffff:ffff:ff00/120"},
		{name: "whole network taken", network: testNetwork, taken: []string{"2001:db8::/32"}},
		{name: "a /120 network is its own pool", network: smallNetwork, want: smallNetwork},
		{name: "a full /120 network", network: smallNetwork, taken: []string{network112}},
		{name: "too small", network: "2001:db8:1::100/121"},
		{name: "every candidate of a /112 taken", network: network112, taken: []string{network112}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ChoosePool(netip.MustParsePrefix(tc.network), prefixes(tc.taken...))
			if tc.want == "" {
				if ok {
					t.Fatalf("got %s, want none", got)
				}
				return
			}
			if !ok || got.String() != tc.want {
				t.Fatalf("got %s %v, want %s", got, ok, tc.want)
			}
		})
	}
}

func testTailnet(advertised ...string) *galacticv1alpha1.ExternalTailnet {
	return &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "office", UID: "et-uid", Generation: 3},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: "vpc", UID: "vpc-uid"},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: "key", Key: KeyCopyDataKey},
			Tags:               []string{"tag:datum"},
			AdvertisedPrefixes: advertised,
		},
	}
}

func TestCheckPrefixes(t *testing.T) {
	networks := prefixes(testNetwork, "2001:db8:9::/64")
	if ref := CheckPrefixes(testTailnet("2001:db8:1:2::/64", "2001:db8:9::/64"), networks); ref != nil {
		t.Fatalf("refused prefixes inside the networks: %v", ref)
	}
	for _, p := range []string{"2001:db8:2::/64", "2001:db8:9::/63", "2001:db8::/32"} {
		ref := CheckPrefixes(testTailnet("2001:db8:1:2::/64", p), networks)
		if ref == nil || ref.Reason != galacticv1alpha1.ExternalTailnetReasonPrefixOutsideVPC ||
			!strings.Contains(ref.Message, p) {
			t.Errorf("%s: got %v, want a PrefixOutsideVPC refusal naming it", p, ref)
		}
	}
}

func TestServiceName(t *testing.T) {
	if got := ServiceName("office"); got != testService {
		t.Fatalf("got %s", got)
	}
	long := strings.Repeat("a", 252)
	got := ServiceName(long)
	if len(got) > 253 || !strings.HasPrefix(got, "et-") || got == ServiceName(long+"b") {
		t.Fatalf("long name gave %q", got)
	}
}

func TestDesiredEdgeService(t *testing.T) {
	et := testTailnet("2001:db8:1:2::/64")
	et.Spec.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{
		EgressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: egressPolicy},
	}
	svc := DesiredEdgeService(et, "tailnet-external", netip.MustParsePrefix(topPool), TailnetPrefix)
	if svc.Name != testService || svc.Namespace != testNamespace || !metav1.IsControlledBy(svc, et) ||
		svc.Spec.ProviderRef.Name != "tailnet-external" || svc.Spec.VPCRef != et.Spec.VPCRef ||
		strings.Join(svc.Spec.Capabilities, ",") != "PacketAccess,PrefixReachability" ||
		strings.Join(svc.Spec.Prefixes, ",") != TailnetPrefix.String() ||
		svc.Spec.ClientPool != topPool ||
		svc.Spec.TrafficPolicy.EgressPolicyRef.Name != egressPolicy {
		t.Fatalf("unexpected EdgeService %+v", svc)
	}

	existing := svc.DeepCopy()
	existing.Spec.ClientPool = ""
	existing.Spec.TrafficPolicy = nil
	if !UpdateEdgeService(existing, svc) || existing.Spec.ClientPool != svc.Spec.ClientPool ||
		existing.Spec.TrafficPolicy.EgressPolicyRef.Name != egressPolicy {
		t.Fatalf("update did not copy the pool and policy: %+v", existing.Spec)
	}
	other := svc.DeepCopy()
	other.Spec.ClientPool = "2001:db8:1::/120"
	if UpdateEdgeService(other, svc) || other.Spec.ClientPool != "2001:db8:1::/120" {
		t.Fatal("update changed a pool already set")
	}
}

func TestKeyCopy(t *testing.T) {
	et := testTailnet()
	want := DesiredKeyCopy(et, "provider", []byte("tskey-1"))
	if want.Name != "etk-et-uid" || want.Namespace != "provider" || want.Labels[LabelUID] != "et-uid" ||
		want.Annotations[AnnotationSource] != "tenant/office" || string(want.Data[KeyCopyDataKey]) != "tskey-1" {
		t.Fatalf("unexpected copy %+v", want)
	}
	have := want.DeepCopy()
	if UpdateKeyCopy(have, want) {
		t.Fatal("an up-to-date copy changed")
	}
	if !UpdateKeyCopy(have, DesiredKeyCopy(et, "provider", []byte("tskey-2"))) ||
		string(have.Data[KeyCopyDataKey]) != "tskey-2" {
		t.Fatal("a rotated key was not copied")
	}
}

func report(instance string,
	mutate func(*galacticv1alpha1.ExternalTailnetReportSpec)) galacticv1alpha1.ExternalTailnetReport {
	r := galacticv1alpha1.ExternalTailnetReport{Spec: galacticv1alpha1.ExternalTailnetReportSpec{
		PodUID: instance, InstanceRef: galacticv1alpha1.EdgeInstanceReference{Name: instance},
		ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: testNamespace, Name: testService, UID: svcUID},
	}}
	if mutate != nil {
		mutate(&r.Spec)
	}
	return r
}

func reports(r ...galacticv1alpha1.ExternalTailnetReport) []galacticv1alpha1.ExternalTailnetReport {
	return r
}

func acceptedRoute(attachment, instance string) *galacticv1alpha1.EdgeRoute {
	return &galacticv1alpha1.EdgeRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "er-x"},
		Status: galacticv1alpha1.EdgeRouteStatus{
			Conditions: []metav1.Condition{{Type: galacticv1alpha1.EdgeRouteAccepted, Status: metav1.ConditionTrue,
				Reason: "Accepted"}},
			Accepted: &galacticv1alpha1.EdgeRouteHolder{Attachment: attachment, Instance: instance, Node: "node-b"},
		},
	}
}

func condition(t *testing.T, st galacticv1alpha1.ExternalTailnetStatus, typ string) metav1.Condition {
	t.Helper()
	c := meta.FindStatusCondition(st.Conditions, typ)
	if c == nil {
		t.Fatalf("no %s condition", typ)
	}
	return *c
}

// expectReason fails unless st's condition typ has reason and, when
// contains is set, a message containing it.
func expectReason(t *testing.T, st galacticv1alpha1.ExternalTailnetStatus, typ, reason, contains string) {
	t.Helper()
	if c := condition(t, st, typ); c.Reason != reason || !strings.Contains(c.Message, contains) {
		t.Errorf("%s: got %+v, want reason %s with %q", typ, c, reason, contains)
	}
}

func TestStatusReady(t *testing.T) {
	st := Status(testTailnet(), Observed{
		ServiceUID: svcUID,
		Reports: reports(
			report("ei-b", func(s *galacticv1alpha1.ExternalTailnetReportSpec) {
				s.Registered, s.RoutesApproved, s.Primary = true, true, true
				s.TailnetAddresses = []string{"fd7a:115c:a1e0::2", "100.64.0.2"}
			}),
			report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) { s.Registered = true }),
		),
		Nodes: map[string]string{"ei-a": "node-a"},
		Route: acceptedRoute("ea-pod-b-"+svcUID, "ei-b"),
	})
	for _, typ := range []string{condRegistered, condApproved, condRoute, condReady} {
		if c := condition(t, st, typ); c.Status != metav1.ConditionTrue || c.ObservedGeneration != 3 {
			t.Errorf("%s: %+v", typ, c)
		}
	}
	if st.ObservedGeneration != 3 || st.TailnetPrefix != TailnetPrefix.String() || len(st.Instances) != 2 {
		t.Fatalf("unexpected status %+v", st)
	}
	a, b := st.Instances[0], st.Instances[1]
	if a.Name != "ei-a" || a.Node != "node-a" || !a.Registered || a.RoutesApproved || a.Primary || a.RouteHolder {
		t.Errorf("instance a: %+v", a)
	}
	if b.Name != "ei-b" || b.Node != "node-b" || !b.RoutesApproved || !b.Primary || !b.RouteHolder ||
		strings.Join(b.TailnetAddresses, ",") != "100.64.0.2,fd7a:115c:a1e0::2" {
		t.Errorf("instance b: %+v", b)
	}
}

func TestStatusPending(t *testing.T) {
	st := Status(testTailnet(), Observed{ServiceUID: svcUID})
	for _, typ := range []string{condRegistered, condApproved, condRoute} {
		if c := condition(t, st, typ); c.Status != metav1.ConditionFalse || c.Reason != reasonPending {
			t.Errorf("%s: %+v", typ, c)
		}
	}
	if c := condition(t, st, condReady); c.Reason != "NotReady" || !strings.HasPrefix(c.Message, "Registered is Pending") {
		t.Errorf("Ready: %+v", c)
	}
}

func TestStatusRegistration(t *testing.T) {
	et := testTailnet()
	rejected := Status(et, Observed{ServiceUID: svcUID, Reports: reports(
		report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) {
			s.Rejection = galacticv1alpha1.ExternalTailnetReportCredentialsRejected
		}),
	)})
	expectReason(t, rejected, condRegistered, "CredentialsRejected", "ei-a")

	missing := Status(et, Observed{ServiceUID: svcUID, KeyMissing: "Secret key does not exist"})
	expectReason(t, missing, condRegistered, "AuthKeyNotFound", "Secret key does not exist")

	unapproved := Status(et, Observed{ServiceUID: svcUID, Reports: reports(
		report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) { s.Registered = true }),
	)})
	expectReason(t, unapproved, condApproved, "NotApproved", "")
}

func TestStatusRoute(t *testing.T) {
	et := testTailnet()
	other := Status(et, Observed{ServiceUID: svcUID, Route: acceptedRoute("ea-pod-b-other", "ei-b")})
	expectReason(t, other, condRoute, reasonPending, "")
	if len(other.Instances) != 0 {
		t.Errorf("listed another service's holder: %+v", other.Instances)
	}

	overlap := Status(et, Observed{ServiceUID: svcUID, Attachments: []galacticv1alpha1.EdgeAttachment{{
		ObjectMeta: metav1.ObjectMeta{Name: "ea-pod-a-" + svcUID},
		Status: galacticv1alpha1.EdgeAttachmentStatus{Conditions: []metav1.Condition{{
			Type: "Admitted", Status: metav1.ConditionFalse, Reason: string(admission.PrefixConflict),
			Message: "granted prefix overlaps EdgeService et-first's fd7a:115c:a1e0::/48",
		}}},
	}}})
	expectReason(t, overlap, condRoute, "AddressOverlap", "et-first")
}

// TestStatusNoPrimary: RouteAccepted reports NoPrimary while instances have
// reported and the tailnet made none of them primary, and Pending while one
// is primary but core has not accepted its claim.
func TestStatusNoPrimary(t *testing.T) {
	et := testTailnet()
	registered := func(primary bool) func(*galacticv1alpha1.ExternalTailnetReportSpec) {
		return func(s *galacticv1alpha1.ExternalTailnetReportSpec) {
			s.Registered, s.RoutesApproved, s.Primary = true, true, primary
		}
	}
	none := Status(et, Observed{ServiceUID: svcUID, Reports: reports(
		report("ei-a", registered(false)), report("ei-b", registered(false)),
	)})
	expectReason(t, none, condRoute, galacticv1alpha1.ExternalTailnetReasonNoPrimary, "primary subnet router")
	expectReason(t, none, condReady, "NotReady", "RouteAccepted is NoPrimary")

	// A report of primary from an instance that is not registered is stale.
	stale := Status(et, Observed{ServiceUID: svcUID, Reports: reports(
		report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) { s.Primary = true }),
	)})
	expectReason(t, stale, condRoute, galacticv1alpha1.ExternalTailnetReasonNoPrimary, "")

	waiting := Status(et, Observed{ServiceUID: svcUID, Reports: reports(
		report("ei-a", registered(false)), report("ei-b", registered(true)),
	)})
	expectReason(t, waiting, condRoute, reasonPending, "")
}

func TestStatusRefused(t *testing.T) {
	st := Status(testTailnet(), Observed{Refusal: refuse("PrefixOutsideVPC", "outside")})
	expectReason(t, st, condReady, "PrefixOutsideVPC", "outside")
	if st.TailnetPrefix != "" || st.Instances != nil {
		t.Errorf("a refused link reported a prefix or instances: %+v", st)
	}
}

func TestStatusKeepsTransitionTimes(t *testing.T) {
	et := testTailnet()
	first := Status(et, Observed{ServiceUID: svcUID})
	old := metav1.NewTime(condition(t, first, condReady).LastTransitionTime.Add(-3600e9))
	for i := range first.Conditions {
		first.Conditions[i].LastTransitionTime = old
	}
	again := et.DeepCopy()
	again.Status = first
	if c := condition(t, Status(again, Observed{ServiceUID: svcUID}), condReady); !c.LastTransitionTime.Equal(&old) {
		t.Errorf("transition time moved: %v", c.LastTransitionTime)
	}
}

// TestTailnetChanged covers the events that reach the reconciler: a spec
// change, and deletion even when generation is unchanged.
func TestTailnetChanged(t *testing.T) {
	old := &galacticv1alpha1.ExternalTailnet{ObjectMeta: metav1.ObjectMeta{Name: "office", Generation: 1}}
	now := metav1.Now()
	cases := []struct {
		name   string
		mutate func(*galacticv1alpha1.ExternalTailnet)
		want   bool
	}{
		{"status only", func(et *galacticv1alpha1.ExternalTailnet) { et.ResourceVersion = "2" }, false},
		{"spec change", func(et *galacticv1alpha1.ExternalTailnet) { et.Generation = 2 }, true},
		{"deleting", func(et *galacticv1alpha1.ExternalTailnet) { et.DeletionTimestamp = &now }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := old.DeepCopy()
			tc.mutate(next)
			if got := tailnetChanged().Update(event.UpdateEvent{ObjectOld: old, ObjectNew: next}); got != tc.want {
				t.Fatalf("Update admitted = %v, want %v", got, tc.want)
			}
		})
	}
}
