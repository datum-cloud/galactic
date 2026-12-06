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

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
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
		{name: "top of the network", network: "2001:db8:1::/48", want: "2001:db8:1:ffff:ffff:ffff:ffff:ff00/120"},
		{name: "skips taken pools", network: "2001:db8:1::/48",
			taken: []string{"2001:db8:1:ffff:ffff:ffff:ffff:ff00/120", "2001:db8:1:ffff:ffff:ffff:ffff:fe80/121"},
			want:  "2001:db8:1:ffff:ffff:ffff:ffff:fd00/120"},
		{name: "skips a subnet covering the top", network: "2001:db8:1::/48", taken: []string{"2001:db8:1:ffff::/64"},
			want: "2001:db8:1:fffe:ffff:ffff:ffff:ff00/120"},
		{name: "a /64 network", network: "2001:db8:1:5::/64", want: "2001:db8:1:5:ffff:ffff:ffff:ff00/120"},
		{name: "a /120 network is its own pool", network: "2001:db8:1::100/120", want: "2001:db8:1::100/120"},
		{name: "a full /120 network", network: "2001:db8:1::100/120", taken: []string{"2001:db8:1::/112"}},
		{name: "too small", network: "2001:db8:1::100/121"},
		{name: "every candidate of a /112 taken", network: "2001:db8:1::/112", taken: []string{"2001:db8:1::/112"}},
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
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "office", UID: "et-uid", Generation: 3},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: "vpc", UID: "vpc-uid"},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: "key", Key: "authkey"},
			Tags:               []string{"tag:datum"},
			AdvertisedPrefixes: advertised,
		},
	}
}

func TestCheckPrefixes(t *testing.T) {
	networks := prefixes("2001:db8:1::/48", "2001:db8:9::/64")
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
	if got := ServiceName("office"); got != "et-office" {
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
		EgressPolicyRef: &galacticv1alpha1.LocalPolicyReference{Name: "egress"},
	}
	svc := DesiredEdgeService(et, "tailnet-external", netip.MustParsePrefix("2001:db8:1:ffff:ffff:ffff:ffff:ff00/120"))
	if svc.Name != "et-office" || svc.Namespace != "tenant" || !metav1.IsControlledBy(svc, et) ||
		svc.Spec.ProviderRef.Name != "tailnet-external" || svc.Spec.VPCRef != et.Spec.VPCRef ||
		strings.Join(svc.Spec.Capabilities, ",") != "PacketAccess,PrefixReachability" ||
		strings.Join(svc.Spec.Prefixes, ",") != "fd7a:115c:a1e0::/48" ||
		svc.Spec.ClientPool != "2001:db8:1:ffff:ffff:ffff:ffff:ff00/120" ||
		svc.Spec.TrafficPolicy.EgressPolicyRef.Name != "egress" {
		t.Fatalf("unexpected EdgeService %+v", svc)
	}

	existing := svc.DeepCopy()
	existing.Spec.ClientPool = ""
	existing.Spec.TrafficPolicy = nil
	if !UpdateEdgeService(existing, svc) || existing.Spec.ClientPool != svc.Spec.ClientPool ||
		existing.Spec.TrafficPolicy.EgressPolicyRef.Name != "egress" {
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

const svcUID = "svc-uid"

func report(instance string,
	mutate func(*galacticv1alpha1.ExternalTailnetReportSpec)) galacticv1alpha1.ExternalTailnetReport {
	r := galacticv1alpha1.ExternalTailnetReport{Spec: galacticv1alpha1.ExternalTailnetReportSpec{
		PodUID: instance, InstanceRef: galacticv1alpha1.EdgeInstanceReference{Name: instance},
		ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: "tenant", Name: "et-office", UID: svcUID},
	}}
	if mutate != nil {
		mutate(&r.Spec)
	}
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

func TestStatus(t *testing.T) {
	et := testTailnet("2001:db8:1:2::/64")
	t.Run("ready", func(t *testing.T) {
		st := Status(et, Observed{
			ServiceUID: svcUID,
			Reports: []galacticv1alpha1.ExternalTailnetReport{
				report("ei-b", func(s *galacticv1alpha1.ExternalTailnetReportSpec) {
					s.Registered, s.RoutesApproved, s.Primary = true, true, true
					s.TailnetAddresses = []string{"fd7a:115c:a1e0::2", "100.64.0.2"}
				}),
				report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) { s.Registered = true }),
			},
			Nodes: map[string]string{"ei-a": "node-a"},
			Route: acceptedRoute("ea-pod-b-"+svcUID, "ei-b"),
		})
		for _, typ := range []string{"Registered", "RoutesApproved", "RouteAccepted", "Ready"} {
			if c := condition(t, st, typ); c.Status != metav1.ConditionTrue || c.ObservedGeneration != 3 {
				t.Errorf("%s: %+v", typ, c)
			}
		}
		if st.ObservedGeneration != 3 || st.TailnetPrefix != "fd7a:115c:a1e0::/48" || len(st.Instances) != 2 {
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
	})
	t.Run("pending", func(t *testing.T) {
		st := Status(et, Observed{ServiceUID: svcUID})
		for _, typ := range []string{"Registered", "RoutesApproved", "RouteAccepted"} {
			if c := condition(t, st, typ); c.Status != metav1.ConditionFalse || c.Reason != "Pending" {
				t.Errorf("%s: %+v", typ, c)
			}
		}
		if c := condition(t, st, "Ready"); c.Reason != "NotReady" || !strings.HasPrefix(c.Message, "Registered is Pending") {
			t.Errorf("Ready: %+v", c)
		}
	})
	t.Run("rejected key", func(t *testing.T) {
		st := Status(et, Observed{ServiceUID: svcUID, Reports: []galacticv1alpha1.ExternalTailnetReport{
			report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) {
				s.Rejection = galacticv1alpha1.ExternalTailnetReportCredentialsRejected
			}),
		}})
		if c := condition(t, st, "Registered"); c.Reason != "CredentialsRejected" || !strings.Contains(c.Message, "ei-a") {
			t.Errorf("Registered: %+v", c)
		}
	})
	t.Run("missing key", func(t *testing.T) {
		st := Status(et, Observed{ServiceUID: svcUID, KeyMissing: "Secret key does not exist"})
		if c := condition(t, st, "Registered"); c.Reason != "AuthKeyNotFound" || c.Message != "Secret key does not exist" {
			t.Errorf("Registered: %+v", c)
		}
	})
	t.Run("not approved", func(t *testing.T) {
		st := Status(et, Observed{ServiceUID: svcUID, Reports: []galacticv1alpha1.ExternalTailnetReport{
			report("ei-a", func(s *galacticv1alpha1.ExternalTailnetReportSpec) { s.Registered = true }),
		}})
		if c := condition(t, st, "RoutesApproved"); c.Reason != "NotApproved" {
			t.Errorf("RoutesApproved: %+v", c)
		}
	})
	t.Run("another service holds the route", func(t *testing.T) {
		st := Status(et, Observed{ServiceUID: svcUID, Route: acceptedRoute("ea-pod-b-other", "ei-b")})
		if c := condition(t, st, "RouteAccepted"); c.Status != metav1.ConditionFalse || c.Reason != "Pending" {
			t.Errorf("RouteAccepted: %+v", c)
		}
		if len(st.Instances) != 0 {
			t.Errorf("listed another service's holder: %+v", st.Instances)
		}
	})
	t.Run("attachment refused for overlap", func(t *testing.T) {
		st := Status(et, Observed{ServiceUID: svcUID, Attachments: []galacticv1alpha1.EdgeAttachment{{
			ObjectMeta: metav1.ObjectMeta{Name: "ea-pod-a-" + svcUID},
			Status: galacticv1alpha1.EdgeAttachmentStatus{Conditions: []metav1.Condition{{
				Type: "Admitted", Status: metav1.ConditionFalse, Reason: string(admission.PrefixConflict),
				Message: "granted prefix overlaps EdgeService et-first's fd7a:115c:a1e0::/48",
			}}},
		}}})
		if c := condition(t, st, "RouteAccepted"); c.Reason != "AddressOverlap" || !strings.Contains(c.Message, "et-first") {
			t.Errorf("RouteAccepted: %+v", c)
		}
	})
	t.Run("refused", func(t *testing.T) {
		st := Status(et, Observed{Refusal: refuse("PrefixOutsideVPC", "outside")})
		if c := condition(t, st, "Ready"); c.Reason != "PrefixOutsideVPC" || c.Message != "outside" {
			t.Errorf("Ready: %+v", c)
		}
		if st.TailnetPrefix != "" || st.Instances != nil {
			t.Errorf("a refused link reported a prefix or instances: %+v", st)
		}
	})
	t.Run("keeps transition times", func(t *testing.T) {
		first := Status(et, Observed{ServiceUID: svcUID})
		old := metav1.NewTime(condition(t, first, "Ready").LastTransitionTime.Add(-3600e9))
		for i := range first.Conditions {
			first.Conditions[i].LastTransitionTime = old
		}
		again := et.DeepCopy()
		again.Status = first
		if c := condition(t, Status(again, Observed{ServiceUID: svcUID}), "Ready"); !c.LastTransitionTime.Equal(&old) {
			t.Errorf("transition time moved: %v", c.LastTransitionTime)
		}
	})
}
