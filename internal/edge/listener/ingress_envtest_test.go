// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/cloud/identifier"
)

// TestIngressPrefixExhausted checks that a provider the ingress prefix has
// no free /64 for gets its gVPC once one is freed, with no other event.
func TestIngressPrefixExhausted(t *testing.T) {
	f := startAPI(t)
	f.newProvider("relay", PublicListener)
	cfg := f.config()
	cfg.IngressPrefix = netip.MustParsePrefix("fd00:e1:0:7::/64")
	cfg.Identities["relay"] = ingressIdentity + 1
	cfg.PrefixRetry = time.Second
	f.start(cfg)

	var holder, waiting string
	eventually(t, "one provider to hold the only /64", func() bool {
		a, b := f.ingressVPC(providerName), f.ingressVPC("relay")
		switch {
		case a != nil && b == nil:
			holder, waiting = providerName, "relay"
		case a == nil && b != nil:
			holder, waiting = "relay", providerName
		default:
			return false
		}
		return true
	})
	never(t, "gave two gVPCs one /64", func() bool { return f.ingressVPC(waiting) != nil })
	f.setApproved(holder, false)
	eventually(t, "the waiting provider to get the freed /64", func() bool {
		return f.ingressVPC(holder) == nil && f.ingressVPC(waiting) != nil
	})
}

// TestIngressVPCAdopted checks that core neither trusts nor writes an
// ingress gVPC another controller has adopted.
func TestIngressVPCAdopted(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	f.start(f.config())
	var vpc *cloudv1alpha1.VPC
	eventually(t, "the ingress gVPC", func() bool {
		vpc = f.ingressVPC(providerName)
		return vpc != nil && vpc.Status.VPC != ""
	})
	vpc.OwnerReferences = []metav1.OwnerReference{{APIVersion: "networking.example.com/v1", Kind: "NetworkContext",
		Name: vpc.Name, UID: "00000000-0000-0000-0000-000000000001", Controller: ptr.To(true)}}
	if err := f.admin.Update(ctx, vpc); err != nil {
		t.Fatal(err)
	}
	other, _ := identifier.VPCBase62(ingressIdentity + 7)
	vpc = f.ingressVPC(providerName)
	vpc.Status.VPC = other
	if err := f.admin.Status().Update(ctx, vpc); err != nil {
		t.Fatal(err)
	}
	never(t, "wrote an adopted gVPC", func() bool {
		cur := f.ingressVPC(providerName)
		return cur.Status.VPC != other || meta.FindStatusCondition(cur.Status.Conditions, ConditionReady).Reason !=
			ReasonIdentityAssigned
	})
	got, why, err := (VPCLookup{Reader: f.admin, Namespace: gatewayNS}).IngressVPC(ctx, providerName)
	if err != nil || got != nil || why == "" {
		t.Errorf("IngressVPC of an adopted gVPC = %v, %q, %v; want none and why", got, why, err)
	}
}

// ready reports whether vpc carries the fabric identifier want and a Ready
// condition of status with reason.
func ready(vpc *cloudv1alpha1.VPC, want string, status metav1.ConditionStatus, reason string) bool {
	c := meta.FindStatusCondition(vpc.Status.Conditions, ConditionReady)
	return vpc.Status.VPC == want && c != nil && c.Status == status && c.Reason == reason
}

// TestIngressVPC checks that core creates an ingress gVPC with a /64 of the
// ingress prefix and the configured identity for an approved provider
// holding PublicListener, creates none for a provider without an identity or
// without PublicListener, keeps a recorded identifier, and reclaims the gVPC
// only once its provider is no longer approved and no EdgeService
// references it.
func TestIngressVPC(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	f.newProvider("unconfigured", PublicListener)
	f.newProvider("sockets-only")
	cfg := f.config()
	cfg.Identities["sockets-only"] = ingressIdentity + 1
	f.start(cfg)

	want, err := identifier.VPCBase62(ingressIdentity)
	if err != nil {
		t.Fatal(err)
	}
	var vpc *cloudv1alpha1.VPC
	eventually(t, "the ingress gVPC to be Ready", func() bool {
		vpc = f.ingressVPC(providerName)
		return vpc != nil && ready(vpc, want, metav1.ConditionTrue, ReasonIdentityAssigned)
	})
	if vpc.Labels[LabelIngress] != LabelIngressValue || vpc.Annotations[AnnotationIngressProvider] != providerName {
		t.Errorf("ingress gVPC markers = %v %v", vpc.Labels, vpc.Annotations)
	}
	if len(vpc.Spec.Networks) != 1 {
		t.Fatalf("ingress gVPC networks = %v, want one /64", vpc.Spec.Networks)
	}
	network := netip.MustParsePrefix(string(vpc.Spec.Networks[0]))
	if network.Bits() != 64 || !ingressPrefix.Contains(network.Addr()) {
		t.Errorf("ingress gVPC network = %s, want a /64 of %s", network, ingressPrefix)
	}
	carved, _ := carve(ingressPrefix, providerName, func(netip.Prefix) bool { return false })
	if network != carved {
		t.Errorf("ingress gVPC network = %s, want the provider's own /64 %s", network, carved)
	}

	// No identity, or no PublicListener: no gVPC, and an Event says why
	// for the first.
	never(t, "created a gVPC without an identity or PublicListener", func() bool {
		return f.ingressVPC("unconfigured") != nil || f.ingressVPC("sockets-only") != nil
	})
	eventually(t, "an IngressIdentityMissing Event", func() bool {
		var list eventsv1.EventList
		if err := f.admin.List(ctx, &list); err != nil {
			t.Fatal(err)
		}
		for _, e := range list.Items {
			if e.Reason == ReasonIdentityMissing && e.Regarding.Name == "unconfigured" {
				return true
			}
		}
		return false
	})

	// A recorded identifier never moves.
	other, _ := identifier.VPCBase62(ingressIdentity + 7)
	vpc.Status.VPC = other
	if err := f.admin.Status().Update(ctx, vpc); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the moved identifier to be reported", func() bool {
		vpc = f.ingressVPC(providerName)
		return ready(vpc, other, metav1.ConditionFalse, ReasonIdentityMismatch)
	})

	// An EdgeService referencing the gVPC holds it after approval ends.
	svc := &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Name: "ingress", Namespace: gatewayNS},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:  galacticv1alpha1.EdgeProviderReference{Name: providerName},
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: vpc.Name, UID: string(vpc.UID)},
			Capabilities: []string{SocketAccess, PublicListener},
		},
	}
	f.create(svc)
	f.setApproved(providerName, false)
	never(t, "reclaimed a gVPC an EdgeService references", func() bool {
		return f.ingressVPC(providerName) == nil
	})
	// So does a NetworkService naming its fabric identifier.
	netsvc := &bgpv1alpha1.NetworkService{
		ObjectMeta: metav1.ObjectMeta{Name: "uses-ingress", Namespace: gatewayNS},
		Spec: bgpv1alpha1.NetworkServiceSpec{
			VPCRef: f.ingressVPC(providerName).Status.VPC, VIPAddresses: []string{"2001:db8:100::20"},
			Protocol: bgpv1alpha1.NetworkServiceProtocolTCP, Port: 443, BackendPort: 8443,
			BackendSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		},
	}
	f.create(netsvc)
	if err := f.admin.Delete(ctx, svc); err != nil {
		t.Fatal(err)
	}
	never(t, "reclaimed a gVPC a NetworkService names", func() bool {
		return f.ingressVPC(providerName) == nil
	})
	if err := f.admin.Delete(ctx, netsvc); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the unreferenced gVPC to be reclaimed", func() bool {
		return f.ingressVPC(providerName) == nil
	})

	// Approved again, the provider gets the same /64 back.
	f.setApproved(providerName, true)
	eventually(t, "the ingress gVPC to be recreated", func() bool {
		vpc = f.ingressVPC(providerName)
		return vpc != nil && ready(vpc, want, metav1.ConditionTrue, ReasonIdentityAssigned)
	})
	if got := netip.MustParsePrefix(string(vpc.Spec.Networks[0])); got != network {
		t.Errorf("recreated ingress gVPC network = %s, want %s", got, network)
	}
}

// TestIngressVPCNameTaken checks that core neither writes nor deletes a VPC
// of the ingress gVPC's name without core's label and annotation, whether
// its provider may hold a listener or not.
func TestIngressVPCNameTaken(t *testing.T) {
	f := startAPI(t)
	foreign := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Name: IngressVPCName(providerName), Namespace: gatewayNS},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:99::/64"}},
	}
	f.create(foreign)
	f.start(f.config())
	untouched := func() bool {
		var vpc cloudv1alpha1.VPC
		return f.get(client.ObjectKeyFromObject(foreign), &vpc) && vpc.Status.VPC == "" &&
			len(vpc.Status.Conditions) == 0 && vpc.ResourceVersion == foreign.ResourceVersion
	}
	never(t, "wrote a VPC core did not create", func() bool { return !untouched() })
	f.setApproved(providerName, false)
	never(t, "wrote or deleted a VPC core did not create", func() bool { return !untouched() })
}

// TestIngressIdentityInUse checks that core does not record an ingress
// identity another VPC, in any namespace, already holds: it reports
// IdentityInUse, records an Event, refuses the gVPC to listeners, and
// records the identity once the other VPC lets it go.
func TestIngressIdentityInUse(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	want, _ := identifier.VPCBase62(ingressIdentity)
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant"}})
	other := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: "tenant"},
		Spec:       cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:10::/48"}},
	}
	f.create(other)
	other.Status.VPC = want
	if err := f.admin.Status().Update(ctx, other); err != nil {
		t.Fatal(err)
	}
	cfg := f.config()
	cfg.PrefixRetry = time.Second
	f.start(cfg)
	eventually(t, "the identity to be reported in use", func() bool {
		vpc := f.ingressVPC(providerName)
		return vpc != nil && ready(vpc, "", metav1.ConditionFalse, ReasonIdentityInUse)
	})
	never(t, "recorded an identity another VPC holds", func() bool {
		return f.ingressVPC(providerName).Status.VPC != ""
	})
	got, why, err := (VPCLookup{Reader: f.admin, Namespace: gatewayNS}).IngressVPC(ctx, providerName)
	if err != nil || got != nil || why == "" {
		t.Errorf("IngressVPC = %v, %q, %v; want none and why", got, why, err)
	}
	eventually(t, "an IdentityInUse Event", func() bool {
		var list eventsv1.EventList
		if err := f.admin.List(ctx, &list); err != nil {
			t.Fatal(err)
		}
		for _, e := range list.Items {
			if e.Reason == ReasonIdentityInUse && e.Regarding.Name == providerName {
				return true
			}
		}
		return false
	})
	if err := f.admin.Delete(ctx, other); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the released identity to be recorded", func() bool {
		return ready(f.ingressVPC(providerName), want, metav1.ConditionTrue, ReasonIdentityAssigned)
	})
}

// TestIngressReclaimRace checks that reclaim deletes only the ingress gVPC
// it inspected: a gVPC another controller adopts between the read and the
// delete is left alone, and one changed in any other way is decided again
// rather than deleted.
func TestIngressReclaimRace(t *testing.T) {
	f := startAPI(t)
	ctx := context.Background()
	base, err := client.NewWithWatch(f.cfg, client.Options{Scheme: f.scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		// change rewrites the VPC between reclaim's read and its delete.
		change func(*cloudv1alpha1.VPC)
		// kept is whether the gVPC must survive and reclaim return nil.
		kept bool
	}{
		{"Adopted", func(v *cloudv1alpha1.VPC) {
			v.OwnerReferences = []metav1.OwnerReference{{APIVersion: "networking.example.com/v1",
				Kind: "NetworkContext", Name: v.Name, UID: "00000000-0000-0000-0000-000000000002",
				Controller: ptr.To(true)}}
		}, true},
		{"Relabelled", func(v *cloudv1alpha1.VPC) { v.Labels["example.com/touched"] = "true" }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			vpc := &cloudv1alpha1.VPC{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: gatewayNS, Name: "race-" + strings.ToLower(tt.name),
					Labels:      map[string]string{LabelIngress: LabelIngressValue},
					Annotations: map[string]string{AnnotationIngressProvider: providerName},
				},
				Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:e1:0:9::/64"}},
			}
			f.create(vpc)
			inspected := vpc.DeepCopy()
			once := false
			c := interceptor.NewClient(base, interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if !once {
						once = true
						var cur cloudv1alpha1.VPC
						f.get(client.ObjectKeyFromObject(obj), &cur)
						tt.change(&cur)
						if err := f.admin.Update(ctx, &cur); err != nil {
							t.Fatal(err)
						}
					}
					return c.Delete(ctx, obj, opts...)
				},
			})
			r := &IngressReconciler{Client: c, APIReader: f.admin, Namespace: gatewayNS}
			err := r.reclaim(ctx, inspected, providerName, "test")
			var cur cloudv1alpha1.VPC
			exists := f.get(client.ObjectKeyFromObject(vpc), &cur)
			if !exists || !cur.DeletionTimestamp.IsZero() {
				t.Fatalf("reclaim deleted a gVPC changed after it was inspected")
			}
			if tt.kept {
				if err != nil {
					t.Errorf("reclaim of an adopted gVPC = %v, want nil", err)
				}
				return
			}
			if !apierrors.IsConflict(err) {
				t.Errorf("reclaim of a changed gVPC = %v, want a conflict", err)
			}
			// The next pass, on the version it reads, reclaims it.
			if err := r.reclaim(ctx, &cur, providerName, "test"); err != nil {
				t.Fatal(err)
			}
			if f.get(client.ObjectKeyFromObject(vpc), &cur) && cur.DeletionTimestamp.IsZero() {
				t.Error("the next pass did not reclaim the gVPC")
			}
		})
	}
}
