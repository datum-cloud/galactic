// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	errNetworkWorkloadIdentityImmutable = "providerRef, vpcRef and networkUID are immutable"
	errPoolPrefix                       = "spec.pool.prefix"
)

func networkWorkloadIdentity(name string) *galacticv1alpha1.NetworkWorkloadIdentity {
	return &galacticv1alpha1.NetworkWorkloadIdentity{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: galacticv1alpha1.NetworkWorkloadIdentitySpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: "masque"},
			VPCRef:      galacticv1alpha1.NetworkWorkloadIdentityVPCReference{Namespace: "project-1", Name: "network-vpc"},
			NetworkUID:  "00000000-0000-0000-0000-0000000000b1",
			Pool: galacticv1alpha1.NetworkWorkloadIdentityPool{
				Prefix: "2001:db8:8:0:1::/80", ClientPool: "2001:db8:8:0:2::/120",
			},
			Configuration: `{"audiences":["https://gateway.example.com/projects/p"],"revision":1}`,
			Enabled:       true,
		},
	}
}

// TestNetworkWorkloadIdentitySchema covers the pool's ranges, the
// configuration's bounds and the immutable fields.
func TestNetworkWorkloadIdentitySchema(t *testing.T) {
	c, _ := startAPIServer(t)
	type nwi = *galacticv1alpha1.NetworkWorkloadIdentity
	creates := []schemaCase[nwi]{
		{"ValidIdentity", func(nwi) {}, ""},
		{"PrefixOf96", func(n nwi) { n.Spec.Pool.Prefix = "2001:db8:8:0:1::/96" }, ""},
		{"PrefixOf64", func(n nwi) { n.Spec.Pool.Prefix = "2001:db8:8:1::/64" }, ""},
		{"PrefixLongerThan96", func(n nwi) { n.Spec.Pool.Prefix = "2001:db8:8:0:1::/97" }, errPoolPrefix},
		{"PrefixShorterThan64", func(n nwi) { n.Spec.Pool.Prefix = "2001:db8::/48" }, errPoolPrefix},
		{"PrefixNotMasked", func(n nwi) { n.Spec.Pool.Prefix = "2001:db8:8:0:1::1/80" }, errPoolPrefix},
		{"PoolPrefixIPv4", func(n nwi) { n.Spec.Pool.Prefix = "10.0.0.0/8" }, errPoolPrefix},
		{"ClientPoolLongerThan120", func(n nwi) { n.Spec.Pool.ClientPool = "2001:db8:8:0:2::/121" }, "spec.pool.clientPool"},
		{"NoNetworkUID", func(n nwi) { n.Spec.NetworkUID = "" }, "spec.networkUID"},
		{"NoVPCName", func(n nwi) { n.Spec.VPCRef.Name = "" }, "spec.vpcRef.name"},
		{"EmptyConfiguration", func(n nwi) { n.Spec.Configuration = "" }, "spec.configuration"},
		{"ConfigurationTooLong", func(n nwi) {
			n.Spec.Configuration = `{"x":"` + strings.Repeat("a", 524288) + `"}`
		}, "spec.configuration"},
	}
	updates := []schemaCase[nwi]{
		{"NewConfiguration", func(n nwi) { n.Spec.Configuration = `{"revision":2}` }, ""},
		{"NewPool", func(n nwi) { n.Spec.Pool.Prefix = "2001:db8:8:0:3::/80" }, ""},
		// The pool EdgeService fixes its client pool once set, so the grant
		// authority replaces the pool when this changes.
		{"NewClientPool", func(n nwi) { n.Spec.Pool.ClientPool = "2001:db8:8:0:4::/120" }, ""},
		{"Disabled", func(n nwi) { n.Spec.Enabled = false }, ""},
		{"OtherVPC", func(n nwi) { n.Spec.VPCRef.Name = otherValue }, errNetworkWorkloadIdentityImmutable},
		{"OtherNetwork", func(n nwi) { n.Spec.NetworkUID = "00000000-0000-0000-0000-0000000000b2" },
			errNetworkWorkloadIdentityImmutable},
		{"OtherProvider", func(n nwi) { n.Spec.ProviderRef.Name = otherValue }, errNetworkWorkloadIdentityImmutable},
	}
	runSchemaCases(t, c, "nwi", networkWorkloadIdentity, creates, updates)
}
