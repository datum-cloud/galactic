/*
Copyright © 2026 Datum Technology, Inc. All rights reserved.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package fabricidentity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	ipamv1alpha1 "go.miloapis.com/ipam/pkg/apis/ipam/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The identity is the block's index within the pool, which is the 32 bits
// between the pool's root and the block, which is exactly the width that
// survives into the Route Target.
func TestFromBlockReadsTheIndexOutOfTheBlock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cidr  string
		want  int64
		wants string
	}{
		{name: "the first usable block", cidr: "fc00:0:0:1::/64", want: 1},
		{name: "an index spanning both halves", cidr: "fc00:0:1234:5678::/64", want: 0x12345678},
		{name: "the last block in the pool", cidr: "fc00:0:ffff:ffff::/64", want: 0xffffffff},
		{name: "a pool rooted longer than a /32", cidr: "fc00:0:0:beef::/64", want: 0xbeef},

		{name: "the pool's own zero block", cidr: "fc00::/64", wants: "index is zero"},
		{name: "a block wider than a /64", cidr: "fc00:0:0:1::/48", wants: "read out of a /64"},
		{name: "a block narrower than a /64", cidr: "fc00:0:0:1::/96", wants: "read out of a /64"},
		{name: "an IPv4 block", cidr: "10.0.0.0/24", wants: "read out of an IPv6 space"},
		{name: "not a prefix at all", cidr: "fc00::", wants: "not a prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity, err := FromBlock(tc.cidr)
			if tc.wants != "" {
				if err == nil {
					t.Fatalf("expected a refusal, got identity %d", identity)
				}
				if !contains(err.Error(), tc.wants) {
					t.Fatalf("expected the refusal to mention %q, got %q", tc.wants, err.Error())
				}
				var unusable *UnusableError
				if !asUnusable(err, &unusable) {
					t.Fatalf("a bad block must be an UnusableError so the caller can tell it from an outage")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if identity != tc.want {
				t.Fatalf("expected identity %d, got %d", tc.want, identity)
			}
			// A value needing more than 32 bits would be uniqueness the platform
			// believes it has and the Route Target does not.
			if identity > 0xffffffff {
				t.Fatalf("identity %d does not fit the 32 bits the fabric carries", identity)
			}
		})
	}
}

// The claim is named from the network's namespace and name, which is what makes
// the identity a permanent property of that pair and makes allocation idempotent
// without recording anything of its own.
func TestClaimNameIsStableAndCollisionFree(t *testing.T) {
	namespace, name := "ns", "prod"
	if ClaimName(namespace, name) != ClaimName("ns", "prod") {
		t.Fatal("the same network must reach the same claim")
	}
	if ClaimName("ns", "prod") == ClaimName("ns", "staging") {
		t.Fatal("two networks in a namespace must reach different claims")
	}
	if ClaimName("a", "b") == ClaimName("b", "a") {
		t.Fatal("namespace and name must not be interchangeable")
	}

	// A dash delimiter would collide here: both would render "...a-b-c". A
	// namespace is a DNS label and cannot contain a dot, so the first dot after
	// the prefix always ends it.
	if ClaimName("a-b", "c") == ClaimName("a", "b-c") {
		t.Fatal("the delimiter must not be ambiguous")
	}

	// A network name may contain dots; a namespace may not. Uniqueness rests on
	// that: "ns.a" is not a namespace the API server will accept, so the pair
	// that would collide with ("ns", "a.b") cannot exist. Asserted here so the
	// dependency is recorded rather than assumed.
	if strings.Contains("ns", ".") {
		t.Fatal("a namespace is a DNS label and cannot contain a dot")
	}
	if ClaimName("ns", "a.b") == ClaimName("ns", "a-b") {
		t.Fatal("two names in one namespace must reach different claims")
	}

	long := ClaimName(strings.Repeat("n", 200), strings.Repeat("p", 200))
	if len(long) > maxClaimNameLength {
		t.Fatalf("an over-long pair must still yield a usable name, got %d characters", len(long))
	}
	if long == ClaimName(strings.Repeat("n", 200), strings.Repeat("q", 200)) {
		t.Fatal("two truncated names must still differ")
	}
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func asUnusable(err error, target **UnusableError) bool {
	return errors.As(err, target)
}

// The address service bounds a claim's prefix length by the family stated on
// the claim, before it resolves the class the claim names. A /64 asked for
// without a family is therefore read as an IPv4 length and refused, and no
// network is ever given an identity.
func TestClaimStatesTheFamilyTheBlockIsReadFrom(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := ipamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("build the IPAM scheme: %v", err)
	}

	ipamClient := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			ipClaim, ok := obj.(*ipamv1alpha1.IPClaim)
			if !ok {
				return c.Create(ctx, obj, opts...)
			}
			if err := admit(ipClaim); err != nil {
				return err
			}
			ipClaim.Status.Phase = ipamv1alpha1.ClaimBound
			ipClaim.Status.AllocatedCIDR = "fd30:0:0:1::/64"
			return c.Create(ctx, obj, opts...)
		},
	}).Build()

	request := Request{
		ClassName:        "datum-fabric-identity",
		Namespace:        "datum-cloud",
		NetworkNamespace: "ns-project",
		NetworkName:      "taptest",
	}

	identity, err := Claim(context.Background(), ipamClient, request)
	if err != nil {
		t.Fatalf("allocate an identity: %v", err)
	}
	if identity != 1 {
		t.Fatalf("expected identity 1, got %d", identity)
	}

	var written ipamv1alpha1.IPClaim
	key := client.ObjectKey{Namespace: request.Namespace, Name: ClaimName(request.NetworkNamespace, request.NetworkName)}
	if err := ipamClient.Get(context.Background(), key, &written); err != nil {
		t.Fatalf("read the claim back: %v", err)
	}

	if written.Spec.IPFamily != ipamv1alpha1.IPv6 {
		t.Fatalf("the claim must state IPv6, got %q; without it the server bounds a /%d against IPv4",
			written.Spec.IPFamily, BlockBits)
	}
	if written.Spec.ClassName != request.ClassName {
		t.Fatalf("expected the claim to name class %q, got %q", request.ClassName, written.Spec.ClassName)
	}
	if written.Spec.PrefixLength == nil || *written.Spec.PrefixLength != BlockBits {
		t.Fatalf("expected the claim to ask for a /%d, got %v", BlockBits, written.Spec.PrefixLength)
	}
}

// admit mirrors the address service's own validation of a claim, which the fake
// client does not do. Only the rule this depends on is modelled: the bound on
// prefix length comes from the family stated on the claim, not from the class.
func admit(ipClaim *ipamv1alpha1.IPClaim) error {
	if ipClaim.Spec.ClassName == "" && ipClaim.Spec.IPFamily == "" {
		return apierrors.NewInvalid(
			ipamv1alpha1.SchemeGroupVersion.WithKind("IPClaim").GroupKind(), ipClaim.Name,
			field.ErrorList{field.Required(field.NewPath("spec"), "one of className or ipFamily is required")})
	}
	p := ipClaim.Spec.PrefixLength
	if p == nil {
		return nil
	}
	maxLen := int32(32)
	if ipClaim.Spec.IPFamily == ipamv1alpha1.IPv6 {
		maxLen = 128
	}
	if *p <= 0 || *p > maxLen {
		return apierrors.NewInvalid(
			ipamv1alpha1.SchemeGroupVersion.WithKind("IPClaim").GroupKind(), ipClaim.Name,
			field.ErrorList{field.Invalid(field.NewPath("spec", "prefixLength"), *p,
				fmt.Sprintf("must be between 1 and %d", maxLen))})
	}
	return nil
}

// A claim already gone has nothing left to give back, and a collection that
// retries after a crash must not fail on it.
func TestReleasingAClaimAlreadyGoneIsReleased(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := ipamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("build the IPAM scheme: %v", err)
	}
	ipamClient := fake.NewClientBuilder().WithScheme(scheme).Build()

	err := Release(context.Background(), ipamClient, Request{
		Namespace: "default", NetworkNamespace: "ns-project", NetworkName: "prod",
	})
	if err != nil {
		t.Fatalf("a claim already gone must count as released: %v", err)
	}
}

// A refused release is an error, so the collection is retried rather than
// leaving the quota unit held without a word.
func TestARefusedReleaseIsAnError(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := ipamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("build the IPAM scheme: %v", err)
	}
	ipamClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(boundClaim("prod", ipamv1alpha1.ReclaimRetain)...).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return apierrors.NewForbidden(ipamv1alpha1.SchemeGroupVersion.WithResource("ipclaims").GroupResource(),
					"fabric-identity.ns-project.prod", errors.New("delete is not granted"))
			},
		}).Build()

	err := Release(context.Background(), ipamClient, Request{
		Namespace: "default", NetworkNamespace: "ns-project", NetworkName: "prod",
	})
	if !apierrors.IsForbidden(err) {
		t.Fatalf("a refused release must be returned as the refusal, got %v", err)
	}
}

// A claim whose allocation is recorded as anything but Retain would free the
// network's block for reissue when deleted, so it is kept and named.
func TestAClaimWhoseAllocationIsNotRetainedIsNotReleased(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := ipamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("build the IPAM scheme: %v", err)
	}
	ipamClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(boundClaim("prod", ipamv1alpha1.ReclaimDelete)...).Build()

	err := Release(context.Background(), ipamClient, Request{
		Namespace: "default", NetworkNamespace: "ns-project", NetworkName: "prod",
	})
	if err == nil || !strings.Contains(err.Error(), "not Retain") {
		t.Fatalf("a claim whose allocation is not retained must be kept with an error naming why, got %v", err)
	}
	var kept ipamv1alpha1.IPClaim
	if err := ipamClient.Get(context.Background(),
		client.ObjectKey{Namespace: "default", Name: ClaimName("ns-project", "prod")}, &kept); err != nil {
		t.Fatalf("the claim must still be there: %v", err)
	}
}

// boundClaim is a network's claim and the allocation it is bound to, recorded
// with the given policy.
func boundClaim(networkName string, policy ipamv1alpha1.ReclaimPolicy) []client.Object {
	ipClaim := &ipamv1alpha1.IPClaim{}
	ipClaim.Namespace = "default"
	ipClaim.Name = ClaimName("ns-project", networkName)
	ipClaim.Status.BoundAllocationRef = &ipamv1alpha1.LocalRef{Name: "alloc-" + networkName}
	allocation := &ipamv1alpha1.IPAllocation{}
	allocation.Namespace = "default"
	allocation.Name = "alloc-" + networkName
	allocation.Spec.ClaimRef = &ipamv1alpha1.LocalRef{Name: ipClaim.Name}
	allocation.Spec.ReclaimPolicy = policy
	return []client.Object{ipClaim, allocation}
}

// A claim's name is all that records which network holds it, so it has to
// read back as the network it was built from, dots in the name included.
func TestAClaimNameReadsBackAsItsNetwork(t *testing.T) {
	for _, tc := range []struct{ namespace, name string }{
		{"project-a", "net"},
		{"project-a", "net.with.dots"},
		{"a-b", "c"},
	} {
		got, ok := NetworkFromClaimName(ClaimName(tc.namespace, tc.name))
		if !ok || got.Namespace != tc.namespace || got.Name != tc.name {
			t.Errorf("%s/%s read back as %v, %v", tc.namespace, tc.name, got, ok)
		}
	}
}

// A name that is not a claim's, or that was shortened by a hash and no longer
// holds the network's name, is not a network.
func TestANameThatIsNotANetworksClaimIsRefused(t *testing.T) {
	for _, name := range []string{
		"",
		"fabric-identity.",
		"fabric-identity.ns",
		"fabric-identity..net",
		"other.ns.net",
		ClaimName("ns", strings.Repeat("n", 300)),
	} {
		if got, ok := NetworkFromClaimName(name); ok {
			t.Errorf("%q must not read as a network, got %v", name, got)
		}
	}
}
