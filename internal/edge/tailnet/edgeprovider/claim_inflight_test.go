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

package edgeprovider

import (
	"context"
	"net/netip"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

// TestShutdownReleasesAClaimWhoseWriteWasCut: a shutdown can cancel a claim
// after the API server stored it but before the provider read the reply.
// The route then names this instance, so shutdown must still release it, or
// the shard stays held by a provider that is gone.
func TestShutdownReleasesAClaimWhoseWriteWasCut(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			route, ok := obj.(*galacticv1alpha1.EdgeRoute)
			if !ok || route.Spec.Claim == nil || route.Spec.Claim.Released {
				return c.Update(ctx, obj, opts...)
			}
			if err := c.Update(ctx, obj, opts...); err != nil {
				return err
			}
			return context.Canceled
		},
	}).Build()

	p, err := New(Config{
		Client: c, Provider: providerName, Slots: 1,
		Claims: &claim.Instance{}, Pod: Pod{Namespace: podNS, UID: testPodUID, Node: nodeName},
		OpenDevice:  func(string) (datapath.PacketDevice, error) { return nil, nil },
		StartEngine: func(context.Context, EngineParams) (Engine, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	l := claim.Lease{Key: provider.InstanceName(testPodUID), Holder: testPodUID, Epoch: 1}
	p.setLease(&l)
	a := &attachment{name: "ea-cut", vpcUID: "vpc-cut", claimed: map[netip.Prefix]bool{}, held: map[netip.Prefix]bool{}}
	shard := netip.MustParsePrefix("2001:db8:7:0:1:2::/96")

	ctx := context.Background()
	if _, err := p.claimShard(ctx, a, shard, l); err == nil {
		t.Fatal("the claim's reply was cut, so claimShard must report an error")
	}
	if err := p.releaseRoutes(ctx, a); err != nil {
		t.Fatalf("release: %v", err)
	}

	var route galacticv1alpha1.EdgeRoute
	key := client.ObjectKey{Namespace: podNS, Name: provider.RouteName(a.vpcUID, shard)}
	if err := c.Get(ctx, key, &route); err != nil {
		t.Fatal(err)
	}
	if route.Spec.Claim == nil || !route.Spec.Claim.Released {
		t.Fatalf("a claim the server stored must be released on shutdown, got %+v", route.Spec.Claim)
	}
}
