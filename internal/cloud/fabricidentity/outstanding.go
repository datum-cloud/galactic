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
	"fmt"
	"regexp"
	"strings"

	ipamv1alpha1 "go.miloapis.com/ipam/pkg/apis/ipam/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// claimNamePrefix starts every claim ClaimName builds.
const claimNamePrefix = "fabric-identity."

// NetworkFromClaimName recovers the network a claim was named for.
//
// It reports false for a name ClaimName did not produce, and for one it
// shortened with a hash, which no longer holds the network's name. Only a
// network whose namespace and name together pass the object name limit is
// shortened.
func NetworkFromClaimName(claimName string) (types.NamespacedName, bool) {
	rest, ok := strings.CutPrefix(claimName, claimNamePrefix)
	if !ok {
		return types.NamespacedName{}, false
	}
	// A namespace is a DNS label and holds no dot, so the first dot ends it.
	namespace, name, found := strings.Cut(rest, ".")
	if !found || namespace == "" || name == "" {
		return types.NamespacedName{}, false
	}
	if ClaimName(namespace, name) != claimName {
		return types.NamespacedName{}, false
	}
	// A shortened name reads back as a network of its own whose claim is this
	// very name, so a release would delete the claim of the network it really
	// belongs to. Refuse it; the claim is then left for an operator rather than
	// released on a guess.
	if len(claimName) == maxClaimNameLength && hashedSuffix.MatchString(claimName) {
		return types.NamespacedName{}, false
	}
	return types.NamespacedName{Namespace: namespace, Name: name}, true
}

// hashedSuffix is what ClaimName ends a shortened name with.
var hashedSuffix = regexp.MustCompile(`\.[0-9a-f]{16}$`)

// OutstandingNetworks lists the networks that still hold a claim in the
// namespace, gone or not.
//
// The claim is the only record that a network's identity is held, so this is
// how a restarted controller finds the releases an earlier one left pending.
func OutstandingNetworks(ctx context.Context, ipamClient client.Client, namespace string) ([]types.NamespacedName, error) {
	claims := &ipamv1alpha1.IPClaimList{}
	if err := ipamClient.List(ctx, claims, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list the identity claims in %q: %w", namespace, err)
	}
	networks := make([]types.NamespacedName, 0, len(claims.Items))
	for i := range claims.Items {
		if network, ok := NetworkFromClaimName(claims.Items[i].Name); ok {
			networks = append(networks, network)
		}
	}
	return networks, nil
}
