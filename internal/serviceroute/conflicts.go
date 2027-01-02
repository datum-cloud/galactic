// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package serviceroute

import "k8s.io/apimachinery/pkg/types"

// ConflictClaim is one consumer tuple a policy's intents claim: a consumer
// attachment, the address it sends to (the frontend when translated, else
// the service address), and a protocol and port.
type ConflictClaim struct {
	Attachment        types.NamespacedName
	Address, Protocol string
	Port              int32
}

// Claims returns the consumer tuples intents claim. Remote producer intents
// claim none.
func Claims(intents []RouteIntent) []ConflictClaim {
	var claims []ConflictClaim
	for _, in := range intents {
		if in.Kind == RouteIntentRemoteProducer {
			continue
		}
		address := in.Service.String()
		if in.Frontend != nil {
			address = in.Frontend.String()
		}
		for _, p := range in.Ports {
			claims = append(claims, ConflictClaim{in.Attachment, address, string(p.Protocol), p.Port})
		}
	}
	return claims
}

// ConflictingPolicies returns all policies whose consumer attachment and
// frontend tuple overlap a translated policy. Ambiguity rejects every claimant.
func ConflictingPolicies(intents map[types.NamespacedName][]RouteIntent,
	translated map[types.NamespacedName]bool,
) map[types.NamespacedName]bool {
	claims := make(map[types.NamespacedName][]ConflictClaim, len(intents))
	for key, list := range intents {
		claims[key] = Claims(list)
	}
	return ConflictingClaims(claims, translated)
}

// ConflictingClaims is ConflictingPolicies over the tuples each policy
// claims.
func ConflictingClaims(claims map[types.NamespacedName][]ConflictClaim,
	translated map[types.NamespacedName]bool,
) map[types.NamespacedName]bool {
	owners := map[ConflictClaim][]types.NamespacedName{}
	for key, list := range claims {
		for _, claim := range list {
			owners[claim] = append(owners[claim], key)
		}
	}
	conflicts := map[types.NamespacedName]bool{}
	for _, keys := range owners {
		distinct := map[types.NamespacedName]bool{}
		anyTranslated := false
		for _, k := range keys {
			distinct[k] = true
			anyTranslated = anyTranslated || translated[k]
		}
		if len(distinct) > 1 && anyTranslated {
			for k := range distinct {
				conflicts[k] = true
			}
		}
	}
	return conflicts
}
