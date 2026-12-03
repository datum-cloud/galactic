// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package prog

// ServicePolicyMapNames names every pinned map that holds the router's service
// policy generation, the set whose kernel map IDs galactic-router tracks. A
// classifier that shares these maps with its replacement shares their
// authorization. A map outside this set holds no service authorization, so
// galactic-cni replaces it without draining authorization and without new
// attachment identity tokens.
var ServicePolicyMapNames = [...]string{
	"service_route_table",
	"service_access_table",
	"service_reverse_table",
	"service_remote_grant_table",
	"attachment_identity_table",
	"service_policy_state_table",
	"service_deny_table",
	"service_peer_table",
	"service_producer_set_table",
	"service_remote_target_table",
}

// IsServicePolicyMap reports whether name is in ServicePolicyMapNames.
func IsServicePolicyMap(name string) bool {
	for _, n := range ServicePolicyMapNames {
		if n == name {
			return true
		}
	}
	return false
}
