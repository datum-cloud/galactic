// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	masqueNamespace          = "masque-system"
	masqueProviderAccount    = "masque-provider"
	galacticAPIGroup         = "galactic.datumapis.com"
	serviceRouteResourceBase = "serviceroute"
	galacticSystemNamespace  = "galactic-system"
	verbGet                  = "get"
	kindRole                 = "Role"
	kindClusterRole          = "ClusterRole"
	kindClusterRoleBinding   = "ClusterRoleBinding"
)

// serviceRouteViolations lists what rule grants that a MASQUE provider must
// not hold: any verb on a serviceroute* resource (or its subresources), and a
// wildcard resource or verb in a galactic API group, which would cover them.
func serviceRouteViolations(rule rbacv1.PolicyRule) []string {
	if len(rule.Verbs) == 0 {
		return nil
	}
	var out []string
	inGalactic := slices.ContainsFunc(rule.APIGroups, func(g string) bool {
		return g == "*" || strings.HasSuffix(g, "datumapis.com") || strings.HasSuffix(g, "datum.net")
	})
	for _, r := range rule.Resources {
		base, _, _ := strings.Cut(r, "/")
		switch {
		case strings.HasPrefix(base, serviceRouteResourceBase):
			out = append(out, "resource "+r)
		case base == "*" && inGalactic:
			out = append(out, "wildcard resource in "+strings.Join(rule.APIGroups, ","))
		}
	}
	if inGalactic && slices.Contains(rule.Verbs, "*") {
		out = append(out, "wildcard verb in "+strings.Join(rule.APIGroups, ","))
	}
	return out
}

// TestServiceRouteViolations is the control for the bundle check below: the
// detector flags each way a rule could let the provider write service routes,
// and passes the rules the bundle does grant.
func TestServiceRouteViolations(t *testing.T) {
	rule := func(resources, verbs []string, groups ...string) rbacv1.PolicyRule {
		if len(groups) == 0 {
			groups = []string{galacticAPIGroup}
		}
		return rbacv1.PolicyRule{APIGroups: groups, Resources: resources, Verbs: verbs}
	}
	tests := []struct {
		name string
		rule rbacv1.PolicyRule
		want bool
	}{
		{"masque endpoints read", rule([]string{"masqueendpoints"}, []string{verbGet, "list"}), false},
		{"edgeservice get", rule([]string{"edgeservices", "vpcs"}, []string{verbGet}), false},
		{"core wildcard is not galactic", rule([]string{"*"}, []string{verbGet}, ""), false},
		{"serviceroutes", rule([]string{"serviceroutes"}, []string{verbGet}), true},
		{"serviceroutepolicies", rule([]string{"serviceroutepolicies"}, []string{"create"}), true},
		{"serviceroutesauthorizations", rule([]string{"serviceroutesauthorizations"}, []string{"update"}), true},
		{"serviceroute status", rule([]string{"serviceroutes/status"}, []string{"patch"}), true},
		{"wildcard resource", rule([]string{"*"}, []string{verbGet}), true},
		{"wildcard verb", rule([]string{"masqueendpoints"}, []string{"*"}), true},
		{"wildcard group and resource", rule([]string{"*"}, []string{verbGet}, "*"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := len(serviceRouteViolations(tt.rule)) > 0; got != tt.want {
				t.Errorf("flagged = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestMASQUEProviderCannotWriteServiceRoutes renders the MASQUE bundle, as a
// cell overlay does, and resolves every binding of the provider's
// ServiceAccount to the rules it grants. None may grant any verb on a
// serviceroute* resource or a wildcard resource or verb in a galactic API
// group, and neither may any role the bundle names for the provider, bound
// here or not.
func TestMASQUEProviderCannotWriteServiceRoutes(t *testing.T) {
	root := filepath.Join("..", "..", "config", "masque")
	provider := filepath.Join(root, "provider")
	objs := renderKustomization(t, root, nil)
	objs = renderKustomization(t, filepath.Join(provider, "components", "public-listener"),
		renderKustomization(t, provider, objs))
	// components/cert-manager only patches the Deployment's volumes, and uses
	// a merge patch renderKustomization does not apply; it adds no RBAC.

	type roleKey struct{ kind, namespace, name string }
	rules := map[roleKey][]rbacv1.PolicyRule{}
	for _, obj := range objs {
		switch obj.GetKind() {
		case kindRole:
			var r rbacv1.Role
			fromUnstructured(t, obj, &r)
			rules[roleKey{kindRole, r.Namespace, r.Name}] = r.Rules
		case kindClusterRole:
			var r rbacv1.ClusterRole
			fromUnstructured(t, obj, &r)
			rules[roleKey{kindClusterRole, "", r.Name}] = r.Rules
		}
	}

	isProvider := func(s rbacv1.Subject) bool {
		switch s.Kind {
		case "ServiceAccount":
			return s.Name == masqueProviderAccount && s.Namespace == masqueNamespace
		case "Group":
			return s.Name == "system:serviceaccounts" || s.Name == "system:serviceaccounts:"+masqueNamespace ||
				s.Name == "system:authenticated"
		}
		return false
	}
	bound := map[roleKey]bool{}
	for _, obj := range objs {
		var ref rbacv1.RoleRef
		var subjects []rbacv1.Subject
		var ns string
		switch obj.GetKind() {
		case "RoleBinding":
			var b rbacv1.RoleBinding
			fromUnstructured(t, obj, &b)
			ref, subjects, ns = b.RoleRef, b.Subjects, b.Namespace
		case kindClusterRoleBinding:
			var b rbacv1.ClusterRoleBinding
			fromUnstructured(t, obj, &b)
			ref, subjects = b.RoleRef, b.Subjects
		default:
			continue
		}
		if !slices.ContainsFunc(subjects, isProvider) {
			continue
		}
		key := roleKey{ref.Kind, "", ref.Name}
		if ref.Kind == kindRole {
			key.namespace = ns
		}
		if _, ok := rules[key]; !ok {
			t.Errorf("%s %s/%s binds the provider to %s %s, which the bundle does not render",
				obj.GetKind(), obj.GetNamespace(), obj.GetName(), ref.Kind, ref.Name)
			continue
		}
		bound[key] = true
	}

	// Positive control: the bindings are found. The endpoint role is the
	// provider's own, and the listener role comes from the public-listener
	// component's rbac.yaml.
	for _, want := range []roleKey{
		{kindRole, masqueNamespace, "masque-endpoints"},
		{kindRole, galacticSystemNamespace, "masque-provider-listener"},
	} {
		if !bound[want] {
			t.Errorf("%s %s/%s is not bound to the provider; the check would pass vacuously",
				want.kind, want.namespace, want.name)
		}
	}

	// Roles the bundle names for the provider are held to the same bar even
	// when an operator, not the bundle, binds them.
	for key := range rules {
		if strings.HasPrefix(key.name, masqueProviderAccount) {
			bound[key] = true
		}
	}
	for key := range bound {
		for _, rule := range rules[key] {
			if v := serviceRouteViolations(rule); len(v) > 0 {
				t.Errorf("%s %s/%s grants the MASQUE provider %v: %v", key.kind, key.namespace, key.name, rule, v)
			}
		}
	}
}
