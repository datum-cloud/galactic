// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"os"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

const (
	verbList  = "list"
	verbWatch = "watch"
)

func verbsFor(t *testing.T, path, resource string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var verbs []string
	for _, doc := range strings.Split(string(raw), "\n---") {
		var role rbacv1.ClusterRole
		if yaml.Unmarshal([]byte(doc), &role) != nil || role.Kind != "ClusterRole" {
			continue
		}
		for _, r := range role.Rules {
			if slices.Contains(r.Resources, resource) && slices.Contains(r.APIGroups, "galactic.datumapis.com") {
				verbs = append(verbs, r.Verbs...)
			}
		}
	}
	slices.Sort(verbs)
	return verbs
}

// The shard reads rules through informers and writes only their status; its
// role must not grant more on the rule resource.
func TestShardRoleGrantsExactlyListAndWatchOnRules(t *testing.T) {
	const role = "../../config/galactic-nat/rbac.yaml"
	if got := verbsFor(t, role, "egressexitrules"); !slices.Equal(got, []string{verbList, verbWatch}) {
		t.Errorf("egressexitrules verbs = %v, want [list watch]", got)
	}
	if got := verbsFor(t, role, "egressexitrules/status"); !slices.Equal(got, []string{"get", "patch", "update"}) {
		t.Errorf("egressexitrules/status verbs = %v, want [get patch update]", got)
	}
	if got := verbsFor(t, role, "vpcattachments"); !slices.Equal(got, []string{"get", verbList, verbWatch}) {
		t.Errorf("vpcattachments verbs = %v, want [get list watch]", got)
	}
}

func TestCNIRoleGrantsExactlyListAndWatchOnRulesAndAttachments(t *testing.T) {
	const role = "../../config/galactic-cni/rbac.yaml"
	if got := verbsFor(t, role, "egressexitrules"); !slices.Equal(got, []string{verbList, verbWatch}) {
		t.Errorf("egressexitrules verbs = %v, want [list watch]", got)
	}
	if got := verbsFor(t, role, "vpcattachments"); !slices.Equal(got, []string{verbList, verbWatch}) {
		t.Errorf("vpcattachments verbs = %v, want [list watch]", got)
	}
}
