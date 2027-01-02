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
	verbGet   = "get"
	verbList  = "list"
	verbPatch = "patch"
	verbWatch = "watch"
)

func verbsFor(t *testing.T, path, resource string) []string {
	t.Helper()
	return verbsForGroup(t, path, "galactic.datumapis.com", resource)
}

func verbsForGroup(t *testing.T, path, group, resource string) []string {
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
			if slices.Contains(r.Resources, resource) && slices.Contains(r.APIGroups, group) {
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
	if got := verbsFor(t, role, "egressexitrules/status"); !slices.Equal(got, []string{verbPatch}) {
		t.Errorf("egressexitrules/status verbs = %v, want [patch]", got)
	}
	// The recorder writes through events.k8s.io, so that group needs the grant
	// and the core group does not.
	if got := verbsForGroup(t, role, "events.k8s.io", "events"); !slices.Equal(got, []string{"create", verbPatch}) {
		t.Errorf("events.k8s.io events verbs = %v, want [create patch]", got)
	}
	if got := verbsForGroup(t, role, "", "events"); len(got) != 0 {
		t.Errorf("core events verbs = %v, want none", got)
	}
	if got := verbsFor(t, role, "vpcattachments"); !slices.Equal(got, []string{verbGet, verbList, verbWatch}) {
		t.Errorf("vpcattachments verbs = %v, want [get list watch]", got)
	}
}

// The shard advertises a workload's exit prefixes through BGPAdvertisements of
// its own, found by a label, and ranks the shards it reads. It needs no
// permission beyond the ones its own address advertisement already uses, and
// the role must keep them.
func TestShardRoleGrantsWhatTheExitPrefixAdvertisementUses(t *testing.T) {
	const role = "../../config/galactic-nat/rbac.yaml"
	want := []string{"create", "delete", verbGet, verbList, verbPatch, "update", verbWatch}
	if got := verbsFor(t, role, "bgpadvertisements"); !slices.Equal(got, want) {
		t.Errorf("bgpadvertisements verbs = %v, want %v", got, want)
	}
	// The unicast origination option writes a Discard route next to each
	// unicast advertisement, and the shard lists them even with it off, to
	// remove any it wrote before.
	if got := verbsFor(t, role, "bgpstaticroutes"); !slices.Equal(got, want) {
		t.Errorf("bgpstaticroutes verbs = %v, want %v", got, want)
	}
	if got := verbsFor(t, role, "bgprouters"); !slices.Equal(got, []string{verbGet, verbList, verbWatch}) {
		t.Errorf("bgprouters verbs = %v, want [get list watch]", got)
	}
	got := verbsFor(t, role, "egressshards")
	for _, v := range []string{verbGet, verbList, verbWatch} {
		if !slices.Contains(got, v) {
			t.Errorf("egressshards verbs = %v, missing %s", got, v)
		}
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
