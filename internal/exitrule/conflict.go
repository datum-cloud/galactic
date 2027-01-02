// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"net/netip"
	"sort"

	"k8s.io/apimachinery/pkg/types"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

func keyOf(r *bgpv1alpha1.EgressExitRule) types.NamespacedName {
	return types.NamespacedName{Namespace: r.Namespace, Name: r.Name}
}

// sortByAge orders rules oldest first, so which of two overlapping rules is
// older is the same on every shard.
func sortByAge(rules []*bgpv1alpha1.EgressExitRule) {
	sort.SliceStable(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
}

// allowList returns a rule's IPv4 and IPv6 allow-list prefixes, skipping an
// entry that does not parse, which the API refuses.
func allowList(r *bgpv1alpha1.EgressExitRule) (v4, v6 []netip.Prefix) {
	for _, p := range r.Spec.IPv4Prefixes {
		if pp, err := netip.ParsePrefix(string(p)); err == nil {
			v4 = append(v4, pp.Masked())
		}
	}
	for _, p := range r.Spec.IPv6Prefixes {
		if pp, err := netip.ParsePrefix(string(p)); err == nil {
			v6 = append(v6, pp.Masked())
		}
	}
	return v4, v6
}

// findConflicts walks rules, oldest first, and returns for each rule whose
// allow-lists overlap an older programmed rule a message naming that rule.
// Exit addresses are not scoped to a VPC, so rules conflict across VPCs and
// tenants. A rule that conflicts holds nothing back from later rules.
func findConflicts(rules []*bgpv1alpha1.EgressExitRule) map[types.NamespacedName]string {
	out := map[types.NamespacedName]string{}
	var set4, set6 intervalSet
	for _, r := range rules {
		v4, v6 := allowList(r)
		own4, own6 := coalesce(v4), coalesce(v6)
		clash := ""
		for _, x := range own4 {
			if o, ok := set4.overlap(x); ok {
				clash = "an IPv4 prefix overlaps " + o
				break
			}
		}
		if clash == "" {
			for _, x := range own6 {
				if o, ok := set6.overlap(x); ok {
					clash = "an IPv6 prefix overlaps " + o
					break
				}
			}
		}
		if clash != "" {
			out[keyOf(r)] = clash
			continue
		}
		owner := "rule " + r.Namespace + "/" + r.Name
		for _, x := range own4 {
			set4.add(x, owner)
		}
		for _, x := range own6 {
			set6.add(x, owner)
		}
	}
	return out
}
