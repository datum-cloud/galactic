// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"net/netip"
	"slices"
	"time"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
)

// put writes a rule's entries to the table and, once the table accepts them,
// records what changed in st and as events. A refused write leaves st as it
// was.
func (c *Controller) put(r *bgpv1alpha1.EgressExitRule, st *ruleState, blocks []natmap.ExitBlock,
	want, suspended, bases []netip.Prefix, v4n, v6n int32,
) error {
	if !st.programmed {
		id, err := c.alloc()
		if err != nil {
			return err
		}
		st.id = id
	}
	rule := Rule{ID: st.id, Blocks: blocks, Prefixes: want, Suspended: suspended,
		IPv6Bases: bases}
	if err := c.opt.Table.Put(rule, c.opt.Drain); err != nil {
		if !st.programmed {
			c.ids[st.id] = false
		}
		return err
	}
	old := st.prefixes
	newSet := setOf(append(slices.Clone(want), suspended...))
	cutSet := setOf(suspended)
	var added, drained, newlyCut []netip.Prefix
	for p := range newSet {
		if _, had := old[p]; !had {
			added = append(added, p)
		}
	}
	for p := range cutSet {
		if _, was := st.cut[p]; !was {
			newlyCut = append(newlyCut, p)
		}
	}
	for p := range old {
		if _, keep := newSet[p]; !keep {
			drained = append(drained, p)
		}
	}
	// A removed prefix keeps claiming replies, so it keeps being advertised, until
	// its drain deadline; one that was suspended was already withdrawn and stays
	// so. A prefix that came back, or became suspended, is no longer draining.
	for p := range newSet {
		delete(st.draining, p)
	}
	if c.opt.Drain > 0 {
		for _, p := range drained {
			if _, wasCut := st.cut[p]; wasCut {
				continue
			}
			if st.draining == nil {
				st.draining = map[netip.Prefix]time.Time{}
			}
			st.draining[p] = c.opt.Now().Add(c.opt.Drain)
		}
	}
	st.programmed, st.written, st.prefixes, st.cut, st.obj = true, true, newSet, cutSet, r
	st.blocks, st.allow, st.bases = blocks, slices.Clone(want), slices.Clone(bases)
	st.v4, st.v6, st.suspended = v4n, v6n, int32(len(suspended))
	c.event(r, EventAddressApplied, added)
	c.event(r, EventAddressSuspended, newlyCut)
	if len(drained) > 0 && c.opt.Drain > 0 {
		// The table stamped its deadline while Put ran; a clock read after Put
		// returns is never earlier than that.
		c.drains = append(c.drains, drainDeadline{at: c.opt.Now().Add(c.opt.Drain)})
		c.event(r, EventAddressDraining, drained)
	} else {
		c.event(r, EventAddressRemoved, drained)
	}
	return nil
}

// inside reports whether p is one of the prefixes or lies inside one of them,
// which the table requires of a suspended prefix.
func inside(p netip.Prefix, prefixes map[netip.Prefix]struct{}) bool {
	for bits := 1; bits <= p.Bits(); bits++ {
		if anc, err := p.Addr().Prefix(bits); err == nil {
			if _, ok := prefixes[anc]; ok {
				return true
			}
		}
	}
	return false
}

// capCut returns the suspensions to write: the spec's first, then the ones
// already held to fill what is left, each inside the allow-list, and at most the
// table's limit, since the table refuses a write with more. The spec's go first
// so that a spec which swaps one suspension for another is written when the
// table holds as many as it takes.
func capCut(allow map[netip.Prefix]struct{}, held map[netip.Prefix]struct{}, suspended []netip.Prefix) []netip.Prefix {
	out := map[netip.Prefix]struct{}{}
	for _, list := range [][]netip.Prefix{suspended, sortedKeys(held)} {
		for _, p := range list {
			if len(out) >= natmap.ExitMaxSuspended {
				break
			}
			if inside(p, allow) {
				out[p] = struct{}{}
			}
		}
	}
	return sortedKeys(out)
}

// samePrefixes reports whether the two sets hold the same prefixes.
func samePrefixes(a, b map[netip.Prefix]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for p := range a {
		if _, ok := b[p]; !ok {
			return false
		}
	}
	return true
}

// suspendOnly writes the prefixes the rule's spec suspends, and unsuspends
// none, to a programmed rule whose full update the table refused. It leaves the
// allow-list and the blocks as the table holds them, and takes only the
// suspensions inside that allow-list, at most the table's limit, which the
// table would refuse otherwise. It reports whether the table took a write.
func (c *Controller) suspendOnly(r *bgpv1alpha1.EgressExitRule, st *ruleState, suspended []netip.Prefix) bool {
	if !st.programmed || st.blocks == nil {
		return false
	}
	cut := capCut(setOf(st.allow), st.cut, suspended)
	if samePrefixes(setOf(cut), st.cut) {
		return false
	}
	// A refusal leaves the held entries as they are, which is all there is to do.
	if c.put(r, st, st.blocks, st.allow, cut, st.bases, st.v4, st.v6) != nil {
		return false
	}
	// The held entries are no longer what the spec's fingerprint names.
	st.fp = ""
	return true
}

// holdResult says what a holdUpdate pass did to the entries the table holds.
type holdResult struct {
	// removed and suspended are true when this pass wrote removals, or new
	// suspensions, to the table.
	removed, suspended bool
	// current is true when the pass had nothing to write because the table
	// already holds suspensions of the spec's, which an earlier pass wrote.
	current bool
}

// note returns the part of a rule's status message that says what was applied to
// the entries held, or "" when nothing was, so that the status never claims a
// write the table did not take. A pass with nothing to write also reports the
// suspensions an earlier pass wrote when held is set, for a status that has to
// keep saying what the table holds.
func (h holdResult) note(held bool) string {
	switch {
	case h.removed && h.suspended:
		return "the spec's removals, and its suspensions inside the entries held, were applied to them"
	case h.removed:
		return "the spec's removals were applied to the entries held"
	case h.suspended || (held && h.current):
		return "the spec's suspensions inside the entries held were applied to them"
	}
	return ""
}

// holdUpdate applies the part of a rule's spec change that tightens its held
// entries while its workload is not resolved: prefixes removed from the
// allow-list drain, and suspensions inside the entries held are written. New
// prefixes wait for the workload, since the held block is the previous
// workload's, and so do suspensions inside them. It reports what the table took.
func (c *Controller) holdUpdate(r *bgpv1alpha1.EgressExitRule, st *ruleState) holdResult {
	if !st.programmed || st.blocks == nil {
		return holdResult{}
	}
	want, suspended, _, _ := desiredPrefixes(r)
	heldAllow := setOf(st.allow)
	keep := make([]netip.Prefix, 0, len(want))
	var v4n, v6n int32
	for _, p := range want {
		if _, ok := heldAllow[p]; !ok {
			continue
		}
		keep = append(keep, p)
		if p.Addr().Is4() {
			v4n++
		} else {
			v6n++
		}
	}
	// A suspension outside the entries kept would make the table refuse the
	// whole write, the suspensions inside them with it.
	cut := capCut(setOf(keep), st.cut, suspended)
	removed := len(keep) != len(st.allow)
	newCut := !samePrefixes(setOf(cut), st.cut)
	if !removed && !newCut {
		for _, p := range suspended {
			if _, ok := st.cut[p]; ok {
				return holdResult{current: true}
			}
		}
		return holdResult{}
	}
	// The bases held stay with the held allow-list, and go with its last IPv6
	// prefix: the table refuses bases without an IPv6 exit prefix.
	bases := st.bases
	if !hasIPv6(keep) {
		bases = nil
	}
	if err := c.put(r, st, st.blocks, keep, cut, bases, v4n, v6n); err != nil {
		c.refusal(r, st, classify(err), err.Error())
		// Only the suspensions are written then, not the removals.
		return holdResult{suspended: c.suspendOnly(r, st, suspended)}
	}
	// The held entries are no longer what the spec's fingerprint names, so the
	// next resolved pass writes the rule in full.
	st.fp = ""
	return holdResult{removed: removed, suspended: newCut}
}
