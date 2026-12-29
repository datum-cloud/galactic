// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"strings"
	"testing"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// siblingAdvertisement is the advertisement of a new workload of the VPC on the
// node, as galactic-cni writes it before it has examined the attachment.
func siblingAdvertisement(eligible string) *bgpv1alpha1.BGPAdvertisement {
	return peerObjs(eligible)[1].(*bgpv1alpha1.BGPAdvertisement)
}

func (e *env) create(obj *bgpv1alpha1.BGPAdvertisement) {
	e.t.Helper()
	if err := e.c.Create(context.Background(), obj); err != nil {
		e.t.Fatal(err)
	}
}

// A scale-up or a rolling update puts a sibling on the holder's node. Its
// advertisement has no mark for a moment, and the rule keeps its entries, with
// the dedicated sessions they carry, while galactic-cni examines it.
func TestSiblingMarkedWithinTheGraceKeepsTheRuleAndItsSessions(t *testing.T) {
	e := appliedRule(t)
	removes := e.table.removes
	e.create(siblingAdvertisement(""))
	e.sync()
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonRebindGrace || !e.table.live()[testPrefix] {
		t.Fatalf("with an unmarked sibling: entry = %+v live = %v", ent, e.table.live())
	}
	if e.table.removes != removes {
		t.Errorf("the rule's entries were removed during the grace: %d removals", e.table.removes-removes)
	}

	e.clock.Add(peerGrace / 2)
	e.setEligible(advName(peerAttID), crdnames.AnnotationSourceCheckEnforcedValue)
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied || ent.Reason != ReasonApplied || !e.table.live()[testPrefix] {
		t.Fatalf("with the sibling enforced: entry = %+v live = %v", ent, e.table.live())
	}
	if e.table.removes != removes {
		t.Errorf("the rule's entries were removed: %d removals", e.table.removes-removes)
	}
}

// A sibling that stays unmarked past the grace refuses the rule.
func TestSiblingUnmarkedPastTheGraceDropsTheRule(t *testing.T) {
	e := appliedRule(t)
	e.create(siblingAdvertisement(""))
	e.sync()
	e.clock.Add(peerGrace - 1)
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Fatalf("inside the grace: entry = %+v", ent)
	}
	if next := e.ctl.next(); next.IsZero() || next.After(e.clock.Now().Add(2)) {
		t.Errorf("no pass is due when the grace ends: next = %v now = %v", next, e.clock.Now())
	}
	e.clock.Add(2)
	e.sync()
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonSourceCheck || len(e.table.live()) != 0 {
		t.Errorf("past the grace: entry = %+v live = %v", ent, e.table.live())
	}
}

// A sibling that is marked not eligible, or eligible but not enforced, is
// refused at once.
func TestSiblingWithAnExplicitMarkDropsTheRuleAtOnce(t *testing.T) {
	for _, mark := range []string{eligFalse, eligOnly} {
		t.Run(mark, func(t *testing.T) {
			e := appliedRule(t)
			e.create(siblingAdvertisement(mark))
			e.sync()
			ent, _ := e.shardEntry("r1")
			if ent.Applied || ent.Reason != ReasonSourceCheck || len(e.table.live()) != 0 {
				t.Errorf("entry = %+v live = %v", ent, e.table.live())
			}
		})
	}
}

// legacyIngressAdvertisement is the advertisement the legacy ingress sidecar
// publishes for the VPC on the node. No attachment link backs it, so
// galactic-cni never marks it.
func legacyIngressAdvertisement() *bgpv1alpha1.BGPAdvertisement {
	adv := siblingAdvertisement("")
	adv.Name = crdnames.BGPAdvertisementName(testVPCID, crdnames.LegacyIngressAttachment, testNode)
	return adv
}

// The legacy ingress advertisement is not a tenant workload that can send from
// the rule's exit block, so it never refuses the rule, inside the grace or past it.
func TestLegacyIngressAdvertisementDoesNotRefuseTheRule(t *testing.T) {
	e := appliedRule(t)
	e.create(legacyIngressAdvertisement())
	e.sync()
	e.clock.Add(peerGrace + 1)
	e.sync()
	ent, _ := e.shardEntry("r1")
	if !ent.Applied || ent.Reason != ReasonApplied || !e.table.live()[testPrefix] {
		t.Fatalf("with the legacy ingress advertisement: entry = %+v live = %v", ent, e.table.live())
	}
	if len(e.ctl.unmarked) != 0 {
		t.Errorf("unmarked = %v, want the legacy advertisement not tracked", e.ctl.unmarked)
	}
}

// An unmarked advertisement of a real attachment is still refused past the
// grace, even when the legacy ingress advertisement is present.
func TestUnmarkedAttachmentIsStillRefusedBesideTheLegacyIngressAdvertisement(t *testing.T) {
	e := appliedRule(t)
	e.create(legacyIngressAdvertisement())
	e.create(siblingAdvertisement(""))
	e.sync()
	e.clock.Add(peerGrace + 1)
	e.sync()
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonSourceCheck || len(e.table.live()) != 0 {
		t.Fatalf("past the grace: entry = %+v live = %v", ent, e.table.live())
	}
	if !strings.Contains(ent.Message, "1 other attachments") || strings.Contains(ent.Message, "ingress") {
		t.Errorf("message = %q, want only the real attachment counted", ent.Message)
	}
}
