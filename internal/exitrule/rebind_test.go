// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
)

// setEligible rewrites the eligible annotation of an advertisement; an empty
// value removes the annotation, as a recreated advertisement has none.
func (e *env) setEligible(name, value string) {
	e.t.Helper()
	var adv bgpv1alpha1.BGPAdvertisement
	if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: testSysNS, Name: name}, &adv); err != nil {
		e.t.Fatal(err)
	}
	if value == "" {
		delete(adv.Annotations, crdnames.AnnotationSourceCheckEligible)
	} else {
		if adv.Annotations == nil {
			adv.Annotations = map[string]string{}
		}
		adv.Annotations[crdnames.AnnotationSourceCheckEligible] = value
	}
	if err := e.c.Update(context.Background(), &adv); err != nil {
		e.t.Fatal(err)
	}
}

// deleteHolder deletes the rule's own VPCAttachment, as the first step of a
// replacement does.
func (e *env) deleteHolder() {
	e.t.Helper()
	if err := e.c.Delete(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		e.t.Fatal(err)
	}
}

func appliedRule(t *testing.T, peers ...client.Object) *env {
	t.Helper()
	e := newEnv(t, append(baseObjs(eligTrue, newRule("r1", 0)), peers...)...)
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied || !e.table.live()[testPrefix] {
		t.Fatalf("setup: entry = %+v live = %v", ent, e.table.live())
	}
	return e
}

// The rebind grace covers a missing holder, never a neighbour that is not
// enforced: while the holder is gone and a peer reads enforced the entries stay,
// and the pass that finds the peer unenforced drops them at once.
func TestRebindGraceNeverCoversAnUnenforcedPeer(t *testing.T) {
	e := appliedRule(t, peerObjs(eligTrue)...)
	e.deleteHolder()
	e.sync()
	if ent, _ := e.shardEntry("r1"); ent.Reason != ReasonRebindGrace || !e.table.live()[testPrefix] {
		t.Fatalf("with the holder gone and the peer enforced: entry = %+v live = %v", ent, e.table.live())
	}

	e.setEligible(advName(peerAttID), crdnames.AnnotationSourceCheckEligibleValue)
	e.sync()
	if len(e.table.live()) != 0 {
		t.Errorf("entries live after the peer lost enforcement during the grace: %v", e.table.live())
	}
	ent, _ := e.shardEntry("r1")
	if ent.Applied || ent.Reason != ReasonSourceCheck || !strings.Contains(ent.Message, advName(peerAttID)) {
		t.Errorf("entry = %+v, want a source check refusal naming the peer", ent)
	}
	if n := warnings(e.events(), ReasonSourceCheck); n != 1 {
		t.Errorf("%d refusal events, want 1", n)
	}
}

// A neighbour that is healthy but not marked yet, as one published while the
// holder is being replaced is (no sibling was enforced to copy), does not drop
// the entries the rebind grace holds. The grace stays bounded: when it ends the
// entries go.
func TestMissingHolderGraceSurvivesAnUnmarkedNeighbour(t *testing.T) {
	e := appliedRule(t)
	e.deleteHolder()
	e.sync()
	e.create(siblingAdvertisement(""))
	e.sync()
	ent, _ := e.shardEntry("r1")
	if ent.Reason != ReasonRebindGrace || !ent.Applied || !e.table.live()[testPrefix] {
		t.Fatalf("holder gone, unmarked neighbour arrived: entry = %+v live = %v", ent, e.table.live())
	}

	e.setEligible(advName(peerAttID), crdnames.AnnotationSourceCheckEnforcedValue)
	e.sync()
	if ent, _ := e.shardEntry("r1"); ent.Reason != ReasonRebindGrace || !e.table.live()[testPrefix] {
		t.Fatalf("neighbour marked enforced: entry = %+v live = %v", ent, e.table.live())
	}

	e.setEligible(advName(peerAttID), "")
	e.sync()
	e.clock.Add(3 * time.Minute)
	e.sync()
	if len(e.table.live()) != 0 {
		t.Errorf("entries live after the grace with the neighbour still unmarked: %v", e.table.live())
	}
	if ent, _ := e.shardEntry("r1"); ent.Applied || ent.Reason != ReasonUnresolved {
		t.Errorf("entry after the grace = %+v", ent)
	}
}

// A neighbour marked eligible but not enforced is not covered by the grace, even
// when it was unmarked a pass before.
func TestRebindGraceDropsAtOnceWhenAnUnmarkedNeighbourIsMarkedUnenforced(t *testing.T) {
	e := appliedRule(t)
	e.deleteHolder()
	e.sync()
	e.create(siblingAdvertisement(""))
	e.sync()
	if !e.table.live()[testPrefix] {
		t.Fatalf("entries dropped for an unmarked neighbour: %v", e.table.live())
	}
	e.setEligible(advName(peerAttID), crdnames.AnnotationSourceCheckEligibleValue)
	e.sync()
	if len(e.table.live()) != 0 {
		t.Errorf("entries live beside a neighbour marked not enforced: %v", e.table.live())
	}
}

// A rule stays applied while an attachment of the VPC is pending, or lands on
// another node, and is dropped only when that attachment's advertisement shows
// up on this node without the check enforced.
func TestRuleStaysAppliedWhileAPeerIsPendingAndDropsWhenItArrivesUnenforced(t *testing.T) {
	e := appliedRule(t)
	pending := newAttachment("nic-2", testVPC)
	pending.Status = cloudv1alpha1.VPCAttachmentStatus{}
	if err := e.c.Create(context.Background(), pending); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied || !e.table.live()[testPrefix] {
		t.Fatalf("with a pending peer: entry = %+v live = %v", ent, e.table.live())
	}

	elsewhere := peerObjs(eligOnly)[1].(*bgpv1alpha1.BGPAdvertisement)
	elsewhere.Spec.RouterRef.Name = "router-2"
	if err := e.c.Create(context.Background(), elsewhere); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if ent, _ := e.shardEntry("r1"); !ent.Applied {
		t.Fatalf("with a peer placed on another node: entry = %+v", ent)
	}

	here := elsewhere.DeepCopy()
	here.Spec.RouterRef.Name = testRouter
	if err := e.c.Update(context.Background(), here); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if ent, _ := e.shardEntry("r1"); ent.Applied || ent.Reason != ReasonSourceCheck || len(e.table.live()) != 0 {
		t.Errorf("with the peer's advertisement here, unenforced: entry = %+v live = %v", ent, e.table.live())
	}
}

// A holder whose advertisement was recreated, with no annotation yet, has the
// grace; one whose neighbour is not enforced does not.
func TestRecreatedHolderAdvertisementDoesNotGraceAnUnenforcedPeer(t *testing.T) {
	e := appliedRule(t, peerObjs(eligTrue)...)
	e.setEligible(advName(testAttID), "")
	e.sync()
	if ent, _ := e.shardEntry("r1"); ent.Reason != ReasonRebindGrace || !e.table.live()[testPrefix] {
		t.Fatalf("recreated advertisement, peer enforced: entry = %+v live = %v", ent, e.table.live())
	}
	e.setEligible(advName(peerAttID), crdnames.AnnotationSourceCheckEligibleValue)
	e.sync()
	if len(e.table.live()) != 0 {
		t.Errorf("entries stayed live beside an unenforced peer: %v", e.table.live())
	}
	if ent, _ := e.shardEntry("r1"); ent.Reason != ReasonSourceCheck {
		t.Errorf("entry = %+v", ent)
	}
}

// A refused update still removes the prefixes the spec dropped, with the
// suspensions, so a removed address does not stay live because another prefix of
// the same generation was refused.
func TestRefusedUpdateStillRemovesDroppedPrefixes(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix, otherPrefix)))...)
	e.sync()
	const added = thirdPrefix
	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix, added}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.table.refusePrefix = netip.MustParsePrefix(added)
	e.sync()
	if e.table.live()[otherPrefix] {
		t.Fatalf("the removed prefix is still live: %v", e.table.live())
	}
	if !e.table.draining()[otherPrefix] {
		t.Errorf("the removed prefix is not draining: %v", e.table.draining())
	}
	if live := e.table.live(); !live[testPrefix] || live[added] {
		t.Errorf("live = %v, want the kept prefix only", live)
	}

	e.table.refusePrefix = netip.Prefix{}
	e.sync()
	if live := e.table.live(); !live[testPrefix] || !live[added] || live[otherPrefix] {
		t.Errorf("live after the retry = %v", live)
	}
}

type recordedEvent struct{ reason, action, note string }

// actionRecorder keeps what the controller asked the event recorder for,
// including the action, which the folded series is keyed by.
type actionRecorder struct {
	mu  sync.Mutex
	evs []recordedEvent
}

func (a *actionRecorder) Eventf(_ runtime.Object, _ runtime.Object, _, reason, action, note string, args ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.evs = append(a.evs, recordedEvent{reason, action, fmt.Sprintf(note, args...)})
}

func (a *actionRecorder) byReason(reason string) []recordedEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []recordedEvent
	for _, ev := range a.evs {
		if ev.reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

// client-go keys an event series by object, reason and action and keeps the
// first note. Three different changes must have three different actions, or the
// second and third would fold into the first and name only its prefixes.
func TestEveryChangeIsItsOwnEventSeries(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0, withV4(testPrefix)))...)
	rec := &actionRecorder{}
	e.ctl.opt.Recorder = rec
	e.sync()
	for i, p := range []string{otherPrefix, thirdPrefix} {
		r := e.rule("r1")
		r.Spec.IPv4Prefixes = append(r.Spec.IPv4Prefixes, bgpv1alpha1.EgressExitIPv4CIDR(p))
		r.Generation = int64(i + 2)
		if err := e.c.Update(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		e.sync()
	}
	got := rec.byReason(EventAddressApplied)
	if len(got) != 3 {
		t.Fatalf("applied events = %+v, want three", got)
	}
	seen := map[string]string{}
	for i, want := range []string{testPrefix, otherPrefix, thirdPrefix} {
		if prev, dup := seen[got[i].action]; dup {
			t.Errorf("events share the action %q: %q and %q", got[i].action, prev, got[i].note)
		}
		seen[got[i].action] = got[i].note
		if !strings.HasSuffix(got[i].note, "prefixes="+want) {
			t.Errorf("event %d note = %q, want it to name %s", i, got[i].note, want)
		}
	}
}

// A change of more prefixes than one note holds lists as many as fit, counts the
// rest, and still tells two such changes apart: the action digests every prefix.
func TestLongChangesAreTruncatedToTheNoteLimitAndStillDistinct(t *testing.T) {
	e := newEnv(t, baseObjs(eligTrue, newRule("r1", 0))...)
	rec := &actionRecorder{}
	e.ctl.opt.Recorder = rec
	prefixes := func(last string) []netip.Prefix {
		out := make([]netip.Prefix, 0, 101)
		for i := range 100 {
			out = append(out, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", i)))
		}
		return append(out, netip.MustParsePrefix(last))
	}
	r := e.rule("r1")
	e.ctl.event(r, EventAddressApplied, prefixes("172.16.0.0/16"))
	e.ctl.event(r, EventAddressApplied, prefixes("172.17.0.0/16"))
	got := rec.byReason(EventAddressApplied)
	if len(got) != 2 {
		t.Fatalf("events = %+v", got)
	}
	for _, ev := range got {
		if len(ev.note) > maxEventNote {
			t.Errorf("note is %d bytes, over the %d the API accepts", len(ev.note), maxEventNote)
		}
		if !strings.Contains(ev.note, " more") || !strings.Contains(ev.note, "10.0.0.0/16,10.1.0.0/16") {
			t.Errorf("note = %q, want the first prefixes and a count", ev.note)
		}
	}
	if got[0].action == got[1].action {
		t.Errorf("changes that differ in their last prefix share the action %q", got[0].action)
	}
}
