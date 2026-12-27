// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/attachment"
)

type stubVPCs struct{ vpc *cloudv1alpha1.VPC }

func (s stubVPCs) IngressVPC(context.Context, string) (*cloudv1alpha1.VPC, string, error) {
	return s.vpc, "", nil
}

// TestAdmitServiceAdmission covers the listener's reading of its EdgeService's
// Admitted condition: an edit moves the service's generation ahead of the
// condition until the EdgeService reconciler runs, and an accepted listener
// must keep its grant, and so its NetworkServices, meanwhile.
func TestAdmitServiceAdmission(t *testing.T) {
	const (
		current = int64(2)
		stale   = int64(1)
	)
	notGranted := galacticv1alpha1.EdgeListenerReasonCapabilityNotGranted
	awaiting := galacticv1alpha1.EdgeListenerReasonAwaitingAdmission
	tests := []struct {
		name         string
		accepted     bool
		admitted     *metav1.Condition
		mutate       func(*galacticv1alpha1.EdgeService)
		deleted      bool
		wantGrant    bool
		wantAwaiting bool
		wantReason   string
	}{
		{"Current", true, admitted(current, metav1.ConditionTrue), nil, false, true, false, ""},
		{"StaleKeepsGrant", true, admitted(stale, metav1.ConditionTrue), nil, false, true, true, ""},
		{"StaleFalseWaits", true, admitted(stale, metav1.ConditionFalse), nil, false, false, false, awaiting},
		{"NewServiceWaits", true, nil, nil, false, false, false, awaiting},
		{"NeverAcceptedWaits", false, admitted(stale, metav1.ConditionTrue), nil, false, false, false, awaiting},
		{"NeverAcceptedNoCondition", false, nil, nil, false, false, false, awaiting},
		{"CurrentFalseWithdraws", true, admitted(current, metav1.ConditionFalse), nil, false, false, false, notGranted},
		{"GoneWithdraws", true, nil, nil, true, false, false, notGranted},
		{"CapabilityRevokedWhileStale", true, admitted(stale, metav1.ConditionTrue),
			func(s *galacticv1alpha1.EdgeService) { s.Spec.Capabilities = []string{SocketAccess} },
			false, false, false, notGranted},
		{"ExpiredWhileStale", true, admitted(stale, metav1.ConditionTrue),
			func(s *galacticv1alpha1.EdgeService) {
				s.Spec.ValidUntil = &metav1.Time{Time: time.Now().Add(-time.Minute)}
			}, false, false, false, notGranted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "v", UID: "u1"}}
			var svc *galacticv1alpha1.EdgeService
			if !tt.deleted {
				svc = &galacticv1alpha1.EdgeService{
					ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s", Generation: current}}
				svc.Spec.ProviderRef = galacticv1alpha1.EdgeProviderReference{Name: "p"}
				svc.Spec.VPCRef.UID = "u1"
				svc.Spec.Capabilities = []string{SocketAccess, PublicListener}
				if tt.admitted != nil {
					meta.SetStatusCondition(&svc.Status.Conditions, *tt.admitted)
				}
				if tt.mutate != nil {
					tt.mutate(svc)
				}
			}
			l := &galacticv1alpha1.EdgeListener{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "l", Generation: 1}}
			l.Spec.ProviderRef = galacticv1alpha1.EdgeProviderReference{Name: "p"}
			l.Spec.ServiceRef = galacticv1alpha1.EdgeListenerServiceReference{Namespace: "ns", Name: "s"}
			if tt.accepted {
				meta.SetStatusCondition(&l.Status.Conditions, metav1.Condition{
					Type: galacticv1alpha1.EdgeListenerAccepted, Status: metav1.ConditionTrue,
					Reason: galacticv1alpha1.EdgeListenerReasonAccepted, ObservedGeneration: l.Generation})
			}
			r := &Reconciler{VPCs: stubVPCs{vpc}}
			g, ref, err := r.checkGrant(context.Background(), l, svc, nil, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if (g != nil) != tt.wantGrant {
				t.Fatalf("grant = %v, refusal = %+v; want grant %v", g, ref, tt.wantGrant)
			}
			if g != nil && (g.awaiting != "") != tt.wantAwaiting {
				t.Errorf("awaiting = %q, want waiting %v", g.awaiting, tt.wantAwaiting)
			}
			if tt.wantReason != "" && (ref == nil || ref.reason != tt.wantReason) {
				t.Errorf("refusal = %+v, want reason %s", ref, tt.wantReason)
			}
		})
	}
}

// TestAdmitListenerEditedWhileStale checks that a listener whose own spec
// moved since it was accepted waits for the service's admission instead of
// keeping its grant.
func TestAdmitListenerEditedWhileStale(t *testing.T) {
	vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "v", UID: "u1"}}
	svc := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s", Generation: 2}}
	svc.Spec.ProviderRef = galacticv1alpha1.EdgeProviderReference{Name: "p"}
	svc.Spec.VPCRef.UID = "u1"
	svc.Spec.Capabilities = []string{SocketAccess, PublicListener}
	meta.SetStatusCondition(&svc.Status.Conditions, *admitted(1, metav1.ConditionTrue))
	l := &galacticv1alpha1.EdgeListener{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "l", Generation: 2}}
	l.Spec.ProviderRef = svc.Spec.ProviderRef
	l.Spec.ServiceRef = galacticv1alpha1.EdgeListenerServiceReference{Namespace: "ns", Name: "s"}
	meta.SetStatusCondition(&l.Status.Conditions, metav1.Condition{
		Type: galacticv1alpha1.EdgeListenerAccepted, Status: metav1.ConditionTrue,
		Reason: galacticv1alpha1.EdgeListenerReasonAccepted, ObservedGeneration: 1})
	r := &Reconciler{VPCs: stubVPCs{vpc}}
	g, ref, err := r.checkGrant(context.Background(), l, svc, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if g != nil || ref == nil || ref.reason != galacticv1alpha1.EdgeListenerReasonAwaitingAdmission {
		t.Errorf("grant = %v, refusal = %+v; want a refusal with reason AwaitingAdmission", g, ref)
	}
}

// TestAdmitAwaitingAdmissionDeadline checks that an accepted listener keeps
// its grant while the service's admission is behind only for the admission
// wait, counted from when Accepted began reporting AwaitingAdmission, and
// then withdraws until the admission catches up.
func TestAdmitAwaitingAdmissionDeadline(t *testing.T) {
	const wait = time.Minute
	awaiting := galacticv1alpha1.EdgeListenerReasonAwaitingAdmission
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name      string
		reason    string
		since     time.Time
		now       time.Time
		wantGrant bool
		wantUntil time.Time
	}{
		{"FirstPassStartsWait", galacticv1alpha1.EdgeListenerReasonAccepted, time.Time{}, start, true, start.Add(wait)},
		{"WithinWait", awaiting, start, start.Add(wait - time.Second), true, start.Add(wait)},
		{"AtDeadlineWithdraws", awaiting, start, start.Add(wait), false, time.Time{}},
		{"PastDeadlineWithdraws", awaiting, start, start.Add(time.Hour), false, time.Time{}},
		{"NoTransitionTimeStartsWait", awaiting, time.Time{}, start, true, start.Add(wait)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "v", UID: "u1"}}
			svc := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s", Generation: 2}}
			svc.Spec.ProviderRef = galacticv1alpha1.EdgeProviderReference{Name: "p"}
			svc.Spec.VPCRef.UID = "u1"
			svc.Spec.Capabilities = []string{SocketAccess, PublicListener}
			meta.SetStatusCondition(&svc.Status.Conditions, *admitted(1, metav1.ConditionTrue))
			l := &galacticv1alpha1.EdgeListener{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "l", Generation: 1}}
			l.Spec.ProviderRef = svc.Spec.ProviderRef
			l.Spec.ServiceRef = galacticv1alpha1.EdgeListenerServiceReference{Namespace: "ns", Name: "s"}
			l.Status.Conditions = []metav1.Condition{{
				Type: galacticv1alpha1.EdgeListenerAccepted, Status: metav1.ConditionTrue, Reason: tt.reason,
				ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(tt.since)}}
			r := &Reconciler{VPCs: stubVPCs{vpc}, AdmissionWait: wait}
			g, ref, err := r.checkGrant(context.Background(), l, svc, nil, tt.now)
			if err != nil {
				t.Fatal(err)
			}
			if (g != nil) != tt.wantGrant {
				t.Fatalf("grant = %v, refusal = %+v; want grant %v", g, ref, tt.wantGrant)
			}
			if g != nil && !g.awaitingUntil.Equal(tt.wantUntil) {
				t.Errorf("awaitingUntil = %v, want %v", g.awaitingUntil, tt.wantUntil)
			}
			if g == nil && (ref == nil || ref.reason != awaiting) {
				t.Errorf("refusal = %+v, want reason %s", ref, awaiting)
			}
		})
	}
}

func admitted(generation int64, status metav1.ConditionStatus) *metav1.Condition {
	return &metav1.Condition{Type: attachment.ConditionServiceAdmitted, Status: status, Reason: "Admitted",
		ObservedGeneration: generation}
}

// TestAdmitTimedOutMessageSurvivesNextPass checks that a listener withdrawn at
// its admission deadline keeps the timed-out message on later passes, and that
// a listener that was never accepted reports the plain stale message.
func TestAdmitTimedOutMessageSurvivesNextPass(t *testing.T) {
	const wait = time.Minute
	awaiting := galacticv1alpha1.EdgeListenerReasonAwaitingAdmission
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "v", UID: "u1"}}
	svc := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s", Generation: 2}}
	svc.Spec.ProviderRef = galacticv1alpha1.EdgeProviderReference{Name: "p"}
	svc.Spec.VPCRef.UID = "u1"
	svc.Spec.Capabilities = []string{SocketAccess, PublicListener}
	meta.SetStatusCondition(&svc.Status.Conditions, *admitted(1, metav1.ConditionTrue))
	newListener := func(c metav1.Condition) *galacticv1alpha1.EdgeListener {
		l := &galacticv1alpha1.EdgeListener{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "l", Generation: 1}}
		l.Spec.ProviderRef = svc.Spec.ProviderRef
		l.Spec.ServiceRef = galacticv1alpha1.EdgeListenerServiceReference{Namespace: "ns", Name: "s"}
		c.Type, c.ObservedGeneration = galacticv1alpha1.EdgeListenerAccepted, 1
		l.Status.Conditions = []metav1.Condition{c}
		return l
	}
	r := &Reconciler{VPCs: stubVPCs{vpc}, AdmissionWait: wait}
	check := func(l *galacticv1alpha1.EdgeListener, now time.Time) *refusal {
		t.Helper()
		g, ref, err := r.checkGrant(context.Background(), l, svc, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if g != nil || ref == nil || ref.reason != awaiting {
			t.Fatalf("grant = %v, refusal = %+v; want a refusal with reason %s", g, ref, awaiting)
		}
		return ref
	}

	t.Run("TimedOutMessageSurvives", func(t *testing.T) {
		l := newListener(metav1.Condition{Status: metav1.ConditionTrue, Reason: awaiting,
			LastTransitionTime: metav1.NewTime(start)})
		first := check(l, start.Add(wait))
		if !strings.Contains(first.message, "for longer than") {
			t.Fatalf("first pass message = %q, want the timed-out message", first.message)
		}
		l = newListener(metav1.Condition{Status: metav1.ConditionFalse, Reason: first.reason, Message: first.message})
		if second := check(l, start.Add(wait+time.Second)); second.message != first.message {
			t.Errorf("second pass message = %q, want %q", second.message, first.message)
		}
	})
	t.Run("NeverAcceptedIsNotTimedOut", func(t *testing.T) {
		l := newListener(metav1.Condition{Status: metav1.ConditionFalse, Reason: awaiting,
			Message: "EdgeService ns/s has no Admitted condition for generation 2 yet"})
		if got := check(l, start.Add(time.Hour)); strings.Contains(got.message, "for longer than") {
			t.Errorf("message = %q, want the plain stale message", got.message)
		}
	})
}
