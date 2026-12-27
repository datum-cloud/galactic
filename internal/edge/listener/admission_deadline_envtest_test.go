// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// acceptedListenerWithWait starts the controllers with the admission wait,
// creates the accepted listener publicListener against an ingress service
// and waits for its NetworkServices.
func (f *fixture) acceptedListenerWithWait(wait time.Duration) *galacticv1alpha1.EdgeService {
	f.t.Helper()
	cfg := f.listenerConfig()
	cfg.AdmissionWait = wait
	f.start(cfg)
	vpc := f.readyVPC()
	svc := f.newService(ingressSvc, vpc, []string{SocketAccess, PublicListener}, nil)
	f.newListener(publicListener, ingressSvc, vip6, vip4)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAccepted)
	eventually(f.t, "a NetworkService per port", func() bool {
		return f.netsvc(udp443) != nil && f.netsvc(tcp443) != nil
	})
	return svc
}

// staleAdmission edits svc's spec, which moves its generation ahead of its
// Admitted condition, as the EdgeService reconciler has yet to catch up.
func (f *fixture) staleAdmission(svc *galacticv1alpha1.EdgeService) {
	f.t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(svc), svc); err != nil {
			return err
		}
		svc.Spec.ValidUntil = &metav1.Time{Time: time.Now().Add(time.Hour)}
		return f.admin.Update(context.Background(), svc)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// TestListenerWithdrawnAtAdmissionDeadline checks that an accepted listener
// whose EdgeService admission stays behind keeps serving, then is withdrawn
// at the deadline with no event to prompt the pass: the controller must
// requeue the listener for it. Its NetworkServices go with it.
func TestListenerWithdrawnAtAdmissionDeadline(t *testing.T) {
	f := startAPI(t)
	svc := f.acceptedListenerWithWait(5 * time.Second)
	f.staleAdmission(svc)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAwaitingAdmission)
	if f.netsvc(udp443) == nil || f.netsvc(tcp443) == nil {
		t.Error("the listener's NetworkServices were removed while it waited")
	}
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonAwaitingAdmission)
	eventually(t, "the withdrawn listener's NetworkServices to go", func() bool {
		return f.netsvc(udp443) == nil && f.netsvc(tcp443) == nil
	})
}

// TestAdmissionWaitCountsFromWaitStart checks that the admission wait counts
// from when the listener began waiting, not from when it was accepted: a
// listener accepted for longer than the wait keeps serving through a fresh
// wait.
func TestAdmissionWaitCountsFromWaitStart(t *testing.T) {
	// A condition's time has one-second resolution, so the wait is up to a
	// second shorter than this; never watches for two.
	const wait = 6 * time.Second
	f := startAPI(t)
	svc := f.acceptedListenerWithWait(wait)
	time.Sleep(wait + time.Second)
	f.staleAdmission(svc)
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionTrue,
		galacticv1alpha1.EdgeListenerReasonAwaitingAdmission)
	never(t, "withdrew a listener before its wait ended", func() bool {
		status, _ := f.acceptance(publicListener)
		return status == metav1.ConditionFalse
	})
	f.expectCondition(publicListener, galacticv1alpha1.EdgeListenerAccepted, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonAwaitingAdmission)
}
