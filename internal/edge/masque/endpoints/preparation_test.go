package endpoints

import (
	"context"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

func TestPrepareRequiresCurrentTransportAndRegistrations(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	serving := false
	controller.Ready = func() bool { return serving }
	synchronize := func() {
		t.Helper()
		if err := syncBoth(t.Context(), controller); err != nil {
			t.Fatal(err)
		}
	}
	requirePending := func() {
		t.Helper()
		if err := controller.Prepare(t.Context()); err == nil {
			t.Fatal("listener published without current endpoint synchronization")
		}
	}
	requirePending()
	synchronize()
	requirePending()
	serving = true
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !controller.Prepared() {
		t.Fatal("completed synchronization is not healthy")
	}
	controller.Invalidate()
	if controller.Prepared() {
		t.Fatal("transport invalidation retained healthy endpoint state")
	}
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	var updated galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	controller.Registry.now = func() time.Time { return time.Now().Add(MaxStaleness) }
	requirePending()
	controller.Registry.now = time.Now
	if err := controller.Client.Delete(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	requirePending()
	synchronize()
	if err := controller.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareRejectsUnappliedCertificate(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Delete(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("listener published with a missing certificate")
	}
}

func TestPrepareDoesNotWaitForHungEndpointDrain(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	requestCtx, releaseRequest, err := controller.Registry.Resolve(request(endpoint.Spec))
	if err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(releaseRequest) }
	defer release()
	var updated galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.Enabled = false
	updated.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	drained := make(chan error, 1)
	go func() { drained <- syncBoth(t.Context(), controller) }()
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("disable did not revoke the active request")
	}
	prepared := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		err := controller.Prepare(ctx)
		controller.Invalidate()
		prepared <- err
	}()
	select {
	case err := <-prepared:
		if err == nil {
			t.Fatal("listener published while endpoint teardown was pending")
		}
	case <-time.After(time.Second):
		t.Fatal("listener preparation or invalidation waited for a hung handler")
	}
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	if status := updated.Status.Instances[0]; status.ForwardingStopped || status.AppliedRevision != 1 {
		t.Fatalf("premature disabled acknowledgment: %+v", status)
	}
	select {
	case err := <-drained:
		t.Fatalf("disable finished before the handler released: %v", err)
	default:
	}
	release()
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	if status := updated.Status.Instances[0]; !status.ForwardingStopped || status.AppliedRevision != 2 {
		t.Fatalf("missing completed disable acknowledgment: %+v", status)
	}
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("in-flight synchronization survived transport invalidation")
	}
}

func TestPrepareDoesNotWaitForExpiredHandler(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	requestCtx, releaseRequest, err := controller.Registry.Resolve(request(endpoint.Spec))
	if err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(releaseRequest) }
	defer release()
	controller.Registry.now = func() time.Time { return time.Now().Add(MaxStaleness) }
	expired := make(chan struct{})
	go func() { controller.Registry.Expire(); close(expired) }()
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expiry did not revoke the active request")
	}
	prepared := make(chan error, 1)
	go func() { prepared <- controller.Prepare(t.Context()) }()
	select {
	case err := <-prepared:
		if err == nil {
			t.Fatal("expired certificate was ready")
		}
	case <-time.After(time.Second):
		t.Fatal("certificate readiness waited for a hung handler")
	}
	if controller.Prepared() {
		t.Fatal("health remained ready with an expired registry")
	}
	release()
	<-expired
}

func TestDisableAcknowledgesWithoutReadyTransport(t *testing.T) {
	endpoint, secret := testEndpoint(t, "first", time.Now().Add(time.Hour))
	controller := testController(t, endpoint, secret)
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	controller.Ready = func() bool { return false }
	var updated galacticv1alpha1.MASQUEEndpoint
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.Enabled = false
	updated.Spec.Revision++
	if err := controller.Client.Update(t.Context(), &updated); err != nil {
		t.Fatal(err)
	}
	if err := syncBoth(t.Context(), controller); err != nil {
		t.Fatal(err)
	}
	if err := controller.Client.Get(t.Context(), client.ObjectKeyFromObject(endpoint), &updated); err != nil {
		t.Fatal(err)
	}
	if status := updated.Status.Instances[0]; status.State != stateDisabled || !status.ForwardingStopped {
		t.Fatalf("unready transport blocked disable: %+v", status)
	}
}
