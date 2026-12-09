// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
)

const (
	sessionKeyUID = "eeeeeeee-0000-4000-8000-000000000001"
	sessionPrefix = "fd20:a1b:2c3d:20:0:1::/96"
	instanceA     = "ei-pod-a"
	instanceB     = "ei-pod-b"
)

var sessionStart = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// sessionEnv is one MASQUEAuthorizedKey whose status the authority already
// reported, and an authority on a clock the test moves.
type sessionEnv struct {
	t   *testing.T
	c   client.Client
	a   *Authority
	key *galacticv1alpha1.MASQUEAuthorizedKey
	now time.Time
}

func newSessionEnv(t *testing.T, funcs interceptor.Funcs) *sessionEnv {
	t.Helper()
	key := authorizedKey("session-key", sessionKeyUID, publicHex(vectorKey()))
	key.Generation = 1
	key.Status = galacticv1alpha1.MASQUEAuthorizedKeyStatus{Prefix: sessionPrefix, ObservedGeneration: 1,
		Conditions: []metav1.Condition{{Type: galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition,
			Status: metav1.ConditionTrue, Reason: ReasonAuthorized, LastTransitionTime: metav1.NewTime(sessionStart)}}}
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(key).
		WithStatusSubresource(&galacticv1alpha1.MASQUEAuthorizedKey{}).WithInterceptorFuncs(funcs).Build()
	e := &sessionEnv{t: t, c: c, key: key, now: sessionStart}
	e.a = &Authority{Client: c, Namespace: testNS, Provider: testProvider, Cell: testCell,
		Now: func() time.Time { return e.now }}
	return e
}

func (e *sessionEnv) read() *galacticv1alpha1.MASQUEAuthorizedKey {
	e.t.Helper()
	var out galacticv1alpha1.MASQUEAuthorizedKey
	if err := e.c.Get(context.Background(), client.ObjectKeyFromObject(e.key), &out); err != nil {
		e.t.Fatal(err)
	}
	return &out
}

// wantGrantStatus fails unless the status the authority's key controller
// reports is still intact.
func (e *sessionEnv) wantGrantStatus(key *galacticv1alpha1.MASQUEAuthorizedKey) {
	e.t.Helper()
	ready := meta.FindStatusCondition(key.Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition)
	if key.Status.Prefix != sessionPrefix || key.Status.ObservedGeneration != 1 || ready == nil ||
		ready.Status != metav1.ConditionTrue {
		e.t.Fatalf("grant status changed: %+v", key.Status)
	}
}

func at(t time.Time) metav1.Time { return metav1.NewTime(t) }

// flush writes the sessions the authority recorded.
func (e *sessionEnv) flush() {
	e.a.flushSessions(context.Background())
}

// addKey creates another reported key named name with UID uid.
func (e *sessionEnv) addKey(name, uid string) {
	e.t.Helper()
	key := authorizedKey(name, uid, publicHex(vectorKey()))
	if err := e.c.Create(context.Background(), key); err != nil {
		e.t.Fatal(err)
	}
}

// countPatches returns interceptor funcs that count status patches in n.
func countPatches(n *int) interceptor.Funcs {
	return interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {
			*n++
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}
}

// TestSessionLifecycle covers a session from admission to retirement: it
// shows the instance, transport and start, renews its heartbeat once the
// written one is sessionHeartbeatWrite old, and never changes the grant
// status beside it.
func TestSessionLifecycle(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	if e.read().Status.Session != nil {
		t.Fatal("an admission wrote the session before the flush")
	}
	e.flush()
	got := e.read()
	want := &galacticv1alpha1.MASQUEAuthorizedKeySession{Instance: instanceA, Transport: transportH3,
		Since: new(at(sessionStart)), LastHeartbeatTime: at(sessionStart)}
	if !got.Status.Session.Since.Equal(want.Since) || got.Status.Session.Instance != want.Instance ||
		got.Status.Session.Transport != want.Transport ||
		!got.Status.Session.LastHeartbeatTime.Equal(&want.LastHeartbeatTime) {
		t.Fatalf("session after admission = %+v, want %+v", got.Status.Session, want)
	}
	e.wantGrantStatus(got)

	e.now = sessionStart.Add(sessionHeartbeatWrite)
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	e.flush()
	got = e.read()
	if s := got.Status.Session; s.Transport != transportH3 || !s.Since.Equal(new(at(sessionStart))) ||
		!s.LastHeartbeatTime.Equal(new(at(e.now))) {
		t.Fatalf("session after a heartbeat = %+v, want the start and transport kept and the heartbeat renewed", s)
	}
	e.wantGrantStatus(got)

	// A retirement by an instance that no longer holds the session keeps it.
	e.a.endSession(sessionKeyUID, session{instance: instanceB})
	e.flush()
	if got = e.read(); got.Status.Session == nil || got.Status.Session.Instance != instanceA {
		t.Fatalf("another instance's retirement changed the session: %+v", got.Status.Session)
	}
	e.a.endSession(sessionKeyUID, session{instance: instanceA})
	e.flush()
	if got = e.read(); got.Status.Session != nil {
		t.Fatalf("session after retirement = %+v, want none", got.Status.Session)
	}
	e.wantGrantStatus(got)
	if n := len(e.a.sessionTable().entries); n != 0 {
		t.Fatalf("%d sessions still recorded after the retirement was written", n)
	}
}

// TestHeartbeatsCoalesce is the regression test for #1691: renewals every
// 5 s write the session once per sessionHeartbeatWrite, not once each.
func TestHeartbeatsCoalesce(t *testing.T) {
	patches := 0
	e := newSessionEnv(t, countPatches(&patches))
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	e.flush()
	for range 2 * sessionHeartbeatWrite / (5 * time.Second) {
		e.now = e.now.Add(5 * time.Second)
		e.a.heartbeat(sessionKeyUID, session{instance: instanceA, transport: transportH3})
		e.flush()
	}
	if want := 3; patches != want {
		t.Fatalf("%d status patches for an admission and %v of renewals, want %d",
			patches, 2*sessionHeartbeatWrite, want)
	}
	if s := e.read().Status.Session; !s.LastHeartbeatTime.Equal(new(at(e.now))) {
		t.Fatalf("heartbeat = %v, want %v", s.LastHeartbeatTime, e.now)
	}
}

// TestSessionReplaced covers a new session of the key on another instance
// and a heartbeat the authority sees without the admission.
func TestSessionReplaced(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	e.flush()
	e.now = sessionStart.Add(time.Minute)
	e.a.startSession(sessionKeyUID, session{instance: instanceB, transport: transportH2})
	e.flush()
	if s := e.read().Status.Session; s.Instance != instanceB || s.Transport != transportH2 ||
		!s.Since.Equal(new(at(e.now))) {
		t.Fatalf("session after a new admission = %+v, want instance %s over h2 since %v", s, instanceB, e.now)
	}
	// A heartbeat of an instance the status does not name replaces the
	// session at once, with the renewal's transport and an unknown start.
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	e.flush()
	if s := e.read().Status.Session; s.Instance != instanceA || s.Transport != transportH3 || s.Since != nil {
		t.Fatalf("session after another instance's heartbeat = %+v", s)
	}
}

// TestSessionAfterRestart covers an authority that sees a session's
// heartbeat without its admission, as after a restart: it keeps the start
// and transport the status holds.
func TestSessionAfterRestart(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH2})
	e.flush()
	e.a = &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell,
		Now: func() time.Time { return e.now }}
	e.now = sessionStart.Add(5 * time.Second)
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	e.flush()
	if s := e.read().Status.Session; s.Transport != transportH2 || !s.Since.Equal(new(at(sessionStart))) ||
		!s.LastHeartbeatTime.Equal(new(at(e.now))) {
		t.Fatalf("session after a restarted authority's heartbeat = %+v", s)
	}
}

// TestSweepClearsStaleSessions covers the TTL: a session is kept while its
// heartbeat is at most MASQUEAuthorizedKeySessionTTL old and removed once
// it is older, with the authority's record of it.
func TestSweepClearsStaleSessions(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	ctx := context.Background()
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH2})
	e.flush()
	e.now = sessionStart.Add(galacticv1alpha1.MASQUEAuthorizedKeySessionTTL)
	if err := e.a.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if e.read().Status.Session == nil {
		t.Fatal("a session at its TTL was removed")
	}
	e.now = e.now.Add(time.Second)
	if err := e.a.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	got := e.read()
	if got.Status.Session != nil {
		t.Fatalf("session past its TTL = %+v, want none", got.Status.Session)
	}
	e.wantGrantStatus(got)
	if n := len(e.a.sessionTable().entries); n != 0 {
		t.Fatalf("%d stale sessions still recorded", n)
	}
}

// duringPatch returns interceptor funcs that run *hook, when set, before
// each status patch.
func duringPatch(hook *func()) interceptor.Funcs {
	return interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {
			if *hook != nil {
				(*hook)()
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}
}

// TestHeartbeatDuringWrite checks a heartbeat recorded while its session
// is being written neither changes the write nor counts as written.
func TestHeartbeatDuringWrite(t *testing.T) {
	var hook func()
	e := newSessionEnv(t, duringPatch(&hook))
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	e.flush()
	written := sessionStart.Add(sessionHeartbeatWrite)
	e.now = written
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	hook = func() {
		hook = nil
		e.now = written.Add(5 * time.Second)
		e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	}
	e.flush()
	if s := e.read().Status.Session; !s.LastHeartbeatTime.Equal(new(at(written))) {
		t.Fatalf("written heartbeat = %v, want %v", s.LastHeartbeatTime, written)
	}
	t.Run("recorded", func(t *testing.T) {
		got := e.a.sessionTable().entries[sessionKeyUID]
		if !got.written.Equal(written) {
			t.Fatalf("recorded written heartbeat = %v, want %v, the one patched", got.written, written)
		}
	})
}

// TestRetireDuringWrite checks a retirement recorded while its session's
// start is being written stays due, so the next flush removes the session.
func TestRetireDuringWrite(t *testing.T) {
	var hook func()
	e := newSessionEnv(t, duringPatch(&hook))
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	hook = func() {
		hook = nil
		e.a.endSession(sessionKeyUID, session{instance: instanceA})
	}
	e.flush()
	if e.read().Status.Session == nil {
		t.Fatal("the start was not written")
	}
	e.flush()
	if s := e.read().Status.Session; s != nil {
		t.Fatalf("session after the retirement's flush = %+v, want none", s)
	}
}

// TestConcurrentHeartbeats runs renewals while sessions are written, for
// the race detector.
func TestConcurrentHeartbeats(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	e.a.Now = time.Now
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			e.a.heartbeat(sessionKeyUID, session{instance: instanceA, transport: transportH3})
		}
	}()
	for range 20 {
		e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
		e.flush()
	}
	<-done
}

// TestSessionWritesRateLimited checks a flush writes no faster than its
// limiter admits, urgent changes first, and leaves the rest due.
func TestSessionWritesRateLimited(t *testing.T) {
	patches := 0
	e := newSessionEnv(t, countPatches(&patches))
	const second, third = "eeeeeeee-0000-4000-8000-000000000002", "eeeeeeee-0000-4000-8000-000000000003"
	e.addKey("second-key", second)
	e.addKey("third-key", third)
	e.a.sessionTable().limiter = rate.NewLimiter(rate.Every(time.Hour), 2)
	for _, uid := range []string{sessionKeyUID, second, third} {
		e.a.startSession(uid, session{instance: instanceA})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	e.a.flushSessions(ctx)
	if patches != 2 {
		t.Fatalf("%d status patches, want the limiter's burst of 2", patches)
	}
	due := 0
	for _, entry := range e.a.sessionTable().entries {
		if entry.due() {
			due++
		}
	}
	if due != 1 {
		t.Fatalf("%d sessions due after the flush, want 1", due)
	}
}

// TestKeyNamesForgotten checks the authority forgets a deleted key's name
// at its next sweep, and its session at the next flush.
func TestKeyNamesForgotten(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	ctx := context.Background()
	e.a.startSession(sessionKeyUID, session{instance: instanceA})
	e.flush()
	if _, ok := e.a.sessionTable().names[sessionKeyUID]; !ok {
		t.Fatal("the key's name was not remembered")
	}
	if err := e.c.Delete(ctx, e.read()); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(sessionHeartbeatWrite)
	e.a.heartbeat(sessionKeyUID, session{instance: instanceA})
	e.flush()
	if n := len(e.a.sessionTable().entries); n != 0 {
		t.Fatalf("%d sessions recorded for a deleted key", n)
	}
	if err := e.a.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.a.sessionTable().names[sessionKeyUID]; ok {
		t.Fatal("the deleted key's name is still remembered")
	}
}

// TestSessionPatchHoldsOnlySession checks the session write's patch names
// no status field but the session, and carries the resourceVersion read, so
// a status write it did not see makes it fail and retry rather than
// overwrite.
func TestSessionPatchHoldsOnlySession(t *testing.T) {
	var patches []string
	raced := false
	e := newSessionEnv(t, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {
			data, err := patch.Data(obj)
			if err != nil {
				return err
			}
			patches = append(patches, string(data))
			if !raced {
				// The key controller reports a new condition between the
				// session write's read and its patch.
				raced = true
				var cur galacticv1alpha1.MASQUEAuthorizedKey
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), &cur); err != nil {
					return err
				}
				meta.SetStatusCondition(&cur.Status.Conditions, metav1.Condition{Type: "Probe",
					Status: metav1.ConditionTrue, Reason: "Reported"})
				if err := c.Status().Update(ctx, &cur); err != nil {
					return err
				}
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	e.flush()
	if len(patches) != 2 {
		t.Fatalf("patches = %q, want one conflicting and one retried", patches)
	}
	for _, p := range patches {
		var doc map[string]map[string]json.RawMessage
		if err := json.Unmarshal([]byte(p), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc) != 2 || len(doc["status"]) != 1 || doc["status"]["session"] == nil ||
			len(doc["metadata"]) != 1 || doc["metadata"]["resourceVersion"] == nil {
			t.Fatalf("patch %s holds more than status.session and the resourceVersion", p)
		}
	}
	got := e.read()
	if got.Status.Session == nil || meta.FindStatusCondition(got.Status.Conditions, "Probe") == nil {
		t.Fatalf("status after the race = %+v, want both the session and the reported condition", got.Status)
	}
	e.wantGrantStatus(got)
}

// TestKeyControllerKeepsSession checks the key controller's status report
// keeps a session the authority wrote.
func TestKeyControllerKeepsSession(t *testing.T) {
	e := newKeyEnv(t)
	key := authorizedKey("key", "ffffffff-0000-4000-8000-000000000001", publicHex(vectorKey()))
	e.create(key)
	a := &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
	a.startSession(string(key.UID), session{instance: instanceA, transport: transportH3})
	a.flushSessions(context.Background())
	e.sync()
	e.wantReason(key, metav1.ConditionTrue, ReasonAuthorized)
	if s := e.read(key).Status.Session; s == nil || s.Instance != instanceA || s.Transport != transportH3 {
		t.Fatalf("session after the key controller's report = %+v", s)
	}
}

// TestKeyReportAfterSessionWrite is the regression test for the key
// controller's conflict in #1691: a session written between the
// controller's read of a key and its report neither fails the report nor
// is lost.
func TestKeyReportAfterSessionWrite(t *testing.T) {
	e := newSessionEnv(t, interceptor.Funcs{})
	listed := e.read()
	e.a.startSession(sessionKeyUID, session{instance: instanceA, transport: transportH3})
	e.flush()
	kc := &AuthorizedKeyController{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
	out := keyOutcome{report: true, reason: "Disabled", detail: "the key is disabled"}
	if err := kc.report(context.Background(), listed, out); err != nil {
		t.Fatalf("report after a session write: %v", err)
	}
	got := e.read()
	ready := meta.FindStatusCondition(got.Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition)
	if ready == nil || ready.Reason != "Disabled" || got.Status.Session == nil ||
		got.Status.Session.Instance != instanceA {
		t.Fatalf("status after the report = %+v, want the report and the session", got.Status)
	}
}

// TestCredentialGrantWritesNoSession checks a grant with no key writes no
// status.
func TestCredentialGrantWritesNoSession(t *testing.T) {
	writes := 0
	e := newSessionEnv(t, countPatches(&writes))
	e.a.startSession("", session{instance: instanceA})
	e.a.heartbeat("", session{instance: instanceA})
	e.a.endSession("", session{instance: instanceA})
	e.flush()
	if writes != 0 {
		t.Fatalf("%d status writes for a grant without a key", writes)
	}
}

// TestGrantCarriesOwner checks a key-bound grant names the key whose
// session Authorize and Refresh write.
func TestGrantCarriesOwner(t *testing.T) {
	s := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{UID: "svc", Labels: map[string]string{},
		Annotations: map[string]string{}}, Spec: galacticv1alpha1.EdgeServiceSpec{ValidUntil: new(at(sessionStart))}}
	s.Annotations[AnnotationAuthorization] = receipt(s)
	g, err := (&Authority{}).grant(s, &Record{Owner: sessionKeyUID}, Entry{}, "")
	if err != nil || g.owner != sessionKeyUID {
		t.Fatalf("grant = %+v, %v, want owner %s", g, err, sessionKeyUID)
	}
}

// TestServerPassesTransport checks the server hands the transport header of
// a call to the decision, and drops a value the API does not accept.
func TestServerPassesTransport(t *testing.T) {
	srv := &Server{Reviewer: staticReviewer{authenticationv1.UserInfo{
		Username: providerUser,
		Extra:    map[string]authenticationv1.ExtraValue{admission.PodUIDExtra: {"pod-a"}},
	}}}
	for header, want := range map[string]string{transportH3: transportH3, transportH2: transportH2,
		"http1": "", "": ""} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathAuthorize, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer token")
		if header != "" {
			req.Header.Set(HeaderTransport, header)
		}
		var got string
		_, err := srv.call(t.Context(), req, func(ctx context.Context, _ admission.Identity, _ *json.Decoder) (any, error) {
			got = connectip.TransportFromContext(ctx)
			return nil, nil
		})
		if err != nil || got != want {
			t.Fatalf("header %q: transport %q, %v, want %q", header, got, err, want)
		}
	}
}

// staticReviewer authenticates every token as one user.
type staticReviewer struct{ user authenticationv1.UserInfo }

func (r staticReviewer) Review(context.Context, string) (authenticationv1.UserInfo, error) {
	return r.user, nil
}
