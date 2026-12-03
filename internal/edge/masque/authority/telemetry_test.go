// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
)

const testPodB = "pod-b"

// metricFixture serves an authority over a fake API server holding a VPC,
// its ledger and one connector's grant record.
type metricFixture struct {
	t       *testing.T
	auth    *Authority
	grants  Grants
	handler http.Handler
	issued  Issued
	vpc     string
}

// newMetricFixture builds a metricFixture. fabricID is the VPC's fabric
// identifier; empty leaves the VPC without one.
func newMetricFixture(t *testing.T, fabricID string) *metricFixture {
	t.Helper()
	vpc := testVPC()
	vpc.Status.VPC = fabricID
	n := 0
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(vpc).
		WithInterceptorFuncs(interceptor.Funcs{
			// The fake client assigns no UID, which an issued receipt binds.
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if obj.GetUID() == "" {
					n++
					obj.SetUID(types.UID(fmt.Sprintf("00000000-0000-0000-0000-%012d", n)))
				}
				return c.Create(ctx, obj, opts...)
			},
		}).Build()
	ref := VPCRef{Namespace: tenantNS, Name: vpcName, UID: string(vpc.UID)}
	l := Ledgers{Client: c, Namespace: testNS, Now: time.Now}
	if err := l.Init(t.Context(), ref, testCell, testConnectors, testPools); err != nil {
		t.Fatal(err)
	}
	g := Grants{Client: c, Namespace: testNS, Cell: testCell, Now: time.Now}
	issued, err := g.Create(t.Context(), CreateRequest{VPC: ref, Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{Client: c, Namespace: testNS, Provider: testProvider, Cell: testCell,
		ProviderServiceAccount: providerSA}
	reviewer := tokenReviewer{
		testPodA: podUser(testPodA),
		testPodB: podUser(testPodB),
	}
	return &metricFixture{t: t, auth: a, grants: g, issued: issued, vpc: ref.Selector(),
		handler: (&Server{Authority: a, Reviewer: reviewer}).Handler()}
}

func podUser(pod string) authenticationv1.UserInfo {
	return authenticationv1.UserInfo{Username: "system:serviceaccount:" + providerSA.Namespace + ":" + providerSA.Name,
		Extra: map[string]authenticationv1.ExtraValue{admission.PodUIDExtra: {pod}}}
}

// post sends body to path with token and returns the status and response.
func (f *metricFixture) post(path, token string, body any) (int, []byte) {
	f.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(f.t.Context(), http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// authorize sends an Authorize call of the fixture's credential from pod.
func (f *metricFixture) authorize(pod string) (int, Grant) {
	f.t.Helper()
	code, body := f.post(PathAuthorize, pod, AuthorizeRequest{Credential: f.issued.Credential, VPC: f.vpc,
		Nonce: rand.Text(), Issued: time.Now()})
	var g Grant
	if code == http.StatusOK {
		if err := json.Unmarshal(body, &g); err != nil {
			f.t.Fatal(err)
		}
	}
	return code, g
}

// counts records counter values so a test asserts what it changed.
type counts map[string]float64

func decisions(call, outcome string) float64 {
	return testutil.ToFloat64(decisionsTotal.WithLabelValues(call, outcome))
}

func retirements(reason retireReason) float64 {
	return testutil.ToFloat64(retirementsTotal.WithLabelValues(string(reason)))
}

// assertDelta fails unless got rose by want from before.
func assertDelta(t *testing.T, name string, before, got, want float64) {
	t.Helper()
	if got-before != want {
		t.Errorf("%s rose by %v, want %v", name, got-before, want)
	}
}

func TestDecisionMetricsIssue(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	before := decisions(callAuthorize, outcomeOK)
	if code, _ := f.authorize(testPodA); code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	assertDelta(t, "authorize/ok", before, decisions(callAuthorize, outcomeOK), 1)
}

func TestDecisionMetricsRefusals(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	before := counts{
		outcomeUnauthenticated: decisions(callAuthorize, outcomeUnauthenticated),
		outcomeInvalid:         decisions(callAuthorize, outcomeInvalid),
		outcomeForbidden:       decisions(callAuthorize, outcomeForbidden),
	}
	// An unknown token, then an unknown credential: both are unauthenticated,
	// the second because match finds no record with its digest.
	if code, _ := f.post(PathAuthorize, "unknown", AuthorizeRequest{}); code != http.StatusUnauthorized {
		t.Fatalf("unknown token = %d, want 401", code)
	}
	if code, _ := f.post(PathAuthorize, testPodA, AuthorizeRequest{Credential: "unknown", VPC: f.vpc,
		Nonce: rand.Text(), Issued: time.Now()}); code != http.StatusUnauthorized {
		t.Fatalf("unknown credential = %d, want 401", code)
	}
	if code, _ := f.post(PathAuthorize, testPodA, map[string]string{"unknown": "field"}); code != http.StatusBadRequest {
		t.Fatalf("malformed body = %d, want 400", code)
	}
	if err := f.grants.Disable(t.Context(), f.issued.Connector); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.authorize(testPodA); code != http.StatusForbidden {
		t.Fatalf("disabled connector = %d, want 403", code)
	}
	assertDelta(t, "authorize/unauthenticated", before[outcomeUnauthenticated],
		decisions(callAuthorize, outcomeUnauthenticated), 2)
	assertDelta(t, "authorize/invalid", before[outcomeInvalid], decisions(callAuthorize, outcomeInvalid), 1)
	assertDelta(t, "authorize/forbidden", before[outcomeForbidden], decisions(callAuthorize, outcomeForbidden), 1)
}

// TestDecisionMetricsSupersede authorizes a connector from a second pod: the
// first pod's authorization is retired as superseded, and the second call is
// refused as pending release until core released the first.
func TestDecisionMetricsSupersede(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	if code, _ := f.authorize(testPodA); code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	superseded := retirements(retireSuperseded)
	pending := decisions(callAuthorize, outcomePendingRelease)
	if code, _ := f.authorize(testPodB); code != http.StatusServiceUnavailable {
		t.Fatalf("second pod's Authorize = %d, want 503", code)
	}
	// Retrying finds the first authorization already retired.
	if code, _ := f.authorize(testPodB); code != http.StatusServiceUnavailable {
		t.Fatalf("second pod's retry = %d, want 503", code)
	}
	assertDelta(t, "retirements/superseded", superseded, retirements(retireSuperseded), 1)
	assertDelta(t, "authorize/pending_release", pending, decisions(callAuthorize, outcomePendingRelease), 2)
}

func TestDecisionMetricsVPCWithoutFabricID(t *testing.T) {
	f := newMetricFixture(t, "")
	before := decisions(callAuthorize, outcomeVPCNoFabricID)
	if code, _ := f.authorize(testPodA); code != http.StatusServiceUnavailable {
		t.Fatalf("Authorize = %d, want 503", code)
	}
	assertDelta(t, "authorize/vpc_no_fabric_id", before, decisions(callAuthorize, outcomeVPCNoFabricID), 1)
}

// TestRetirementMetricsCountOnce retires one authorization twice: both
// calls succeed, and it is counted retired once.
func TestRetirementMetricsCountOnce(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	code, g := f.authorize(testPodA)
	if code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	ok := decisions(callRetire, outcomeOK)
	provider := retirements(retireProvider)
	for range 2 {
		if code, _ := f.post(PathRetire, testPodA, RetireRequest{Authorization: g.Authorization,
			Service: g.Service}); code != http.StatusOK {
			t.Fatalf("Retire = %d, want 200", code)
		}
	}
	assertDelta(t, "retire/ok", ok, decisions(callRetire, outcomeOK), 2)
	assertDelta(t, "retirements/provider", provider, retirements(retireProvider), 1)
	// A refresh of the retired authorization is refused; it was retired
	// already, so it is not counted again.
	forbidden := decisions(callRefresh, outcomeForbidden)
	expired := retirements(retireExpired)
	if code, _ := f.post(PathRefresh, testPodA, RefreshRequest{Authorization: g.Authorization,
		Revision: g.Revision, Service: g.Service}); code != http.StatusForbidden {
		t.Fatalf("Refresh = %d, want 403", code)
	}
	assertDelta(t, "refresh/forbidden", forbidden, decisions(callRefresh, outcomeForbidden), 1)
	assertDelta(t, "retirements/expired", expired, retirements(retireExpired), 0)
}

func TestSweepRetirementReason(t *testing.T) {
	f := newMetricFixture(t, testVPCID)
	if code, _ := f.authorize(testPodA); code != http.StatusOK {
		t.Fatalf("Authorize = %d, want 200", code)
	}
	if err := f.grants.Disable(t.Context(), f.issued.Connector); err != nil {
		t.Fatal(err)
	}
	before := retirements(retireGrantDisabledOrExpired)
	if err := f.auth.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertDelta(t, "retirements/grant_disabled_or_expired", before, retirements(retireGrantDisabledOrExpired), 1)
}

func TestTokenReviewFailureOutcome(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return errors.New("connection refused")
		},
	}).Build()
	_, err := KubeTokenReviewer{Client: c, Audience: DefaultAudience}.Review(t.Context(), "token")
	if got := outcome(err); got != outcomeTokenReviewFailed {
		t.Fatalf("outcome(%v) = %s, want %s", err, got, outcomeTokenReviewFailed)
	}
}

// TestOutcome maps errors to outcomes. A tagged unavailable error keeps
// its text, its HTTP status and errors.Is(ErrUnavailable).
func TestOutcome(t *testing.T) {
	for _, tagged := range []string{
		outcomePendingRelease, outcomeGrantRecordListFailed, outcomeGrantRecordReadFailed, outcomeVPCReadFailed,
		outcomeVPCNoFabricID, outcomeLedgerReadFailed, outcomeServiceReadFailed, outcomeServiceInvalid,
		outcomeTokenReviewFailed,
		outcomeWriteFailed,
	} {
		inner := fmt.Errorf("%w: cause", ErrUnavailable)
		err := fmt.Errorf("call: %w", unavailable(tagged, inner))
		if got := outcome(err); got != tagged {
			t.Errorf("outcome = %s, want %s", got, tagged)
		}
		if !errors.Is(err, ErrUnavailable) || status(err) != http.StatusServiceUnavailable {
			t.Errorf("%s: tagging changed the error's kind", tagged)
		}
		if err.Error() != "call: "+inner.Error() {
			t.Errorf("%s: tagging changed the text to %q", tagged, err.Error())
		}
	}
	for err, want := range map[error]string{
		nil:                          outcomeOK,
		connectip.ErrUnauthenticated: outcomeUnauthenticated,
		fmt.Errorf("x: %w", connectip.ErrForbidden): outcomeForbidden,
		fmt.Errorf("x: %w", ErrInvalid):             outcomeInvalid,
		fmt.Errorf("x: %w", ErrUnavailable):         outcomeUnavailableOther,
		context.DeadlineExceeded:                    outcomeUnavailableOther,
	} {
		if got := outcome(err); got != want {
			t.Errorf("outcome(%v) = %s, want %s", err, got, want)
		}
	}
}
