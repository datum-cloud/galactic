// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/worker/refusal"
)

const (
	claimTestNode = "node-a"
	testVPCA      = "vpcA"
	testVPCB      = "vpcB"
	testProxyA    = "proxy-a"
	// testBackendALocal is VPC A's backend on this node.
	testBackendALocal = "be-a-local"
	// testBackendANew is a backend VPC A gets later.
	testBackendANew = "be-a-new"
)

// fakeWorker is a ClaimClient that keeps claims by VPC and refuses calls
// while held is set, as Worker does while another pod holds a claim.
type fakeWorker struct {
	claims map[string]*workerv1alpha1.ClaimStatus
	specs  map[string]*workerv1alpha1.ClaimSpec
	held   bool
	// refuse, when set, is the answer to every Update.
	refuse error
	// hang is the VPC whose Request gets no answer.
	hang string
	// refuseRequest is the VPC whose Request is refused.
	refuseRequest string
	// requestReason is why, VPCNotAuthorized when empty.
	requestReason string
	// pending is the VPC whose accepted claim is not reconciled.
	pending string
	calls   []string
	// modes is how the fake resolves each destination attachment.
	modes map[string]workerv1alpha1.Mode
}

func newFakeWorker() *fakeWorker {
	return &fakeWorker{claims: map[string]*workerv1alpha1.ClaimStatus{},
		specs: map[string]*workerv1alpha1.ClaimSpec{}, modes: map[string]workerv1alpha1.Mode{}}
}

func (f *fakeWorker) status(key *workerv1alpha1.ClaimKey, gen uint64,
	spec *workerv1alpha1.ClaimSpec) *workerv1alpha1.ClaimStatus {
	st := &workerv1alpha1.ClaimStatus{Key: key, Generation: gen, ObservedGeneration: gen,
		Conditions: []*workerv1alpha1.Condition{{Type: workerv1alpha1.ConditionReady,
			Status: workerv1alpha1.ConditionStatus_CONDITION_STATUS_TRUE}},
		HandoffInterfaces: []*workerv1alpha1.HandoffInterface{
			{Role: workerv1alpha1.HandoffRoleHost, Name: "Ghost", Ifindex: 5, LinkLocal: "fe80::1"},
			{Role: workerv1alpha1.HandoffRolePod, Name: "Gpod" + key.GetVpc(), Ifindex: 2},
		}}
	if f.pending == key.GetVpc() {
		st.ObservedGeneration, st.HandoffInterfaces = 0, nil
	}
	for _, d := range spec.GetDestinations() {
		mode, ok := f.modes[d.GetAttachment().GetUid()]
		st.Destinations = append(st.Destinations, &workerv1alpha1.DestinationStatus{Destination: d,
			Mode: mode, Resolved: ok, Ready: ok})
	}
	return st
}

func (f *fakeWorker) Request(_ context.Context, key *workerv1alpha1.ClaimKey, gen uint64,
	spec *workerv1alpha1.ClaimSpec) (*workerv1alpha1.ClaimStatus, error) {
	f.calls = append(f.calls, fmt.Sprintf("request %s %d", key.GetVpc(), gen))
	if f.hang == key.GetVpc() {
		return nil, context.DeadlineExceeded
	}
	if f.refuseRequest == key.GetVpc() {
		if f.requestReason != "" {
			return nil, refusal.New(codes.Unavailable, f.requestReason, "refused", nil)
		}
		return nil, refusal.New(codes.PermissionDenied, workerv1alpha1.ReasonVPCNotAuthorized, "unknown", nil)
	}
	if cur, ok := f.claims[key.GetVpc()]; ok {
		if f.held {
			return nil, refusal.New(codes.FailedPrecondition, workerv1alpha1.ReasonClaimHeldByAnotherPod, "held", nil)
		}
		if cur.GetGeneration() != gen {
			return nil, refusal.New(codes.FailedPrecondition, workerv1alpha1.ReasonClaimExists, "exists", nil)
		}
	}
	f.claims[key.GetVpc()], f.specs[key.GetVpc()] = f.status(key, gen, spec), spec
	return f.claims[key.GetVpc()], nil
}

func (f *fakeWorker) Update(_ context.Context, key *workerv1alpha1.ClaimKey, gen uint64,
	spec *workerv1alpha1.ClaimSpec) (*workerv1alpha1.ClaimStatus, error) {
	f.calls = append(f.calls, fmt.Sprintf("update %s %d", key.GetVpc(), gen))
	cur, ok := f.claims[key.GetVpc()]
	switch {
	case f.refuse != nil:
		return nil, f.refuse
	case !ok:
		return nil, refusal.New(codes.FailedPrecondition, workerv1alpha1.ReasonClaimNotFound, "missing", nil)
	case f.held:
		return nil, refusal.New(codes.FailedPrecondition, workerv1alpha1.ReasonClaimHeldByAnotherPod, "held", nil)
	case gen <= cur.GetGeneration():
		return nil, refusal.New(codes.Aborted, workerv1alpha1.ReasonStaleGeneration, "stale", nil)
	}
	f.claims[key.GetVpc()], f.specs[key.GetVpc()] = f.status(key, gen, spec), spec
	return f.claims[key.GetVpc()], nil
}

func (f *fakeWorker) Release(_ context.Context, key *workerv1alpha1.ClaimKey, gen uint64) (
	*workerv1alpha1.ClaimStatus, error) {
	f.calls = append(f.calls, fmt.Sprintf("release %s %d", key.GetVpc(), gen))
	delete(f.claims, key.GetVpc())
	return nil, nil
}

type fakeInputs struct {
	atts     []ProxyAttachment
	backends []BackendAttachment
}

func (f *fakeInputs) Attachments(context.Context) ([]ProxyAttachment, error) { return f.atts, nil }
func (f *fakeInputs) Backends(context.Context) ([]BackendAttachment, error)  { return f.backends, nil }

// fakePodLink records each VPC's last configuration.
type fakePodLink struct {
	local   map[string][]netip.Addr
	gateway map[string][]netip.Addr
	podEnd  map[string]string
	missing map[string]bool
	loaded  *int
}

func newFakePodLink() *fakePodLink {
	return &fakePodLink{local: map[string][]netip.Addr{}, gateway: map[string][]netip.Addr{},
		podEnd: map[string]string{}, missing: map[string]bool{}}
}

func (f *fakePodLink) Configure(vpc, podEnd string, gateway []netip.Addr, hostLL netip.Addr, local []netip.Addr) error {
	if f.missing[vpc] {
		return errVRFMissing
	}
	if hostLL != netip.MustParseAddr("fe80::1") {
		return fmt.Errorf("hostLL %s", hostLL)
	}
	f.local[vpc], f.gateway[vpc], f.podEnd[vpc] = local, gateway, podEnd
	return nil
}

func (f *fakePodLink) Configured(vpc, podEnd string) bool {
	return podEnd != "" && f.podEnd[vpc] == podEnd
}

func (f *fakePodLink) SetLoaded(claims int) error { f.loaded = &claims; return nil }

func (f *fakePodLink) Loaded() (int, bool) {
	if f.loaded == nil {
		return 0, false
	}
	return *f.loaded, true
}

var (
	gwAddr = netip.MustParseAddr("2001:db8:ff::1")
	// The two VPCs' backends share an address.
	sharedBackend = netip.MustParseAddr("2001:db8:1::10")
)

func claimFixture() (*fakeWorker, *fakeInputs, *fakePodLink, *Claims) {
	w := newFakeWorker()
	in := &fakeInputs{
		atts: []ProxyAttachment{
			{VPC: testVPCA, UID: testProxyA, Addresses: []netip.Addr{gwAddr}},
			{VPC: testVPCB, UID: "proxy-b", Addresses: []netip.Addr{gwAddr}},
		},
		backends: []BackendAttachment{
			{VPC: testVPCA, UID: testBackendALocal, Address: sharedBackend},
			{VPC: testVPCA, UID: "be-a-remote", Address: netip.MustParseAddr("2001:db8:1::20")},
			{VPC: testVPCB, UID: "be-b-local", Address: sharedBackend},
			// No proxy attachment in VPC C: no claim.
			{VPC: "vpcC", UID: "be-c", Address: sharedBackend},
		},
	}
	w.modes[testBackendALocal] = workerv1alpha1.Mode_MODE_LOCAL
	w.modes["be-a-remote"] = workerv1alpha1.Mode_MODE_FABRIC
	w.modes["be-b-local"] = workerv1alpha1.Mode_MODE_LOCAL
	l := newFakePodLink()
	return w, in, l, NewClaims(w, in, l, claimTestNode, NewClaimMetrics())
}

// TestClaimsPerVPCAndRouteChoice holds one socket claim per VPC that has
// both a proxy attachment and a backend, and routes only the backends Worker
// resolves to Local over the routed link, in each VPC's own VRF, even when
// two VPCs' backends share an address.
func TestClaimsPerVPCAndRouteChoice(t *testing.T) {
	w, _, l, c := claimFixture()
	ctx := context.Background()
	if err := c.Ready(); err == nil {
		t.Fatal("Ready before the first sync = nil")
	}
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.claims) != 2 || w.claims["vpcC"] != nil {
		t.Fatalf("claims = %v, want VPC A and VPC B only", w.calls)
	}
	spec := w.specs[testVPCA]
	if spec.GetHandoff() != workerv1alpha1.Handoff_HANDOFF_SOCKET || len(spec.GetDestinations()) != 2 ||
		spec.GetDestinations()[0].GetAttachment().GetUid() != testBackendALocal {
		t.Fatalf("VPC A spec = %v, want a socket claim on both backends in UID order", spec)
	}
	if k := w.claims[testVPCA].GetKey(); k.GetAttachmentUid() != testProxyA || k.GetNode() != claimTestNode {
		t.Fatalf("VPC A key = %v, want the proxy's attachment on this node", k)
	}
	for _, vpc := range []string{testVPCA, testVPCB} {
		if got := l.local[vpc]; !slices.Equal(got, []netip.Addr{sharedBackend}) {
			t.Fatalf("%s local routes = %v, want only the Local backend", vpc, got)
		}
		if got := l.gateway[vpc]; !slices.Equal(got, []netip.Addr{gwAddr}) || l.podEnd[vpc] != "Gpod"+vpc {
			t.Fatalf("%s pod end %s with gateway %v", vpc, l.podEnd[vpc], got)
		}
	}
	if err := c.Ready(); err != nil {
		t.Fatalf("Ready = %v", err)
	}

	// A sync with nothing changed only re-asserts each claim at its
	// current generation.
	before := len(w.calls)
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.calls[before:]; !slices.Equal(got, []string{"request vpcA 1", "request vpcB 1"}) &&
		!slices.Equal(got, []string{"request vpcB 1", "request vpcA 1"}) {
		t.Fatalf("an unchanged sync called %v, want one re-assertion per claim", got)
	}

	// Worker loses VPC A's claim, as when its lease expired while the
	// Observe stream was down: the next re-assertion recreates it.
	delete(w.claims, testVPCA)
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if w.claims[testVPCA] == nil {
		t.Fatal("a claim Worker lost was not requested again")
	}

	// Worker reports a claim released: the next pass requests it anew.
	gone := proto.Clone(w.claims[testVPCB]).(*workerv1alpha1.ClaimStatus)
	gone.Released = true
	delete(w.claims, testVPCB)
	c.Observe(gone)
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.claims[testVPCB].GetGeneration(); got != 1 {
		t.Fatalf("VPC B after its release: generation %d, want a new claim at 1", got)
	}

	// The Local backend moves off-node: Worker resolves it to Fabric, and
	// its route over the link goes.
	w.modes[testBackendALocal] = workerv1alpha1.Mode_MODE_FABRIC
	c.Observe(w.status(w.claims[testVPCA].GetKey(), 1, w.specs[testVPCA]))
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := l.local[testVPCA]; len(got) != 0 {
		t.Fatalf("VPC A local routes after the move = %v, want none", got)
	}

	// A new backend updates the claim at the next generation.
	c.inputs.(*fakeInputs).backends = append(c.inputs.(*fakeInputs).backends,
		BackendAttachment{VPC: testVPCB, UID: "be-b-2", Address: netip.MustParseAddr("2001:db8:1::30")})
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.claims[testVPCB].GetGeneration(); got != 2 || len(w.specs[testVPCB].GetDestinations()) != 2 {
		t.Fatalf("VPC B generation %d with %v, want 2 with both backends", got, w.specs[testVPCB])
	}

	// VPC B loses its backends: its claim is released; VPC A's stays.
	in2 := c.inputs.(*fakeInputs)
	in2.backends = slices.DeleteFunc(in2.backends, func(b BackendAttachment) bool { return b.VPC == testVPCB })
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if w.claims[testVPCB] != nil || w.claims[testVPCA] == nil {
		t.Fatalf("calls %v: want VPC B released and VPC A kept", w.calls)
	}
}

// TestClaimsWaitForThePreviousPod keeps retrying, not ready, while Worker
// refuses the claim because the proxy's previous pod still holds it, and
// takes the claim over once that pod is gone.
func TestClaimsWaitForThePreviousPod(t *testing.T) {
	w, in, l, c := claimFixture()
	in.atts = in.atts[:1]
	ctx := context.Background()
	// The previous pod's claim, at generation 3.
	key := &workerv1alpha1.ClaimKey{Node: claimTestNode, Vpc: testVPCA, AttachmentUid: testProxyA}
	prev := w.status(key, 3, &workerv1alpha1.ClaimSpec{})
	w.claims[testVPCA], w.held = prev, true

	if err := c.Sync(ctx); err == nil {
		t.Fatal("Sync while the previous pod holds the claim = nil")
	}
	if err := c.Ready(); err == nil {
		t.Fatal("Ready while the previous pod holds the claim = nil")
	}
	// Observe reports the claim; the next attempt updates past it and is
	// still refused.
	c.Observe(prev)
	if err := c.Sync(ctx); err == nil {
		t.Fatal("Sync while the previous pod holds the claim = nil")
	}
	if l.podEnd[testVPCA] != "" {
		t.Fatal("the pod end was configured from the previous pod's claim")
	}

	// The previous pod is gone.
	w.held = false
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.claims[testVPCA].GetGeneration(); got != 4 {
		t.Fatalf("generation %d after the takeover, want 4; calls %v", got, w.calls)
	}
	if err := c.Ready(); err != nil {
		t.Fatalf("Ready after the takeover = %v", err)
	}
	if !proto.Equal(w.specs[testVPCA], c.claims[testVPCA].spec) {
		t.Fatal("the recorded spec differs from Worker's")
	}
}

// TestClaimsReleaseLeftoversAndAll releases a claim an earlier container
// made that is no longer wanted, and every claim at shutdown.
func TestClaimsReleaseLeftoversAndAll(t *testing.T) {
	w, _, _, c := claimFixture()
	ctx := context.Background()
	stale := &workerv1alpha1.ClaimKey{Node: claimTestNode, Vpc: "vpcGone", AttachmentUid: "proxy-x"}
	w.claims["vpcGone"] = w.status(stale, 2, &workerv1alpha1.ClaimSpec{})
	c.Observe(w.claims["vpcGone"])
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(w.calls, "release vpcGone 2") {
		t.Fatalf("calls %v, want the leftover released at its generation", w.calls)
	}
	if err := c.ReleaseAll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.claims) != 0 {
		t.Fatalf("claims after ReleaseAll = %v", w.claims)
	}
}

// TestClaimsReadyFromLeftovers checks readiness before the first pass, as in a
// container restarted without the Kubernetes API. earlier is what happened in
// the earlier container, and returns the pod's link state and the claims Worker
// reports to the new one.
func TestClaimsReadyFromLeftovers(t *testing.T) {
	type claims = map[string]*workerv1alpha1.ClaimStatus
	sync := func(t *testing.T, c *Claims) {
		t.Helper()
		if err := c.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name    string
		earlier func(t *testing.T, w *fakeWorker, in *fakeInputs, l *fakePodLink, c *Claims) (*fakePodLink, claims)
		want    bool
	}{
		{"Finished", func(t *testing.T, w *fakeWorker, _ *fakeInputs, l *fakePodLink, c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			return l, w.claims
		}, true},
		{"FinishedWithoutBackends", func(t *testing.T, w *fakeWorker, in *fakeInputs, l *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			in.backends = nil
			sync(t, c)
			return l, w.claims
		}, true},
		{"LastBackendGone", func(t *testing.T, w *fakeWorker, in *fakeInputs, l *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			in.backends = nil
			sync(t, c)
			return l, w.claims
		}, true},
		{"DiedPartway", func(t *testing.T, w *fakeWorker, _ *fakeInputs, l *fakePodLink, c *Claims) (*fakePodLink, claims) {
			l.missing[testVPCB] = true
			sync(t, c)
			return l, w.claims
		}, false},
		{"DiedBeforeTheFirstPass", func(_ *testing.T, w *fakeWorker, _ *fakeInputs, l *fakePodLink,
			_ *Claims) (*fakePodLink, claims) {
			return l, w.claims
		}, false},
		{"NotAllReportedYet", func(t *testing.T, w *fakeWorker, _ *fakeInputs, l *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			return l, claims{testVPCA: w.claims[testVPCA]}
		}, false},
		{"Released", func(t *testing.T, w *fakeWorker, _ *fakeInputs, l *fakePodLink, c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			if err := c.ReleaseAll(t.Context()); err != nil {
				t.Fatal(err)
			}
			return l, w.claims
		}, false},
		// Worker refuses to change a claim, whose last accepted generation
		// is still in place.
		{"RefusedUpdate", func(t *testing.T, w *fakeWorker, in *fakeInputs, l *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			w.refuse = refusal.New(codes.PermissionDenied, workerv1alpha1.ReasonVPCNotAuthorized, "unknown", nil)
			in.backends = append(in.backends, BackendAttachment{VPC: testVPCA, UID: testBackendANew})
			if err := c.Sync(t.Context()); err == nil {
				t.Fatal("Sync with a refused update = nil")
			}
			return l, w.claims
		}, true},
		// Worker never accepted VPC A's claim, so it is not waited for.
		{"RefusedRequest", func(t *testing.T, w *fakeWorker, _ *fakeInputs, l *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			w.refuseRequest = testVPCA
			if err := c.Sync(t.Context()); err == nil {
				t.Fatal("Sync with a refused request = nil")
			}
			return l, w.claims
		}, true},
		// Worker accepted an update of VPC A's claim and has not reconciled
		// it, so it is not waited for either.
		{"UnreconciledUpdate", func(t *testing.T, w *fakeWorker, in *fakeInputs, l *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			w.pending = testVPCA
			in.backends = append(in.backends, BackendAttachment{VPC: testVPCA, UID: testBackendANew})
			sync(t, c)
			return l, w.claims
		}, true},
		// A new pod, and any pod after a node reboot, has a new network
		// namespace, while Worker may still report the old pod's claims.
		{"NewNetworkNamespace", func(t *testing.T, w *fakeWorker, _ *fakeInputs, _ *fakePodLink,
			c *Claims) (*fakePodLink, claims) {
			sync(t, c)
			return newFakePodLink(), w.claims
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, in, l, c := claimFixture()
			link, reported := tt.earlier(t, w, in, l, c)
			restarted := NewClaims(w, in, link, claimTestNode, NewClaimMetrics())
			for _, st := range reported {
				restarted.Observe(st)
			}
			if err := restarted.Ready(); (err == nil) != tt.want {
				t.Errorf("Ready = %v, want ready %t", err, tt.want)
			}
		})
	}
}

// TestClaimsReportAMissingVRF reports a claim whose VRF the Store has not
// created yet, which keeps a new pod from serving other VPCs for a bounded time.
func TestClaimsReportAMissingVRF(t *testing.T) {
	_, _, l, c := claimFixture()
	l.missing[testVPCA] = true
	if err := c.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Ready(); err == nil {
		t.Fatal("Ready at once without VPC A's VRF = nil")
	}
	c.now = func() time.Time { return time.Now().Add(settleTimeout) }
	if err := c.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Ready(); err != nil {
		t.Fatalf("Ready = %v", err)
	}
	if st, reason := claimStateOf(c.claims[testVPCA]); st != ClaimNotWired || reason != ReasonVRFMissing {
		t.Fatalf("state %s/%s, want unconfigured/VRFMissing", st, reason)
	}
}

// TestClaimsKeepTheLinkThroughARefusal keeps a serving claim's pod end
// configured while Worker refuses an update of it, and follows the inputs
// Worker already accepted.
func TestClaimsKeepTheLinkThroughARefusal(t *testing.T) {
	w, in, l, c := claimFixture()
	ctx := context.Background()
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	w.refuse = refusal.New(codes.PermissionDenied, workerv1alpha1.ReasonVPCNotAuthorized, "unknown", nil)
	in.backends = append(in.backends, BackendAttachment{VPC: testVPCA, UID: testBackendANew,
		Address: netip.MustParseAddr("2001:db8:1::30")})
	if err := c.Sync(ctx); err == nil {
		t.Fatal("Sync with a refused update = nil")
	}
	if err := c.Ready(); err != nil {
		t.Fatalf("Ready = %v", err)
	}
	if s := c.claims[testVPCA]; !s.wired || !slices.Equal(l.local[testVPCA], []netip.Addr{sharedBackend}) {
		t.Fatalf("wired %v with local routes %v, want the accepted backends kept", s.wired, l.local[testVPCA])
	}
	if st, reason := claimStateOf(c.claims[testVPCA]); st != ClaimRefused ||
		reason != workerv1alpha1.ReasonVPCNotAuthorized {
		t.Fatalf("state %s/%s, want the refusal reported", st, reason)
	}
}

// TestClaimsOneUnansweredClaim: one VPC's call that gets no answer holds back
// neither the other VPC's claim nor the pod.
func TestClaimsOneUnansweredClaim(t *testing.T) {
	w, in, l, c := claimFixture()
	w.hang = testVPCA
	if err := c.Sync(context.Background()); err == nil {
		t.Fatal("Sync with an unanswered call = nil")
	}
	if err := c.Ready(); err == nil || l.podEnd[testVPCB] == "" {
		t.Fatalf("Ready = %v with VPC B's pod end %q, want VPC B's only", err, l.podEnd[testVPCB])
	}
	c.now = func() time.Time { return time.Now().Add(settleTimeout) }
	if err := c.Sync(context.Background()); err == nil {
		t.Fatal("Sync with an unanswered call = nil")
	}
	if err := c.Ready(); err != nil {
		t.Fatalf("Ready after %s = %v", settleTimeout, err)
	}

	w, l = newFakeWorker(), newFakePodLink()
	w.hang = testVPCA
	in.atts = in.atts[:1]
	c = NewClaims(w, in, l, claimTestNode, NewClaimMetrics())
	if err := c.Sync(context.Background()); err == nil {
		t.Fatal("Sync with an unanswered call = nil")
	}
	c.now = func() time.Time { return time.Now().Add(settleTimeout) }
	if err := c.Sync(context.Background()); err == nil {
		t.Fatal("Sync with an unanswered call = nil")
	}
	if err := c.Ready(); err == nil {
		t.Fatal("Ready while Worker answers nothing = nil")
	}
}

// TestClaimsResyncLimit: a Worker that refuses every claim with Resyncing holds a
// new pod back for the limit, which starts again when Worker stops answering.
func TestClaimsResyncLimit(t *testing.T) {
	w, in, _, c := claimFixture()
	in.atts = in.atts[:1]
	now := time.Now()
	c.now = func() time.Time { return now }
	pass := func(after time.Duration, want bool) {
		t.Helper()
		now = now.Add(after)
		if err := c.Sync(t.Context()); err == nil {
			t.Fatal("Sync = nil, want the claim refused")
		}
		if err := c.Ready(); (err == nil) != want {
			t.Fatalf("Ready = %v, want ready %t", err, want)
		}
	}
	w.refuseRequest, w.requestReason = testVPCA, workerv1alpha1.ReasonResyncing
	pass(0, false)
	pass(defaultResyncLimit-time.Second, false)
	w.hang = testVPCA
	pass(time.Hour, false)
	w.hang = ""
	pass(time.Second, false)
	pass(defaultResyncLimit-time.Second, false)
	pass(time.Second, true)
}

// TestClaimsNodeFault holds back only a manager that has not been ready.
func TestClaimsNodeFault(t *testing.T) {
	_, _, _, c := claimFixture()
	ctx := context.Background()
	c.SetNodeFault("no datapath")
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Ready(); err == nil || err.Error() != "no datapath" {
		t.Fatalf("Ready with a node fault = %v", err)
	}
	c.SetNodeFault("")
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	c.SetNodeFault("no datapath")
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Ready(); err != nil {
		t.Fatalf("Ready once ready = %v", err)
	}
}

// TestClaimMetrics reports each claim's state and its destinations' modes,
// and counts calls by outcome.
func TestClaimMetrics(t *testing.T) {
	w, _, l, _ := claimFixture()
	m := NewClaimMetrics()
	reg := prometheus.NewRegistry()
	reg.MustRegister(m.collectors()...)
	l.missing[testVPCB] = true
	c := NewClaims(w, &fakeInputs{atts: []ProxyAttachment{
		{VPC: testVPCA, UID: testProxyA, Addresses: []netip.Addr{gwAddr}},
		{VPC: testVPCB, UID: "proxy-b", Addresses: []netip.Addr{gwAddr}},
	}, backends: []BackendAttachment{
		{VPC: testVPCA, UID: testBackendALocal, Address: sharedBackend},
		{VPC: testVPCA, UID: "be-a-remote", Address: netip.MustParseAddr("2001:db8:1::20")},
		{VPC: testVPCB, UID: "be-unknown", Address: sharedBackend},
	}}, l, claimTestNode, m)
	if err := c.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		state, reason string
		want          float64
	}{{ClaimReady, "", 1}, {ClaimNotWired, ReasonVRFMissing, 1}} {
		if got := testutil.ToFloat64(m.claims.WithLabelValues(tc.state, tc.reason)); got != tc.want {
			t.Errorf("worker_claims{%s,%s} = %v, want %v", tc.state, tc.reason, got, tc.want)
		}
	}
	for mode, want := range map[string]float64{"local": 1, "fabric": 1, "unresolved": 1} {
		if got := testutil.ToFloat64(m.destinations.WithLabelValues(mode)); got != want {
			t.Errorf("worker_destinations{%s} = %v, want %v", mode, got, want)
		}
	}
	if got := testutil.ToFloat64(m.operations.WithLabelValues("request", "success")); got != 2 {
		t.Errorf("successful requests = %v, want 2", got)
	}
	m.SetCapabilities([]*workerv1alpha1.Capability{{Name: workerv1alpha1.CapabilityLocalSocket,
		State: workerv1alpha1.CapabilityState_CAPABILITY_STATE_UNAVAILABLE, Reason: "ModuleNotRunning"}})
	if got := testutil.ToFloat64(m.capabilities.WithLabelValues(workerv1alpha1.CapabilityLocalSocket,
		"unavailable", "ModuleNotRunning")); got != 1 {
		t.Errorf("worker_capability = %v, want 1", got)
	}
}
