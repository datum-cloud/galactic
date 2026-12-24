// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	testNAT66Namespace = "galactic-system"
	testNAT66NodeA     = "node-a"
	testNAT66NodeB     = "node-b"
	testNAT66ShardName = "node-a"
	testNAT66ShardAddr = "2001:db8:9999::1"
	testNAT64ShardAddr = "192.0.2.10"
	testNAT64Prefix    = "2001:db8:64::/96"

	// A well-formed uFMT 48+16 uSID: Block fc00:0001:0002, Node-ID 9,
	// Function 0xE (uEnd.DT46), Argument 0x001. The shape matters now that the
	// advertisement is the SID's covering locator rather than a host route --
	// testNAT66ShardSIDLocator is what that advertisement must carry, and the
	// Function and Argument nibbles below it are exactly what must be masked
	// off. The configured Argument is a placeholder every real deployment also
	// sets; installEgressRoutes overwrites it per tenant.
	testNAT66ShardSIDVal     = "fc00:1:2:9:e001::"
	testNAT66ShardSIDLocator = "fc00:1:2:9::/64"
)

// fakeEgressDatapath is an EgressDatapath test double holding its programmed
// identity in memory, with settable attachment and Program failure.
type fakeEgressDatapath struct {
	attached   bool
	missing    []string
	programErr error

	identity *EgressShardIdentity
	programs int
	clears   int
}

func (f *fakeEgressDatapath) Attached() bool { return f.attached }

func (f *fakeEgressDatapath) MissingUplinks() []string { return f.missing }

func (f *fakeEgressDatapath) Program(identity EgressShardIdentity) error {
	f.programs++
	if f.programErr != nil {
		return f.programErr
	}
	f.identity = &identity
	return nil
}

func (f *fakeEgressDatapath) Clear() error {
	f.clears++
	f.identity = nil
	return nil
}

func (f *fakeEgressDatapath) Programmed() (EgressShardIdentity, bool) {
	if f.identity == nil {
		return EgressShardIdentity{}, false
	}
	return *f.identity, true
}

func nat66TestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	utilruntime.Must(bgpv1alpha1.AddToScheme(scheme))
	return scheme
}

// newEgressShard builds the fixture EgressShard object (always named
// testNAT66ShardName, matching every reconcileReq call below) targeting
// nodeName, with a NAT66 identity assigned in its spec.
func newEgressShard(nodeName string) *bgpv1alpha1.EgressShard {
	return &bgpv1alpha1.EgressShard{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNAT66Namespace, Name: testNAT66ShardName},
		Spec: bgpv1alpha1.EgressShardSpec{
			TargetRef:        bgpv1alpha1.TargetRef{Kind: "Node", Name: nodeName},
			ShardSID:         testNAT66ShardSIDVal,
			ShardAddressIPv6: testNAT66ShardAddr,
		},
	}
}

func newNAT66Reconciler(c client.Client, scheme *runtime.Scheme, datapath EgressDatapath) *EgressShardReconciler {
	return &EgressShardReconciler{
		Client:   c,
		Scheme:   scheme,
		NodeName: testNAT66NodeA,
		Datapath: datapath,
	}
}

func reconcileReq(name string) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKey{Namespace: testNAT66Namespace, Name: name}}
}

// reconcileShard reconciles testNAT66ShardName and returns the shard as stored
// afterwards.
func reconcileShard(t *testing.T, r *EgressShardReconciler, c client.Client) (*bgpv1alpha1.EgressShard, error) {
	t.Helper()
	_, reconcileErr := r.Reconcile(context.Background(), reconcileReq(testNAT66ShardName))
	got := &bgpv1alpha1.EgressShard{}
	key := client.ObjectKey{Namespace: testNAT66Namespace, Name: testNAT66ShardName}
	if err := c.Get(context.Background(), key, got); err != nil {
		t.Fatalf("get shard after reconcile: %v", err)
	}
	return got, reconcileErr
}

func assertCondition(t *testing.T, shard *bgpv1alpha1.EgressShard, condType string,
	wantStatus metav1.ConditionStatus, wantReason string,
) {
	t.Helper()
	cond := meta.FindStatusCondition(shard.Status.Conditions, condType)
	if cond == nil {
		t.Fatalf("%s condition not set", condType)
	}
	if cond.Status != wantStatus || cond.Reason != wantReason {
		t.Errorf("%s condition = %v/%q, want %v/%q", condType, cond.Status, cond.Reason, wantStatus, wantReason)
	}
}

func TestEgressShardReconciler_NotFoundClearsTheDatapath(t *testing.T) {
	scheme := nat66TestScheme(t)
	c := newIndexedClientBuilder(scheme).Build()
	datapath := &fakeEgressDatapath{attached: true, identity: &EgressShardIdentity{}}
	r := newNAT66Reconciler(c, scheme, datapath)

	if _, err := r.Reconcile(context.Background(), reconcileReq("does-not-exist")); err != nil {
		t.Fatalf("Reconcile() error = %v, want nil for a NotFound object", err)
	}
	// No shard targets this node, so an identity inherited from a previous
	// process's pinned map must not survive.
	if _, ok := datapath.Programmed(); ok {
		t.Error("datapath still programmed with no EgressShard targeting this node")
	}
}

func TestEgressShardReconciler_SkipsShardForAnotherNode(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeB)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if datapath.programs != 0 {
		t.Errorf("datapath programmed %d times from a shard targeting another node", datapath.programs)
	}
	if got.Status.ShardAddressIPv6 != "" || len(got.Status.Conditions) != 0 {
		t.Errorf("Status = %+v, want untouched (shard targets another node)", got.Status)
	}
}

func TestEgressShardReconciler_ProgramsDatapathFromSpec(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Spec.ShardAddressIPv4 = testNAT64ShardAddr
	shard.Spec.NAT64Prefix = testNAT64Prefix
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	want := EgressShardIdentity{
		ShardSID:         netip.MustParseAddr(testNAT66ShardSIDVal),
		ShardAddressIPv6: netip.MustParseAddr(testNAT66ShardAddr),
		ShardAddressIPv4: netip.MustParseAddr(testNAT64ShardAddr),
		NAT64Prefix:      netip.MustParsePrefix(testNAT64Prefix),
	}
	if identity, ok := datapath.Programmed(); !ok || identity != want {
		t.Errorf("datapath identity = %+v (programmed %v), want %+v", identity, ok, want)
	}

	if got.Status.ShardSID != testNAT66ShardSIDVal {
		t.Errorf("Status.ShardSID = %q, want %q", got.Status.ShardSID, testNAT66ShardSIDVal)
	}
	if got.Status.ShardAddressIPv6 != testNAT66ShardAddr {
		t.Errorf("Status.ShardAddressIPv6 = %q, want %q", got.Status.ShardAddressIPv6, testNAT66ShardAddr)
	}
	if got.Status.ShardAddressIPv4 != testNAT64ShardAddr {
		t.Errorf("Status.ShardAddressIPv4 = %q, want %q", got.Status.ShardAddressIPv4, testNAT64ShardAddr)
	}
	if got.Status.NAT64Prefix != testNAT64Prefix {
		t.Errorf("Status.NAT64Prefix = %q, want %q", got.Status.NAT64Prefix, testNAT64Prefix)
	}
	if got.Status.ObservedGeneration != shard.Generation {
		t.Errorf("Status.ObservedGeneration = %d, want %d", got.Status.ObservedGeneration, shard.Generation)
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeReady, metav1.ConditionTrue, reasonEgressDatapathAttached)
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionTrue,
		bgpv1alpha1.ProgrammedReasonAddressesProgrammed)
}

func TestEgressShardReconciler_ReadyFalseWhenNotAttached(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: false})

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeReady, metav1.ConditionFalse, reasonEgressDatapathNotAttached)
}

// TestEgressShardReconciler_ReadyFalseWhileUplinksMissing covers issue #647: a
// shard attached to some of its uplinks but not all is not Ready, and turns
// Ready once the missing one is covered.
func TestEgressShardReconciler_ReadyFalseWhileUplinksMissing(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true, missing: []string{"eth1"}}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeReady, metav1.ConditionFalse, reasonEgressDatapathUplinksMissing)
	ready := meta.FindStatusCondition(got.Status.Conditions, bgpv1alpha1.ConditionTypeReady)
	if !strings.Contains(ready.Message, "eth1") {
		t.Errorf("Ready message = %q, want it to name eth1", ready.Message)
	}

	datapath.missing = nil
	if got, err = reconcileShard(t, r, c); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeReady, metav1.ConditionTrue, reasonEgressDatapathAttached)
}

func TestEgressShardReconciler_NodeShardRequestsOnlyThisNode(t *testing.T) {
	scheme := nat66TestScheme(t)
	mine := newEgressShard(testNAT66NodeA)
	other := newEgressShard("some-other-node")
	other.Name = "other-shard"
	c := newIndexedClientBuilder(scheme).WithObjects(mine, other).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	reqs := r.nodeShardRequests(context.Background())
	if len(reqs) != 1 || reqs[0].Name != mine.Name {
		t.Errorf("nodeShardRequests() = %v, want only %s", reqs, mine.Name)
	}
}

func TestEgressShardReconciler_NilDatapathIsAnError(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, nil)

	if _, err := reconcileShard(t, r, c); err == nil {
		t.Fatal("Reconcile() error = nil, want an error with no datapath to program")
	}
}

// TestEgressShardReconciler_UnassignedIdentityClearsTheDatapath covers a shard
// whose spec does not yet assign enough to translate with. It exists from the
// moment its node is labelled and gains an identity afterwards, so this is a
// normal state rather than an error, and the datapath must not keep one the
// spec does not assign.
// TestEgressShardReconciler_WellKnownPrefixFollowsTheSpec covers the one
// mutable identity field: toggling it reprograms the running datapath, and
// status reports what the datapath holds.
func TestEgressShardReconciler_WellKnownPrefixFollowsTheSpec(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Spec.ShardAddressIPv4 = testNAT64ShardAddr
	shard.Spec.NAT64Prefix = testNAT64Prefix
	shard.Spec.TranslateWellKnownPrefix = true
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	for _, on := range []bool{true, false, true} {
		cur := &bgpv1alpha1.EgressShard{}
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(shard), cur); err != nil {
			t.Fatalf("get shard: %v", err)
		}
		cur.Spec.TranslateWellKnownPrefix = on
		if err := c.Update(context.Background(), cur); err != nil {
			t.Fatalf("update shard: %v", err)
		}

		got, err := reconcileShard(t, r, c)
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if identity, ok := datapath.Programmed(); !ok || identity.TranslateWellKnownPrefix != on {
			t.Errorf("datapath TranslateWellKnownPrefix = %v (programmed %v), want %v",
				identity.TranslateWellKnownPrefix, ok, on)
		}
		if got.Status.TranslatesWellKnownPrefix != on {
			t.Errorf("Status.TranslatesWellKnownPrefix = %v, want %v", got.Status.TranslatesWellKnownPrefix, on)
		}
	}
}

// The shard publishes when its drain started, so the nodes that hold workloads
// on it and whatever advertises their prefixes measure the drain limit from one
// instant: it is set when the drain is first seen, kept while it continues, and
// cleared when it ends.
func TestEgressShardReconciler_PublishesTheDrainStart(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	setDrain := func(on bool) {
		t.Helper()
		cur := &bgpv1alpha1.EgressShard{}
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(shard), cur); err != nil {
			t.Fatal(err)
		}
		cur.Spec.Drain = on
		if err := c.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status.DrainStartTime != nil {
		t.Fatalf("DrainStartTime = %v with no drain, want none", got.Status.DrainStartTime)
	}

	setDrain(true)
	if got, err = reconcileShard(t, r, c); err != nil {
		t.Fatal(err)
	}
	if got.Status.DrainStartTime == nil {
		t.Fatal("DrainStartTime unset while draining")
	}
	started := got.Status.DrainStartTime.DeepCopy()

	time.Sleep(1100 * time.Millisecond) // the field has second resolution
	if got, err = reconcileShard(t, r, c); err != nil {
		t.Fatal(err)
	}
	if got.Status.DrainStartTime == nil || !got.Status.DrainStartTime.Equal(started) {
		t.Fatalf("DrainStartTime = %v, want %v kept while the drain continues", got.Status.DrainStartTime, started)
	}

	setDrain(false)
	if got, err = reconcileShard(t, r, c); err != nil {
		t.Fatal(err)
	}
	if got.Status.DrainStartTime != nil {
		t.Fatalf("DrainStartTime = %v after the drain ended, want none", got.Status.DrainStartTime)
	}
}

// TestEgressShardReconciler_WellKnownPrefixNeedsNAT64 covers a spec the CRD
// rejects, should one reach the controller anyway: without a NAT64 prefix the
// datapath is not asked to translate the Well-Known Prefix.
func TestEgressShardReconciler_WellKnownPrefixNeedsNAT64(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Spec.TranslateWellKnownPrefix = true
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if identity, ok := datapath.Programmed(); !ok || identity.TranslateWellKnownPrefix {
		t.Errorf("datapath identity = %+v (programmed %v), want NAT66 only", identity, ok)
	}
	if got.Status.TranslatesWellKnownPrefix {
		t.Error("Status.TranslatesWellKnownPrefix = true for a shard with no NAT64")
	}
}

// TestEgressShardReconciler_WellKnownPrefixClearedWithTheIdentity covers the
// status of a shard whose datapath is cleared.
func TestEgressShardReconciler_WellKnownPrefixClearedWithTheIdentity(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Spec.ShardSID = ""
	shard.Status.TranslatesWellKnownPrefix = true
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if got.Status.TranslatesWellKnownPrefix {
		t.Error("Status.TranslatesWellKnownPrefix = true with the datapath cleared")
	}
}

func TestEgressShardReconciler_UnassignedIdentityClearsTheDatapath(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*bgpv1alpha1.EgressShardSpec)
	}{
		{name: "no SID", mutate: func(s *bgpv1alpha1.EgressShardSpec) { s.ShardSID = "" }},
		{name: "no address for either family", mutate: func(s *bgpv1alpha1.EgressShardSpec) { s.ShardAddressIPv6 = "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme := nat66TestScheme(t)
			shard := newEgressShard(testNAT66NodeA)
			tt.mutate(&shard.Spec)
			c := newIndexedClientBuilder(scheme).WithObjects(shard, newTestNAT66Router()).
				WithStatusSubresource(shard).Build()
			datapath := &fakeEgressDatapath{attached: true, identity: &EgressShardIdentity{}}
			r := newNAT66Reconciler(c, scheme, datapath)

			got, err := reconcileShard(t, r, c)
			if err != nil {
				t.Fatalf("Reconcile() error = %v", err)
			}
			if _, ok := datapath.Programmed(); ok || datapath.programs != 0 {
				t.Errorf("datapath programmed from a spec with no usable identity")
			}
			if got.Status.ShardSID != "" || got.Status.ShardAddressIPv6 != "" {
				t.Errorf("Status = %+v, want no identity published", got.Status)
			}
			assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse,
				bgpv1alpha1.ProgrammedReasonAddressUnassigned)
			assertNoAdvertisement(t, c)
		})
	}
}

// TestEgressShardReconciler_StatusReportsTheDatapathNotTheSpec covers the
// status contract: when programming fails, status must keep reporting what
// the datapath still translates with, not the spec it failed to apply.
func TestEgressShardReconciler_StatusReportsTheDatapathNotTheSpec(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	previous := EgressShardIdentity{
		ShardSID:         netip.MustParseAddr("fc00:1:2:8::"),
		ShardAddressIPv6: netip.MustParseAddr("2001:db8:8888::1"),
	}
	datapath := &fakeEgressDatapath{attached: true, identity: &previous, programErr: errors.New("map write failed")}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err == nil {
		t.Fatal("Reconcile() error = nil, want the programming failure returned for a retry")
	}
	if got.Status.ShardAddressIPv6 != "2001:db8:8888::1" {
		t.Errorf("Status.ShardAddressIPv6 = %q, want the still-programmed %q", got.Status.ShardAddressIPv6,
			"2001:db8:8888::1")
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse,
		bgpv1alpha1.ProgrammedReasonProgrammingFailed)
}

// TestEgressShardReconciler_ConflictingShardsProgramNone covers two
// EgressShards targeting one node. The datapath holds one identity, and
// picking one would make which shard translates depend on list order.
func TestEgressShardReconciler_ConflictingShardsProgramNone(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	other := newEgressShard(testNAT66NodeA)
	other.Name = "node-a-duplicate"
	other.Spec.ShardSID = "fc00:1:2:a::"
	c := newIndexedClientBuilder(scheme).WithObjects(shard, other, newTestNAT66Router()).
		WithStatusSubresource(shard, other).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if _, ok := datapath.Programmed(); ok || datapath.programs != 0 {
		t.Error("datapath programmed while two EgressShards target this node")
	}

	gotOther := &bgpv1alpha1.EgressShard{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(other), gotOther); err != nil {
		t.Fatalf("get other shard: %v", err)
	}
	for _, s := range []*bgpv1alpha1.EgressShard{got, gotOther} {
		assertCondition(t, s, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse, reasonEgressShardConflict)
		if s.Status.ShardSID != "" {
			t.Errorf("%s Status.ShardSID = %q, want none published while in conflict", s.Name, s.Status.ShardSID)
		}
	}
	assertNoAdvertisement(t, c)
}

func TestEgressShardReconciler_TerminatingShardClearsTheDatapath(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Finalizers = []string{"test.datum.net/keep"} // required for the fake client to accept a deletion timestamp
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	if err := c.Delete(context.Background(), shard); err != nil {
		t.Fatalf("delete shard: %v", err)
	}
	datapath := &fakeEgressDatapath{attached: true, identity: &EgressShardIdentity{}}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if _, ok := datapath.Programmed(); ok {
		t.Error("datapath still programmed for a terminating EgressShard")
	}
	if got.Status.ShardAddressIPv6 != "" {
		t.Errorf("Status.ShardAddressIPv6 = %q, want untouched empty string for a terminating shard",
			got.Status.ShardAddressIPv6)
	}
}

// assertNoAdvertisement fails if testNAT66ShardName's BGPAdvertisement exists.
func assertNoAdvertisement(t *testing.T, c client.Client) {
	t.Helper()
	adv := &bgpv1alpha1.BGPAdvertisement{}
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	if err := c.Get(context.Background(), advKey, adv); err == nil {
		t.Errorf("BGPAdvertisement %v exists, want none", advKey)
	}
}

// testNAT66RouterName is the deterministic name every newTestNAT66Router
// fixture below uses -- no test needs a second, differently-named
// BGPRouter, so this is a plain constant rather than a parameter.
const testNAT66RouterName = "node-a-router"

// newTestNAT66Router returns a BGPRouter named testNAT66RouterName,
// targeting testNAT66NodeA, resolved through the BGPRouterByTargetName
// index newIndexedClientBuilder (shared with
// networkgateway_controller_test.go) registers. Every reconciler here runs
// as testNAT66NodeA, so this takes no arguments at all.
func newTestNAT66Router() *bgpv1alpha1.BGPRouter {
	return &bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNAT66Namespace, Name: testNAT66RouterName},
		Spec:       bgpv1alpha1.BGPRouterSpec{TargetRef: bgpv1alpha1.TargetRef{Kind: "Node", Name: testNAT66NodeA}},
	}
}

// TestShardAdvertisementPrefixes_AdvertisesTheSIDsCoveringLocator is the
// control-plane half of #538. A tenant VRF's egress route encapsulates toward
// this shard with that tenant's own Argument written into the SID, so the
// destination differs per tenant and the operator-configured /128 covers
// exactly one of them -- the rest resolve through whatever covering aggregate
// the underlay happens to carry, or not at all. Advertising the whole locator
// is what makes every tenant's destination reachable, and it is the same
// 64-bit "is this mine" granularity locator_matches already applies at the
// shard.
//
// It also asserts the mask: Function and Argument must not survive into the
// advertised prefix, or two shards differing only below bit 64 would advertise
// overlapping-but-unequal prefixes.
func TestShardAdvertisementPrefixes_AdvertisesTheSIDsCoveringLocator(t *testing.T) {
	shard := &bgpv1alpha1.EgressShard{}
	shard.Status.ShardSID = testNAT66ShardSIDVal

	got, err := shardAdvertisementPrefixes(shard)
	if err != nil {
		t.Fatalf("shardAdvertisementPrefixes() error = %v, want nil", err)
	}
	if len(got) != 1 || string(got[0]) != testNAT66ShardSIDLocator {
		t.Errorf("shardAdvertisementPrefixes() = %+v, want [%s]", got, testNAT66ShardSIDLocator)
	}
}

// TestShardAdvertisementPrefixes_SameLocatorWhateverTheConfiguredArgument
// states the property the previous test's mask exists for: two operators
// picking different placeholder Argument values for the same shard must not
// produce two different advertisements.
func TestShardAdvertisementPrefixes_SameLocatorWhateverTheConfiguredArgument(t *testing.T) {
	sids := []string{"fc00:1:2:9:e001::", "fc00:1:2:9:efff::", "fc00:1:2:9::"}
	prefixes := make([]string, 0, len(sids))
	for _, sid := range sids {
		shard := &bgpv1alpha1.EgressShard{}
		shard.Status.ShardSID = sid

		got, err := shardAdvertisementPrefixes(shard)
		if err != nil {
			t.Fatalf("shardAdvertisementPrefixes(%q) error = %v, want nil", sid, err)
		}
		prefixes = append(prefixes, string(got[0]))
	}
	for _, got := range prefixes {
		if got != testNAT66ShardSIDLocator {
			t.Errorf("shardAdvertisementPrefixes() = %v, want every entry to be %s", prefixes, testNAT66ShardSIDLocator)
		}
	}
}

// TestShardAdvertisementPrefixes_RejectsANonIPv6SID guards the /64: an IPv4
// ShardSID has no 64-bit locator to advertise, and silently emitting something
// else would put a bogus prefix into the EVPN mesh.
func TestShardAdvertisementPrefixes_RejectsANonIPv6SID(t *testing.T) {
	shard := &bgpv1alpha1.EgressShard{}
	shard.Status.ShardSID = "192.0.2.1"

	if _, err := shardAdvertisementPrefixes(shard); err == nil {
		t.Error("shardAdvertisementPrefixes() error = nil, want an error for an IPv4 shard SID")
	}
}

// TestShardAdvertisementPrefixes_ShardAddressStaysAHostRoute is the other side
// of the /64 change: the masquerade source address is an ordinary address, not
// a uSID, nothing varies below it, and widening it would attract traffic this
// shard has no business receiving.
func TestShardAdvertisementPrefixes_ShardAddressStaysAHostRoute(t *testing.T) {
	shard := &bgpv1alpha1.EgressShard{}
	shard.Status.ShardAddressIPv6 = testNAT66ShardAddr

	got, err := shardAdvertisementPrefixes(shard)
	if err != nil {
		t.Fatalf("shardAdvertisementPrefixes() error = %v, want nil", err)
	}
	want := testNAT66ShardAddr + "/128"
	if len(got) != 1 || string(got[0]) != want {
		t.Errorf("shardAdvertisementPrefixes() = %+v, want [%s]", got, want)
	}
}

// TestEgressShardReconciler_CreatesAdvertisementForBothSIDAndAddress covers
// the 2026-08-19 fix: the shard's advertisement must carry the IPv6 shard
// address (the return leg -- see shardAdvertisementPrefixes' own doc comment)
// as well as the SID (the forward leg), not just the latter -- a real TCP
// connection through NAT66 never completed while only the SID was advertised,
// since no route back to the address existed anywhere else on the fabric.
func TestEgressShardReconciler_CreatesAdvertisementForBothSIDAndAddress(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	router := newTestNAT66Router()
	c := newIndexedClientBuilder(scheme).WithObjects(shard, router).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	adv := &bgpv1alpha1.BGPAdvertisement{}
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	if err := c.Get(context.Background(), advKey, adv); err != nil {
		t.Fatalf("get shard BGPAdvertisement: %v", err)
	}
	if adv.Spec.RouterRef.Name != router.Name {
		t.Errorf("Spec.RouterRef.Name = %q, want %q", adv.Spec.RouterRef.Name, router.Name)
	}
	if adv.Spec.AddressFamily.AFI != bgpv1alpha1.AFIL2VPN || adv.Spec.AddressFamily.SAFI != bgpv1alpha1.SAFIEVPN {
		t.Errorf("Spec.AddressFamily = %+v, want l2vpn/evpn", adv.Spec.AddressFamily)
	}
	wantPrefixes := []bgpv1alpha1.Prefix{
		bgpv1alpha1.Prefix(testNAT66ShardSIDLocator),
		bgpv1alpha1.Prefix(testNAT66ShardAddr + "/128"),
	}
	if len(adv.Spec.Prefixes) != len(wantPrefixes) {
		t.Fatalf("Spec.Prefixes = %+v, want %+v", adv.Spec.Prefixes, wantPrefixes)
	}
	for i, want := range wantPrefixes {
		if adv.Spec.Prefixes[i] != want {
			t.Errorf("Spec.Prefixes[%d] = %s, want %s", i, adv.Spec.Prefixes[i], want)
		}
	}
}

// TestEgressShardReconciler_NAT64OnlyShardAdvertisesTheSIDAlone covers
// shardAdvertisementPrefixes' "either may be independently unset" claim: a
// shard serving only NAT64 has no IPv6 masquerade address, and its SID must
// still be advertised. The IPv4 address never is -- see
// shardAdvertisementPrefixes' doc comment.
func TestEgressShardReconciler_NAT64OnlyShardAdvertisesTheSIDAlone(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Spec.ShardAddressIPv6 = ""
	shard.Spec.ShardAddressIPv4 = testNAT64ShardAddr
	shard.Spec.NAT64Prefix = testNAT64Prefix
	c := newIndexedClientBuilder(scheme).WithObjects(shard, newTestNAT66Router()).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	adv := &bgpv1alpha1.BGPAdvertisement{}
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	if err := c.Get(context.Background(), advKey, adv); err != nil {
		t.Fatalf("get shard BGPAdvertisement: %v", err)
	}
	wantPrefix := bgpv1alpha1.Prefix(testNAT66ShardSIDLocator)
	if len(adv.Spec.Prefixes) != 1 || adv.Spec.Prefixes[0] != wantPrefix {
		t.Errorf("Spec.Prefixes = %+v, want [%s]", adv.Spec.Prefixes, wantPrefix)
	}
}

// TestEgressShardReconciler_WithdrawsStaleAdvertisementWhenUnprogrammed
// covers the advertisement following status: a shard its node no longer
// translates for must not keep attracting traffic to that node.
func TestEgressShardReconciler_WithdrawsStaleAdvertisementWhenUnprogrammed(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Spec.ShardSID = ""
	c := newIndexedClientBuilder(scheme).WithObjects(shard, newTestNAT66Router(), staleShardAdvertisement()).
		WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	assertNoAdvertisement(t, c)
}

func TestEgressShardReconciler_SkipsAdvertisementWithoutRouter(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("Reconcile() error = %v, want nil even with no BGPRouter for this node yet", err)
	}
	assertNoAdvertisement(t, c)
}

// staleShardAdvertisement is the BGPAdvertisement a previous reconcile of
// testNAT66ShardName left behind.
func staleShardAdvertisement() *bgpv1alpha1.BGPAdvertisement {
	return &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNAT66Namespace,
			Name:      shardAdvertisementName(testNAT66ShardName),
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef:     bgpv1alpha1.RouterRef{Name: testNAT66RouterName},
			AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
			Prefixes:      []bgpv1alpha1.Prefix{bgpv1alpha1.Prefix(testNAT66ShardSIDLocator)},
		},
	}
}

// currentShardAdvertisement is the BGPAdvertisement applyShardAdvertisement
// builds for newEgressShard(testNAT66NodeA): both prefixes on its router.
func currentShardAdvertisement() *bgpv1alpha1.BGPAdvertisement {
	adv := staleShardAdvertisement()
	adv.Spec.Prefixes = []bgpv1alpha1.Prefix{
		bgpv1alpha1.Prefix(testNAT66ShardSIDLocator),
		bgpv1alpha1.Prefix(testNAT66ShardAddr + "/128"),
	}
	return adv
}

// publishedEgressShard is newEgressShard(testNAT66NodeA) with the identity its
// datapath programmed published in status, which is what
// applyShardAdvertisement advertises.
func publishedEgressShard() *bgpv1alpha1.EgressShard {
	shard := newEgressShard(testNAT66NodeA)
	shard.Status.ShardSID = shard.Spec.ShardSID
	shard.Status.ShardAddressIPv6 = shard.Spec.ShardAddressIPv6
	return shard
}

// countAdvertisementUpdates returns interceptor funcs that count Update calls
// on BGPAdvertisements into *updates, and return onUpdate's error instead of
// updating when onUpdate is set and returns one.
func countAdvertisementUpdates(updates *int,
	onUpdate func(context.Context, client.WithWatch, int) error,
) interceptor.Funcs {
	return interceptor.Funcs{
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*bgpv1alpha1.BGPAdvertisement); ok {
				*updates++
				if onUpdate != nil {
					if err := onUpdate(ctx, cl, *updates); err != nil {
						return err
					}
				}
			}
			return cl.Update(ctx, obj, opts...)
		},
	}
}

// TestApplyShardAdvertisement_SkipsUpdateWhenSpecMatches: an advertisement
// that already carries the shard's router, address family and prefixes is not
// written again. An unconditional write on every reconcile is what kept the
// conflict window with galactic-router's status writes open.
func TestApplyShardAdvertisement_SkipsUpdateWhenSpecMatches(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := publishedEgressShard()
	var updates int
	c := newIndexedClientBuilder(scheme).
		WithObjects(shard, newTestNAT66Router(), currentShardAdvertisement()).
		WithInterceptorFuncs(countAdvertisementUpdates(&updates, nil)).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if err := r.applyShardAdvertisement(context.Background(), shard); err != nil {
		t.Fatalf("applyShardAdvertisement() error = %v", err)
	}
	if updates != 0 {
		t.Errorf("BGPAdvertisement updates = %d, want 0 when the spec already matches", updates)
	}
	got := &bgpv1alpha1.BGPAdvertisement{}
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	if err := c.Get(context.Background(), advKey, got); err != nil {
		t.Fatalf("get shard BGPAdvertisement: %v, want it kept", err)
	}
}

// TestApplyShardAdvertisement_RetriesConflictAgainstLatest: when another
// writer changes the advertisement between the read and the update, the
// conflict is retried against the latest object rather than returned, and
// the other writer's change survives.
func TestApplyShardAdvertisement_RetriesConflictAgainstLatest(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := publishedEgressShard()
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	const writerLabel = "test.datum.net/concurrent-writer"
	var updates int
	concurrentWrite := func(ctx context.Context, cl client.WithWatch, attempt int) error {
		if attempt != 1 {
			return nil
		}
		latest := &bgpv1alpha1.BGPAdvertisement{}
		if err := cl.Get(ctx, advKey, latest); err != nil {
			return err
		}
		latest.Labels = map[string]string{writerLabel: "true"}
		if err := cl.Update(ctx, latest); err != nil {
			return err
		}
		gr := schema.GroupResource{Group: bgpv1alpha1.GroupVersion.Group, Resource: "bgpadvertisements"}
		return apierrors.NewConflict(gr, advKey.Name, errors.New("the object has been modified"))
	}
	c := newIndexedClientBuilder(scheme).
		WithObjects(shard, newTestNAT66Router(), staleShardAdvertisement()).
		WithInterceptorFuncs(countAdvertisementUpdates(&updates, concurrentWrite)).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if err := r.applyShardAdvertisement(context.Background(), shard); err != nil {
		t.Fatalf("applyShardAdvertisement() error = %v, want the conflict retried", err)
	}
	if updates != 2 {
		t.Errorf("BGPAdvertisement updates = %d, want 2: one conflict, one retry", updates)
	}
	got := &bgpv1alpha1.BGPAdvertisement{}
	if err := c.Get(context.Background(), advKey, got); err != nil {
		t.Fatalf("get shard BGPAdvertisement: %v", err)
	}
	if got.Labels[writerLabel] != "true" {
		t.Errorf("Labels = %v, want the concurrent writer's label kept by a retry from the latest object",
			got.Labels)
	}
	if want := currentShardAdvertisement().Spec.Prefixes; !slices.Equal(got.Spec.Prefixes, want) {
		t.Errorf("Spec.Prefixes = %v, want %v", got.Spec.Prefixes, want)
	}
}

func TestEgressShardReconciler_WithdrawsAdvertisementOnDelete(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	shard.Finalizers = []string{"test.datum.net/keep"} // required for the fake client to accept a deletion timestamp
	c := newIndexedClientBuilder(scheme).WithObjects(shard, newTestNAT66Router(), staleShardAdvertisement()).
		WithStatusSubresource(shard).Build()
	if err := c.Delete(context.Background(), shard); err != nil {
		t.Fatalf("delete shard: %v", err)
	}
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})

	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	assertNoAdvertisement(t, c)
}

func TestEgressShardReconciler_WithdrawsAdvertisementWhenShardObjectAlreadyGone(t *testing.T) {
	// Mirrors NetworkGatewayReconciler's own req.Name-keyed withdrawal in
	// its NotFound branch: this reconciler never observes a live shard
	// object at all here, only the deletion event's req.Name, and must
	// still withdraw the advertisement it created and stop translating
	// (see the Reconcile NotFound branch's own doc comment for why no
	// finalizer is used).
	scheme := nat66TestScheme(t)
	c := newIndexedClientBuilder(scheme).WithObjects(newTestNAT66Router(), staleShardAdvertisement()).Build()
	datapath := &fakeEgressDatapath{attached: true, identity: &EgressShardIdentity{}}
	r := newNAT66Reconciler(c, scheme, datapath)

	if _, err := r.Reconcile(context.Background(), reconcileReq(testNAT66ShardName)); err != nil {
		t.Fatalf("Reconcile() error = %v, want nil for a NotFound shard object", err)
	}
	assertNoAdvertisement(t, c)
	if _, ok := datapath.Programmed(); ok {
		t.Error("datapath still programmed after its EgressShard object disappeared")
	}
}

// TestEgressShardReconciler_DisabledWithdrawsAndProgramsNothing: a node whose
// datapath is turned off must stop drawing egress traffic, so the identity it
// held is cleared, its advertisement withdrawn, and both conditions say why.
func TestEgressShardReconciler_DisabledWithdrawsAndProgramsNothing(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	router := newTestNAT66Router()
	c := newIndexedClientBuilder(scheme).WithObjects(shard, router).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	// Enabled first, so there is an identity and an advertisement to lose.
	if _, err := reconcileShard(t, r, c); err != nil {
		t.Fatalf("enabled Reconcile() error = %v", err)
	}
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	if err := c.Get(context.Background(), advKey, &bgpv1alpha1.BGPAdvertisement{}); err != nil {
		t.Fatalf("advertisement not created while enabled: %v", err)
	}

	r.Disabled = true
	programsBefore := datapath.programs
	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("disabled Reconcile() error = %v", err)
	}
	if datapath.programs != programsBefore {
		t.Errorf("disabled reconciler programmed the datapath")
	}
	if _, ok := datapath.Programmed(); ok {
		t.Errorf("datapath still holds an identity while disabled")
	}
	if got.Status.ShardSID != "" || got.Status.ShardAddressIPv6 != "" {
		t.Errorf("status publishes identity %q/%q while disabled", got.Status.ShardSID, got.Status.ShardAddressIPv6)
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse, reasonEgressDatapathDisabled)
	assertCondition(t, got, bgpv1alpha1.ConditionTypeReady, metav1.ConditionFalse, reasonEgressDatapathDisabled)
	if err := c.Get(context.Background(), advKey, &bgpv1alpha1.BGPAdvertisement{}); !apierrors.IsNotFound(err) {
		t.Errorf("advertisement still present while disabled: err = %v", err)
	}
}

// testNAT66RouterLocator is the Block of testNAT66ShardSIDVal, so a BGPRouter
// with this locator and Node-ID 9 owns the shard SID's whole /64.
const testNAT66RouterLocator = "fc00:1:2::/48"

// withUSIDIdentity gives router locator testNAT66RouterLocator and nodeID.
func withUSIDIdentity(router *bgpv1alpha1.BGPRouter, nodeID int32) *bgpv1alpha1.BGPRouter {
	router.Spec.SRv6Locator = testNAT66RouterLocator
	router.Spec.NodeID = nodeID
	return router
}

// TestEgressShardReconciler_RefusesSIDOverlappingItsNodesRouter is #711: a
// shard SID sharing its Block and Node-ID with this node's own BGPRouter would
// capture that router's tenant ingress, so the shard is never programmed and
// never advertised.
func TestEgressShardReconciler_RefusesSIDOverlappingItsNodesRouter(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	router := withUSIDIdentity(newTestNAT66Router(), 9)
	c := newIndexedClientBuilder(scheme).WithObjects(shard, router).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if datapath.programs != 0 {
		t.Errorf("datapath programmed %d times, want 0", datapath.programs)
	}
	if _, ok := datapath.Programmed(); ok {
		t.Errorf("datapath holds an identity for a refused shard")
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse, reasonEgressShardLocatorConflict)
	cond := meta.FindStatusCondition(got.Status.Conditions, bgpv1alpha1.ConditionTypeProgrammed)
	if !strings.Contains(cond.Message, testNAT66RouterName) {
		t.Errorf("Programmed message %q does not name BGPRouter %s", cond.Message, testNAT66RouterName)
	}
	if got.Status.ShardSID != "" {
		t.Errorf("Status.ShardSID = %q, want empty", got.Status.ShardSID)
	}
	advKey := client.ObjectKey{Namespace: testNAT66Namespace, Name: shardAdvertisementName(testNAT66ShardName)}
	if err := c.Get(context.Background(), advKey, &bgpv1alpha1.BGPAdvertisement{}); !apierrors.IsNotFound(err) {
		t.Errorf("advertisement exists for a refused shard: err = %v", err)
	}
}

// TestEgressShardReconciler_RefusesSIDOverlappingAnotherNodesRouter covers a
// clash with a BGPRouter on another node, in another namespace: the shard SID
// is advertised fabric-wide, so it misroutes that router's traffic too.
func TestEgressShardReconciler_RefusesSIDOverlappingAnotherNodesRouter(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	other := withUSIDIdentity(&bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "node-b-router"},
		Spec: bgpv1alpha1.BGPRouterSpec{
			TargetRef: bgpv1alpha1.TargetRef{Kind: testTargetRefKind, Name: testNAT66NodeB},
		},
	}, 9)
	c := newIndexedClientBuilder(scheme).WithObjects(shard, other, newTestNAT66Router()).
		WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if _, ok := datapath.Programmed(); ok {
		t.Errorf("datapath holds an identity for a refused shard")
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse, reasonEgressShardLocatorConflict)
}

// TestEgressShardReconciler_ProgramsSIDBesideItsRoutersNodeID is the address
// plan the lab uses: shard and router share a Block, but the shard's Node-ID
// is its own.
func TestEgressShardReconciler_ProgramsSIDBesideItsRoutersNodeID(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	router := withUSIDIdentity(newTestNAT66Router(), 8)
	c := newIndexedClientBuilder(scheme).WithObjects(shard, router).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if _, ok := datapath.Programmed(); !ok {
		t.Errorf("datapath not programmed for a shard with its own Node-ID")
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionTrue,
		bgpv1alpha1.ProgrammedReasonAddressesProgrammed)
}

// TestEgressShardReconciler_ProgramsOnceTheLocatorConflictIsResolved checks a
// refusal is not sticky: moving the router to another Node-ID programs the
// shard on the next reconcile, which the BGPRouter watch delivers.
func TestEgressShardReconciler_ProgramsOnceTheLocatorConflictIsResolved(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	router := withUSIDIdentity(newTestNAT66Router(), 9)
	c := newIndexedClientBuilder(scheme).WithObjects(shard, router).WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("conflicting Reconcile() error = %v", err)
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse, reasonEgressShardLocatorConflict)

	stored := &bgpv1alpha1.BGPRouter{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(router), stored); err != nil {
		t.Fatalf("get BGPRouter: %v", err)
	}
	stored.Spec.NodeID = 8
	if err := c.Update(context.Background(), stored); err != nil {
		t.Fatalf("update BGPRouter: %v", err)
	}

	got, err = reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("resolved Reconcile() error = %v", err)
	}
	if _, ok := datapath.Programmed(); !ok {
		t.Errorf("datapath not programmed after the conflict was resolved")
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionTrue,
		bgpv1alpha1.ProgrammedReasonAddressesProgrammed)
}

// TestEgressShardReconciler_RefusesSIDOverlappingFabricRouter: the locator
// check covers classed routers (the fabric underlay) too, since a clash
// misroutes their traffic whoever owns the router.
func TestEgressShardReconciler_RefusesSIDOverlappingFabricRouter(t *testing.T) {
	scheme := nat66TestScheme(t)
	shard := newEgressShard(testNAT66NodeA)
	class := "fabric-frr"
	fabric := withUSIDIdentity(&bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNAT66Namespace, Name: "fabric-node-b"},
		Spec: bgpv1alpha1.BGPRouterSpec{
			TargetRef:       bgpv1alpha1.TargetRef{Kind: testTargetRefKind, Name: testNAT66NodeB},
			RouterClassName: &class,
		},
	}, 9)
	c := newIndexedClientBuilder(scheme).WithObjects(shard, fabric, newTestNAT66Router()).
		WithStatusSubresource(shard).Build()
	datapath := &fakeEgressDatapath{attached: true}
	r := newNAT66Reconciler(c, scheme, datapath)

	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if _, ok := datapath.Programmed(); ok {
		t.Errorf("datapath holds an identity for a shard clashing with a fabric router")
	}
	assertCondition(t, got, bgpv1alpha1.ConditionTypeProgrammed, metav1.ConditionFalse, reasonEgressShardLocatorConflict)
}

// The shard publishes its process start as status.activeSince, once: a later
// pass in the same process keeps it, and a value from an earlier process is
// replaced.
func TestEgressShardReconciler_PublishesProcessStartAsActiveSince(t *testing.T) {
	scheme := nat66TestScheme(t)
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	shard := newEgressShard(testNAT66NodeA)
	previous := metav1.NewTime(started.Add(-time.Hour))
	shard.Status.ActiveSince = &previous
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.startedAt = started
	r.Now = func() time.Time { return started.Add(time.Minute) }

	for pass := 1; pass <= 2; pass++ {
		got, err := reconcileShard(t, r, c)
		if err != nil {
			t.Fatalf("pass %d: Reconcile() error = %v", pass, err)
		}
		if got.Status.ActiveSince == nil || !got.Status.ActiveSince.Time.Equal(started) {
			t.Fatalf("pass %d: ActiveSince = %v, want the process start %v", pass, got.Status.ActiveSince, started)
		}
	}
}

// A status write that fails means the shard was cut off from the API server.
// The next write that succeeds publishes the time it came back, so readers
// hold the shard though no condition changed.
func TestEgressShardReconciler_ActiveSinceMovesAfterAFailedStatusWrite(t *testing.T) {
	scheme := nat66TestScheme(t)
	started := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	back := started.Add(time.Hour)
	shard := newEgressShard(testNAT66NodeA)
	failWrites := false
	c := newIndexedClientBuilder(scheme).WithObjects(shard).WithStatusSubresource(shard).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object,
				opts ...client.SubResourceUpdateOption,
			) error {
				if failWrites {
					return errors.New("connection refused")
				}
				return cl.SubResource(sub).Update(ctx, obj, opts...)
			},
		}).Build()
	r := newNAT66Reconciler(c, scheme, &fakeEgressDatapath{attached: true})
	r.startedAt = started
	now := started
	r.Now = func() time.Time { return now }

	if got, err := reconcileShard(t, r, c); err != nil || !got.Status.ActiveSince.Time.Equal(started) {
		t.Fatalf("first pass: ActiveSince = %v, err = %v, want %v", got.Status.ActiveSince, err, started)
	}

	failWrites = true
	if _, err := reconcileShard(t, r, c); err == nil {
		t.Fatal("a failed status write returned no error")
	}
	failWrites = false
	now = back
	got, err := reconcileShard(t, r, c)
	if err != nil {
		t.Fatalf("pass after the failure: Reconcile() error = %v", err)
	}
	if got.Status.ActiveSince == nil || !got.Status.ActiveSince.Time.Equal(back) {
		t.Fatalf("ActiveSince = %v, want the time the shard came back, %v", got.Status.ActiveSince, back)
	}

	now = back.Add(time.Hour)
	if got, err = reconcileShard(t, r, c); err != nil || !got.Status.ActiveSince.Time.Equal(back) {
		t.Fatalf("a later healthy pass moved ActiveSince to %v (err %v), want %v", got.Status.ActiveSince, err, back)
	}
}
