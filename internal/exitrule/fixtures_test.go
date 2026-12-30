// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
)

const (
	testNS     = "projects"
	testVPC    = "vpc-a"
	testAtt    = "nic-1"
	testVPCID  = "7vpcid"
	testAttID  = "3attid"
	testNode   = "node-1"
	otherNode  = "node-2"
	testRouter = "router-1"
	testPrefix = "192.0.2.0/24"
	poolLabel  = "pool"
	shardA     = "shard-a"
	eligTrue   = "true"
	// eligOnly is an advertisement marked eligible but not enforced.
	eligOnly    = "eligible-only"
	eligFalse   = "false"
	testSysNS   = "galactic-system"
	shardArg    = uint16(7)
	vpcArgument = int32(5)
)

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fakeTable is an in-memory exit table with the semantics the loop relies on.
type fakeTable struct {
	clock *clock

	rules    map[uint32]Rule
	prefixes map[netip.Prefix]fakePrefix

	puts, removes, reaps int
	failPut              error
	// refusePrefix, when valid, makes Put refuse with the budget error any rule
	// whose allow-list holds it.
	refusePrefix netip.Prefix
	// refuseShrink makes Put refuse with the budget error a write that leaves a
	// held rule with fewer prefixes than it holds.
	refuseShrink bool
	// skew is how long Put takes by the clock after it stamps a drain deadline;
	// reapSkip is how many Reaps report nothing before they work.
	skew       time.Duration
	mu         sync.Mutex
	attempts   int
	reapSkip   int
	failRemove error
	failHeld   error
	removed    []uint32
}

type fakePrefix struct {
	id        uint32
	draining  bool
	suspended bool
	deadline  time.Time
}

func newFakeTable(c *clock) *fakeTable {
	return &fakeTable{clock: c, rules: map[uint32]Rule{}, prefixes: map[netip.Prefix]fakePrefix{}}
}

func (f *fakeTable) putCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts
}

func (f *fakeTable) Put(r Rule, drain time.Duration) error {
	f.mu.Lock()
	f.attempts++
	f.mu.Unlock()
	if f.failPut != nil {
		return f.failPut
	}
	if f.refusePrefix.IsValid() && slices.Contains(r.Prefixes, f.refusePrefix) {
		return natmap.ErrExitBudgetSum
	}
	if old, held := f.rules[r.ID]; f.refuseShrink && held && len(r.Prefixes) < len(old.Prefixes) {
		return natmap.ErrExitBudgetSum
	}
	// The real table refuses bases it cannot use before it writes anything.
	if len(r.IPv6Bases) > 0 && !hasIPv6(r.Prefixes) {
		return errors.New("IPv6 bases need at least one IPv6 exit prefix")
	}
	if len(r.IPv6Bases) > natprog.ExitMaxBases {
		return errors.New("too many IPv6 bases")
	}
	// The real table's limits count the live prefixes and the suspended ones
	// apart, and refuse a suspension that is not inside, or equal to, a live
	// prefix of the same rule.
	if len(r.Prefixes) > natmap.ExitMaxPrefixes || len(r.Suspended) > natmap.ExitMaxSuspended {
		return errors.New("too many entries")
	}
	for _, s := range r.Suspended {
		inside := false
		for bits := 1; bits <= s.Bits() && !inside; bits++ {
			anc, err := s.Addr().Prefix(bits)
			inside = err == nil && slices.Contains(r.Prefixes, anc)
		}
		if !inside {
			return fmt.Errorf("suspended prefix %s is not inside an exit prefix of the rule", s)
		}
	}
	for p := range f.prefixes {
		fp := f.prefixes[p]
		if fp.id == r.ID || (fp.draining && !f.clock.Now().Before(fp.deadline)) {
			continue
		}
		for _, w := range r.Prefixes {
			if w.Overlaps(p) {
				return natmap.ErrExitConflict
			}
		}
	}
	f.puts++
	want := map[netip.Prefix]bool{}
	cut := map[netip.Prefix]bool{}
	for _, p := range r.Suspended {
		cut[p] = true
	}
	for _, p := range append(append([]netip.Prefix{}, r.Prefixes...), r.Suspended...) {
		want[p] = true
		f.prefixes[p] = fakePrefix{id: r.ID, suspended: cut[p]}
	}
	for p, fp := range f.prefixes {
		if fp.id == r.ID && !want[p] {
			if drain == 0 {
				delete(f.prefixes, p)
			} else if !fp.draining {
				f.prefixes[p] = fakePrefix{id: r.ID, draining: true, deadline: f.clock.Now().Add(drain)}
			}
		}
	}
	f.rules[r.ID] = r
	f.clock.Add(f.skew)
	return nil
}

func (f *fakeTable) Remove(id uint32) error {
	if f.failRemove != nil {
		return f.failRemove
	}
	f.removes++
	f.removed = append(f.removed, id)
	delete(f.rules, id)
	for p, fp := range f.prefixes {
		if fp.id == id {
			delete(f.prefixes, p)
		}
	}
	return nil
}

func (f *fakeTable) Reap() (int, error) {
	f.reaps++
	if f.reapSkip > 0 {
		f.reapSkip--
		return 0, nil
	}
	n := 0
	for p, fp := range f.prefixes {
		if fp.draining && !f.clock.Now().Before(fp.deadline) {
			delete(f.prefixes, p)
			n++
		}
	}
	return n, nil
}

func (f *fakeTable) ReapSessions() (int, error) { return 0, nil }

func (f *fakeTable) Held() (map[uint32][]netip.Prefix, error) {
	if f.failHeld != nil {
		return nil, f.failHeld
	}
	out := map[uint32][]netip.Prefix{}
	for p, fp := range f.prefixes {
		out[fp.id] = append(out[fp.id], p)
	}
	return out, nil
}

func (f *fakeTable) HeldRules() (map[uint32]natmap.HeldRule, error) {
	out := map[uint32]natmap.HeldRule{}
	for p, fp := range f.prefixes {
		h := out[fp.id]
		switch {
		case fp.draining:
			continue
		case fp.suspended:
			h.Suspended = append(h.Suspended, p)
		default:
			h.Live = append(h.Live, p)
		}
		out[fp.id] = h
	}
	for id, r := range f.rules {
		h := out[id]
		h.Blocks, h.Bases = r.Blocks, r.IPv6Bases
		out[id] = h
	}
	return out, nil
}

func (f *fakeTable) Draining() (map[netip.Prefix]time.Duration, error) {
	out := map[netip.Prefix]time.Duration{}
	now := f.clock.Now()
	for p, fp := range f.prefixes {
		if fp.draining && now.Before(fp.deadline) {
			out[p] = fp.deadline.Sub(now)
		}
	}
	return out, nil
}

// live returns the prefixes that are not draining.
func (f *fakeTable) live() map[string]bool {
	out := map[string]bool{}
	for p, fp := range f.prefixes {
		if !fp.draining && !fp.suspended {
			out[p.String()] = true
		}
	}
	return out
}

// suspended returns the prefixes carrying the suspended flag.
func (f *fakeTable) suspended() map[string]bool {
	out := map[string]bool{}
	for p, fp := range f.prefixes {
		if fp.suspended {
			out[p.String()] = true
		}
	}
	return out
}

func (f *fakeTable) draining() map[string]bool {
	out := map[string]bool{}
	for p, fp := range f.prefixes {
		if fp.draining {
			out[p.String()] = true
		}
	}
	return out
}

type fakeShards struct {
	shard Shard
	ok    bool
}

func (f *fakeShards) Shard(context.Context) (Shard, bool, error) { return f.shard, f.ok, nil }

func scheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := bgpv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := cloudv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// applyLog records the server-side applies the controller sends and emulates
// what the API server does with them for a CRD whose lists are maps: entries
// merge by key, and a field its manager stops sending is removed unless
// another manager owns it. The fake client cannot do this itself, since it
// treats every list of a custom resource as atomic.
type applyLog struct {
	mu    sync.Mutex
	calls []applyCall
	owned map[string]map[string]bool
}

type applyCall struct {
	owner  string
	force  bool
	status map[string]any
}

func (l *applyLog) apply(ctx context.Context, c client.Client, sub string, obj runtime.ApplyConfiguration,
	opts ...client.SubResourceApplyOption,
) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	ao := &client.SubResourceApplyOptions{}
	ao.ApplyOpts(opts)
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	var body struct {
		Metadata struct{ Name, Namespace string }
		Status   map[string]any
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	owner := ao.FieldManager
	l.calls = append(l.calls, applyCall{owner: owner, force: ao.Force != nil && *ao.Force, status: body.Status})

	var in bgpv1alpha1.EgressExitRuleStatus
	stRaw, _ := json.Marshal(body.Status)
	if err := json.Unmarshal(stRaw, &in); err != nil {
		return err
	}
	var cur bgpv1alpha1.EgressExitRule
	key := client.ObjectKey{Namespace: body.Metadata.Namespace, Name: body.Metadata.Name}
	if err := c.Get(ctx, key, &cur); err != nil {
		return err
	}
	if l.owned == nil {
		l.owned = map[string]map[string]bool{}
	}
	mine := map[string]bool{}
	for _, sh := range in.Shards {
		mine["shard/"+sh.Name] = true
		i := slices.IndexFunc(cur.Status.Shards, func(x bgpv1alpha1.EgressExitRuleShardStatus) bool {
			return x.Name == sh.Name
		})
		if i < 0 {
			cur.Status.Shards = append(cur.Status.Shards, sh)
		} else {
			cur.Status.Shards[i] = sh
		}
	}
	for _, cd := range in.Conditions {
		mine["cond/"+cd.Type] = true
		i := slices.IndexFunc(cur.Status.Conditions, func(x metav1.Condition) bool { return x.Type == cd.Type })
		if i < 0 {
			cur.Status.Conditions = append(cur.Status.Conditions, cd)
		} else {
			cur.Status.Conditions[i] = cd
		}
	}
	if in.ObservedGeneration != 0 {
		cur.Status.ObservedGeneration = in.ObservedGeneration
	}
	if in.Resolved != nil {
		cur.Status.Resolved = in.Resolved
	}
	for f := range l.owned[owner] {
		if mine[f] {
			continue
		}
		held := false
		for o, set := range l.owned {
			held = held || (o != owner && set[f])
		}
		if held {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(f, "shard/"), "cond/")
		if strings.HasPrefix(f, "shard/") {
			cur.Status.Shards = slices.DeleteFunc(cur.Status.Shards,
				func(x bgpv1alpha1.EgressExitRuleShardStatus) bool { return x.Name == name })
		} else {
			cur.Status.Conditions = slices.DeleteFunc(cur.Status.Conditions,
				func(x metav1.Condition) bool { return x.Type == name })
		}
	}
	l.owned[owner] = mine
	return c.Status().Update(ctx, &cur)
}

func newClient(t *testing.T, objs ...client.Object) (client.Client, *applyLog) {
	t.Helper()
	log := &applyLog{}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).
		WithStatusSubresource(&bgpv1alpha1.EgressExitRule{}, &bgpv1alpha1.EgressShard{}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceApply: log.apply}).Build()
	return c, log
}

type ruleOpt func(*bgpv1alpha1.EgressExitRule)

func newRule(name string, age time.Duration, opts ...ruleOpt) *bgpv1alpha1.EgressExitRule {
	r := &bgpv1alpha1.EgressExitRule{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNS, Name: name, Generation: 1, UID: "uid-" + "x",
			CreationTimestamp: metav1.NewTime(t0.Add(age)),
		},
		Spec: bgpv1alpha1.EgressExitRuleSpec{
			WorkloadRef:   bgpv1alpha1.EgressExitWorkloadRef{Namespace: testNS, VPCRef: testVPC, VPCAttachmentRef: testAtt},
			TenantRef:     bgpv1alpha1.EgressExitTenantRef{Name: "tenant-a"},
			IPv4Prefixes:  []bgpv1alpha1.EgressExitIPv4CIDR{testPrefix},
			ShardSelector: metav1.LabelSelector{MatchLabels: map[string]string{poolLabel: "a"}},
		},
	}
	for _, o := range opts {
		o(r)
	}
	return r
}

func withV4(p ...string) ruleOpt {
	return func(r *bgpv1alpha1.EgressExitRule) {
		r.Spec.IPv4Prefixes = nil
		for _, x := range p {
			r.Spec.IPv4Prefixes = append(r.Spec.IPv4Prefixes, bgpv1alpha1.EgressExitIPv4CIDR(x))
		}
	}
}

func withV6(p ...string) ruleOpt {
	return func(r *bgpv1alpha1.EgressExitRule) {
		for _, x := range p {
			r.Spec.IPv6Prefixes = append(r.Spec.IPv6Prefixes, bgpv1alpha1.EgressExitIPv6CIDR(x))
		}
		r.Spec.IPv6Bases = []bgpv1alpha1.EgressExitIPv6Base{"2001:db8:1::/96"}
	}
}

func withWorkload(vpc, att string) ruleOpt {
	return func(r *bgpv1alpha1.EgressExitRule) {
		r.Spec.WorkloadRef.VPCRef, r.Spec.WorkloadRef.VPCAttachmentRef = vpc, att
	}
}

func newAttachment(name, vpcName string) *cloudv1alpha1.VPCAttachment {
	return &cloudv1alpha1.VPCAttachment{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name},
		Spec:       cloudv1alpha1.VPCAttachmentSpec{VPC: cloudv1alpha1.VPCRef{Name: vpcName}},
		Status: cloudv1alpha1.VPCAttachmentStatus{
			VPC: testVPCID, VPCAttachment: testAttID, Node: testNode,
		},
	}
}

func newAdv(block, eligible string) *bgpv1alpha1.BGPAdvertisement {
	fn := bgpv1alpha1.SRv6FunctionEndDT46
	vrf := vpcArgument
	a := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testSysNS, Name: crdnames.BGPAdvertisementName(testVPCID, testAttID, testNode),
			Annotations: map[string]string{},
		},
		Spec: bgpv1alpha1.BGPAdvertisementSpec{
			RouterRef: bgpv1alpha1.RouterRef{Name: testRouter},
			Prefixes:  []bgpv1alpha1.Prefix{bgpv1alpha1.Prefix(block)},
			VRFID:     &vrf, Function: &fn,
		},
	}
	switch eligible {
	case eligTrue:
		a.Annotations[crdnames.AnnotationSourceCheckEligible] = crdnames.AnnotationSourceCheckEnforcedValue
	case eligOnly:
		a.Annotations[crdnames.AnnotationSourceCheckEligible] = eligTrue
	case eligFalse:
		a.Annotations[crdnames.AnnotationSourceCheckEligible] = eligFalse
	}
	if eligible == eligFalse {
		a.Annotations[crdnames.AnnotationSourceCheckReason] = "self_managed_addresses"
	}
	return a
}

func newRouter() *bgpv1alpha1.BGPRouter {
	return &bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSysNS, Name: testRouter},
		Spec:       bgpv1alpha1.BGPRouterSpec{SRv6Locator: "fc00:0:1::/48", NodeID: 1},
	}
}

func newShardObj(name, pool string) *bgpv1alpha1.EgressShard {
	return &bgpv1alpha1.EgressShard{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSysNS, Name: name, Generation: 1,
			Labels: map[string]string{poolLabel: pool}},
		Spec: bgpv1alpha1.EgressShardSpec{TargetRef: bgpv1alpha1.TargetRef{Kind: "Node", Name: testNode}},
	}
}

func shardFor(name, pool string) Shard {
	return Shard{Name: name, Namespace: testSysNS, Labels: map[string]string{poolLabel: pool}, Node: testNode,
		Programmed: true, ServesIPv4: true, ServesIPv6: true, TenantArg: shardArg}
}

type env struct {
	t     *testing.T
	c     client.Client
	clock *clock
	table *fakeTable
	rec   *events.FakeRecorder
	ctl   *Controller
	src   *fakeShards

	applies *applyLog
}

func newEnv(t *testing.T, objs ...client.Object) *env {
	t.Helper()
	e := &env{t: t, clock: &clock{now: t0.Add(time.Hour)}}
	objs = append(objs, newShardObj(shardA, "a"))
	e.c, e.applies = newClient(t, objs...)
	e.table = newFakeTable(e.clock)
	e.rec = events.NewFakeRecorder(1000)
	e.src = &fakeShards{shard: shardFor(shardA, "a"), ok: true}
	e.ctl = New(Options{Client: e.c, Table: e.table, Shards: e.src, Recorder: e.rec,
		Drain: 5 * time.Minute, Grace: 2 * time.Minute, Now: e.clock.Now})
	return e
}

func (e *env) sync() Result {
	e.t.Helper()
	res, err := e.ctl.Sync(context.Background())
	if err != nil {
		e.t.Fatalf("Sync: %v", err)
	}
	return res
}

func (e *env) rule(name string) *bgpv1alpha1.EgressExitRule {
	e.t.Helper()
	var r bgpv1alpha1.EgressExitRule
	if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: name}, &r); err != nil {
		e.t.Fatal(err)
	}
	return &r
}

func (e *env) shardEntry(rule string) (bgpv1alpha1.EgressExitRuleShardStatus, bool) {
	for _, s := range e.rule(rule).Status.Shards {
		if s.Name == shardA {
			return s, true
		}
	}
	return bgpv1alpha1.EgressExitRuleShardStatus{}, false
}

func (e *env) events() []string {
	var out []string
	for {
		select {
		case ev := <-e.rec.Events:
			out = append(out, ev)
		default:
			return out
		}
	}
}

func advName(attID string) string {
	return crdnames.BGPAdvertisementName(testVPCID, attID, testNode)
}
