// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package exitrule

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/exitplacement"
)

const (
	v4Net   = "192.0.2.0/24"
	v4Host  = "198.51.100.7/32"
	v6Host  = "2001:db8:1::5/128"
	adDrain = 5 * time.Minute
)

// fakeAdvertiser is the advertisement sink: it records what the shard asked to
// advertise at each preference, the whole desired state of each pass.
type fakeAdvertiser struct {
	mu          sync.Mutex
	calls       []adCall
	withdrawAll int
	err         error
}

type adCall struct {
	shard     string
	preferred []string
	alternate []string
	// ranks is every rung of the ladder, of which preferred and alternate are
	// the first two.
	ranks [][]string
}

func (f *fakeAdvertiser) WithdrawAll(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawAll++
	return f.err
}

func strs(p []netip.Prefix) []string {
	out := make([]string, len(p))
	for i, x := range p {
		out[i] = x.String()
	}
	return out
}

func (f *fakeAdvertiser) Apply(_ context.Context, shard Shard, ranks [][]netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := adCall{shard: shard.Name}
	for _, r := range ranks {
		call.ranks = append(call.ranks, strs(r))
	}
	for len(call.ranks) < 2 {
		call.ranks = append(call.ranks, nil)
	}
	call.preferred, call.alternate = call.ranks[0], call.ranks[1]
	f.calls = append(f.calls, call)
	return f.err
}

func (f *fakeAdvertiser) last(t *testing.T) adCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("the advertiser was never called")
	}
	return f.calls[len(f.calls)-1]
}

// published returns an EgressShard the way a healthy shard publishes itself: a
// SID and IPv6 address, Programmed, Ready and RulesSynced.
func published(name, pool string) *bgpv1alpha1.EgressShard {
	s := newShardObj(name, pool)
	s.Status.ShardSID = "fd00:1::"
	s.Status.ShardAddressIPv6 = "2001:db8:ffff::1"
	for _, c := range []string{
		bgpv1alpha1.ConditionTypeProgrammed, bgpv1alpha1.ConditionTypeReady, bgpv1alpha1.ConditionTypeRulesSynced,
	} {
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue, Reason: "Test"})
	}
	return s
}

// adEnv is a control loop of one shard, on the node the test workload is on.
type adEnv struct {
	*env
	sink *fakeAdvertiser
	self string
}

// newAdEnv builds the loop of the shard on the workload's node. Its pool is
// pool, a pool the rule selects unless it is "b".
func newAdEnv(t *testing.T, pool string, rule *bgpv1alpha1.EgressExitRule) *adEnv {
	t.Helper()
	self := shardA
	e := &env{t: t, clock: &clock{now: t0.Add(time.Hour)}}
	objs := baseObjs(eligTrue, rule)
	objs = append(objs, published(self, pool))
	e.c, e.applies = newClient(t, objs...)
	e.table = newFakeTable(e.clock)
	e.rec = events.NewFakeRecorder(1000)
	e.src = &fakeShards{shard: shardFor(self, pool), ok: true}
	sink := &fakeAdvertiser{}
	e.ctl = New(Options{Client: e.c, Table: e.table, Shards: e.src, Recorder: e.rec, Advertiser: sink,
		Drain: adDrain, Grace: 2 * time.Minute, Now: e.clock.Now})
	return &adEnv{env: e, sink: sink, self: self}
}

// settle runs passes until the shard's own status is visible to the next one, as
// the event its status write causes arranges in production.
func (e *adEnv) settle() adCall {
	e.t.Helper()
	e.sync()
	e.sync()
	return e.sink.last(e.t)
}

func (e *adEnv) editShard(name string, f func(*bgpv1alpha1.EgressShard)) {
	e.t.Helper()
	var s bgpv1alpha1.EgressShard
	if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: testSysNS, Name: name}, &s); err != nil {
		e.t.Fatal(err)
	}
	f(&s)
	// The fake client keeps the stored status on Update and the stored spec on a
	// status update, so each write carries its own half of the edit.
	if err := e.c.Update(context.Background(), &s); err != nil {
		e.t.Fatal(err)
	}
	f(&s)
	if err := e.c.Status().Update(context.Background(), &s); err != nil {
		e.t.Fatal(err)
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func wantCall(t *testing.T, got adCall, preferred []string) {
	t.Helper()
	if !sameSet(got.preferred, preferred) || !sameSet(got.alternate, nil) {
		t.Fatalf("advertised preferred=%v alternate=%v, want preferred=%v and no alternate",
			got.preferred, got.alternate, preferred)
	}
}

func allPrefixRule() *bgpv1alpha1.EgressExitRule {
	return newRule("r1", 0, withV4(v4Net, v4Host), withV6(v6Host))
}

var allPrefixes = []string{v4Net, v4Host, v6Host}

// A shard the rule's selector does not match holds no entries and advertises
// nothing, whatever its rank.
func TestAShardTheRuleDoesNotSelectAdvertisesNothing(t *testing.T) {
	e := newAdEnv(t, "b", allPrefixRule())
	wantCall(t, e.settle(), nil)
	if len(e.table.prefixes) != 0 {
		t.Fatalf("the table holds %v for a rule that does not select the shard", e.table.prefixes)
	}
}

// Nothing is advertised until the shard's own entry reports the rule Applied: a
// shard that has not loaded the rule holds no entries and is no candidate.
func TestNothingIsAdvertisedBeforeTheRuleIsAppliedOnTheShard(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.sync() // writes the table and the shard's entry; the pass read the status before it
	wantCall(t, e.sink.last(t), nil)
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)

	// A rule the shard reports neither applied nor held takes the shard out of its
	// own set.
	e.editRuleStatus(t, e.self, func(s *bgpv1alpha1.EgressExitRuleShardStatus) {
		s.Applied, s.IPv4Entries, s.IPv6Entries = false, 0, 0
	})
	e.ctl.advertiseOnly(t, e)
	wantCall(t, e.sink.last(t), nil)
}

func (e *adEnv) editRuleStatus(t *testing.T, shard string, f func(*bgpv1alpha1.EgressExitRuleShardStatus)) {
	t.Helper()
	r := e.rule("r1")
	for i := range r.Status.Shards {
		if r.Status.Shards[i].Name == shard {
			f(&r.Status.Shards[i])
		}
	}
	if err := e.c.Status().Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

// advertiseOnly runs the advertisement of the current state without writing
// status, so a test can see the status it set. It reports the next recheck.
func (c *Controller) advertiseOnly(t *testing.T, e *adEnv) time.Time {
	t.Helper()
	var list bgpv1alpha1.EgressExitRuleList
	if err := c.opt.Client.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	rules := make([]*bgpv1alpha1.EgressExitRule, 0, len(list.Items))
	for i := range list.Items {
		rules = append(rules, &list.Items[i])
	}
	var shards bgpv1alpha1.EgressShardList
	if err := c.opt.Client.List(context.Background(), &shards); err != nil {
		t.Fatal(err)
	}
	next, err := c.advertise(context.Background(), e.src.shard, rules, shards.Items)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func (e *adEnv) restart() {
	e.ctl = New(Options{Client: e.c, Table: e.table, Shards: e.src, Recorder: e.rec, Advertiser: e.sink,
		Drain: adDrain, Grace: 2 * time.Minute, Now: e.clock.Now})
}

func (e *adEnv) assertApplied(want bool) {
	e.t.Helper()
	for _, s := range e.rule("r1").Status.Shards {
		if s.Name == e.self {
			if s.Applied != want {
				e.t.Fatalf("the shard's entry has Applied=%v (%s: %s), want %v", s.Applied, s.Reason, s.Message, want)
			}
			return
		}
	}
	e.t.Fatalf("no entry for %s in %+v", e.self, e.rule("r1").Status.Shards)
}

// A restarted shard has adopted the entries it held, and its own entry in the
// rule's status still says Applied. Its first pass must not clear that, and
// must claim the adopted entries at once, since the table still serves them.
func TestARestartedShardKeepsTheRuleAppliedForAdoptedEntries(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)
	e.assertApplied(true)

	e.restart()
	e.sync()
	e.assertApplied(true)
	wantCall(t, e.sink.last(t), allPrefixes)
}

// A restarted shard whose write of the adopted rule is refused still serves the
// entries the table holds: it claims them and stays a holder of the rule.
func TestARestartedShardWithARefusedWriteStillClaimsAndHoldsTheAdoptedRule(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	e.restart()
	e.table.failPut = errors.New("the table is busy")
	e.sync()
	e.sync()
	// The entry reports what it holds, so the nodes keep it a candidate.
	var entry bgpv1alpha1.EgressExitRuleShardStatus
	for _, s := range e.rule("r1").Status.Shards {
		if s.Name == e.self {
			entry = s
		}
	}
	if entry.IPv4Entries+entry.IPv6Entries == 0 {
		t.Fatalf("the entry reports no held entries: %+v", entry)
	}
	if _, held := exitplacement.RuleHolders(e.rule("r1"))[e.self]; !held {
		t.Fatalf("the shard is not a holder of the rule it still serves: %+v", entry)
	}
	wantCall(t, e.sink.last(t), allPrefixes)
}

// An adopted rule in rebind grace, its attachment missing, is claimed too.
func TestARestartedShardClaimsAnAdoptedRuleInRebindGrace(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)
	e.restart()
	if err := e.c.Delete(context.Background(), newAttachment(testAtt, testVPC)); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
	e.assertApplied(true)
}

// The edit of a working rule that the table refuses leaves the shard serving
// the entries it holds, and a holder of the rule, so one refused /32 does not
// empty the preferred set.
func TestARefusedEditKeepsTheShardAHolderAndPreferred(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	r := e.rule("r1")
	extra := "203.0.113.9/32"
	r.Spec.IPv4Prefixes = append(r.Spec.IPv4Prefixes, bgpv1alpha1.EgressExitIPv4CIDR(extra))
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.table.refusePrefix = netip.MustParsePrefix(extra)
	e.sync()
	e.sync()
	e.assertApplied(false)
	if _, held := exitplacement.RuleHolders(e.rule("r1"))[e.self]; !held {
		t.Fatal("a refused edit made the shard drop out of the holders of a rule it still serves")
	}
	wantCall(t, e.sink.last(t), allPrefixes)
}

// A prefix the previous process was already draining keeps the table's own
// deadline for its advertisement, so the advertisement never outlives the
// table's claim over an address another rule has taken.
func TestARestartResumesADrainingPrefixFromTheTablesDeadline(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{v4Net}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)

	// Most of the drain passes, then the process restarts.
	e.clock.Add(adDrain - time.Minute)
	e.restart()
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
	// A fresh drain would hold the prefix another five minutes; the table's claim
	// ends in one.
	e.clock.Add(time.Minute + time.Second)
	e.sync()
	wantCall(t, e.sink.last(t), []string{v4Net, v6Host})
}

// While the apiserver cannot answer the reads a pass resolves the rule with, the
// shard keeps its entries and keeps the rule Applied.
func TestAFailedReadDoesNotClearAppliedForHeldEntries(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	failing := &blipClient{Client: e.c}
	e.ctl.opt.Client = failing
	failing.fail = true
	if res, err := e.ctl.Sync(context.Background()); err != nil || !res.Retry {
		t.Fatalf("the failed read was not retried: %+v, %v", res, err)
	}
	if _, held := exitplacement.RuleHolders(e.rule("r1"))[e.self]; !held {
		t.Fatal("a failed read took the shard out of the holders of a rule it still serves")
	}
	failing.fail = false
	e.sync()
	e.assertApplied(true)
	wantCall(t, e.sink.last(t), allPrefixes)
}

// blipClient fails the reads that resolve a rule's workload, as an apiserver
// that cannot answer does, and passes the rest.
type blipClient struct {
	client.Client
	fail bool
}

func (b *blipClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption,
) error {
	switch obj.(type) {
	case *bgpv1alpha1.EgressExitRule, *bgpv1alpha1.EgressShard:
	default:
		if b.fail {
			return errors.New("apiserver unavailable")
		}
	}
	return b.Client.Get(ctx, key, obj, opts...)
}

// A pass that advertises something asks to run again within the lease renewal
// period, so a healthy loop renews its leases; one that advertises nothing has
// none to renew.
func TestAPassThatAdvertisesAsksForARenewal(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.settle()
	if next := e.ctl.advertiseOnly(t, e); !next.Equal(e.clock.Now().Add(LeaseRenew)) {
		t.Fatalf("recheck = %v, want %v", next, e.clock.Now().Add(LeaseRenew))
	}
	if res := e.sync(); res.Next.IsZero() || res.Next.After(e.clock.Now().Add(LeaseRenew)) {
		t.Fatalf("Next = %v, want a wake within the renewal period", res.Next)
	}

	none := newAdEnv(t, "b", allPrefixRule())
	none.settle()
	if next := none.ctl.advertiseOnly(t, none); !next.IsZero() {
		t.Fatalf("a shard that advertises nothing asks to wake at %v", next)
	}
}

// With no shard of its own to name, the node clears its exit advertisements by
// label rather than returning without touching them.
func TestANodeWithNoShardClearsItsExitAdvertisementsByLabel(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)
	e.src.ok = false
	e.src.shard = Shard{}
	e.sync()
	if e.sink.withdrawAll != 1 {
		t.Fatalf("WithdrawAll ran %d times, want 1 for a node with no shard", e.sink.withdrawAll)
	}
}

func platformShard(name, sid, v6, v4 string) *bgpv1alpha1.EgressShard {
	s := published(name, "z")
	s.Status.ShardSID, s.Status.ShardAddressIPv6, s.Status.ShardAddressIPv4 = sid, v6, v4
	return s
}

// A rule whose prefix overlaps an address another shard owns, on any node, is
// refused and says so on its status and as an event.
func TestARulePrefixOverlappingAnotherShardsAddressIsRefused(t *testing.T) {
	for name, prefix := range map[string]string{
		"masquerade IPv4 address": "198.18.0.0/24",
		"masquerade IPv6 address": "2001:db8:ffff::9/128",
		"SID locator":             "fd00:77::/48",
	} {
		t.Run(name, func(t *testing.T) {
			rule := newRule("r1", 0, withV4(v4Net), withV6(v6Host))
			if prefix[0] == '2' || prefix[0] == 'f' {
				rule.Spec.IPv6Prefixes = append(rule.Spec.IPv6Prefixes, bgpv1alpha1.EgressExitIPv6CIDR(prefix))
			} else {
				rule.Spec.IPv4Prefixes = append(rule.Spec.IPv4Prefixes, bgpv1alpha1.EgressExitIPv4CIDR(prefix))
			}
			e := newAdEnv(t, "a", rule)
			// Another shard, on another node and not selected by the rule.
			if err := e.c.Create(context.Background(),
				platformShard("far-shard", "fd00:77::", "2001:db8:ffff::9", "198.18.0.5")); err != nil {
				t.Fatal(err)
			}
			e.sync()
			e.sync()
			var entry bgpv1alpha1.EgressExitRuleShardStatus
			for _, s := range e.rule("r1").Status.Shards {
				if s.Name == e.self {
					entry = s
				}
			}
			if entry.Applied || entry.Reason != ReasonCoversPlatformAddress {
				t.Fatalf("entry = %+v, want %s", entry, ReasonCoversPlatformAddress)
			}
			if !strings.Contains(entry.Message, "far-shard") {
				t.Errorf("message %q does not name the shard that owns the address", entry.Message)
			}
			if !e.sawEvent(ReasonCoversPlatformAddress) {
				t.Error("the refusal raised no event")
			}
		})
	}
}

// A prefix over a gateway address, which the router's address fence guards, is
// refused as well; an advertisement the fence does not guard is not.
func TestARulePrefixOverlappingAGatewayAddressIsRefused(t *testing.T) {
	gateway := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testSysNS, Name: "gateway-vip",
		Labels: map[string]string{"galactic.datum.net/service-address": "gw-vip"},
	}, Spec: bgpv1alpha1.BGPAdvertisementSpec{Prefixes: []bgpv1alpha1.Prefix{"192.0.2.0/25"}}}
	e := newAdEnv(t, "a", allPrefixRule())
	if err := e.c.Create(context.Background(), gateway); err != nil {
		t.Fatal(err)
	}
	e.sync()
	e.sync()
	var entry bgpv1alpha1.EgressExitRuleShardStatus
	for _, s := range e.rule("r1").Status.Shards {
		if s.Name == e.self {
			entry = s
		}
	}
	if entry.Applied || entry.Reason != ReasonCoversPlatformAddress ||
		!strings.Contains(entry.Message, "gateway-vip") {
		t.Fatalf("entry = %+v, want a refusal naming the gateway advertisement", entry)
	}

	other := newAdEnv(t, "a", allPrefixRule())
	if err := other.c.Create(context.Background(), &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Namespace: testSysNS, Name: "tenant-routes"},
		Spec:       bgpv1alpha1.BGPAdvertisementSpec{Prefixes: []bgpv1alpha1.Prefix{"192.0.2.0/25"}},
	}); err != nil {
		t.Fatal(err)
	}
	other.settle()
	other.assertApplied(true)
}

// advertisedAnywhere reports whether the last call advertises prefix at any rung.
func advertisedAnywhere(call adCall, prefix string) bool {
	for _, r := range call.ranks {
		if slices.Contains(r, prefix) {
			return true
		}
	}
	return false
}

const fencedHost = "198.18.0.5/32"

func fenceRule() *bgpv1alpha1.EgressExitRule {
	return newRule("r1", 0, withV4(v4Net, fencedHost), withV6(v6Host))
}

func farShard(t *testing.T, e *adEnv) {
	t.Helper()
	if err := e.c.Create(context.Background(),
		platformShard("far-shard", "fd00:77::", "2001:db8:ffff::9", "198.18.0.5")); err != nil {
		t.Fatal(err)
	}
}

// A prefix the fence refuses is not claimed either: not preferred, and not at
// any rung, live, adopted after a restart or draining.
func TestAFencedPrefixIsNotAdvertisedAtAnyRung(t *testing.T) {
	e := newAdEnv(t, "a", fenceRule())
	farShard(t, e)
	e.sync()
	e.sync()
	e.assertApplied(false)
	if call := e.sink.last(t); advertisedAnywhere(call, fencedHost) {
		t.Fatalf("ranks = %v claim %s, which the fence refused", call.ranks, fencedHost)
	}

	// Adopted after a restart.
	e.restart()
	e.sync()
	if call := e.sink.last(t); advertisedAnywhere(call, fencedHost) {
		t.Fatalf("after a restart ranks = %v still claim %s", call.ranks, fencedHost)
	}
}

// A shard created after the rule holds its entries does not get its address
// claimed by the rule's shard, though the entries stay, and a prefix draining
// over it is not claimed either.
func TestAFencedPrefixIsNotAdvertisedWhileDrainingOrAlreadyHeld(t *testing.T) {
	e := newAdEnv(t, "a", fenceRule())
	wantCall(t, e.settle(), []string{v4Net, fencedHost, v6Host})
	farShard(t, e)
	e.sync()
	if call := e.sink.last(t); advertisedAnywhere(call, fencedHost) {
		t.Fatalf("a held prefix over another shard's address is still claimed: %v", call.ranks)
	}
	if call := e.sink.last(t); !advertisedAnywhere(call, v4Net) {
		t.Fatalf("the rule's other prefixes are no longer claimed: %v", call.ranks)
	}

	// The operator removes it; it drains, and is still not claimed.
	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{v4Net}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	e.sync()
	if call := e.sink.last(t); advertisedAnywhere(call, fencedHost) {
		t.Fatalf("a draining prefix over another shard's address is claimed: %v", call.ranks)
	}

	// The same after a restart, which adopts the draining prefix from the table.
	e.restart()
	e.sync()
	if call := e.sink.last(t); advertisedAnywhere(call, fencedHost) {
		t.Fatalf("after a restart a draining fenced prefix is claimed: %v", call.ranks)
	}
}

// A VIP the NetworkGateway advertises for a NetworkService carries the network
// rule label and no service-address label; a prefix covering it is refused and
// not advertised.
func TestARulePrefixCoveringAGatewayVIPIsRefusedAndNotAdvertised(t *testing.T) {
	vip := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Namespace: testSysNS, Name: "svc-vip",
		Labels: map[string]string{
			"galactic.datum.net/network-rule": "web", "galactic.datum.net/gateway-node": "gw-1",
		},
	}, Spec: bgpv1alpha1.BGPAdvertisementSpec{Prefixes: []bgpv1alpha1.Prefix{"198.18.0.5/32"}}}
	e := newAdEnv(t, "a", fenceRule())
	if err := e.c.Create(context.Background(), vip); err != nil {
		t.Fatal(err)
	}
	e.sync()
	e.sync()
	var entry bgpv1alpha1.EgressExitRuleShardStatus
	for _, s := range e.rule("r1").Status.Shards {
		if s.Name == e.self {
			entry = s
		}
	}
	if entry.Applied || entry.Reason != ReasonCoversPlatformAddress || !strings.Contains(entry.Message, "svc-vip") {
		t.Fatalf("entry = %+v, want a refusal naming the VIP advertisement", entry)
	}
	if call := e.sink.last(t); advertisedAnywhere(call, fencedHost) {
		t.Fatalf("ranks = %v claim the VIP", call.ranks)
	}
}

// listFailClient fails the cluster-wide advertisement list a pass reads first.
type listFailClient struct {
	client.Client
	fail bool
}

func (l *listFailClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*bgpv1alpha1.BGPAdvertisementList); ok && l.fail {
		return errors.New("apiserver unavailable")
	}
	return l.Client.List(ctx, list, opts...)
}

// A pass that fails on a read before it reaches the advertisement renews what
// was advertised, from the last good set, so an outage does not withdraw routes
// the datapath still serves; a rule deleted meanwhile is withdrawn by the next
// good pass.
func TestAFailedReadRenewsTheAdvertisementsAndADeletedRuleStillWithdraws(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)
	before := len(e.sink.calls)

	failing := &listFailClient{Client: e.c, fail: true}
	e.ctl.opt.Client = failing
	e.clock.Add(LeaseRenew)
	if _, err := e.ctl.Sync(context.Background()); err == nil {
		t.Fatal("the failed read was not reported")
	}
	if len(e.sink.calls) != before+1 {
		t.Fatalf("calls = %d, want one renewal after the failed pass", len(e.sink.calls)-before)
	}
	wantCall(t, e.sink.last(t), allPrefixes)
	if res := e.ctl.next(); res.IsZero() || res.After(e.clock.Now().Add(LeaseRenew)) {
		t.Fatalf("next wake = %v, want one within a renewal period", res)
	}

	failing.fail = false
	if err := e.c.Delete(context.Background(), e.rule("r1")); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), nil)

	// With nothing advertised, a failed pass renews nothing.
	failing.fail = true
	n := len(e.sink.calls)
	_, _ = e.ctl.Sync(context.Background())
	if len(e.sink.calls) != n {
		t.Fatal("a failed pass renewed advertisements that were withdrawn")
	}
}

func (e *adEnv) sawEvent(reason string) bool {
	for {
		select {
		case ev := <-e.rec.Events:
			if strings.Contains(ev, reason) {
				return true
			}
		default:
			return false
		}
	}
}

func drainFrom(e *adEnv, name string, at time.Time) {
	e.editShard(name, func(s *bgpv1alpha1.EgressShard) {
		s.Spec.Drain = true
		s.Status.DrainStartTime = &metav1.Time{Time: at}
	})
}

// A suspended prefix is withdrawn in the pass that suspends it.
func TestASuspendedPrefixIsWithdrawnAtOnce(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	r := e.rule("r1")
	r.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{v4Host}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), []string{v4Net, v6Host})

	// A suspended prefix that is then removed stays withdrawn: it does not drain.
	r = e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{v4Net}
	r.Spec.SuspendedPrefixes = nil
	r.Generation = 3
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), []string{v4Net, v6Host})
}

// A removed prefix stays advertised, as the table keeps it claiming replies,
// until its drain deadline, and then is withdrawn.
func TestARemovedPrefixStaysAdvertisedUntilItsDrainDeadline(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)

	r := e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{v4Net}
	r.Generation = 2
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	res := e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
	if res.Next.IsZero() {
		t.Fatal("no wake is pending for the drain deadline")
	}
	e.clock.Add(adDrain - time.Second)
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
	e.clock.Add(2 * time.Second)
	e.sync()
	wantCall(t, e.sink.last(t), []string{v4Net, v6Host})

	// A removed prefix that comes back stops draining at once.
	r = e.rule("r1")
	r.Spec.IPv4Prefixes = []bgpv1alpha1.EgressExitIPv4CIDR{v4Net, v4Host}
	r.Generation = 3
	if err := e.c.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
}

// A deleted rule and a shard with no identity withdraw everything.
func TestADeletedRuleAndAnUnprogrammedShardWithdrawEverything(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, e.settle(), allPrefixes)
	if err := e.c.Delete(context.Background(), e.rule("r1")); err != nil {
		t.Fatal(err)
	}
	e.sync()
	wantCall(t, e.sink.last(t), nil)

	f := newAdEnv(t, "a", allPrefixRule())
	wantCall(t, f.settle(), allPrefixes)
	f.src.shard.Programmed = false
	f.sync()
	wantCall(t, f.sink.last(t), nil)
}

// A failed advertisement is retried: the pass reports it, and the table and the
// status are still written.
func TestAFailedAdvertisementIsRetried(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.sink.err = errors.New("no router")
	res, err := e.ctl.Sync(context.Background())
	if err == nil || !res.Retry {
		t.Fatalf("Sync = %+v, %v; want a retry", res, err)
	}
	if len(e.table.live()) != 3 {
		t.Fatalf("table = %v, want the rule still programmed", e.table.live())
	}
	e.sink.err = nil
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
}

// A rule restored from the table after a restart is claimed before the process
// has written it, since the table serves its entries, less the prefixes the
// spec suspends, which stand in for the suspensions the table does not report.
func TestAnAdoptedRuleIsAdvertisedLessTheSpecsSuspensions(t *testing.T) {
	rule := newRule("r1", 0, withV4(v4Net, v4Host))
	rule.Spec.SuspendedPrefixes = []bgpv1alpha1.EgressExitSuspendedCIDR{v4Host}
	st := &ruleState{
		programmed: true, obj: rule,
		prefixes: setOf([]netip.Prefix{netip.MustParsePrefix(v4Net), netip.MustParsePrefix(v4Host)}),
	}
	if got := strs(st.advertisedPrefixes(t0)); !slices.Equal(got, []string{v4Net}) {
		t.Fatalf("advertised %v before the rule was written, want %s alone", got, v4Net)
	}
	st.written, st.cut = true, setOf([]netip.Prefix{netip.MustParsePrefix(v4Host)})
	if got := strs(st.advertisedPrefixes(t0)); !slices.Equal(got, []string{v4Net}) {
		t.Fatalf("advertised %v after the rule was written", got)
	}
}

// A suspended prefix inside a larger advertised one does not withdraw the larger
// prefix, as the guide says: only an entry equal to the suspended prefix goes.
func TestASuspendedSubPrefixLeavesItsParentAdvertised(t *testing.T) {
	sub := netip.MustParsePrefix("192.0.2.0/25")
	st := &ruleState{
		programmed: true, written: true,
		prefixes: setOf([]netip.Prefix{netip.MustParsePrefix(v4Net)}),
		cut:      setOf([]netip.Prefix{sub}),
	}
	if got := strs(st.advertisedPrefixes(t0)); !slices.Equal(got, []string{v4Net}) {
		t.Errorf("advertised %v with %s suspended, want %s alone", got, sub, v4Net)
	}
}

// The shard on the workload's node advertises every IPv4 and IPv6 prefix of the
// rule (a /24, a /32 and a /128) at the preferred preference, and no other.
func TestTheLocalShardAdvertisesEveryPrefixAtTheOnlyRung(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	call := e.settle()
	wantCall(t, call, allPrefixes)
	for i, r := range call.ranks[1:] {
		if len(r) != 0 {
			t.Fatalf("rung %d advertises %v; dedicated egress has no second choice", i+1, r)
		}
	}
}

// A drain removes the shard from the hashed pool and does not touch its
// dedicated rules: past any hold, a draining local shard keeps its entries and
// keeps advertising.
func TestADrainingLocalShardKeepsItsEntriesAndItsAdvertisement(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	drainFrom(e, e.self, t0.Add(time.Hour-24*time.Hour))
	wantCall(t, e.settle(), allPrefixes)
	e.clock.Add(48 * time.Hour)
	e.sync()
	wantCall(t, e.sink.last(t), allPrefixes)
	if len(e.table.live()) == 0 {
		t.Fatal("a draining local shard dropped the entries of its rule")
	}
	entry, ok := e.shardEntry("r1")
	if !ok || !entry.Applied {
		t.Fatalf("the draining local shard does not report the rule applied: %+v", entry)
	}
}

// A shard on another node than the workload holds no entry for the rule and
// advertises nothing for it, and says why.
func TestAShardOnAnotherNodeHoldsNothingForTheRule(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.src.shard.Node = otherNode
	wantCall(t, e.settle(), nil)
	if len(e.table.live()) != 0 {
		t.Fatalf("the table holds %v for a workload on another node", e.table.live())
	}
}

// A workload on a node with no shard the rule selects has nowhere to apply: the
// rule says so, and nothing is advertised.
func TestAWorkloadOnANodeWithNoShardIsNotApplicable(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.src.shard.Node = otherNode
	e.editShard(e.self, func(s *bgpv1alpha1.EgressShard) { s.Spec.TargetRef.Name = otherNode })
	wantCall(t, e.settle(), nil)
	r := e.rule("r1")
	for _, typ := range []string{
		bgpv1alpha1.EgressExitRuleConditionPlacementPinned, bgpv1alpha1.EgressExitRuleConditionApplied,
	} {
		cd := meta.FindStatusCondition(r.Status.Conditions, typ)
		if cd == nil || cd.Status != metav1.ConditionFalse || cd.Reason != ReasonNoLocalShard {
			t.Fatalf("%s = %+v, want False with reason %s", typ, cd, ReasonNoLocalShard)
		}
	}
}

// The no-local-shard conditions are released once a shard runs on the
// workload's node. The shard that wrote them holds no entry of its own for the
// rule, so the release is its job and no other shard's.
func TestTheNoLocalShardConditionsAreReleasedWhenAShardAppearsOnTheNode(t *testing.T) {
	e := newAdEnv(t, "a", allPrefixRule())
	e.src.shard.Node = otherNode
	e.editShard(e.self, func(s *bgpv1alpha1.EgressShard) { s.Spec.TargetRef.Name = otherNode })
	e.settle()
	cd := meta.FindStatusCondition(e.rule("r1").Status.Conditions, bgpv1alpha1.EgressExitRuleConditionPlacementPinned)
	if cd == nil || cd.Reason != ReasonNoLocalShard {
		t.Fatalf("before a shard appears, PlacementPinned = %+v, want reason %s", cd, ReasonNoLocalShard)
	}

	local := published("shard-local", "a")
	local.Spec.TargetRef.Name = testNode
	if err := e.c.Create(context.Background(), local); err != nil {
		t.Fatal(err)
	}
	e.settle()
	for _, c := range e.rule("r1").Status.Conditions {
		if c.Reason == ReasonNoLocalShard {
			t.Fatalf("condition %s still reads %s after a shard appeared on the node", c.Type, ReasonNoLocalShard)
		}
	}
}
