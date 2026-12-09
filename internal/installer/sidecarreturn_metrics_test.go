// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/metrics"
)

var errSidecarReturnTest = errors.New("test failure")

// The operations_total results.
const (
	opSuccess = "success"
	opError   = "error"
)

// fakeSidecarReturn stands in for the pinned maps: it fails the install of
// any endpoint whose address is in failAddrs.
type fakeSidecarReturn struct {
	failAddrs map[string]bool
	installed []string
	// tables records the return table each installed address was given.
	tables map[string]uint32
}

func (f *fakeSidecarReturn) install(_ uint64, e sidecarEndpoint) error {
	if f.failAddrs[e.addr.String()] {
		return errSidecarReturnTest
	}
	f.installed = append(f.installed, e.addr.String())
	if f.tables == nil {
		f.tables = map[string]uint32{}
	}
	f.tables[e.addr.String()] = e.table
	return nil
}

func (f *fakeSidecarReturn) Close() error { return nil }

// sidecarReturnHarness replaces the datapath half of a pass for one test.
type sidecarReturnHarness struct {
	dp          *fakeSidecarReturn
	registerErr error
	pruneErr    error
	// infraLive is the host ifindex set the pass's infra prune was given.
	infraLive map[uint32]bool
	// routeLive is the table set the pass's route prune was given, and
	// routePrunes how many passes ran it.
	routeLive   map[uint32]netip.Addr
	routePrunes int
	// hostVRFs maps a VPC to its host VRF's table; a VPC not in it has none.
	// hostVRFErr, when set, fails every lookup.
	hostVRFs   map[string]uint32
	hostVRFErr error
}

func newSidecarReturnHarness(t *testing.T) *sidecarReturnHarness {
	t.Helper()
	h := &sidecarReturnHarness{dp: &fakeSidecarReturn{failAddrs: map[string]bool{}}, hostVRFs: map[string]uint32{}}
	open, prune, pruneInfra := openSidecarReturnDatapath, pruneSidecarReturnRoutesFn, pruneSidecarReturnInfraFn
	hostVRF := hostVRFTableFn
	t.Cleanup(func() {
		openSidecarReturnDatapath, pruneSidecarReturnRoutesFn, pruneSidecarReturnInfraFn = open, prune, pruneInfra
		hostVRFTableFn = hostVRF
	})
	hostVRFTableFn = func(vpc string) (uint32, bool, error) {
		if h.hostVRFErr != nil {
			return 0, false, h.hostVRFErr
		}
		table, ok := h.hostVRFs[vpc]
		return table, ok, nil
	}
	openSidecarReturnDatapath = func(uint64, uint16) (sidecarReturnDatapath, error) {
		if h.registerErr != nil {
			return nil, h.registerErr
		}
		return h.dp, nil
	}
	pruneSidecarReturnRoutesFn = func(live map[uint32]netip.Addr) error {
		h.routeLive = live
		h.routePrunes++
		return h.pruneErr
	}
	pruneSidecarReturnInfraFn = func(live map[uint32]bool) error {
		h.infraLive = live
		return nil
	}
	return h
}

// sidecarReturnClient holds BGPRouters and advertisements together, and
// fails every List when listErr is set. Advertisements reach a node only
// through a router targeting it, named in their routerRef: a router a test
// passes is renamed after its node, and a node with advertisements but no
// router gets one with no SRv6 identity, so the node's identity still comes
// only from the routers a test passes.
func sidecarReturnClient(t *testing.T, listErr error, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := bgpv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("AddToScheme: %v", err)
	}
	all := make([]client.Object, 0, len(objs))
	routed := make(map[string]bool)
	for _, o := range objs {
		if r, ok := o.(*bgpv1alpha1.BGPRouter); ok {
			r = r.DeepCopy()
			r.Name = r.Spec.TargetRef.Name
			routed[r.Name] = true
			o = r
		}
		all = append(all, o)
	}
	for _, o := range objs {
		if a, ok := o.(*bgpv1alpha1.BGPAdvertisement); ok && !routed[a.Spec.RouterRef.Name] {
			routed[a.Spec.RouterRef.Name] = true
			r := router(a.Spec.RouterRef.Name, "", 0)
			r.Name = a.Spec.RouterRef.Name
			all = append(all, r)
		}
	}
	b := fake.NewClientBuilder().WithScheme(s).WithObjects(all...)
	if listErr != nil {
		b = b.WithInterceptorFuncs(interceptor.Funcs{
			List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
				return listErr
			},
		})
	}
	return b.Build()
}

const (
	testReturnAddr2 = "fd30:e2e:3a5:6094::2"
	testReturnAddr3 = "fd30:e2e:3a5:6094::3"
)

func twoGatewayAdvs() []client.Object {
	return []client.Object{
		gatewayAdv("2", testSidecarNode, testReturnAddr2+"/128", 2),
		gatewayAdv("3", testSidecarNode, testReturnAddr3+"/128", 3),
	}
}

// sidecarReturnSeries returns every galactic_sidecar_return_ series on the
// instrumentation library's registry, keyed by seriesKey.
func sidecarReturnSeries(t *testing.T) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for _, f := range gatherPrefixed(t, "galactic_sidecar_return_") {
		name, ok := strings.CutPrefix(f.GetName(), "galactic_sidecar_return_")
		if !ok {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := make([]string, 0, 2*len(m.GetLabel()))
			for _, lp := range m.GetLabel() {
				labels = append(labels, lp.GetName(), lp.GetValue())
			}
			v := m.GetCounter().GetValue()
			if m.GetGauge() != nil {
				v = m.GetGauge().GetValue()
			}
			out[seriesKey(name, labels...)] = v
		}
	}
	return out
}

// seriesKey names the series name{labels}, the galactic_sidecar_return_
// prefix left off, with labels as name, value pairs in label-name order.
func seriesKey(name string, labels ...string) string {
	return name + fmt.Sprint(labels)
}

// sidecarReturnValue returns the series in got that seriesKey names, failing
// the test when it is absent.
func sidecarReturnValue(t *testing.T, got map[string]float64, name string, labels ...string) float64 {
	t.Helper()
	v, ok := got[seriesKey(name, labels...)]
	if !ok {
		t.Fatalf("no series galactic_sidecar_return_%s%v", name, labels)
	}
	return v
}

// TestSidecarReturnPassAccounting: each pass's result and endpoint counts
// come from what actually happened to each endpoint, not from the pass's
// error alone.
func TestSidecarReturnPassAccounting(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return at }
	withRouter := append(twoGatewayAdvs(), router(testSidecarNode, testLocator, 6))

	for _, tc := range []struct {
		name                           string
		objs                           []client.Object
		setup                          func(*sidecarReturnHarness)
		wantErr                        bool
		result                         string
		desired, applied               float64
		installs, installErrs, regErrs float64
		pruneErrs                      float64
	}{
		{name: "no advertisements", result: metrics.SidecarReturnSuccess},
		{name: "no node identity yet", objs: twoGatewayAdvs(),
			result: metrics.SidecarReturnWaitingIdentity, desired: 2},
		{name: "all installed", objs: withRouter,
			result: metrics.SidecarReturnSuccess, desired: 2, applied: 2, installs: 2},
		{name: "one install fails", objs: withRouter, wantErr: true,
			setup:  func(h *sidecarReturnHarness) { h.dp.failAddrs[testReturnAddr3] = true },
			result: metrics.SidecarReturnPartial, desired: 2, applied: 1, installs: 1, installErrs: 1},
		{name: "register fails", objs: withRouter, wantErr: true,
			setup:  func(h *sidecarReturnHarness) { h.registerErr = errSidecarReturnTest },
			result: metrics.SidecarReturnError, desired: 2, regErrs: 1},
		{name: "prune fails", objs: withRouter,
			setup:  func(h *sidecarReturnHarness) { h.pruneErr = errSidecarReturnTest },
			result: metrics.SidecarReturnPartial, desired: 2, applied: 2, installs: 2, pruneErrs: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSidecarReturnHarness(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			rec := metrics.NewSidecarReturn()
			before := sidecarReturnSeries(t)
			err := ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, nil, tc.objs...),
				testNamespace, testSidecarNode, rec, clock)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
			after := sidecarReturnSeries(t)
			counted := func(name string, labels ...string) float64 {
				return sidecarReturnValue(t, after, name, labels...) - sidecarReturnValue(t, before, name, labels...)
			}
			for _, r := range []string{metrics.SidecarReturnSuccess, metrics.SidecarReturnPartial,
				metrics.SidecarReturnWaitingIdentity, metrics.SidecarReturnError} {
				want := 0.0
				if r == tc.result {
					want = 1
				}
				if got := counted("reconcile_total", "result", r); got != want {
					t.Errorf("reconcile_total{result=%q} = %v, want %v", r, got, want)
				}
			}
			for _, c := range []struct {
				label string
				want  float64
			}{
				{"desired", tc.desired},
				{"applied", tc.applied},
				{"pending", tc.desired - tc.applied},
			} {
				if got := sidecarReturnValue(t, after, "endpoints", "state", c.label); got != c.want {
					t.Errorf("endpoints{state=%q} = %v, want %v", c.label, got, c.want)
				}
			}
			for _, c := range []struct {
				op, result string
				want       float64
			}{
				{metrics.SidecarReturnOpInstall, opSuccess, tc.installs},
				{metrics.SidecarReturnOpInstall, opError, tc.installErrs},
				{metrics.SidecarReturnOpRegister, opError, tc.regErrs},
				{metrics.SidecarReturnOpPrune, opError, tc.pruneErrs},
				{metrics.SidecarReturnOpPrune, opSuccess, 1 - tc.pruneErrs},
			} {
				if got := counted("operations_total", "operation", c.op, "result", c.result); got != c.want {
					t.Errorf("operations_total{%s,%s} = %v, want %v", c.op, c.result, got, c.want)
				}
			}
			if got := sidecarReturnValue(t, after, "last_completed_timestamp_seconds"); got != float64(at.Unix()) {
				t.Errorf("last completed = %v, want the pass's end", got)
			}
		})
	}
}

// TestSidecarReturnFailedDiscoveryKeepsTheSnapshot: a pass that cannot list
// the advertisements must not read as a healthy node with none. The counts
// and the timestamp stay at the last pass that listed them.
func TestSidecarReturnFailedDiscoveryKeepsTheSnapshot(t *testing.T) {
	newSidecarReturnHarness(t)
	rec := metrics.NewSidecarReturn()
	first := time.Unix(1_700_000_000, 0)
	objs := append(twoGatewayAdvs(), router(testSidecarNode, testLocator, 6))
	if err := ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, nil, objs...),
		testNamespace, testSidecarNode, rec, func() time.Time { return first }); err != nil {
		t.Fatal(err)
	}

	before := sidecarReturnSeries(t)
	err := ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, errSidecarReturnTest, objs...),
		testNamespace, testSidecarNode, rec, func() time.Time { return first.Add(time.Minute) })
	if err == nil {
		t.Fatal("a failed list returned no error")
	}
	after := sidecarReturnSeries(t)
	if got := sidecarReturnValue(t, after, "endpoints", "state", "desired"); got != 2 {
		t.Errorf("desired = %v after a failed list, want the last listed 2", got)
	}
	if got := sidecarReturnValue(t, after, "last_completed_timestamp_seconds"); got != float64(first.Unix()) {
		t.Errorf("last completed = %v, want the pass before the failure", got)
	}
	if got := sidecarReturnValue(t, after, "reconcile_total", "result", metrics.SidecarReturnError) -
		sidecarReturnValue(t, before, "reconcile_total", "result", metrics.SidecarReturnError); got != 1 {
		t.Errorf("reconcile_total{error} rose by %v, want 1", got)
	}
}

// TestSidecarReturnSeries: every series exists from the start, and the
// total is fixed.
func TestSidecarReturnSeries(t *testing.T) {
	metrics.NewSidecarReturn()
	n := 0
	for _, f := range gatherPrefixed(t, "galactic_sidecar_return_") {
		n += len(f.GetMetric())
	}
	// 3 endpoint states, 1 timestamp, 4 results, 4 operations x 2 results.
	if n != 16 {
		t.Errorf("%d series, want 16", n)
	}
	if got := sidecarReturnValue(t, sidecarReturnSeries(t), "last_completed_timestamp_seconds"); got != 0 {
		t.Errorf("last completed = %v before any pass, want 0", got)
	}
	var nilRec *metrics.SidecarReturn
	nilRec.Completed(time.Now(), metrics.SidecarReturnSuccess, 1, 1)
	nilRec.DiscoveryFailed()
	nilRec.Operation(metrics.SidecarReturnOpReap, nil)
}

// TestSidecarReturnPruneFailureWhileWaiting: a failed prune on a pass that
// ends waiting for identity shows in operations_total, the result being the
// waiting state.
func TestSidecarReturnPruneFailureWhileWaiting(t *testing.T) {
	h := newSidecarReturnHarness(t)
	h.pruneErr = errSidecarReturnTest
	rec := metrics.NewSidecarReturn()
	before := sidecarReturnSeries(t)
	if err := ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, nil, twoGatewayAdvs()...),
		testNamespace, testSidecarNode, rec, time.Now); err != nil {
		t.Fatal(err)
	}
	after := sidecarReturnSeries(t)
	counted := func(name string, labels ...string) float64 {
		return sidecarReturnValue(t, after, name, labels...) - sidecarReturnValue(t, before, name, labels...)
	}
	if got := counted("reconcile_total", "result", metrics.SidecarReturnWaitingIdentity); got != 1 {
		t.Errorf("reconcile_total{waiting_identity} rose by %v, want 1", got)
	}
	if got := counted("operations_total", "operation", metrics.SidecarReturnOpPrune, "result", opError); got != 1 {
		t.Errorf("operations_total{prune,error} rose by %v, want 1", got)
	}
}

// TestReconcileSidecarReturnPathCountsReap: the wrapper Run calls counts the
// reaper's outcome as well as the pass.
func TestReconcileSidecarReturnPathCountsReap(t *testing.T) {
	newSidecarReturnHarness(t)
	st := ebpfDatapathState{
		k8sClient: sidecarReturnClient(t, nil), namespace: testNamespace, nodeName: testSidecarNode,
		sidecarReap: &sidecarReaper{}, sidecarReturn: metrics.NewSidecarReturn(),
	}
	before := sidecarReturnSeries(t)
	reconcileSidecarReturnPath(context.Background(), st)
	after := sidecarReturnSeries(t)
	counted := func(name string, labels ...string) float64 {
		return sidecarReturnValue(t, after, name, labels...) - sidecarReturnValue(t, before, name, labels...)
	}
	if got := counted("operations_total", "operation", metrics.SidecarReturnOpReap, "result", opSuccess); got != 1 {
		t.Errorf("operations_total{reap,success} rose by %v, want 1", got)
	}
	if got := counted("reconcile_total", "result", metrics.SidecarReturnSuccess); got != 1 {
		t.Errorf("reconcile_total{success} rose by %v, want 1", got)
	}
}

// TestSidecarReturnScrapeSeesOnePass: a scrape during a run of passes always
// reads counts that partition desired and come from one pass.
func TestSidecarReturnScrapeSeesOnePass(t *testing.T) {
	rec := metrics.NewSidecarReturn()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 20000 {
			// Each pass's desired is its timestamp, so a torn read shows.
			rec.Completed(time.Unix(int64(i), 0), metrics.SidecarReturnPartial, i, i/2)
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		families := gatherPrefixed(t, "galactic_sidecar_return_")
		vals := map[string]float64{}
		var ts float64
		for _, f := range families {
			switch f.GetName() {
			case "galactic_sidecar_return_endpoints":
				for _, m := range f.GetMetric() {
					vals[m.GetLabel()[0].GetValue()] = m.GetGauge().GetValue()
				}
			case "galactic_sidecar_return_last_completed_timestamp_seconds":
				ts = f.GetMetric()[0].GetGauge().GetValue()
			}
		}
		if vals["applied"]+vals["pending"] != vals["desired"] || vals["desired"] != ts {
			t.Fatalf("torn read: %v at %v", vals, ts)
		}
	}
}

// TestSidecarReturnInfraPruneKeepsEveryAdvertisedInterface: the infra prune
// is given the host interface of every advertised gateway, including one
// whose install fails and one on a node without an SRv6 identity yet, so a
// row is removed only once no advertisement names its interface.
func TestSidecarReturnInfraPruneKeepsEveryAdvertisedInterface(t *testing.T) {
	for _, tc := range []struct {
		name  string
		objs  []client.Object
		setup func(*sidecarReturnHarness)
		want  map[uint32]bool
	}{
		{name: "no advertisements", want: map[uint32]bool{}},
		{name: "no node identity yet", objs: twoGatewayAdvs(), want: map[uint32]bool{24: true}},
		{name: "one install fails",
			objs:  append(twoGatewayAdvs(), router(testSidecarNode, testLocator, 6)),
			setup: func(h *sidecarReturnHarness) { h.dp.failAddrs[testReturnAddr3] = true },
			want:  map[uint32]bool{24: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSidecarReturnHarness(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			_ = ensureSidecarReturnPath(context.Background(), sidecarReturnClient(t, nil, tc.objs...),
				testNamespace, testSidecarNode, nil, time.Now)
			if !maps.Equal(h.infraLive, tc.want) {
				t.Errorf("infra prune live = %v, want %v", h.infraLive, tc.want)
			}
		})
	}
}
