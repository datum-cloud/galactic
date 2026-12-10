// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
)

// The names and UIDs the external unit tests use.
const (
	testInstanceName = "ei-pod-uid"
	testServiceName  = "et-corp"
	testServiceUID   = "svc-uid"
	testExternalUID  = "et-uid"
)

// TestExternalHostname: the hostname is datum-<vpc>-<slot>, one DNS label.
func TestExternalHostname(t *testing.T) {
	long := "a-very-long-vpc-name-that-will-not-fit-in-one-dns-label-with-its-prefix"
	for _, tc := range []struct {
		vpc  string
		slot int
		want string
	}{
		{vpc: "prod", slot: 0, want: "datum-prod-0"},
		{vpc: "Prod.East_1", slot: 12, want: "datum-prod-east-1-12"},
		{vpc: "", slot: 3, want: "datum-3"},
		{vpc: long, slot: 7, want: "datum-a-very-long-vpc-name-that-will-not-fit-in-one-dns-label-7"},
	} {
		got := externalHostname(tc.vpc, tc.slot)
		if got != tc.want || len(got) > maxHostname {
			t.Errorf("externalHostname(%q, %d) = %q (%d), want %q", tc.vpc, tc.slot, got, len(got), tc.want)
		}
	}
}

// TestModeConfig: an empty mode is hosted, external mode refuses a slot
// listener, and an unknown mode is refused.
func TestModeConfig(t *testing.T) {
	cfg := func(mode Mode, slot bool) Config {
		c := Config{
			Client: fake.NewClientBuilder().Build(), Provider: providerName, Mode: mode, Slots: 1,
			Claims: &claim.Instance{}, Pod: Pod{Namespace: podNS, UID: testPodUID, Node: nodeName},
			OpenDevice:  func(string) (datapath.PacketDevice, error) { return nil, nil },
			StartEngine: func(context.Context, EngineParams) (Engine, error) { return nil, nil },
		}
		if slot {
			c.SlotListener = SlotConfig{Namespace: "galactic-system", HealthPort: 9191,
				ListenHealth: func(context.Context, string, netip.Addr, uint16) (net.Listener, error) { return nil, nil }}
		}
		return c
	}
	p, err := New(cfg("", false))
	if err != nil || p.cfg.Mode != ModeHosted {
		t.Fatalf("empty mode: %v, mode %q", err, p.cfg.Mode)
	}
	if _, err := New(cfg(ModeExternal, false)); err != nil {
		t.Errorf("external mode: %v", err)
	}
	if _, err := New(cfg(ModeExternal, true)); err == nil {
		t.Error("external mode accepted a slot listener")
	}
	if _, err := New(cfg("headscale", false)); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

// logoutEngine is a fake engine that counts logouts and closes.
type logoutEngine struct {
	fakeEngine
	logouts int
}

func (e *logoutEngine) Logout(context.Context) error {
	e.logouts++
	return nil
}

// TestExternalKeepsEngineOnReadError: a failed read of the ExternalTailnet
// or the key copy keeps a running engine and its node, and the report then
// written still says it is registered. A missing ExternalTailnet stops the
// engine and logs it out.
func TestExternalKeepsEngineOnReadError(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	for _, tc := range []struct {
		name    string
		fail    func(client.Object) bool
		err     error
		stopped bool
	}{
		{name: "ExternalTailnet read fails",
			fail: func(o client.Object) bool { _, ok := o.(*galacticv1alpha1.ExternalTailnet); return ok },
			err:  apierrors.NewServiceUnavailable("etcd blip")},
		{name: "key copy read fails",
			fail: func(o client.Object) bool { _, ok := o.(*corev1.Secret); return ok },
			err:  apierrors.NewServiceUnavailable("etcd blip")},
		{name: "ExternalTailnet gone",
			fail: func(o client.Object) bool { _, ok := o.(*galacticv1alpha1.ExternalTailnet); return ok },
			err: apierrors.NewNotFound(schema.GroupResource{Group: galacticv1alpha1.GroupVersion.Group,
				Resource: "externaltailnets"}, externalName),
			stopped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			et := &galacticv1alpha1.ExternalTailnet{ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: externalName,
				UID: testExternalUID}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(et).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object,
					opts ...client.GetOption) error {
					if tc.fail(obj) {
						return tc.err
					}
					return cl.Get(ctx, key, obj, opts...)
				},
			}).Build()
			p, err := New(Config{
				Client: c, Provider: providerName, Mode: ModeExternal, Slots: 1, Claims: &claim.Instance{},
				Pod:         Pod{Namespace: podNS, UID: testPodUID, Node: nodeName},
				OpenDevice:  func(string) (datapath.PacketDevice, error) { return nil, nil },
				StartEngine: func(context.Context, EngineParams) (Engine, error) { return nil, nil },
				Log:         testLog(),
			})
			if err != nil {
				t.Fatal(err)
			}
			p.inst = &galacticv1alpha1.EdgeInstance{ObjectMeta: metav1.ObjectMeta{Name: testInstanceName}}
			e := &logoutEngine{}
			e.set(datapath.Netmap{NodeID: "node", ApprovedRoutes: []netip.Prefix{externalPrefix}}, true)
			a := &attachment{svc: types.NamespacedName{Namespace: tenantNS, Name: testServiceName}, svcUID: testServiceUID,
				tailnet: types.NamespacedName{Namespace: tenantNS, Name: externalName}, name: "ea-pod-uid-svc-uid",
				engine: e, routes: []netip.Prefix{externalPrefix}}
			if err := p.reconcileExternal(context.Background(), a, testExternalUID); err == nil {
				t.Fatal("reconcile succeeded on a failed read")
			}
			if stopped := a.engine == nil; stopped != tc.stopped {
				t.Fatalf("engine stopped %v, want %v", stopped, tc.stopped)
			}
			if want := map[bool]int{true: 1, false: 0}[tc.stopped]; e.logouts != want || e.closed != tc.stopped {
				t.Errorf("logouts %d, closed %v; want %d, %v", e.logouts, e.closed, want, tc.stopped)
			}
			var r galacticv1alpha1.ExternalTailnetReport
			if err := c.Get(context.Background(), client.ObjectKey{Namespace: podNS,
				Name: ReportName(testPodUID, testServiceUID)}, &r); err != nil {
				t.Fatalf("no report written: %v", err)
			}
			if r.Spec.Registered == tc.stopped {
				t.Errorf("report registered %v with the engine stopped %v", r.Spec.Registered, tc.stopped)
			}
		})
	}
}

// TestReportResync: an unchanged report is not written again within
// reportResync, and one deleted by someone else is written again once
// reportResync has passed.
func TestReportResync(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	now := time.Unix(1_000_000, 0)
	p, err := New(Config{
		Client: c, Provider: providerName, Mode: ModeExternal, Slots: 1, Claims: &claim.Instance{},
		Pod:         Pod{Namespace: podNS, UID: testPodUID, Node: nodeName},
		OpenDevice:  func(string) (datapath.PacketDevice, error) { return nil, nil },
		StartEngine: func(context.Context, EngineParams) (Engine, error) { return nil, nil },
		Now:         func() time.Time { return now },
		Log:         testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	p.inst = &galacticv1alpha1.EdgeInstance{ObjectMeta: metav1.ObjectMeta{Name: testInstanceName}}
	a := &attachment{svc: types.NamespacedName{Namespace: tenantNS, Name: testServiceName}, svcUID: testServiceUID}
	ctx := context.Background()
	key := client.ObjectKey{Namespace: podNS, Name: ReportName(testPodUID, testServiceUID)}
	exists := func() bool {
		var r galacticv1alpha1.ExternalTailnetReport
		return c.Get(ctx, key, &r) == nil
	}

	p.writeReport(ctx, a)
	if !exists() {
		t.Fatal("no report written")
	}
	report := &galacticv1alpha1.ExternalTailnetReport{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace,
		Name: key.Name}}
	if err := c.Delete(ctx, report); err != nil {
		t.Fatal(err)
	}
	now = now.Add(reportResync - time.Second)
	p.writeReport(ctx, a)
	if exists() {
		t.Fatal("an unchanged report was written again before reportResync")
	}
	now = now.Add(time.Second)
	p.writeReport(ctx, a)
	if !exists() {
		t.Fatal("a deleted report was not written again after reportResync")
	}
}

// TestStartBackoff: failed starts wait one second, doubling to a minute.
func TestStartBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 6: 32 * time.Second,
		7: time.Minute, 50: time.Minute} {
		if got := startBackoff(n); got != want {
			t.Errorf("startBackoff(%d) = %v, want %v", n, got, want)
		}
	}
}

// TestRejectBackoff: a refused registration waits one minute, doubling to
// 30 minutes.
func TestRejectBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 5: 16 * time.Minute,
		6: 30 * time.Minute, 50: 30 * time.Minute} {
		if got := rejectBackoff(n); got != want {
			t.Errorf("rejectBackoff(%d) = %v, want %v", n, got, want)
		}
	}
}

// TestExternalRetriesRejected: a registration the tailnet refused is tried
// again with the same key and tags once rejectBackoff has passed, as a fix
// to the tailnet's policy can make it valid, and it registers then. A
// changed key or changed tags are tried at once.
func TestExternalRetriesRejected(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, c client.Client, et *galacticv1alpha1.ExternalTailnet)
		// advance moves the clock on from just inside the backoff before
		// the next pass.
		advance time.Duration
	}{
		{name: "UnchangedAfterBackoff", advance: time.Second},
		{name: "ChangedKey", change: func(t *testing.T, c client.Client, et *galacticv1alpha1.ExternalTailnet) {
			if err := c.Update(context.Background(), external.DesiredKeyCopy(et, podNS, []byte(validKey))); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "ChangedTags", change: func(t *testing.T, c client.Client, et *galacticv1alpha1.ExternalTailnet) {
			et.Spec.Tags = []string{otherTag}
			if err := c.Update(context.Background(), et); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			et := &galacticv1alpha1.ExternalTailnet{
				ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: externalName, UID: testExternalUID},
				Spec: galacticv1alpha1.ExternalTailnetSpec{VPCRef: galacticv1alpha1.EdgeVPCReference{Name: haVPCName},
					Tags: []string{externalTag}, AdvertisedPrefixes: []string{externalPrefix.String()}},
			}
			a := &attachment{svc: types.NamespacedName{Namespace: tenantNS, Name: testServiceName}, svcUID: testServiceUID,
				tailnet: types.NamespacedName{Namespace: tenantNS, Name: externalName}, name: "ea-pod-uid-svc-uid"}
			att := &galacticv1alpha1.EdgeAttachment{
				ObjectMeta: metav1.ObjectMeta{Namespace: podNS, Name: a.name},
				Spec: galacticv1alpha1.EdgeAttachmentSpec{
					ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerName},
					ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: tenantNS, Name: testServiceName,
						UID: testServiceUID},
					InstanceRef: galacticv1alpha1.EdgeInstanceReference{Name: testInstanceName}, PodUID: testPodUID,
				},
				Status: galacticv1alpha1.EdgeAttachmentStatus{PacketDevice: "edge0", NodeName: nodeName,
					Conditions: []metav1.Condition{{Type: galacticv1alpha1.EdgeAttachmentProgrammed,
						Status: metav1.ConditionTrue, Reason: testReason}}},
			}
			c := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(et, external.DesiredKeyCopy(et, podNS, []byte(unknownKey)), att).
				WithStatusSubresource(&galacticv1alpha1.EdgeAttachment{}).Build()
			now := time.Unix(1_000_000, 0)
			var starts []EngineParams
			p, err := New(Config{
				Client: c, Provider: providerName, Mode: ModeExternal, Slots: 1,
				Claims: &claim.Instance{Clock: (&clock{}).read},
				Pod:    Pod{Namespace: podNS, UID: testPodUID, Node: nodeName},
				OpenDevice: func(string) (datapath.PacketDevice, error) {
					return &packetDevice{closed: make(chan struct{})}, nil
				},
				StartEngine: func(_ context.Context, ep EngineParams) (Engine, error) {
					starts = append(starts, ep)
					if len(starts) == 1 {
						return nil, fmt.Errorf("start engine: %w: requested tags are invalid or not permitted",
							datapath.ErrCredentialsRejected)
					}
					return &fakeEngine{params: ep, routes: ep.Routes}, nil
				},
				Now: func() time.Time { return now },
				Log: testLog(),
			})
			if err != nil {
				t.Fatal(err)
			}
			p.inst = &galacticv1alpha1.EdgeInstance{ObjectMeta: metav1.ObjectMeta{Name: testInstanceName}}

			if err := p.reconcileExternal(ctx, a, testExternalUID); err == nil {
				t.Fatal("reconcile succeeded on a rejected registration")
			}
			if a.ext.rejection != galacticv1alpha1.ExternalTailnetReportCredentialsRejected {
				t.Fatalf("rejection %q, want CredentialsRejected", a.ext.rejection)
			}
			now = now.Add(rejectBackoff(1) - time.Second)
			if err := p.reconcileExternal(ctx, a, testExternalUID); err != nil || len(starts) != 1 {
				t.Fatalf("%d engine starts (error %v) before the backoff with the same key and tags, want 1",
					len(starts), err)
			}
			if tc.change != nil {
				tc.change(t, c, et)
			}
			now = now.Add(tc.advance)
			if err := p.reconcileExternal(ctx, a, testExternalUID); err != nil {
				t.Fatal(err)
			}
			if len(starts) != 2 {
				t.Fatalf("%d engine starts, want 2: the registration was not tried again", len(starts))
			}
			if a.engine == nil || a.ext.rejection != "" {
				t.Errorf("engine %v, rejection %q after a successful retry", a.engine, a.ext.rejection)
			}
		})
	}
}

// TestContainsAll: every wanted prefix must be present, and nothing wanted
// is never all present.
func TestContainsAll(t *testing.T) {
	a, b := netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:2::/64")
	for _, tc := range []struct {
		have, want []netip.Prefix
		ok         bool
	}{
		{have: []netip.Prefix{a, b}, want: []netip.Prefix{a, b}, ok: true},
		{have: []netip.Prefix{a}, want: []netip.Prefix{a, b}},
		{have: []netip.Prefix{a}, want: nil},
	} {
		if got := containsAll(tc.have, tc.want); got != tc.ok {
			t.Errorf("containsAll(%v, %v) = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
}
