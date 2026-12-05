// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	clocktesting "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"tailscale.com/control/controlclient"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

const (
	waitFor      = 20 * time.Second
	testProvider = "tailnet"
	providerSA   = "tailnet-provider"
	devicePrefix = "2001:db8:120:fe::/80"
)

var testDestinations = []string{"2001:db8:120::/56", "2001:db8:130::/64"}

// testCfg is the package's envtest API server, started once by TestMain.
var testCfg *rest.Config

func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			fmt.Fprintln(os.Stderr, "KUBEBUILDER_ASSETS not set in CI")
			os.Exit(1)
		}
		// Only the envtest tests need the API server; they skip.
		os.Exit(m.Run())
	}
	te := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "..", "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := te.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testCfg = cfg
	code := m.Run()
	_ = te.Stop()
	os.Exit(code)
}

func testScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(s))
	utilruntime.Must(galacticv1alpha1.AddToScheme(s))
	utilruntime.Must(cloudv1alpha1.AddToScheme(s))
	return s
}

// fakeReviewer maps tokens to the users a TokenReview would return.
type fakeReviewer struct {
	mu    sync.Mutex
	users map[string]authenticationv1.UserInfo
}

func (f *fakeReviewer) Review(_ context.Context, token string) (authenticationv1.UserInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[token]
	if !ok {
		return u, refusef("token not authenticated")
	}
	return u, nil
}

// fixture is one test's control server, with its own namespaces, manager
// and fake clock, on the package's API server.
type fixture struct {
	t          *testing.T
	ctx        context.Context
	admin      client.Client
	srv        *Server
	url        string
	clock      *clocktesting.FakeClock
	reviewer   *fakeReviewer
	ns, provNS string
}

type fixtureOption func(*Config)

func withSlots(c tailnet.SlotConfig) fixtureOption {
	return func(cfg *Config) { cfg.Slots = c }
}

func withMinCapabilityVersion(v tailcfg.CapabilityVersion) fixtureOption {
	return func(c *Config) { c.MinCapabilityVersion = v }
}

func newFixture(t *testing.T, opts ...fixtureOption) *fixture {
	t.Helper()
	if testCfg == nil {
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	scheme := testScheme()
	admin, err := client.New(testCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	f := &fixture{
		t: t, ctx: ctx, admin: admin,
		clock:    clocktesting.NewFakeClock(time.Now().Truncate(time.Second)),
		reviewer: &fakeReviewer{users: map[string]authenticationv1.UserInfo{}},
		ns:       "tenant-" + suffix, provNS: "provider-" + suffix,
	}
	for _, ns := range []string{f.ns, f.provNS} {
		f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	mgr, err := ctrl.NewManager(testCfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Controller:             config.Controller{SkipNameValidation: new(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Cache:                  mgr.GetClient(),
		Direct:                 admin,
		Reviewer:               f.reviewer,
		Key:                    key.NewMachine(),
		Provider:               testProvider,
		ProviderNamespace:      f.provNS,
		ProviderServiceAccount: admission.ServiceAccount{Namespace: f.provNS, Name: providerSA},
		Clock:                  f.clock,
	}
	for _, o := range opts {
		o(&cfg)
	}
	f.srv = New(cfg)
	if err := f.srv.Setup(ctx, mgr); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("manager: %v", err)
		}
	})
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}
	hs := httptest.NewServer(f.srv.Handler())
	t.Cleanup(hs.Close)
	f.url = hs.URL
	return f
}

func (f *fixture) create(obj client.Object) {
	f.t.Helper()
	if err := f.admin.Create(f.ctx, obj); err != nil {
		f.t.Fatalf("create %T %s: %v", obj, obj.GetName(), err)
	}
}

// eventually polls cond until it holds or the wait runs out.
func (f *fixture) eventually(what string, cond func() bool) {
	f.t.Helper()
	deadline := time.Now().Add(waitFor)
	for !cond() {
		if time.Now().After(deadline) {
			f.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// newTailnet creates a tailnet and waits for its EdgeService.
func (f *fixture) newTailnet(name string, mutate ...func(*galacticv1alpha1.Tailnet)) *galacticv1alpha1.Tailnet {
	f.t.Helper()
	tn := &galacticv1alpha1.Tailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: name},
		Spec: galacticv1alpha1.TailnetSpec{
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: "vpc-" + name, UID: uuid.NewString()},
			DevicePrefix: devicePrefix,
			Destinations: slices.Clone(testDestinations),
		},
	}
	for _, m := range mutate {
		m(tn)
	}
	f.create(tn)
	f.eventually("the tailnet's EdgeService", func() bool {
		var svc galacticv1alpha1.EdgeService
		return f.admin.Get(f.ctx, client.ObjectKeyFromObject(tn), &svc) == nil && metav1.IsControlledBy(&svc, tn)
	})
	return tn
}

// tailnet rereads tn.
func (f *fixture) tailnet(tn *galacticv1alpha1.Tailnet) *galacticv1alpha1.Tailnet {
	f.t.Helper()
	var out galacticv1alpha1.Tailnet
	if err := f.admin.Get(f.ctx, client.ObjectKeyFromObject(tn), &out); err != nil {
		f.t.Fatal(err)
	}
	return &out
}

// setNextIndex moves the tailnet's allocation counter, so the next device
// lands in another shard.
func (f *fixture) setNextIndex(tn *galacticv1alpha1.Tailnet, next int64) {
	f.t.Helper()
	cur := f.tailnet(tn)
	cur.Status.NextDeviceIndex = next
	if err := f.admin.Status().Update(f.ctx, cur); err != nil {
		f.t.Fatal(err)
	}
}

// newAuthKey creates a TailnetAuthKey for tn and returns the key itself.
func (f *fixture) newAuthKey(tn *galacticv1alpha1.Tailnet, reusable bool, expiresAt time.Time) string {
	f.t.Helper()
	k := "tskey-" + uuid.NewString()
	f.create(&galacticv1alpha1.TailnetAuthKey{
		ObjectMeta: metav1.ObjectMeta{Namespace: tn.Namespace, Name: "key-" + uuid.NewString()[:8]},
		Spec: galacticv1alpha1.TailnetAuthKeySpec{
			TailnetRef: tailnet.Reference(tn), Digest: KeyDigest(k), Reusable: reusable,
			ExpiresAt: metav1.NewTime(expiresAt),
		},
	})
	// Registration finds keys through the cache.
	f.eventually("the auth key in the cache", func() bool {
		var keys galacticv1alpha1.TailnetAuthKeyList
		return f.srv.Cache.List(f.ctx, &keys, client.MatchingFields{indexKeyDigest: KeyDigest(k)}) == nil &&
			len(keys.Items) == 1
	})
	return k
}

// pod is a provider pod: its EdgeInstance and the token it registers with.
type pod struct {
	uid, instance, token string
}

// newPod creates a provider pod's EdgeInstance and a token for it from sa.
func (f *fixture) newPod(sa string) pod {
	f.t.Helper()
	return f.newPodNamed(sa, "tailnet-provider-0")
}

// newPodNamed is newPod for a pod named podName, whose ordinal is its slot.
func (f *fixture) newPodNamed(sa, podName string) pod {
	f.t.Helper()
	uid := uuid.NewString()
	p := pod{uid: uid, instance: provider.InstanceName(uid), token: "token-" + uid}
	f.create(provider.NewInstance(f.provNS, testProvider, podName, uid, "node-a", uuid.NewString()))
	f.reviewer.mu.Lock()
	f.reviewer.users[p.token] = authenticationv1.UserInfo{
		Username: "system:serviceaccount:" + f.provNS + ":" + sa,
		Extra:    map[string]authenticationv1.ExtraValue{admission.PodUIDExtra: {uid}},
	}
	f.reviewer.mu.Unlock()
	return p
}

// providerKey is the auth key p registers in tn with.
func (p pod) providerKey(tn *galacticv1alpha1.Tailnet) string {
	return ProviderKeyPrefix + tn.Namespace + "/" + tn.Name + ":" + p.token
}

// shard returns tn's i-th shard.
func shard(t *testing.T, tn *galacticv1alpha1.Tailnet, i int) netip.Prefix {
	t.Helper()
	s, err := tailnet.ShardPrefixes(tn)
	if err != nil {
		t.Fatal(err)
	}
	return s[i]
}

// setHolder makes p's instance the accepted holder of shard's EdgeRoute,
// at a new epoch.
func (f *fixture) setHolder(tn *galacticv1alpha1.Tailnet, sh netip.Prefix, p pod) {
	f.t.Helper()
	name := provider.RouteName(tn.Spec.VPCRef.UID, sh)
	var r galacticv1alpha1.EdgeRoute
	err := f.admin.Get(f.ctx, client.ObjectKey{Namespace: f.provNS, Name: name}, &r)
	if err != nil {
		r = galacticv1alpha1.EdgeRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.provNS, Name: name},
			Spec: galacticv1alpha1.EdgeRouteSpec{
				ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: testProvider},
				VPCUID:      tn.Spec.VPCRef.UID, Prefix: sh.String(), Incarnation: uuid.NewString(),
			},
		}
		f.create(&r)
	}
	epoch := int64(1)
	if r.Status.Accepted != nil {
		epoch = r.Status.Accepted.Epoch + 1
	}
	r.Status.Accepted = &galacticv1alpha1.EdgeRouteHolder{
		Epoch: epoch, Attachment: provider.AttachmentName(uuid.NewString(), p.uid), AttachmentUID: uuid.NewString(),
		Instance: p.instance, InstanceIncarnation: uuid.NewString(), InstanceEpoch: 1, Node: "node-a",
		VPCNamespace: tn.Namespace,
	}
	meta.SetStatusCondition(&r.Status.Conditions, metav1.Condition{
		Type: galacticv1alpha1.EdgeRouteAccepted, Status: metav1.ConditionTrue, Reason: "Accepted",
		ObservedGeneration: r.Generation,
	})
	if err := f.admin.Status().Update(f.ctx, &r); err != nil {
		f.t.Fatal(err)
	}
}

// devices lists tn's TailnetDevices.
func (f *fixture) devices(tn *galacticv1alpha1.Tailnet) []galacticv1alpha1.TailnetDevice {
	f.t.Helper()
	var l galacticv1alpha1.TailnetDeviceList
	if err := f.admin.List(f.ctx, &l, client.InNamespace(tn.Namespace)); err != nil {
		f.t.Fatal(err)
	}
	var out []galacticv1alpha1.TailnetDevice
	for _, d := range l.Items {
		if d.Spec.TailnetRef.UID == string(tn.UID) {
			out = append(out, d)
		}
	}
	return out
}

// tsClient is a stock Tailscale control client.
type tsClient struct {
	f      *fixture
	direct *controlclient.Direct
	nk     key.NodePublic

	mu    sync.Mutex
	maps  []*netmap.NetworkMap
	newNM chan struct{}
	done  chan error
}

// newClient returns a control client for the fixture's server that
// registers with authKey.
func (f *fixture) newClient(name, authKey string) *tsClient {
	f.t.Helper()
	bus := eventbus.New()
	f.t.Cleanup(bus.Close)
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(bus)
	mk := key.NewMachine()
	d, err := controlclient.NewDirect(controlclient.Options{
		ServerURL:            f.url,
		AuthKey:              authKey,
		GetMachinePrivateKey: func() (key.MachinePrivate, error) { return mk, nil },
		Hostinfo:             &tailcfg.Hostinfo{Hostname: name, BackendLogID: "test-" + name},
		DiscoPublicKey:       key.NewDisco().Public(),
		Dialer:               dialer,
		Bus:                  bus,
		Logf:                 func(string, ...any) {},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = d.Close() })
	return &tsClient{f: f, direct: d, newNM: make(chan struct{}, 1)}
}

// login registers the client, returning the server's refusal if any.
func (c *tsClient) login() error {
	ctx, cancel := context.WithTimeout(c.f.ctx, waitFor)
	defer cancel()
	url, err := c.direct.TryLogin(ctx, controlclient.LoginDefault)
	if err != nil {
		return err
	}
	if url != "" {
		return fmt.Errorf("unexpected auth URL %q", url)
	}
	return nil
}

// mustLogin registers the client and records its node key.
func (c *tsClient) mustLogin() {
	c.f.t.Helper()
	if err := c.login(); err != nil {
		c.f.t.Fatalf("login: %v", err)
	}
	c.nk = c.direct.GetPersist().PublicNodeKey()
}

// UpdateFullNetmap implements controlclient.NetmapUpdater.
func (c *tsClient) UpdateFullNetmap(nm *netmap.NetworkMap) {
	c.mu.Lock()
	c.maps = append(c.maps, nm)
	c.mu.Unlock()
	select {
	case c.newNM <- struct{}{}:
	default:
	}
}

// poll starts the client's map long-poll.
func (c *tsClient) poll() {
	ctx, cancel := context.WithCancel(c.f.ctx)
	c.f.t.Cleanup(cancel)
	c.done = make(chan error, 1)
	go func() { c.done <- c.direct.PollNetMap(ctx, c) }()
}

// received is how many netmaps the client has received.
func (c *tsClient) received() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.maps)
}

// latest is the last netmap received, or nil.
func (c *tsClient) latest() *netmap.NetworkMap {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.maps) == 0 {
		return nil
	}
	return c.maps[len(c.maps)-1]
}

// waitMap waits for a netmap that satisfies cond and returns it.
func (c *tsClient) waitMap(what string, cond func(*netmap.NetworkMap) bool) *netmap.NetworkMap {
	c.f.t.Helper()
	deadline := time.After(waitFor)
	for {
		if nm := c.latest(); nm != nil && cond(nm) {
			return nm
		}
		select {
		case <-c.newNM:
		case err := <-c.done:
			c.f.t.Fatalf("waiting for %s: poll ended: %v", what, err)
		case <-deadline:
			c.f.t.Fatalf("timed out waiting for %s; last netmap peers: %v", what, peerKeys(c.latest()))
		}
	}
}

// waitEnded waits for the client's poll to end.
func (c *tsClient) waitEnded(what string) error {
	c.f.t.Helper()
	select {
	case err := <-c.done:
		return err
	case <-time.After(waitFor):
		c.f.t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

// peerKeys returns nm's peers' node keys.
func peerKeys(nm *netmap.NetworkMap) []key.NodePublic {
	if nm == nil {
		return nil
	}
	var out []key.NodePublic
	for _, p := range nm.Peers {
		out = append(out, p.Key())
	}
	return out
}

// onlyPeer reports whether nm's only peer has key nk.
func onlyPeer(nm *netmap.NetworkMap, nk key.NodePublic) bool {
	return len(nm.Peers) == 1 && nm.Peers[0].Key() == nk
}

// hasPeer reports whether nm has a peer with key nk.
func hasPeer(nm *netmap.NetworkMap, nk key.NodePublic) bool {
	return slices.Contains(peerKeys(nm), nk)
}

// prefixes formats a view's prefixes for comparison.
func prefixes(v views.Slice[netip.Prefix]) []string {
	var out []string
	for _, p := range v.All() {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}
