// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/worker"
	"go.datum.net/galactic/internal/worker/auth"
	"go.datum.net/galactic/internal/worker/module"
	"go.datum.net/galactic/internal/worker/module/fake"
	"go.datum.net/galactic/internal/worker/refusal"
	"go.datum.net/galactic/internal/worker/sources"
	"go.datum.net/galactic/internal/worker/store"
	"go.datum.net/galactic/pkg/workerclient"
)

// These tests run the sidecar's own command as a process against a stub
// Kubernetes API and a real Worker whose datapath modules are fakes.

// envReadinessRun makes the test binary run the sidecar's command.
const envReadinessRun = "GALACTIC_VRF_READINESS_TEST_RUN"

// envResyncLimit is the resync limit of the sidecar, the default when empty.
const envResyncLimit = "GALACTIC_VRF_READINESS_TEST_RESYNC_LIMIT"

// envSettleTimeout and envCallTimeout are how long claims that are neither
// configured nor refused hold the sidecar back, and how long one claim call may
// take. Each is the production default when empty. shortDeadlines sets them.
const (
	envSettleTimeout = "GALACTIC_VRF_READINESS_TEST_SETTLE_TIMEOUT"
	envCallTimeout   = "GALACTIC_VRF_READINESS_TEST_CALL_TIMEOUT"
)

// envLinkDir is where the sidecar records each VPC whose pod end it configured.
const envLinkDir = "GALACTIC_VRF_READINESS_TEST_LINKS"

const (
	testNode   = "node-a"
	firstVPC   = "vpcA"
	otherVPC   = "vpcB"
	thisPod    = "this-pod"
	earlierPod = "earlier-pod"
	// probeTimeout is Kubernetes' default timeout of a probe.
	probeTimeout = time.Second
)

// sidecarEnvs is the extra environment of the sidecars each test starts, which a
// test sets without t.Setenv so that its subtests can run in parallel.
var sidecarEnvs sync.Map // *testing.T to []string

// extraEnv is what sidecarEnv has added for t.
func extraEnv(t *testing.T) []string {
	env, _ := sidecarEnvs.Load(t)
	prev, _ := env.([]string)
	return slices.Clone(prev)
}

// sidecarEnv adds name=value to the environment of the sidecars t starts.
func sidecarEnv(t *testing.T, name, value string) {
	t.Helper()
	sidecarEnvs.Store(t, append(extraEnv(t), name+"="+value))
	t.Cleanup(func() { sidecarEnvs.Delete(t) })
}

// shortDeadlines shortens the deadlines of the sidecars the test starts, and
// their sweep with them. The unit tests of ingresssidecar.Claims fix the real
// values with a fake clock; these tests only show that the sidecar holds a pod
// back for longer than the deadlines, and lets it through once they pass.
func shortDeadlines(t *testing.T, settle, call time.Duration) {
	t.Helper()
	sidecarEnv(t, envSettleTimeout, settle.String())
	sidecarEnv(t, envCallTimeout, call.String())
}

// noopPodLink stands in for the kernel, which needs privileges.
type noopPodLink struct{}

// Configure records in the directory envLinkDir names that vpc is configured.
func (noopPodLink) Configure(vpc, _ string, _ []netip.Addr, _ netip.Addr, _ []netip.Addr) error {
	return os.WriteFile(filepath.Join(os.Getenv(envLinkDir), vpc), nil, 0o600)
}

func (noopPodLink) Configured(vpc, _ string) bool {
	_, err := os.Stat(filepath.Join(os.Getenv(envLinkDir), vpc))
	return err == nil
}

func (noopPodLink) SetLoaded(claims int) error {
	return os.WriteFile(filepath.Join(os.Getenv(envLinkDir), "loaded"), []byte(strconv.Itoa(claims)), 0o600)
}

func (noopPodLink) Loaded() (int, bool) {
	b, err := os.ReadFile(filepath.Join(os.Getenv(envLinkDir), "loaded"))
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(b))
	return n, err == nil
}

// readinessAPI serves VPCAttachments and EndpointSlices, with watches.
type readinessAPI struct {
	srv *httptest.Server

	mu      sync.Mutex
	version int
	objects map[string][]any
	changed chan struct{}
	events  map[string][][]byte
}

const (
	attachmentsPath = "/apis/galactic.datumapis.com/v1alpha1/vpcattachments"
	slicesPath      = "/apis/discovery.k8s.io/v1/endpointslices"
)

func newReadinessAPI(t *testing.T) *readinessAPI {
	a := &readinessAPI{version: 1, objects: map[string][]any{}, events: map[string][][]byte{},
		changed: make(chan struct{})}
	a.srv = httptest.NewTLSServer(a)
	t.Cleanup(func() {
		a.srv.CloseClientConnections()
		a.srv.Close()
	})
	return a
}

func (a *readinessAPI) add(path string, obj any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.version++
	a.objects[path] = append(a.objects[path], obj)
	ev, err := json.Marshal(map[string]any{"type": "ADDED", "object": obj})
	if err != nil {
		panic(err)
	}
	a.events[path] = append(a.events[path], append(ev, '\n'))
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *readinessAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	resources := func(gv, name, kind string) {
		_, _ = fmt.Fprintf(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":%q,`+
			`"resources":[{"name":%q,"kind":%q,"namespaced":true,"verbs":["list","watch"]}]}`, gv, name, kind)
	}
	switch r.URL.Path {
	case "/api":
		_, _ = io.WriteString(w, `{"kind":"APIVersions","versions":["v1"]}`)
	case "/apis":
		_, _ = io.WriteString(w, `{"kind":"APIGroupList","apiVersion":"v1","groups":[`+
			`{"name":"discovery.k8s.io","versions":[{"groupVersion":"discovery.k8s.io/v1","version":"v1"}]},`+
			`{"name":"galactic.datumapis.com","versions":[{"groupVersion":"galactic.datumapis.com/v1alpha1",`+
			`"version":"v1alpha1"}]}]}`)
	case "/apis/discovery.k8s.io/v1":
		resources("discovery.k8s.io/v1", "endpointslices", "EndpointSlice")
	case "/apis/galactic.datumapis.com/v1alpha1":
		resources("galactic.datumapis.com/v1alpha1", "vpcattachments", "VPCAttachment")
	case slicesPath:
		a.serve(w, r, "discovery.k8s.io/v1", "EndpointSliceList")
	case attachmentsPath:
		a.serve(w, r, "galactic.datumapis.com/v1alpha1", "VPCAttachmentList")
	default:
		a.fail(w, http.StatusNotFound, "NotFound")
	}
}

func (a *readinessAPI) fail(w http.ResponseWriter, code int, reason string) {
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":%q,"code":%d}`, reason, code)
}

func (a *readinessAPI) serve(w http.ResponseWriter, r *http.Request, gv, kind string) {
	path := r.URL.Path
	switch {
	case r.URL.Query().Get("sendInitialEvents") != "":
		a.fail(w, http.StatusUnprocessableEntity, "Invalid")
	case r.URL.Query().Get("watch") != "":
		// The list's version is how many events it already holds.
		var sent int
		_, _ = fmt.Sscan(r.URL.Query().Get("resourceVersion"), &sent)
		w.WriteHeader(http.StatusOK)
		for {
			w.(http.Flusher).Flush()
			a.mu.Lock()
			events, changed := a.events[path], a.changed
			a.mu.Unlock()
			for ; sent < len(events); sent++ {
				_, _ = w.Write(events[sent])
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-changed:
			}
		}
	default:
		a.mu.Lock()
		defer a.mu.Unlock()
		items := a.objects[path]
		if items == nil {
			items = []any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": gv, "kind": kind, "items": items,
			"metadata": map[string]string{"resourceVersion": strconv.Itoa(len(items))}})
	}
}

func (a *readinessAPI) attachment(ns, vpc, id, addr string, labels map[string]string) {
	a.add(attachmentsPath, &cloudv1alpha1.VPCAttachment{
		TypeMeta: metav1.TypeMeta{APIVersion: "galactic.datumapis.com/v1alpha1", Kind: "VPCAttachment"},
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: id, UID: types.UID(id), Labels: labels,
			ResourceVersion: "1"},
		Spec: cloudv1alpha1.VPCAttachmentSpec{Interface: cloudv1alpha1.VPCAttachmentInterface{
			Addresses: []cloudv1alpha1.IPAddress{cloudv1alpha1.IPAddress(addr)}}},
		Status: cloudv1alpha1.VPCAttachmentStatus{VPC: vpc, VPCAttachment: id, Node: testNode}})
}

// proxy adds the proxy's own attachment in vpc.
func (a *readinessAPI) proxy(vpc string) {
	a.attachment("envoy", vpc, "proxy"+vpc, "2001:db8:ff::1/128", map[string]string{"proxy": "envoy"})
}

// backend adds a pod in vpc: its VPCAttachment and EndpointSlice.
func (a *readinessAPI) backend(vpc, id, addr string) {
	a.attachment("apps", vpc, id, addr+"/128", nil)
	tenant := crdnames.TenantIdentifier(vpc, id)
	a.add(slicesPath, &discoveryv1.EndpointSlice{
		TypeMeta: metav1.TypeMeta{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: id, UID: types.UID("slice-" + id),
			ResourceVersion: "1", Labels: map[string]string{crdnames.LabelTenantID: tenant},
			Annotations: map[string]string{crdnames.AnnotationTenantID: tenant,
				crdnames.AnnotationSID: "2001:db8:0:1::1"}},
		AddressType: discoveryv1.AddressTypeIPv6,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{addr}}}})
}

// linkModule is a Local module that reports each claim's routed link.
type linkModule struct {
	*fake.Module
	mu     sync.Mutex
	claims map[string][]module.ClaimKey
	// delay is how long a reconcile takes to report the links, and without
	// is the VPC that never gets one.
	delay   time.Duration
	without string
	// blocked holds the VPC whose reconcile never ends.
	blocked *atomic.Value
}

func (m *linkModule) Plan(ctx context.Context, scope module.Scope, desired []module.Claim) (module.Change, error) {
	m.mu.Lock()
	m.claims[scope.VPC] = nil
	for _, c := range desired {
		m.claims[scope.VPC] = append(m.claims[scope.VPC], c.Key)
	}
	m.mu.Unlock()
	if m.blocked.Load() == scope.VPC {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return m.Module.Plan(ctx, scope, desired)
}

func (m *linkModule) HandoffInterfaces(scope module.Scope) map[module.ClaimKey][]module.HandoffInterface {
	time.Sleep(m.delay)
	if scope.VPC == m.without {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[module.ClaimKey][]module.HandoffInterface{}
	for _, k := range m.claims[scope.VPC] {
		out[k] = []module.HandoffInterface{
			{Role: workerv1alpha1.HandoffRolePod, Name: "Gpod", Ifindex: 2},
			{Role: workerv1alpha1.HandoffRoleHost, Name: "Ghost", Ifindex: 3, LinkLocal: netip.MustParseAddr("fe80::1")}}
	}
	return out
}

// tokenAuth takes the caller's token as the name of its pod.
type tokenAuth struct{}

func (tokenAuth) Authenticate(ctx context.Context) (auth.Caller, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	pod := ""
	if v := md.Get("authorization"); len(v) == 1 {
		pod = strings.TrimPrefix(v[0], "Bearer ")
	}
	return auth.Caller{ServiceAccount: "envoy/galactic-vrf", PodUID: pod,
		Capabilities: []string{workerv1alpha1.CapabilityLocalSocket, workerv1alpha1.CapabilityFabricSRv6}}, nil
}

// testWorker is a Worker on a unix socket that a test can stop, start and
// stall. Its state survives a restart.
type testWorker struct {
	t     *testing.T
	sock  string
	src   *sources.Static
	host  *fake.Host
	store store.Store
	fence *ownership.Authority
	caps  []module.Capability
	// fabricCaps are capabilities of the Fabric module.
	fabricCaps []module.Capability
	alive      sync.Map
	stall      atomic.Bool
	// resyncing refuses every claim call as a Worker that cannot read its
	// trusted sources does.
	resyncing atomic.Bool
	// observeDelay holds the status stream back.
	observeDelay time.Duration
	linkDelay    time.Duration
	withoutLink  string
	blocked      atomic.Value
	cancel       context.CancelFunc
	srv          *grpc.Server
	w            *worker.Worker
}

func newTestWorker(t *testing.T) *testWorker {
	t.Helper()
	dir, err := os.MkdirTemp("", "vrfworker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st, err := store.Open(filepath.Join(dir, "claims"))
	if err != nil {
		t.Fatal(err)
	}
	fence, err := ownership.New(filepath.Join(dir, "ownership"))
	if err != nil {
		t.Fatal(err)
	}
	w := &testWorker{t: t, sock: filepath.Join(dir, "w.sock"), src: sources.NewStatic(), host: fake.NewHost(),
		store: st, fence: fence}
	w.src.SetLocator(testNode, netip.MustParsePrefix("2001:db8:0:1::/64"))
	w.alive.Store(thisPod, true)
	t.Cleanup(w.stop)
	return w
}

// know makes Worker's own view of the API hold an attachment.
func (w *testWorker) know(vpc string, uids ...string) {
	for _, uid := range uids {
		w.src.SetAttachment(sources.Attachment{UID: uid, Kind: sources.KindVPCAttachment, VPC: vpc, Node: testNode,
			Admitted: true})
	}
}

func (w *testWorker) start() {
	w.t.Helper()
	local := &linkModule{Module: fake.New("local", workerv1alpha1.Mode_MODE_LOCAL, w.host),
		claims: map[string][]module.ClaimKey{}, delay: w.linkDelay, without: w.withoutLink,
		blocked: &w.blocked}
	for _, c := range w.caps {
		local.SetCapability(c)
	}
	fabric := fake.New("fabric", workerv1alpha1.Mode_MODE_FABRIC, w.host)
	for _, c := range w.fabricCaps {
		fabric.SetCapability(c)
	}
	reg, err := module.NewRegistry(local, fabric)
	if err != nil {
		w.t.Fatal(err)
	}
	w.w, err = worker.New(worker.Config{Node: testNode}, worker.Deps{Store: w.store,
		Fence: w.fence, Sources: w.src, Modules: reg, Auth: tokenAuth{},
		PodAlive: func(pod string) bool { _, ok := w.alive.Load(pod); return ok }})
	if err != nil {
		w.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	if err := w.w.Start(ctx); err != nil {
		w.t.Fatal(err)
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", w.sock)
	if err != nil {
		w.t.Fatal(err)
	}
	w.srv = grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo,
		next grpc.UnaryHandler) (any, error) {
		if w.stall.Load() && !strings.HasSuffix(info.FullMethod, "/GetCapabilities") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if w.resyncing.Load() && !strings.HasSuffix(info.FullMethod, "/GetCapabilities") {
			return nil, refusal.New(codes.Unavailable, workerv1alpha1.ReasonResyncing, "resyncing", nil)
		}
		return next(ctx, req)
	}), grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo,
		next grpc.StreamHandler) error {
		time.Sleep(w.observeDelay)
		return next(srv, ss)
	}))
	w.w.Register(w.srv)
	srv := w.srv
	go func() { _ = srv.Serve(l) }()
}

func (w *testWorker) stop() {
	if w.srv == nil {
		return
	}
	w.cancel()
	w.srv.Stop()
	w.w.Wait()
	w.srv = nil
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type sidecar struct {
	t               *testing.T
	metrics, health string
	links           string
	exited          chan struct{}
	kill            func()
	terminate       func()
}

func startReadinessSidecar(t *testing.T, api *readinessAPI, w *testWorker) *sidecar {
	t.Helper()
	return startReadinessContainer(t, api, w, t.TempDir())
}

// sweepInterval is the sidecar's, a tenth of a second when shortDeadlines
// shortened its deadlines.
func sweepInterval(t *testing.T) string {
	for _, kv := range extraEnv(t) {
		if strings.HasPrefix(kv, envSettleTimeout+"=") {
			return "100ms"
		}
	}
	return "1s"
}

// startReadinessContainer starts the sidecar in the pod whose links are links.
func startReadinessContainer(t *testing.T, api *readinessAPI, w *testWorker, links string) *sidecar {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("as root the sidecar would change this host's links and maps")
	}
	dir := t.TempDir()
	kc := clientcmdapi.NewConfig()
	kc.Clusters["c"] = &clientcmdapi.Cluster{Server: api.srv.URL, CertificateAuthorityData: pem.EncodeToMemory(
		&pem.Block{Type: pemCertificate, Bytes: api.srv.Certificate().Raw})}
	kc.AuthInfos["u"] = &clientcmdapi.AuthInfo{Token: testAPIToken}
	kc.Contexts["c"] = &clientcmdapi.Context{Cluster: "c", AuthInfo: "u"}
	kc.CurrentContext = "c"
	kubeconfig, token := filepath.Join(dir, "kubeconfig"), filepath.Join(dir, "token")
	if err := clientcmd.WriteToFile(*kc, kubeconfig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte(thisPod), 0o600); err != nil {
		t.Fatal(err)
	}
	var s *sidecar
	var cmd *exec.Cmd
	var out *syncBuffer
	startOnFreePorts(t, func(metricsPort, healthPort string) spawned {
		s = &sidecar{t: t, links: links, exited: make(chan struct{}),
			metrics: "http://127.0.0.1:" + metricsPort + "/metrics",
			health:  "http://127.0.0.1:" + healthPort + "/readyz"}
		out = &syncBuffer{}
		cmd = exec.CommandContext(context.WithoutCancel(t.Context()), os.Args[0], "--metrics-port="+metricsPort,
			"--health-port="+healthPort, "--worker-socket="+w.sock, "--worker-token-file="+token,
			"--sweep-interval="+sweepInterval(t))
		cmd.Env = append(os.Environ(), extraEnv(t)...)
		cmd.Env = append(cmd.Env, envReadinessRun+"=1", envLinkDir+"="+s.links, "KUBECONFIG="+kubeconfig,
			config.EnvVRFNodeName+"="+testNode, config.EnvVRFPodNamespace+"=envoy",
			config.EnvVRFAttachmentSelector+"=proxy=envoy")
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func(c *exec.Cmd, exited chan struct{}) {
			defer close(exited)
			_ = c.Wait()
		}(cmd, s.exited)
		return spawned{exited: s.exited, out: out}
	})
	s.kill = func() {
		_ = cmd.Process.Kill()
		<-s.exited
	}
	s.terminate = func() {
		t.Helper()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case <-s.exited:
		case <-time.After(15 * time.Second):
			t.Fatal("still running 15s after SIGTERM")
		}
	}
	t.Cleanup(func() {
		s.kill()
		if t.Failed() {
			t.Logf("sidecar output:\n%s", out)
		}
	})
	return s
}

func (s *sidecar) get(url string, timeout time.Duration) (int, string) {
	ctx, cancel := context.WithTimeout(s.t.Context(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close() //nolint:errcheck // read in full
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err.Error()
	}
	return resp.StatusCode, string(b)
}

// probe is one readiness probe as the kubelet runs it.
func (s *sidecar) probe() error {
	if code, body := s.get(s.health, probeTimeout); code != http.StatusOK {
		return fmt.Errorf("probe: %d %s", code, strings.TrimSpace(body))
	}
	return nil
}

func (s *sidecar) waitFor(what string, cond func() bool) {
	s.t.Helper()
	deadline := time.After(time.Minute)
	for !cond() {
		select {
		case <-s.exited:
			s.t.Fatalf("the sidecar exited while waiting for %s", what)
		case <-deadline:
			_, body := s.get(s.metrics, 5*time.Second)
			for l := range strings.SplitSeq(body, "\n") {
				if strings.HasPrefix(l, "galactic_ingress_sidecar_worker") {
					s.t.Log(l)
				}
			}
			s.t.Fatalf("timed out waiting for %s; readiness: %v", what, s.probe())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (s *sidecar) waitReady() {
	s.t.Helper()
	s.waitFor("readiness", func() bool { return s.probe() == nil })
}

// configured reports whether the sidecar has configured vpc's pod end.
func (s *sidecar) configured(vpc string) bool {
	_, err := os.Stat(filepath.Join(s.links, vpc))
	return err == nil
}

func (s *sidecar) waitMetric(line string) {
	s.t.Helper()
	s.waitFor(line, func() bool {
		_, body := s.get(s.metrics, 5*time.Second)
		return strings.Contains(body, "\ngalactic_ingress_sidecar_"+line+"\n")
	})
}

// staysReady probes for d and fails the test on the first failed probe.
func (s *sidecar) staysReady(d time.Duration) {
	s.t.Helper()
	start := time.Now()
	for time.Since(start) < d {
		if err := s.probe(); err != nil {
			s.t.Fatalf("not ready after %s: %v", time.Since(start).Round(100*time.Millisecond), err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// staysNotReady checks for d that no probe passes.
func (s *sidecar) staysNotReady(d time.Duration) {
	s.t.Helper()
	for start := time.Now(); time.Since(start) < d; time.Sleep(100 * time.Millisecond) {
		if s.probe() == nil {
			s.t.Fatal("ready")
		}
	}
}

// twoVPCs is a proxy that serves a backend in each of two VPCs, all
// known to Worker.
func twoVPCs(t *testing.T) (*readinessAPI, *testWorker) {
	api, w := newReadinessAPI(t), newTestWorker(t)
	for i, vpc := range []string{firstVPC, otherVPC} {
		api.proxy(vpc)
		api.backend(vpc, "be"+vpc, fmt.Sprintf("2001:db8:1::%d", i+1))
		w.know(vpc, "proxy"+vpc, "be"+vpc)
	}
	return api, w
}

// TestReadyThroughARefusedClaim: a backend Worker refuses takes neither the
// proxy, nor the VPC's other backends, nor another VPC's changes with it.
func TestReadyThroughARefusedClaim(t *testing.T) {
	api, w := twoVPCs(t)
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	s.waitMetric(`worker_claims{reason="",state="ready"} 2`)

	api.backend(firstVPC, "unknown", "2001:db8:1::66")
	s.waitMetric(`worker_claims{reason="VPCNotAuthorized",state="refused"} 1`)
	s.staysReady(5 * time.Second)
	s.waitMetric(`worker_destinations{mode="local"} 2`)

	w.know(otherVPC, "late")
	api.backend(otherVPC, "late", "2001:db8:1::67")
	s.waitMetric(`worker_destinations{mode="local"} 3`)
	s.staysReady(time.Second)

	w.know(firstVPC, "unknown")
	s.waitMetric(`worker_destinations{mode="local"} 4`)
	s.waitMetric(`worker_claims{reason="",state="ready"} 2`)
	s.staysReady(time.Second)
}

// TestReadyThroughAWorkerRestart: the datapath does not need Worker to run.
func TestReadyThroughAWorkerRestart(t *testing.T) {
	api, w := twoVPCs(t)
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	s.waitMetric(`worker_claims{reason="",state="ready"} 2`)
	w.stop()
	s.staysReady(15 * time.Second)
	s.waitMetric(`worker_claims{reason="Unavailable",state="refused"} 2`)
	w.start()
	s.waitMetric(`worker_claims{reason="",state="ready"} 2`)
	s.staysReady(time.Second)
}

// TestProbeDoesNotWaitForWorker: a probe answers while a call to Worker hangs.
func TestProbeDoesNotWaitForWorker(t *testing.T) {
	api, w := twoVPCs(t)
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	w.stall.Store(true)
	s.staysReady(10 * time.Second)
	w.stall.Store(false)
	s.waitMetric(`worker_claims{reason="",state="ready"} 2`)
}

// TestNewPodReadyDespiteARefusedClaim: one refused claim does not keep a new pod
// from serving the other VPC.
func TestNewPodReadyDespiteARefusedClaim(t *testing.T) {
	api, w := twoVPCs(t)
	api.backend(firstVPC, "unknown", "2001:db8:1::66")
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	s.waitMetric(`worker_claims{reason="VPCNotAuthorized",state="refused"} 1`)
	s.waitMetric(`worker_claims{reason="",state="ready"} 1`)
}

// TestNewPodReadyWithItsRoutes: when a new pod turns ready, Worker has
// programmed each VPC's backends and the pod end of each link is configured.
func TestNewPodReadyWithItsRoutes(t *testing.T) {
	api, w := twoVPCs(t)
	w.linkDelay = 2 * time.Second
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	for _, vpc := range []string{firstVPC, otherVPC} {
		if !s.configured(vpc) || len(w.host.Rows(vpc)) == 0 {
			t.Errorf("ready with %s's pod end configured %t and rows %v in Worker", vpc, s.configured(vpc), w.host.Rows(vpc))
		}
	}
}

// TestNewPodWaitsForALinkForABoundedTime: a link that never appears delays a new
// pod, and does not keep it out.
func TestNewPodWaitsForALinkForABoundedTime(t *testing.T) {
	shortDeadlines(t, 1500*time.Millisecond, time.Second)
	api, w := twoVPCs(t)
	w.withoutLink = firstVPC
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitMetric(`worker_claims{reason="PodEndNotConfigured",state="unconfigured"} 1`)
	s.staysNotReady(time.Second)
	s.waitReady()
	if !s.configured(otherVPC) {
		t.Error("ready without the other VPC's link")
	}
	s.waitMetric(`worker_claims{reason="PodEndNotConfigured",state="unconfigured"} 1`)
}

// TestRestartWithoutTheAPI: a container that crashes and restarts while the
// Kubernetes API is down is ready again with the claims that were in place, also
// when Worker had refused another one.
func TestRestartWithoutTheAPI(t *testing.T) {
	for _, other := range []string{"in place", "refused", "not reconciled"} {
		t.Run("the other claim is "+other, func(t *testing.T) {
			api, w := twoVPCs(t)
			ready := 2
			if other == "refused" {
				w.src.DeleteAttachment("be" + firstVPC)
				ready = 1
			}
			w.start()
			s := startReadinessSidecar(t, api, w)
			s.waitReady()
			s.waitMetric(fmt.Sprintf(`worker_claims{reason="",state="ready"} %d`, ready))
			if other == "not reconciled" {
				w.blocked.Store(firstVPC)
				w.know(firstVPC, "late")
				api.backend(firstVPC, "late", "2001:db8:1::67")
				ready = 1
			}
			s.waitFor("the record", func() bool {
				b, err := os.ReadFile(filepath.Join(s.links, "loaded"))
				return err == nil && string(b) == strconv.Itoa(ready)
			})
			s.kill()
			api.srv.CloseClientConnections()
			api.srv.Close()

			startReadinessContainer(t, api, w, s.links).waitReady()
			// A new pod has no such links.
			startReadinessSidecar(t, api, w).staysNotReady(5 * time.Second)
		})
	}
}

// TestTerminateWithoutTheAPI: a container that is told to stop before its first
// lists arrive keeps the claims an earlier container made. A later container is
// ready with them, and another pod takes them over once this one is gone.
func TestTerminateWithoutTheAPI(t *testing.T) {
	api, w := twoVPCs(t)
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	s.waitFor("the record", func() bool {
		b, err := os.ReadFile(filepath.Join(s.links, "loaded"))
		return err == nil && string(b) == "2"
	})
	s.kill()
	api.srv.CloseClientConnections()
	api.srv.Close()

	for range 2 {
		again := startReadinessContainer(t, api, w, s.links)
		again.waitReady()
		again.terminate()
	}
	key := &workerv1alpha1.ClaimKey{Node: testNode, Vpc: firstVPC, AttachmentUid: "proxy" + firstVPC}
	next, err := workerclient.Dial(t.Context(), workerclient.Options{SocketPath: w.sock,
		Token: func() (string, error) { return "next-pod", nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close() //nolint:errcheck // the test is over
	spec := attachmentSpec("be" + firstVPC)
	if _, err := next.Request(t.Context(), key, 1, spec); workerclient.Reason(err) !=
		workerv1alpha1.ReasonClaimHeldByAnotherPod {
		t.Fatalf("Request from another pod = %v, want the claim still held", err)
	}
	w.alive.Delete(thisPod)
	if _, err := next.Request(t.Context(), key, 1, spec); err != nil {
		t.Fatalf("Request once the pod is gone = %v, want the claim taken over at once", err)
	}
}

// TestNewPodReadyWithoutVPCs: what only claims need does not hold a proxy that
// serves no VPC.
func TestNewPodReadyWithoutVPCs(t *testing.T) {
	api, w := newReadinessAPI(t), newTestWorker(t)
	w.caps = []module.Capability{{Name: workerv1alpha1.CapabilityLocalSocket,
		Reason: workerv1alpha1.ReasonDatapathNotLoaded}}
	w.start()
	startReadinessSidecar(t, api, w).waitReady()
}

// TestNewPodReadyWithoutTheFabric: backends on this node need no fabric.
func TestNewPodReadyWithoutTheFabric(t *testing.T) {
	api, w := twoVPCs(t)
	w.fabricCaps = []module.Capability{{Name: workerv1alpha1.CapabilityFabricSRv6,
		Reason: workerv1alpha1.ReasonDatapathNotLoaded}}
	w.start()
	s := startReadinessSidecar(t, api, w)
	s.waitReady()
	if !s.configured(firstVPC) || !s.configured(otherVPC) {
		t.Error("ready without the VPCs' links")
	}
}

// TestNewPodNotReadyOnABrokenNode: what no claim on the node can work without
// stops a rollout at this pod.
func TestNewPodNotReadyOnABrokenNode(t *testing.T) {
	const settle, call = 500 * time.Millisecond, 300 * time.Millisecond
	t.Run("no Worker", func(t *testing.T) {
		t.Parallel()
		shortDeadlines(t, settle, call)
		api, w := twoVPCs(t)
		s := startReadinessSidecar(t, api, w)
		s.waitMetric(`worker_connected 0`)
		s.staysNotReady(2 * settle)
		w.start()
		s.waitReady()
	})
	t.Run("Worker answers no claim call", func(t *testing.T) {
		t.Parallel()
		shortDeadlines(t, settle, call)
		api, w := twoVPCs(t)
		w.stall.Store(true)
		w.start()
		s := startReadinessSidecar(t, api, w)
		s.waitMetric(`worker_connected 1`)
		s.staysNotReady(5 * call)
		w.stall.Store(false)
		s.waitReady()
	})
	t.Run("no local.socket", func(t *testing.T) {
		t.Parallel()
		shortDeadlines(t, settle, call)
		api, w := twoVPCs(t)
		w.caps = []module.Capability{{Name: workerv1alpha1.CapabilityLocalSocket,
			Reason: workerv1alpha1.ReasonDatapathNotLoaded}}
		w.start()
		s := startReadinessSidecar(t, api, w)
		s.waitMetric(`worker_capability{capability="local.socket",reason="DatapathNotLoaded",state="unavailable"} 1`)
		s.staysNotReady(2 * settle)
	})
	t.Run("Worker is resyncing", func(t *testing.T) {
		t.Parallel()
		shortDeadlines(t, settle, call)
		api, w := twoVPCs(t)
		w.resyncing.Store(true)
		w.start()
		s := startReadinessSidecar(t, api, w)
		s.waitMetric(`worker_claims{reason="Resyncing",state="refused"} 2`)
		// Longer than a claim that is not settled holds a pod.
		s.staysNotReady(2 * settle)
		w.resyncing.Store(false)
		s.waitReady()
		if !s.configured(firstVPC) || !s.configured(otherVPC) {
			t.Error("ready without the VPCs' links")
		}
	})
	t.Run("Worker resyncs the only claim for too long", func(t *testing.T) {
		t.Parallel()
		const limit = 3 * time.Second
		shortDeadlines(t, settle, call)
		sidecarEnv(t, envResyncLimit, limit.String())
		api, w := newReadinessAPI(t), newTestWorker(t)
		api.proxy(firstVPC)
		api.backend(firstVPC, "be"+firstVPC, "2001:db8:1::1")
		w.know(firstVPC, "proxy"+firstVPC, "be"+firstVPC)
		w.resyncing.Store(true)
		w.start()
		s := startReadinessSidecar(t, api, w)
		s.staysNotReady(limit - 2*settle)
		s.waitReady()
		s.waitMetric(`worker_claims{reason="Resyncing",state="refused"} 1`)
	})
	// The previous pod's claim is at generation 1 with the spec the new pod asks
	// for, or was updated since, which Worker answers in another way until the
	// status stream has told the new pod the generation.
	for _, updates := range []uint64{0, 2} {
		t.Run(fmt.Sprintf("the previous pod holds the claim after %d updates", updates), func(t *testing.T) {
			t.Parallel()
			shortDeadlines(t, settle, call)
			api, w := twoVPCs(t)
			w.know(firstVPC, "gone")
			w.alive.Store(earlierPod, true)
			w.observeDelay = 300 * time.Millisecond
			w.start()
			holdClaim(t, w, updates)
			s := startReadinessSidecar(t, api, w)
			s.waitMetric(`worker_connected 1`)
			s.staysNotReady(2 * settle)
			s.waitMetric(`worker_claims{reason="ClaimHeldByAnotherPod",state="refused"} 1`)
			w.alive.Delete(earlierPod)
			s.waitReady()
			if !s.configured(firstVPC) {
				t.Error("ready without the link it took over")
			}
		})
	}
}

// attachmentSpec is a socket claim on the attachments uids.
func attachmentSpec(uids ...string) *workerv1alpha1.ClaimSpec {
	s := &workerv1alpha1.ClaimSpec{Handoff: workerv1alpha1.Handoff_HANDOFF_SOCKET, Mode: workerv1alpha1.Mode_MODE_AUTO}
	for _, uid := range uids {
		s.Destinations = append(s.Destinations, &workerv1alpha1.Destination{
			Target: &workerv1alpha1.Destination_Attachment{Attachment: &workerv1alpha1.AttachmentRef{Uid: uid}}})
	}
	return s
}

// holdClaim makes the earlier pod hold the first VPC's claim, updated updates
// times.
func holdClaim(t *testing.T, w *testWorker, updates uint64) {
	t.Helper()
	old, err := workerclient.Dial(t.Context(), workerclient.Options{SocketPath: w.sock,
		Token: func() (string, error) { return earlierPod, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Close() })
	key := &workerv1alpha1.ClaimKey{Node: testNode, Vpc: firstVPC, AttachmentUid: "proxy" + firstVPC}
	if _, err := old.Request(t.Context(), key, 1, attachmentSpec("be"+firstVPC)); err != nil {
		t.Fatal(err)
	}
	for i := range updates {
		s := attachmentSpec("be"+firstVPC, "gone")
		if i%2 == 1 {
			s = attachmentSpec("gone")
		}
		if _, err := old.Update(t.Context(), key, i+2, s); err != nil {
			t.Fatal(err)
		}
	}
}
