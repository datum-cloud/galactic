// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/yaml"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/ingresssidecar"
)

// envRunSidecar makes the test binary run the sidecar's command with the
// arguments it was given, so a test can observe the process exit.
const envRunSidecar = "GALACTIC_VRF_TEST_RUN"

// envSyncLimit is the sync limit of the sidecar a test starts.
const envSyncLimit = "GALACTIC_VRF_TEST_SYNC_LIMIT"

// testSyncLimit is for a test that waits for the limit, or shows that it does
// not apply. It is shorter than client-go's backoff after a few failures, so a
// test in which the API comes back uses defaultSyncLimit, the real one.
const (
	testSyncLimit    = 5 * time.Second
	defaultSyncLimit = 2 * time.Minute
)

func TestMain(m *testing.M) {
	if os.Getenv(envReadinessRun) != "" {
		newRoutedPodLink = func() ingresssidecar.PodLink { return noopPodLink{} }
		for env, limit := range map[string]*time.Duration{envResyncLimit: &resyncLimit,
			envSettleTimeout: &settleLimit, envCallTimeout: &callLimit} {
			if v := os.Getenv(env); v != "" {
				var err error
				if *limit, err = time.ParseDuration(v); err != nil {
					panic(err)
				}
			}
		}
		main()
		return
	}
	if os.Getenv(envRunSidecar) != "" {
		limit, err := time.ParseDuration(os.Getenv(envSyncLimit))
		if err != nil {
			panic(err)
		}
		apiProbeInterval, apiSyncLimit = testSyncLimit/10, limit
		main()
		return
	}
	os.Exit(m.Run())
}

// sidecarProcess is a running sidecar whose Kubernetes API is behind the
// unix socket sock.
type sidecarProcess struct {
	cmd     *exec.Cmd
	exited  chan struct{}
	out     *lockedBuffer
	metrics string
	health  string
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// apiStub is a TLS API server that holds no objects, on a unix socket it can
// stop and start serving.
type apiStub struct {
	sock string
	// handler defaults to serveEmptyLists.
	handler http.HandlerFunc
	tls     *tls.Config
	cert    *httptest.Server
	srv     *httptest.Server
}

func newAPIStub(t *testing.T) *apiStub {
	t.Helper()
	dir, err := os.MkdirTemp("", "vrfout")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s := &apiStub{sock: filepath.Join(dir, "api.sock")}
	// Only its certificate is used, which every httptest server shares.
	s.cert = httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(s.cert.Close)
	t.Cleanup(s.stop)
	return s
}

func (s *apiStub) start(t *testing.T) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.handler
	if handler == nil {
		handler = serveEmptyLists
	}
	s.srv = httptest.NewUnstartedServer(handler)
	s.srv.Listener = l
	s.srv.EnableHTTP2 = true
	s.srv.TLS = s.tls
	s.srv.StartTLS()
}

func (s *apiStub) stop() {
	if s.srv == nil {
		return
	}
	s.srv.CloseClientConnections()
	s.srv.Listener.Close() //nolint:errcheck // closed again by Close
	s.srv.Close()
	s.srv = nil
}

func serveEmptyLists(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(code int, reason string) {
		w.WriteHeader(code)
		_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":%q,"code":%d}`, reason, code)
	}
	group, kind := "", ""
	switch r.URL.Path {
	case "/apis/discovery.k8s.io/v1/endpointslices":
		group, kind = "discovery.k8s.io/v1", "EndpointSliceList"
	case "/apis/galactic.datumapis.com/v1alpha1/vpcattachments":
		group, kind = "galactic.datumapis.com/v1alpha1", "VPCAttachmentList"
	}
	switch {
	case kind == "":
		fail(http.StatusNotFound, "NotFound")
	case r.URL.Query().Get("sendInitialEvents") != "":
		fail(http.StatusUnprocessableEntity, "Invalid")
	case r.URL.Query().Get("watch") != "":
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	default:
		_, _ = fmt.Fprintf(w, `{"apiVersion":%q,"kind":%q,"metadata":{"resourceVersion":"1"},"items":[]}`, group, kind)
	}
}

func startSidecar(t *testing.T, api *apiStub, limit time.Duration, args ...string) *sidecarProcess {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("as root the sidecar would change this host's links and maps")
	}
	kubeconfig := clientcmdapi.NewConfig()
	kubeconfig.Clusters["c"] = &clientcmdapi.Cluster{Server: "https://127.0.0.1:1",
		CertificateAuthorityData: pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: api.cert.Certificate().Raw})}
	kubeconfig.AuthInfos["u"] = &clientcmdapi.AuthInfo{Token: testAPIToken}
	kubeconfig.Contexts["c"] = &clientcmdapi.Context{Cluster: "c", AuthInfo: "u"}
	kubeconfig.CurrentContext = "c"
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(*kubeconfig, path); err != nil {
		t.Fatal(err)
	}

	workerSock := filepath.Join(t.TempDir(), "no-worker.sock")
	var p *sidecarProcess
	startOnFreePorts(t, func(metricsPort, healthPort string) spawned {
		p = &sidecarProcess{exited: make(chan struct{}), out: &lockedBuffer{},
			metrics: "http://127.0.0.1:" + metricsPort + "/metrics", health: "http://127.0.0.1:" + healthPort}
		p.cmd = exec.CommandContext(context.WithoutCancel(t.Context()), os.Args[0], append([]string{
			"--metrics-port=" + metricsPort, "--health-port=" + healthPort,
			"--worker-socket=" + workerSock, "--api-socket=" + api.sock}, args...)...)
		p.cmd.Env = append(os.Environ(), envRunSidecar+"=1", envSyncLimit+"="+limit.String(),
			"KUBECONFIG="+path, config.EnvVRFNodeName+"=node-a",
			config.EnvVRFPodNamespace+"=envoy", config.EnvVRFAttachmentSelector+"=galactic.datumapis.com/proxy=envoy")
		p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
		if err := p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func(p *sidecarProcess) {
			defer close(p.exited)
			_ = p.cmd.Wait()
		}(p)
		return spawned{exited: p.exited, out: p.out}
	})
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.exited
		if t.Failed() {
			t.Logf("sidecar output:\n%s", p.out)
		}
	})
	return p
}

func (p *sidecarProcess) get(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close() //nolint:errcheck // read in full
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err.Error()
	}
	return resp.StatusCode, string(body)
}

// waitFor waits for cond while the sidecar keeps running.
func (p *sidecarProcess) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(2 * time.Minute)
	for !cond() {
		select {
		case <-p.exited:
			t.Fatalf("the sidecar exited while waiting for %s: %v", what, p.cmd.ProcessState)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (p *sidecarProcess) hasMetric(t *testing.T, line string) func() bool {
	return func() bool {
		_, body := p.get(t, p.metrics)
		return strings.Contains(body, "\ngalactic_ingress_sidecar_"+line+"\n")
	}
}

func (p *sidecarProcess) hasStatus(t *testing.T, path string, want int) func() bool {
	return func() bool {
		code, _ := p.get(t, p.health+path)
		return code == want
	}
}

// waitForFailure waits for the sidecar to exit with an error containing want.
func (p *sidecarProcess) waitForFailure(t *testing.T, want string) {
	t.Helper()
	select {
	case <-p.exited:
	case <-time.After(2 * time.Minute):
		t.Fatal("the sidecar did not exit")
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(p.out.String(), want) {
		t.Errorf("exit code %d, want 1 and an error containing %q", code, want)
	}
}

// outlastsLimit checks that the sidecar is still live well after the sync limit.
func (p *sidecarProcess) outlastsLimit(t *testing.T) {
	t.Helper()
	select {
	case <-p.exited:
		t.Fatalf("the sidecar exited: %v", p.cmd.ProcessState)
	case <-time.After(2 * testSyncLimit):
	}
	if !p.hasStatus(t, "/healthz", http.StatusOK)() {
		t.Error("/healthz fails")
	}
}

func (p *sidecarProcess) terminate(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.exited:
	case <-time.After(15 * time.Second):
		t.Fatal("still running 15s after SIGTERM")
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code after SIGTERM = %d, want 0", code)
	}
}

// TestSidecarSurvivesAPIOutage starts the sidecar while the Kubernetes API is
// unreachable, brings the API up, and takes it away again.
func TestSidecarSurvivesAPIOutage(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"false", "true"} {
		t.Run("InPodEncapsulation="+mode, func(t *testing.T) {
			t.Parallel()
			api := newAPIStub(t)
			p := startSidecar(t, api, defaultSyncLimit, "--in-pod-encapsulation="+mode)

			p.waitFor(t, "liveness without the API", p.hasStatus(t, "/healthz", http.StatusOK))
			p.waitFor(t, "the outage in the log", func() bool {
				return strings.Contains(p.out.String(), "cannot read the Kubernetes API")
			})
			if !p.hasStatus(t, "/readyz", http.StatusInternalServerError)() {
				t.Error("/readyz passes before the sidecar has ever read the API")
			}
			if !p.hasMetric(t, "api_connected 0")() || !p.hasMetric(t, "api_synced 0")() {
				t.Error("the metrics do not report the missing API")
			}

			api.start(t)
			p.waitFor(t, "the caches to sync", p.hasMetric(t, "api_synced 1"))
			p.waitFor(t, "the connection", p.hasMetric(t, "api_connected 1"))

			api.stop()
			p.waitFor(t, "the lost connection", p.hasMetric(t, "api_connected 0"))
			if !p.hasStatus(t, "/healthz", http.StatusOK)() || !p.hasMetric(t, "api_synced 1")() {
				t.Error("losing the API again changed liveness or the synced state")
			}
			p.terminate(t)
		})
	}
}

// dropConnections listens where the API was, and accepts and closes every
// connection, as a forwarder does whose own target is down.
func (s *apiStub) dropConnections(t *testing.T) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		<-done
	})
}

// TestSidecarSurvivesDroppingForwarder starts the sidecar behind a forwarder
// that accepts connections and drops them.
func TestSidecarSurvivesDroppingForwarder(t *testing.T) {
	t.Parallel()
	api := newAPIStub(t)
	api.dropConnections(t)
	p := startSidecar(t, api, testSyncLimit)
	p.outlastsLimit(t)
	p.terminate(t)
}

// TestSidecarSurvivesForwarderFailure lets the sidecar load the API's state
// through a forwarder that then drops every connection.
func TestSidecarSurvivesForwarderFailure(t *testing.T) {
	t.Parallel()
	api := newAPIStub(t)
	api.start(t)
	p := startSidecar(t, api, testSyncLimit)
	p.waitFor(t, "the caches to sync", p.hasMetric(t, "api_synced 1"))

	api.stop()
	api.dropConnections(t)
	p.waitFor(t, "the lost connection", p.hasMetric(t, "api_connected 0"))
	p.outlastsLimit(t)
	p.terminate(t)
}

// firstEndpointSliceList returns a handler that answers the sidecar's first list
// of EndpointSlices with serve, and everything else as serveEmptyLists does. The
// API server is asked for that list as a watch when asWatch is set, client-go's
// default, and refuses that form otherwise.
func firstEndpointSliceList(asWatch bool, serve http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		first := q.Get("sendInitialEvents") != ""
		if !asWatch {
			first = q.Get("watch") == "" && q.Get("limit") != "1"
		}
		if !strings.HasSuffix(r.URL.Path, "/endpointslices") || !first {
			serveEmptyLists(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		serve(w, r)
	}
}

// writeWatchEvent sends one watch event with an EndpointSlice.
func writeWatchEvent(w http.ResponseWriter, eventType, metadata string) {
	_, _ = fmt.Fprintf(w, `{"type":%q,"object":{"kind":"EndpointSlice","apiVersion":"discovery.k8s.io/v1",`+
		`"metadata":{"resourceVersion":"1",%s},"addressType":"IPv6","endpoints":[]}}`+"\n", eventType, metadata)
	w.(http.Flusher).Flush()
}

// TestSidecarSurvivesSlowList sends the first EndpointSlice list a little at a
// time over several times the sync limit, while other reads answer at once.
func TestSidecarSurvivesSlowList(t *testing.T) {
	t.Parallel()
	const parts, pause = 30, testSyncLimit / 10
	tests := []struct {
		name    string
		asWatch bool
		serve   http.HandlerFunc
	}{
		{"List", false, func(w http.ResponseWriter, r *http.Request) {
			for range parts {
				_, _ = io.WriteString(w, " ")
				w.(http.Flusher).Flush()
				time.Sleep(pause)
			}
			serveEmptyLists(w, r)
		}},
		{"Watch", true, func(w http.ResponseWriter, r *http.Request) {
			for i := range parts {
				writeWatchEvent(w, "ADDED", fmt.Sprintf(`"namespace":"ns","name":"s%d"`, i))
				time.Sleep(pause)
			}
			writeWatchEvent(w, "BOOKMARK", `"annotations":{"k8s.io/initial-events-end":"true"}`)
			<-r.Context().Done()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := newAPIStub(t)
			api.handler = firstEndpointSliceList(tt.asWatch, tt.serve)
			api.start(t)
			p := startSidecar(t, api, testSyncLimit)
			started := time.Now()
			p.waitFor(t, "the caches to sync", p.hasMetric(t, "api_synced 1"))
			if took := time.Since(started); took < 2*testSyncLimit {
				t.Errorf("synced after %s, want the list to outlast the limit of %s", took, testSyncLimit)
			}
			p.terminate(t)
		})
	}
}

// TestSidecarFailsWhenTheListKeepsBreakingOff ends every attempt at the first
// EndpointSlice list at the same place, in both of its forms. client-go repeats a
// watch that ends early at once, and backs off after a list that does.
func TestSidecarFailsWhenTheListKeepsBreakingOff(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		asWatch bool
		serve   http.HandlerFunc
	}{
		{"List", false, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSliceList","items":[`)
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}},
		{"Watch", true, func(w http.ResponseWriter, _ *http.Request) {
			writeWatchEvent(w, "ADDED", `"namespace":"ns","name":"s0"`)
			time.Sleep(100 * time.Millisecond)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := newAPIStub(t)
			api.handler = firstEndpointSliceList(tt.asWatch, tt.serve)
			api.start(t)
			startSidecar(t, api, testSyncLimit).waitForFailure(t, "the caches did not sync in ")
		})
	}
}

// TestSidecarFailsWhenTheAPIRefusesIt checks that waiting ends when the API
// answers but will not serve the sidecar.
func TestSidecarFailsWhenTheAPIRefusesIt(t *testing.T) {
	t.Parallel()
	t.Run("Unauthorized", func(t *testing.T) {
		t.Parallel()
		api := newAPIStub(t)
		api.handler = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
		api.start(t)
		startSidecar(t, api, testSyncLimit).waitForFailure(t, "although the Kubernetes API answers: list EndpointSlices: ")
	})
	t.Run("TLSAlert", func(t *testing.T) {
		t.Parallel()
		api := newAPIStub(t)
		api.tls = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, errors.New("refused")
		}}
		api.start(t)
		startSidecar(t, api, testSyncLimit).waitForFailure(t, "remote error: tls: ")
	})
	t.Run("Plaintext", func(t *testing.T) {
		t.Parallel()
		api := newAPIStub(t)
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", api.sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(func() { _ = srv.Close() })
		startSidecar(t, api, testSyncLimit).waitForFailure(t, "server gave HTTP response to HTTPS client")
	})
}

func TestSidecarStopsWithoutAPI(t *testing.T) {
	t.Parallel()
	p := startSidecar(t, newAPIStub(t), testSyncLimit)
	p.waitFor(t, "liveness", p.hasStatus(t, "/healthz", http.StatusOK))
	p.terminate(t)
}

func TestSidecarReadyWithoutAPI(t *testing.T) {
	t.Parallel()
	// With in-pod encapsulation the datapath check must not hold the pod either:
	// no list means no seed.
	for _, mode := range []string{"false", "true"} {
		t.Run("InPodEncapsulation="+mode, func(t *testing.T) {
			t.Parallel()
			w := newTestWorker(t)
			token := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(token, []byte(thisPod), 0o600); err != nil {
				t.Fatal(err)
			}
			api := newAPIStub(t)
			p := startSidecar(t, api, defaultSyncLimit, "--ready-without-api", "--in-pod-encapsulation="+mode,
				"--worker-socket="+w.sock, "--worker-token-file="+token, "--sweep-interval=1s")
			p.waitFor(t, "the outage to be noticed", func() bool {
				return strings.Contains(p.out.String(), "cannot read the Kubernetes API")
			})
			// Without Worker, the missing API is not all that is wrong.
			notReady := p.hasStatus(t, "/readyz", http.StatusInternalServerError)
			for range 30 {
				if !notReady() {
					t.Fatal("ready without Worker")
				}
				time.Sleep(100 * time.Millisecond)
			}
			w.start()
			ready := p.hasStatus(t, "/readyz", http.StatusOK)
			p.waitFor(t, "readiness", ready)
			// It stays ready when the API comes back and the first lists load.
			api.start(t)
			p.waitFor(t, "the lists", func() bool {
				if !ready() {
					t.Fatal("not ready once the API came back")
				}
				return p.hasMetric(t, "api_synced 1")()
			})
		})
	}
}

// TestStaticRESTMapper checks the built-in mapping of Galactic's kinds against
// their CRDs.
func TestStaticRESTMapper(t *testing.T) {
	mapper, err := staticRESTMapper(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, plural := range []string{"vpcattachments", "bgprouters"} {
		raw, err := os.ReadFile("../../config/crd/galactic.datumapis.com_" + plural + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		var crd struct {
			Spec struct {
				Group string
				Names struct{ Kind string }
				Scope string
			}
		}
		if err := yaml.Unmarshal(raw, &crd); err != nil {
			t.Fatal(err)
		}
		gk := schema.GroupKind{Group: crd.Spec.Group, Kind: crd.Spec.Names.Kind}
		m, err := mapper.RESTMapping(gk, "v1alpha1")
		if err != nil {
			t.Fatalf("no mapping for %s: %v", gk, err)
		}
		namespaced := m.Scope.Name() == meta.RESTScopeNameNamespace
		if m.Resource.Resource != plural || namespaced != (crd.Spec.Scope == "Namespaced") {
			t.Errorf("%s maps to %s, scope %s; the CRD says %s, %s", gk, m.Resource.Resource, m.Scope.Name(), plural,
				crd.Spec.Scope)
		}
	}
}
