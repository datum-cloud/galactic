// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
)

// providerUser is the user providerSA's tokens authenticate as.
const providerUser = "system:serviceaccount:edge:masque"

// gatewayAuthority is the authority a client's request to the fixture's
// endpoint names.
const gatewayAuthority = "gateway.example.com:443"

// keyFixture is a fixture with a served MASQUEEndpoint and an
// AuthorizedKeyController on the fixture's clock.
type keyFixture struct {
	*fixture
	ctl         *AuthorizedKeyController
	endpointRef *galacticv1alpha1.MASQUEEndpointReference
}

func startKeyFixture(t *testing.T) *keyFixture {
	t.Helper()
	f := startFixture(t)
	endpoint := scopedEndpoint()
	f.create(endpoint)
	putFence(t, f.admin, endpoint, 0)
	return &keyFixture{fixture: f,
		ctl: &AuthorizedKeyController{Client: f.admin, Namespace: testNS, Provider: testProvider, Cell: testCell,
			Now: f.clock, Log: f.auth.Log},
		endpointRef: &galacticv1alpha1.MASQUEEndpointReference{Namespace: testNS, Name: endpoint.Name}}
}

func (f *keyFixture) sync() {
	f.t.Helper()
	if err := f.ctl.Sync(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *keyFixture) change(key *galacticv1alpha1.MASQUEAuthorizedKey,
	change func(*galacticv1alpha1.MASQUEAuthorizedKey)) {
	f.t.Helper()
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(key), key); err != nil {
		f.t.Fatal(err)
	}
	change(key)
	if err := f.admin.Update(context.Background(), key); err != nil {
		f.t.Fatal(err)
	}
	f.sync()
}

// wantReason fails unless key's Ready condition has reason.
func (f *keyFixture) wantReason(key *galacticv1alpha1.MASQUEAuthorizedKey, reason string) {
	f.t.Helper()
	var cur galacticv1alpha1.MASQUEAuthorizedKey
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(key), &cur); err != nil {
		f.t.Fatal(err)
	}
	if c := meta.FindStatusCondition(cur.Status.Conditions,
		galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition); c == nil || c.Reason != reason {
		f.t.Fatalf("%s Ready = %+v, want %s", key.Name, c, reason)
	}
}

// TestAuthorizedKeySession follows an authorized key's authorization: it is
// issued for a signed token, renewed by Refresh long after the token
// expired, and ended by the next Refresh once the resource is disabled or
// deleted.
func TestAuthorizedKeySession(t *testing.T) { //nolint:gocyclo // one ordered scenario over one API server
	f := startKeyFixture(t)
	ctx := context.Background()
	podA := podID(testPodA)
	key := vectorKey()
	resource := authorizedKey("key", "", publicHex(key))
	resolver := &galacticv1alpha1.MASQUEResolverRoute{Host: "fd00:b::53/128",
		NotAfter:       metav1.NewTime(f.clock().Add(time.Minute)),
		ConsumerVPCUID: string(f.vpc.UID)}
	resource.Spec.ResolverRoute = resolver
	f.create(resource)
	f.sync()
	if err := f.admin.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
		t.Fatal(err)
	}
	if resource.Status.Prefix == "" || resource.Status.ObservedGeneration != resource.Generation {
		t.Fatalf("status %+v", resource.Status)
	}
	authorize := func(nonce string) (Grant, error) {
		req := f.req(newToken(t, key, f.clock()), vpcSelector, nonce)
		req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
		return f.auth.Authorize(ctx, podA, req)
	}
	g, err := authorize("nonceK0000000001")
	if err != nil {
		t.Fatal(err)
	}
	if g.ResolverRoute == nil ||
		g.ResolverRoute.ConsumerVPCUID != resolver.ConsumerVPCUID ||
		g.ResolverRoute.Host != resolver.Host ||
		!g.ResolverRoute.NotAfter.Equal(&resolver.NotAfter) {
		t.Fatalf("resolver route missing from authorized grant: %+v", g.ResolverRoute)
	}
	if g.Prefix.String() != resource.Status.Prefix || !g.NotAfter.Equal(f.deadline()) || len(g.Routes) != 1 {
		t.Fatalf("grant %+v for status %+v, want deadline %v", g, resource.Status, f.deadline())
	}
	stale := f.req(newToken(t, key, f.clock()), vpcSelector, "nonceK0000000002")
	stale.Authority, stale.EndpointRef = vectorHost, f.endpointRef

	t.Run("refresh outlives the token", func(t *testing.T) {
		for range 10 {
			f.advance(20 * time.Second)
			r, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
			if err != nil || !r.NotAfter.Equal(f.deadline()) {
				t.Fatalf("Refresh at %v = %+v, %v", f.clock(), r, err)
			}
		}
		stale.Issued = f.clock()
		_, err := f.auth.Authorize(ctx, podA, stale)
		expectErr(t, "Authorize with an expired token", err, connectip.ErrUnauthenticated)
	})
	t.Run("a route change reaches the session", func(t *testing.T) {
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.Routes = []string{changedRoute}
		})
		r, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		if err != nil || len(r.Routes) != 1 || r.Routes[0].String() != changedRoute {
			t.Fatalf("Refresh after a route change = %+v, %v", r, err)
		}
	})
	t.Run("disable ends it", func(t *testing.T) {
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a disabled key", err, connectip.ErrForbidden)
		if s := f.service(g); s == nil || !retired(s) {
			t.Fatal("the disabled key's authorization was not retired")
		}
		_, err = authorize("nonceK0000000003")
		expectErr(t, "Authorize of a disabled key", err, connectip.ErrUnauthenticated)
	})
	t.Run("reenabling admits a fresh token with the same /96", func(t *testing.T) {
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = true })
		previous := g
		var err error
		g, err = authorize("nonceK0000000004")
		if err != nil || g.Prefix != previous.Prefix || g.Revision == previous.Revision {
			t.Fatalf("Authorize after reenabling = %+v, %v", g, err)
		}
	})
	t.Run("a rival for the same key, endpoint and VPC keeps no session alive", func(t *testing.T) {
		rival := authorizedKey("rival", "", publicHex(key))
		f.create(rival)
		f.sync()
		f.wantReason(rival, ReasonKeyConflict)
		if _, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service); err != nil {
			t.Fatalf("Refresh with a rival present = %v", err)
		}
		// Disabling the owner ends its session; the rival takes the record
		// over under a new revision, with the same /96.
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a disabled owner's session", err, connectip.ErrForbidden)
		f.wantReason(resource, ReasonDisabled)
		f.wantReason(rival, ReasonAuthorized)
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		previous := g
		g, err = authorize("nonceK0000000005")
		if err != nil || g.Prefix != previous.Prefix || g.Revision == previous.Revision {
			t.Fatalf("Authorize after the rival took over = %+v, %v", g, err)
		}
		// Deleting the owner ends its session; the other resource takes
		// over again.
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = true })
		f.wantReason(resource, ReasonKeyConflict)
		if err := f.admin.Delete(ctx, rival); err != nil {
			t.Fatal(err)
		}
		f.sync()
		_, err = f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a deleted owner's session", err, connectip.ErrForbidden)
		f.wantReason(resource, ReasonAuthorized)
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		previous = g
		g, err = authorize("nonceK0000000006")
		if err != nil || g.Prefix != previous.Prefix || g.Revision == previous.Revision {
			t.Fatalf("Authorize after the takeover = %+v, %v", g, err)
		}
	})
	t.Run("delete ends it", func(t *testing.T) {
		if err := f.admin.Delete(ctx, resource); err != nil {
			t.Fatal(err)
		}
		f.sync()
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a deleted key", err, connectip.ErrForbidden)
		_, err = authorize("nonceK0000000007")
		expectErr(t, "Authorize of a deleted key", err, connectip.ErrUnauthenticated)
	})
	t.Run("the API refuses malformed resources", func(t *testing.T) {
		for name, mutate := range map[string]func(*galacticv1alpha1.MASQUEAuthorizedKey){
			"uppercase key": func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
				k.Spec.PublicKey = strings.ToUpper(k.Spec.PublicKey)
			},
			"IPv4 route":     func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Routes = []string{"10.0.0.0/8"} },
			"unmasked route": func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Routes = []string{"fd20::1/64"} },
		} {
			bad := authorizedKey("bad", "", publicHex(seededKey(9)))
			mutate(bad)
			if err := f.admin.Create(ctx, bad); err == nil {
				t.Errorf("%s accepted", name)
				_ = f.admin.Delete(ctx, bad)
			}
		}
		immutable := authorizedKey("immutable", "", publicHex(seededKey(10)))
		f.create(immutable)
		immutable.Spec.PublicKey = publicHex(seededKey(11))
		if err := f.admin.Update(ctx, immutable); err == nil {
			t.Error("public key changed in place")
		}
	})
	if strings.Contains(f.logs.String(), KeyTokenPrefix) {
		t.Fatal("a key token appears in the authority's logs")
	}
}

// TestAuthorizedKeyOverHTTPS checks the provider's Client passes the request
// host with a key token, and that the token admits only for it.
func TestAuthorizedKeyOverHTTPS(t *testing.T) {
	f := startKeyFixture(t)
	ctx := connectip.WithEndpoint(context.Background(), *f.endpointRef)
	key := vectorKey()
	f.create(authorizedKey("key", "", publicHex(key)))
	f.sync()
	reviewer := tokenReviewer{"pod-a-token": {Username: providerUser,
		Extra: map[string]authenticationv1.ExtraValue{admission.PodUIDExtra: {testPodA}}}}
	logs := &syncBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.auth.Log = log
	ts := httptest.NewUnstartedServer((&Server{Authority: f.auth, Reviewer: reviewer, Log: log}).Handler())
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	defer ts.Close()
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	ca := pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("pod-a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Client{Reader: f.admin, URL: ts.URL, TokenFile: tokenFile, CAFile: caFile, Now: f.clock}

	token := newToken(t, key, f.clock())
	if _, err := c.Authorize(connectip.WithRequestHost(ctx, "other.example.com:443"), token,
		vpcSelector); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("token sent to another gateway = %v", err)
	}
	if _, err := c.Authorize(ctx, token, vpcSelector); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("token without a request host = %v", err)
	}
	g, err := c.Authorize(connectip.WithRequestHost(ctx, gatewayAuthority), token, vpcSelector)
	if err != nil || g.Prefix.Bits() != 96 || g.EndpointRef == nil || *g.EndpointRef != *f.endpointRef {
		t.Fatalf("Authorize = %+v, %v", g, err)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatal("the key token appears in the server's logs")
	}
}

// authorityUser is the user the authority's ServiceAccount authenticates as.
const authorityUser = "system:serviceaccount:" + testNS + ":masque-authority"

// applyManifest creates the RBAC and admission policy objects of a
// config/masque manifest.
func (f *keyFixture) applyManifest(name string) {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "config", "masque", name))
	if err != nil {
		f.t.Fatal(err)
	}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for {
		var object unstructured.Unstructured
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			f.t.Fatal(err)
		}
		if len(object.Object) == 0 {
			continue
		}
		f.create(&object)
	}
}

// as returns a client that authenticates as user.
func (f *keyFixture) as(user string) client.Client {
	f.t.Helper()
	cfg := rest.CopyConfig(f.cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user,
		Groups: []string{"system:authenticated", "system:serviceaccounts"}}
	c, err := client.New(cfg, client.Options{Scheme: testScheme()})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// eventually retries check until it returns nil or 10 s pass, since RBAC
// and admission policies take effect asynchronously.
func eventually(t *testing.T, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestAuthorizedKeyAccess runs the controller as the authority's
// ServiceAccount under config/masque's RBAC and status admission policy. A
// VPC in a namespace without the authority's tenant binding yields no
// grant, and only the authority may write the resource's status.
func TestAuthorizedKeyAccess(t *testing.T) {
	f := startKeyFixture(t)
	ctx := context.Background()
	f.applyManifest("rbac.yaml")
	f.applyManifest("authorized-key-status-policy.yaml")
	key := publicHex(vectorKey())
	resource := authorizedKey("key", "", key)
	resource.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Egress: allowPrivate("out")}
	f.create(resource)

	t.Run("only the authority writes status", func(t *testing.T) {
		eventually(t, "status write by a cluster admin", func() error {
			probe := resource.DeepCopy()
			probe.Status.ObservedGeneration = 7
			err := f.admin.Status().Update(ctx, probe, client.DryRunAll)
			if err != nil && strings.Contains(err.Error(), "only the MASQUE grant authority writes authorized key status") {
				return nil
			}
			return fmt.Errorf("want the admission policy's denial, got %w", err)
		})
		f.create(&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: "writer"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "masque-authorized-key-writer"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: "writer"}},
		})
		writer := f.as("writer")
		eventually(t, "spec write by the writer", func() error {
			probe := resource.DeepCopy()
			probe.Spec.Routes = []string{changedRoute}
			return writer.Update(ctx, probe, client.DryRunAll)
		})
		probe := resource.DeepCopy()
		probe.Status.ObservedGeneration = 7
		if err := writer.Status().Update(ctx, probe); err == nil {
			t.Fatal("the writer wrote status")
		}
	})

	authority := f.as(authorityUser)
	f.ctl.Client = authority
	t.Run("an unbound tenant namespace yields no grant", func(t *testing.T) {
		// Wait for the authority's own Role, so the refusal below is the
		// tenant namespace's.
		eventually(t, "the authority's Role", func() error {
			return authority.List(ctx, &galacticv1alpha1.MASQUEAuthorizedKeyList{}, client.InNamespace(testNS))
		})
		err := f.ctl.Sync(ctx)
		if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), `"vpcs"`) ||
			!strings.Contains(err.Error(), `namespace "`+tenantNS+`"`) {
			t.Fatalf("Sync without a tenant binding = %v, want the VPC read forbidden", err)
		}
		if records := f.keyRecords(); len(records) != 0 {
			t.Fatalf("records without a tenant binding: %v", records)
		}
		var cur galacticv1alpha1.MASQUEAuthorizedKey
		if err := f.admin.Get(ctx, client.ObjectKeyFromObject(resource), &cur); err != nil {
			t.Fatal(err)
		}
		if meta.IsStatusConditionTrue(cur.Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition) ||
			cur.Status.Prefix != "" {
			t.Fatalf("status without a tenant binding %+v", cur.Status)
		}
	})
	t.Run("the tenant binding admits it and the authority writes status", func(t *testing.T) {
		f.create(&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "masque-authority-tenant"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "masque-authority-tenant"},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: testNS, Name: "masque-authority"}},
		})
		eventually(t, "Sync with a tenant binding", func() error { return f.ctl.Sync(ctx) })
		f.wantReason(resource, ReasonAuthorized)
		if records := f.keyRecords(); len(records) != 1 || records[0].PublicKey != key {
			t.Fatalf("records with a tenant binding: %+v", records)
		}
	})
}

// keyRecords returns the key-bound records of the authority namespace.
func (f *keyFixture) keyRecords() []*Record {
	f.t.Helper()
	var secrets corev1.SecretList
	if err := f.admin.List(context.Background(), &secrets, client.InNamespace(testNS),
		client.MatchingLabels{LabelGrant: yes}); err != nil {
		f.t.Fatal(err)
	}
	var out []*Record
	for i := range secrets.Items {
		if r, err := decodeRecord(&secrets.Items[i]); err == nil && r.PublicKey != "" {
			out = append(out, r)
		}
	}
	return out
}

// TestAssignedRangesSession authorizes a key whose writer assigned its
// ranges: the grant and its EdgeService carry them, and the API refuses a
// prefix without a pool.
func TestAssignedRangesSession(t *testing.T) { //nolint:gocyclo // one ordered scenario over one API server
	f := startKeyFixture(t)
	ctx := context.Background()
	key := vectorKey()
	resource := assign(authorizedKey("assigned", "", publicHex(key)), assignedPrefix, assignedPool)
	resource.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{
		Ingress: allowPrivate("in"), Egress: allowPrivate("out")}
	f.create(resource)
	f.sync()
	f.wantReason(resource, ReasonAuthorized)
	req := f.req(newToken(t, key, f.clock()), vpcSelector, "nonceA0000000001")
	req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
	g, err := f.auth.Authorize(ctx, podID(testPodA), req)
	if err != nil {
		t.Fatal(err)
	}
	s := f.service(g)
	if g.Prefix.String() != assignedPrefix || s == nil || len(s.Spec.Prefixes) != 1 ||
		s.Spec.Prefixes[0] != assignedPrefix || s.Spec.ClientPool != assignedPool {
		t.Fatalf("grant %+v, service %+v", g, s)
	}
	if p := s.Spec.TrafficPolicy; p == nil || p.IngressPolicyRef == nil || p.EgressPolicyRef == nil ||
		p.IngressPolicyRef.Name != PolicyName(g.Connector, policyIngress) ||
		p.EgressPolicyRef.Name != PolicyName(g.Connector, policyEgress) {
		t.Fatalf("service traffic policy %+v", s.Spec.TrafficPolicy)
	}
	var written galacticv1alpha1.TrafficPolicy
	if err := f.admin.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: PolicyName(g.Connector, policyEgress)},
		&written); err != nil || written.Spec.Rules[0].Name != "out" {
		t.Fatalf("egress policy %+v, %v", written, err)
	}
	if _, err := f.auth.Refresh(ctx, podID(testPodA), g.Authorization, g.Revision, g.Service); err != nil {
		t.Fatalf("Refresh = %v", err)
	}
	for name, half := range map[string]*galacticv1alpha1.MASQUEAuthorizedKey{
		"a prefix without a clientPool": assign(authorizedKey("half", "", publicHex(seededKey(11))), assignedPrefix, ""),
		"a clientPool without a prefix": assign(authorizedKey("half", "", publicHex(seededKey(11))), "", assignedPool),
	} {
		if err := f.admin.Create(ctx, half); err == nil {
			t.Fatalf("the API accepted %s", name)
		}
	}
	for name, clear := range map[string]func(*galacticv1alpha1.MASQUEAuthorizedKey){
		"the clientPool": func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.ClientPool = "" },
		"the prefix":     func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = "" },
	} {
		var cur galacticv1alpha1.MASQUEAuthorizedKey
		if err := f.admin.Get(ctx, client.ObjectKeyFromObject(resource), &cur); err != nil {
			t.Fatal(err)
		}
		clear(&cur)
		if err := f.admin.Update(ctx, &cur); err == nil {
			t.Fatalf("the API accepted an update clearing only %s", name)
		}
	}

	t.Run("freed ranges wait for the session that carried them", func(t *testing.T) {
		if err := f.admin.Delete(ctx, resource); err != nil {
			t.Fatal(err)
		}
		next := seededKey(12)
		// The same pool behind another /96: core refuses overlapping
		// granted prefixes, so only the authority keeps the pools apart.
		heir := assign(authorizedKey("heir", "", publicHex(next)), freePrefix, assignedPool)
		f.create(heir)
		f.sync()
		f.wantReason(heir, ReasonAuthorized)
		again := func(nonce string) error {
			req := f.req(newToken(t, next, f.clock()), vpcSelector, nonce)
			req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
			_, err := f.auth.Authorize(ctx, podID(testPodB), req)
			return err
		}
		var retry *connectip.RetryAfterError
		if err := again("nonceB0000000001"); !errors.Is(err, connectip.ErrReleasePending) || !errors.As(err, &retry) {
			t.Fatalf("Authorize over a live session's pool = %v, want ErrReleasePending", err)
		}
		if s := f.service(g); s == nil || retired(s) {
			t.Fatalf("the earlier session was touched: %+v", s)
		}
		if err := f.auth.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if err := again("nonceB0000000002"); !errors.Is(err, connectip.ErrReleasePending) {
			t.Fatalf("Authorize while the retired session is kept = %v, want ErrReleasePending", err)
		}
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		if err := f.auth.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if err := again("nonceB0000000003"); err != nil {
			t.Fatalf("Authorize once the earlier session is gone = %v", err)
		}
	})
	t.Run("a session created meanwhile for the same pool wins", func(t *testing.T) {
		// A rival service appears between Authorize's check and its own
		// create, as one issued by a concurrent call would.
		third := seededKey(13)
		late := assign(authorizedKey("late", "", publicHex(third)), "fd20:a1b:2c3d:20:0:b::/96",
			"fd20:a1b:2c3d:20:0:c::/96")
		f.create(late)
		f.sync()
		f.wantReason(late, ReasonAuthorized)
		whole := f.auth.Client
		f.auth.Client = &rivalClient{Client: whole, t: t, rival: &galacticv1alpha1.EdgeService{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "rival"},
			Spec: galacticv1alpha1.EdgeServiceSpec{
				ProviderRef:  galacticv1alpha1.EdgeProviderReference{Name: testProvider},
				VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: vpcName, UID: string(f.vpc.UID)},
				Capabilities: []string{packetAccess, prefixReachability},
				Prefixes:     []string{"fd20:a1b:2c3d:20:0:d::/96"}, ClientPool: "fd20:a1b:2c3d:20:0:c::/96",
				ValidUntil: &metav1.Time{Time: f.clock().Add(time.Minute)},
			}}}
		defer func() { f.auth.Client = whole }()
		req := f.req(newToken(t, third, f.clock()), vpcSelector, "nonceC0000000001")
		req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
		if _, err := f.auth.Authorize(ctx, podID(testPodA), req); !errors.Is(err, connectip.ErrReleasePending) {
			t.Fatalf("Authorize beside a rival created meanwhile = %v, want ErrReleasePending", err)
		}
		id := KeyGrantID(publicHex(third), string(f.vpc.UID), testCell, f.endpointRef.Name)
		var s galacticv1alpha1.EdgeService
		if err := f.admin.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: ServiceName(id)}, &s); err != nil {
			t.Fatal(err)
		}
		if !retired(&s) {
			t.Fatalf("the later service stayed live beside its rival: %+v", s)
		}
	})
	rivalOf := func(name, prefix, pool string) *galacticv1alpha1.EdgeService {
		return &galacticv1alpha1.EdgeService{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: name},
			Spec: galacticv1alpha1.EdgeServiceSpec{
				ProviderRef:  galacticv1alpha1.EdgeProviderReference{Name: testProvider},
				VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: vpcName, UID: string(f.vpc.UID)},
				Capabilities: []string{packetAccess, prefixReachability},
				Prefixes:     []string{prefix}, ClientPool: pool,
				ValidUntil: &metav1.Time{Time: f.clock().Add(time.Minute)},
			}}
	}
	authorizeAs := func(key ed25519.PrivateKey, nonce string) (Grant, error) {
		req := f.req(newToken(t, key, f.clock()), vpcSelector, nonce)
		req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
		return f.auth.Authorize(ctx, podID(testPodA), req)
	}
	t.Run("a service that lost the check and could not be retired is never granted", func(t *testing.T) {
		fourth := seededKey(14)
		stuck := assign(authorizedKey("stuck", "", publicHex(fourth)), "fd20:a1b:2c3d:20:0:e::/96",
			"fd20:a1b:2c3d:20:0:f::/96")
		f.create(stuck)
		f.sync()
		f.wantReason(stuck, ReasonAuthorized)
		whole := f.auth.Client
		failing := &rivalClient{Client: whole, t: t, failRetire: true,
			rival: rivalOf("rival-two", "fd20:a1b:2c3d:20:0:10::/96", "fd20:a1b:2c3d:20:0:f::/96")}
		f.auth.Client = failing
		defer func() { f.auth.Client = whole }()
		if _, err := authorizeAs(fourth, "nonceD0000000001"); !errors.Is(err, connectip.ErrReleasePending) {
			t.Fatalf("Authorize beside a rival created meanwhile = %v, want ErrReleasePending", err)
		}
		if failing.retireFails == 0 {
			t.Fatal("the lost service's retirement was not attempted")
		}
		id := KeyGrantID(publicHex(fourth), string(f.vpc.UID), testCell, f.endpointRef.Name)
		var s galacticv1alpha1.EdgeService
		if err := f.admin.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: ServiceName(id)}, &s); err != nil {
			t.Fatal(err)
		}
		if retired(&s) || validReceipt(&s) {
			t.Fatalf("the lost service: retired %v, receipt bound %v; want neither", retired(&s), validReceipt(&s))
		}
		for _, nonce := range []string{"nonceD0000000001", "nonceD0000000002"} {
			if g, err := authorizeAs(fourth, nonce); err == nil {
				t.Fatalf("a retry with nonce %s was granted %+v beside the rival", nonce, g)
			}
		}
	})
	t.Run("a receipt write that meets a conflict is retried", func(t *testing.T) {
		fifth := seededKey(15)
		busy := assign(authorizedKey("busy", "", publicHex(fifth)), "fd20:a1b:2c3d:20:0:11::/96",
			"fd20:a1b:2c3d:20:0:12::/96")
		f.create(busy)
		f.sync()
		f.wantReason(busy, ReasonAuthorized)
		whole := f.auth.Client
		touching := &rivalClient{Client: whole, t: t, touch: true}
		f.auth.Client = touching
		defer func() { f.auth.Client = whole }()
		g, err := authorizeAs(fifth, "nonceE0000000001")
		if err != nil || touching.touch {
			t.Fatalf("Authorize across a conflicting receipt write = %v (conflict forced: %v)", err, !touching.touch)
		}
		if s := f.service(g); s == nil || !activeReceipt(s) {
			t.Fatalf("service after a retried receipt write %+v", s)
		}
	})
}

// rivalClient creates rival just before the first EdgeService it is asked to
// create. With failRetire it fails every update that retires an EdgeService,
// and with touch it changes an EdgeService once, just before the first
// update of it, so that update meets a conflict.
type rivalClient struct {
	client.Client
	t           *testing.T
	rival       *galacticv1alpha1.EdgeService
	failRetire  bool
	touch       bool
	retireFails int
}

func (c *rivalClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if _, ok := obj.(*galacticv1alpha1.EdgeService); ok && c.rival != nil {
		if err := c.Client.Create(ctx, c.rival); err != nil {
			c.t.Fatal(err)
		}
		c.rival = nil
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *rivalClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	s, ok := obj.(*galacticv1alpha1.EdgeService)
	switch {
	case ok && c.failRetire && retired(s):
		c.retireFails++
		return errors.New("retire refused")
	case ok && c.touch:
		c.touch = false
		var cur galacticv1alpha1.EdgeService
		if err := c.Get(ctx, client.ObjectKeyFromObject(s), &cur); err != nil {
			c.t.Fatal(err)
		}
		cur.Labels["test.example.com/touched"] = yes
		if err := c.Client.Update(ctx, &cur); err != nil {
			c.t.Fatal(err)
		}
	}
	return c.Client.Update(ctx, obj, opts...)
}
