// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

func TestNewRefusesUnusableNetworks(t *testing.T) {
	cases := map[string]func(*Network){
		"NoNamespace":    func(n *Network) { n.VPC = "default" },
		"NoVPCUID":       func(n *Network) { n.VPCUID = "" },
		"NoServiceUID":   func(n *Network) { n.Service.UID = "" },
		"AnIPv4Pool":     func(n *Network) { n.Pool = netip.MustParsePrefix("10.0.0.0/8") },
		"APoolTooSmall":  func(n *Network) { n.Pool = netip.MustParsePrefix("fd0d:1::/113") },
		"AnUnmaskedPool": func(n *Network) { n.Pool = netip.MustParsePrefix("fd0d:1::1/64") },
		"AnInvalidPool":  func(n *Network) { n.Pool = netip.Prefix{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			n := testNetwork()
			mutate(&n)
			if _, err := New([]Network{n}, Options{}); err == nil {
				t.Fatal("New accepted an unusable network")
			}
		})
	}
	if _, err := New([]Network{testNetwork(), testNetwork()}, Options{}); err == nil {
		t.Fatal("New accepted a network listed twice")
	}
}

func TestAuthorizeIssuesAGrant(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	pool := netip.MustParsePrefix(testPool)
	switch {
	case !strings.HasPrefix(g.Connector, "wi-"):
		t.Errorf("connector %q", g.Connector)
	case g.Principal != testIssuer+" "+testSubject:
		t.Errorf("principal %q", g.Principal)
	case g.VPC != testVPC || g.VPCUID != testVPCUID || g.VPCID != testVPCID:
		t.Errorf("VPC %q, %q, %q", g.VPC, g.VPCUID, g.VPCID)
	case g.Service != testNetwork().Service:
		t.Errorf("service %+v", g.Service)
	case g.Prefix.Bits() != 112 || g.Prefix != g.Prefix.Masked() || !pool.Contains(g.Prefix.Addr()):
		t.Errorf("prefix %s, want a /112 in %s", g.Prefix, pool)
	case !reflect.DeepEqual(g.Routes, []netip.Prefix{netip.MustParsePrefix(testRoute)}):
		t.Errorf("routes %v", g.Routes)
	case !g.NotAfter.Equal(testNow.Add(testLifetime)):
		t.Errorf("deadline %s, want the token's expiry", g.NotAfter)
	case !Owns(g) || g.Revision != 1:
		t.Errorf("authorization %q, revision %d", g.Authorization, g.Revision)
	case g.EndpointRef != nil:
		t.Errorf("endpoint %+v, want none for a request that came through none", *g.EndpointRef)
	case !g.SingleRequest:
		t.Error("a bearer token's grant would be kept for a reconnect that can't take it over")
	}
	if Owns(masque.Grant{Authorization: testAuthorizationID}) {
		t.Error("Owns claimed a grant authority's grant")
	}
}

// On a managed endpoint the adapter refuses a grant that doesn't name the
// request's endpoint, so a grant names it, and keeps it at every refresh.
func TestAGrantNamesTheRequestsManagedEndpoint(t *testing.T) {
	f := newFixture(t)
	endpoint := galacticv1alpha1.MASQUEEndpointReference{Namespace: "masque-system", Name: "shared"}
	ctx := connectip.WithEndpoint(hostContext(), endpoint)
	g, err := f.a.Authorize(ctx, f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if g.EndpointRef == nil || *g.EndpointRef != endpoint {
		t.Fatalf("endpoint %v, want %+v", g.EndpointRef, endpoint)
	}
	if !masque.SameEndpoint(connectip.EndpointFromContext(ctx), g.EndpointRef) {
		t.Fatal("the adapter would refuse the grant: its endpoint isn't the request's")
	}
	f.now = testNow.Add(time.Minute)
	r, err := f.a.Refresh(hostContext(), g)
	if err != nil || !reflect.DeepEqual(r, g) {
		t.Fatalf("Refresh = %+v, %v; want the grant unchanged, its endpoint included", r, err)
	}
}

func TestAuthorizeRefuses(t *testing.T) {
	f := newFixture(t)
	unconfigured, err := New([]Network{testNetwork()}, Options{Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	unsynced, err := New(nil, Options{Now: func() time.Time { return testNow }, Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	unlisted := newFixture(t)
	unlisted.setConfig(testNow.Add(-time.Minute), false)
	noRule := newFixture(t)
	noRule.setConfig(testNow.Add(-time.Minute), true)
	spent := f.token("spent")
	if _, err := f.a.Authorize(hostContext(), spent, testVPC); err != nil {
		t.Fatalf("first Authorize: %v", err)
	}

	cases := []struct {
		name   string
		a      *Authorizer
		token  string
		vpc    string
		want   error
		reason string
	}{
		{"AnotherVPC", f.a, f.token("a"), testNamespace + "/other", connectip.ErrForbidden, ""},
		{"NotAToken", f.a, "not-a-token", testVPC, connectip.ErrUnauthenticated, "malformed"},
		{"AnUnlistedIssuer", unlisted.a, f.token("b"), testVPC, connectip.ErrUnauthenticated, "unknown_issuer"},
		{"NoRuleForTheIssuer", noRule.a, noRule.token("d"), testVPC, connectip.ErrForbidden, "no_matching_rule"},
		// Held by a live session: retryable, since the ID is released when
		// that session ends.
		{"ATokenUsedTwice", f.a, spent, testVPC, nil, reasonReused},
		{"NoConfiguration", unconfigured, f.token("c"), testVPC, nil, reasonNoConfig},
		{"NetworksNotKnownYet", unsynced, f.token("e"), testVPC, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.a.Authorize(hostContext(), tc.token, tc.vpc)
			if err == nil {
				t.Fatal("Authorize admitted the request")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (errors.Is(err, connectip.ErrUnauthenticated) || errors.Is(err, connectip.ErrForbidden)) {
				t.Errorf("error = %v, want a retryable error", err)
			}
			// A retryable refusal says when to retry; a refused credential never
			// does.
			retry, isRetry := errors.AsType[*connectip.RetryAfterError](err)
			// A missing configuration, like a stale one, waits for a new render.
			wantAfter := retryAfter
			if tc.reason == reasonNoConfig {
				wantAfter = retryAfterUnavailable
			}
			if tc.want == nil && (!isRetry || retry.After != wantAfter) {
				t.Errorf("error = %v, want Retry-After %s", err, wantAfter)
			}
			if tc.want != nil && isRetry {
				t.Errorf("error = %v carries Retry-After, want none for a refused credential", err)
			}
			var refusal workloadidentity.RefusalError
			if tc.reason != "" && (!errors.As(err, &refusal) || refusal.Reason != tc.reason) {
				t.Errorf("error = %v, want the reason %s in its chain", err, tc.reason)
			}
		})
	}
}

func TestRefreshKeepsTheGrantUntilItsIssuerLeaves(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.now = testNow.Add(time.Minute)
	r, err := f.a.Refresh(hostContext(), g)
	if err != nil || !reflect.DeepEqual(r, g) {
		t.Fatalf("Refresh = %+v, %v; want the grant unchanged", r, err)
	}

	// A stale configuration ends nothing: sessions run to their deadlines.
	f.now = testNow.Add(90 * time.Minute)
	if _, err := f.a.Refresh(hostContext(), g); err != nil {
		t.Fatalf("Refresh against a stale configuration: %v", err)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("late"), testVPC); err == nil ||
		errors.Is(err, connectip.ErrUnauthenticated) || errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize against a stale configuration: %v, want a retryable error", err)
	}

	f.setConfig(f.now, true, testRoute, testOther)
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Refresh after the routes changed: %v, want forbidden", err)
	}
	// That refusal retired the session, so another one sees its issuer leave.
	other, err := f.a.Authorize(hostContext(), f.token("two"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.setConfig(f.now, false)
	if _, err := f.a.Refresh(hostContext(), other); !errors.Is(err, connectip.ErrUnauthenticated) ||
		strings.Contains(err.Error(), "retired") {
		t.Fatalf("Refresh after the issuer left: %v, want unauthenticated for that reason", err)
	}
}

func TestRefreshEndsAtTheTokensExpiry(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.setConfig(testNow.Add(testLifetime), true, testRoute)
	f.now = g.NotAfter
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Refresh at the deadline: %v, want unauthenticated", err)
	}
}

func TestRetireQuarantinesThePrefix(t *testing.T) {
	f := newFixture(t)
	ids := []string{"a", "b", "c", "d"}
	grants := make([]masque.Grant, 0, len(ids))
	for _, id := range ids {
		g, err := f.a.Authorize(hostContext(), f.token(id), testVPC)
		if err != nil {
			t.Fatalf("Authorize %s: %v", id, err)
		}
		grants = append(grants, g)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("e"), testVPC); err == nil {
		t.Fatal("Authorize admitted a fifth session into a pool of four")
	}
	if err := f.a.Retire(hostContext(), grants[0]); err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if err := f.a.Retire(hostContext(), grants[0]); err != nil {
		t.Fatalf("a second Retire: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), grants[0]); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Refresh of a retired grant: %v, want unauthenticated", err)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("f"), testVPC); err == nil {
		t.Fatal("Authorize reused a /112 still in quarantine")
	}
	f.now = f.now.Add(DefaultQuarantine + time.Second)
	g, err := f.a.Authorize(hostContext(), f.token("g"), testVPC)
	if err != nil {
		t.Fatalf("Authorize after the quarantine: %v", err)
	}
	if g.Prefix != grants[0].Prefix {
		t.Fatalf("prefix %s, want the retired %s", g.Prefix, grants[0].Prefix)
	}
}

func TestSetConfigRefusesAnotherNetwork(t *testing.T) {
	f := newFixture(t)
	if err := f.a.SetConfig(nil); err == nil {
		t.Fatal("SetConfig accepted nil")
	}
	other, err := New([]Network{{
		VPC: testNamespace + "/" + testVPCName, VPCUID: "another-uid", VPCID: testRecreatedVPCID,
		Service: testNetwork().Service, Pool: netip.MustParsePrefix(testPool),
	}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	f.a.mu.Lock()
	cfg := f.a.networks[testVPC].cfg
	f.a.mu.Unlock()
	if err := other.SetConfig(cfg); err == nil {
		t.Fatal("SetConfig accepted a configuration for a network with another UID")
	}
}

func TestNetworksComeAndGo(t *testing.T) {
	f := newFixture(t)
	empty, err := New(nil, Options{Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatalf("New with no networks: %v", err)
	}
	if _, err := empty.Authorize(hostContext(), f.token("a"), testVPC); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize before any network: %v, want forbidden", err)
	}

	g, err := f.a.Authorize(hostContext(), f.token("b"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	// A new pool prefix keeps the /112s still in use.
	moved := testNetwork()
	moved.Pool = netip.MustParsePrefix("fd0d:1:0:1::/109")
	if err := f.a.SetNetwork(moved); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	other, err := f.a.Authorize(hostContext(), f.token("c"), testVPC)
	if err != nil {
		t.Fatalf("Authorize after the pool moved: %v", err)
	}
	if other.Prefix == g.Prefix || !moved.Pool.Contains(other.Prefix.Addr()) {
		t.Fatalf("prefix %s after the pool moved; in use: %s", other.Prefix, g.Prefix)
	}

	f.a.RemoveNetwork(testVPC)
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Refresh after the network was removed: %v, want unauthenticated (retired)", err)
	}
	if err := f.a.Retire(hostContext(), g); err != nil {
		t.Fatalf("Retire after the network was removed: %v", err)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("d"), testVPC); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize after the network was removed: %v, want forbidden", err)
	}
	if err := f.a.SetNetwork(Network{VPC: "no-slash"}); err == nil {
		t.Fatal("SetNetwork accepted an unusable network")
	}
}

func TestARemovedNetworksSessionsNeverReachItsNextIncarnation(t *testing.T) {
	f := newFixture(t)
	old, err := f.a.Authorize(hostContext(), f.token("old"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.a.RemoveNetwork(testVPC)
	if err := f.a.SetNetwork(testNetwork()); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), old); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Refresh of the earlier incarnation's session: %v, want unauthenticated", err)
	}
	fresh, err := f.a.Authorize(hostContext(), f.token("fresh"), testVPC)
	if err != nil {
		t.Fatalf("Authorize in the new incarnation: %v", err)
	}
	if fresh.Prefix == old.Prefix {
		t.Fatalf("the new incarnation handed out %s, still in quarantine", old.Prefix)
	}
	if err := f.a.Retire(hostContext(), old); err != nil {
		t.Fatalf("Retire of the earlier session: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), fresh); err != nil {
		t.Fatalf("Refresh of the new session after the old one's Retire: %v", err)
	}
	f.a.mu.Lock()
	_, inUse := f.a.networks[testVPC].pool.inUse[fresh.Prefix]
	f.a.mu.Unlock()
	if !inUse {
		t.Fatal("the earlier session's Retire freed the new session's /112")
	}
}

func TestRefreshEndsTheSessionsOfARecreatedNetwork(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	recreated := testNetwork()
	recreated.Service.UID = testRecreatedServiceUID
	if err := f.a.SetNetwork(recreated); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Refresh after the EdgeService was re-created: %v, want forbidden", err)
	}
}

// TestARecreatedVPCAdmitsNothingUntilItsOwnConfigurationArrives checks that a
// VPC deleted and re-created under the same name never inherits its
// predecessor's configuration or sessions.
func TestARecreatedVPCAdmitsNothingUntilItsOwnConfigurationArrives(t *testing.T) {
	f := newFixture(t)
	before, err := f.a.Authorize(hostContext(), f.token("before"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	recreated := testNetwork()
	recreated.VPCUID, recreated.Service.UID = testRecreatedVPCUID, testRecreatedServiceUID
	if err := f.a.SetNetwork(recreated); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), before); err == nil {
		t.Fatal("the earlier VPC's session was refreshed after the VPC was re-created")
	}
	_, err = f.a.Authorize(hostContext(), f.token("early"), testVPC)
	_, retry := errors.AsType[*connectip.RetryAfterError](err)
	if !retry || !strings.Contains(err.Error(), reasonNoConfig) {
		t.Fatalf("Authorize before the new VPC's configuration: %v, want retryable %s", err, reasonNoConfig)
	}
	if err := f.a.SetConfig(f.configFor(testVPCUID, 1)); err == nil {
		t.Fatal("SetConfig accepted the earlier VPC's configuration for the re-created one")
	}
	if err := f.a.SetConfig(f.configFor(testRecreatedVPCUID, 2)); err != nil {
		t.Fatalf("SetConfig of the new VPC's configuration: %v", err)
	}
	g, err := f.a.Authorize(hostContext(), f.token("after"), testVPC)
	if err != nil {
		t.Fatalf("Authorize with the new VPC's configuration: %v", err)
	}
	if g.VPCUID != testRecreatedVPCUID || g.Revision != 2 {
		t.Fatalf("grant for VPC UID %s at revision %d, want %s at 2", g.VPCUID, g.Revision, testRecreatedVPCUID)
	}
}

func TestSetConfigRefusesAConfigurationWithoutANetworkUID(t *testing.T) {
	f := newFixture(t)
	cfg := f.configFor(testVPCUID, 1)
	cfg.Network.UID = ""
	if err := f.a.SetConfig(cfg); err == nil {
		t.Fatal("SetConfig accepted a configuration that names no network UID")
	}
}

// TestAdmissionNeverMixesVPCIncarnations re-creates a VPC over and over while
// requests are admitted: every grant pairs an incarnation with that
// incarnation's own configuration.
func TestAdmissionNeverMixesVPCIncarnations(t *testing.T) {
	f := newFixture(t)
	incarnations := []struct {
		network  Network
		revision int
	}{{testNetwork(), 1}, {testNetwork(), 2}}
	incarnations[1].network.VPCUID, incarnations[1].network.Service.UID = testRecreatedVPCUID, testRecreatedServiceUID
	configs := []*workloadidentity.Config{
		f.configFor(incarnations[0].network.VPCUID, 1), f.configFor(incarnations[1].network.VPCUID, 2),
	}
	for i := range incarnations {
		incarnations[i].network.Pool = netip.MustParsePrefix("fd0d:1:0:1::/80")
	}
	done := make(chan struct{})
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				g, err := f.a.Authorize(hostContext(), f.token(fmt.Sprintf("w%d-%d", w, i)), testVPC)
				if err != nil {
					continue
				}
				admitted.Add(1)
				want := map[string]int64{incarnations[0].network.VPCUID: 1, incarnations[1].network.VPCUID: 2}
				if rev, ok := want[g.VPCUID]; !ok || g.Revision != rev {
					t.Errorf("grant for VPC UID %s at revision %d mixes incarnations", g.VPCUID, g.Revision)
				}
			}
		})
	}
	// Re-create the VPC at least 400 times, and until requests have been
	// admitted on both sides of re-creations, pausing now and then so they get
	// through.
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; (i < 400 || admitted.Load() < 50) && time.Now().Before(deadline); i++ {
		k := i % 2
		if err := f.a.SetNetwork(incarnations[k].network); err != nil {
			t.Fatalf("SetNetwork: %v", err)
		}
		if err := f.a.SetConfig(configs[k]); err != nil {
			t.Fatalf("SetConfig: %v", err)
		}
		if i%8 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	close(done)
	wg.Wait()
	if admitted.Load() == 0 {
		t.Fatal("no request was admitted while the VPC was re-created")
	}
}

// TestASessionStillBeingPreparedIsNotSwept checks that a session the adapter
// hasn't refreshed yet, as while it prepares the attachment and route, outlives
// the idle bound until its setup allowance has passed too.
func TestASessionStillBeingPreparedIsNotSwept(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("preparing"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.now = f.now.Add(DefaultIdleAfter + time.Second)
	if _, err := f.a.Authorize(hostContext(), f.token("other"), testVPC); err != nil {
		t.Fatalf("Authorize, which sweeps: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), g); err != nil {
		t.Fatalf("first Refresh of a session still within its setup allowance: %v", err)
	}
}

func TestANeverRefreshedSessionEndsAfterItsSetupAllowance(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("abandoned"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.now = f.now.Add(DefaultPrepare + DefaultIdleAfter)
	if _, err := f.a.Authorize(hostContext(), f.token("other"), testVPC); err != nil {
		t.Fatalf("Authorize, which sweeps: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Refresh after the setup allowance: %v, want unauthenticated (retired)", err)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("abandoned"), testVPC); err != nil {
		t.Fatalf("the abandoned session's token after it was swept: %v", err)
	}
}

// TestAGrantNeverStartsPastItsDeadline checks a token inside the verifier's
// clock skew allowance after its expiry: valid, but too late for a grant.
func TestAGrantNeverStartsPastItsDeadline(t *testing.T) {
	f := newFixture(t)
	late := f.tokenIssued("late", f.now.Add(-time.Minute), f.now.Add(-10*time.Second))
	_, err := f.a.Authorize(hostContext(), late, testVPC)
	if !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Authorize of a token 10 s past its expiry: %v, want unauthenticated", err)
	}
}

func TestRemovingANetworkReleasesItsTokenIDs(t *testing.T) {
	f := newFixture(t)
	token := f.token("held")
	if _, err := f.a.Authorize(hostContext(), token, testVPC); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.a.RemoveNetwork(testVPC)
	if err := f.a.SetNetwork(testNetwork()); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	f.setConfig(testNow.Add(-time.Minute), true, testRoute)
	if _, err := f.a.Authorize(hostContext(), token, testVPC); err != nil {
		t.Fatalf("the token after its network was removed and added again: %v", err)
	}
}

// TestQuarantineIsForgottenOnceItEnds checks that ended sessions' /112s don't
// pile up in a live network's quarantine.
func TestQuarantineIsForgottenOnceItEnds(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"a", "b", "c", "d"} {
		g, err := f.a.Authorize(hostContext(), f.token(id), testVPC)
		if err != nil {
			t.Fatalf("Authorize %s: %v", id, err)
		}
		if err := f.a.Retire(hostContext(), g); err != nil {
			t.Fatal(err)
		}
	}
	held := func() int {
		f.a.mu.Lock()
		defer f.a.mu.Unlock()
		return len(f.a.networks[testVPC].pool.held)
	}
	if n := held(); n != 4 {
		t.Fatalf("%d /112s in quarantine, want 4", n)
	}
	f.now = f.now.Add(DefaultQuarantine + time.Second)
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Authorize(hostContext(), f.token("e"), testVPC); err != nil {
		t.Fatalf("Authorize after the quarantine: %v", err)
	}
	if n := held(); n != 0 {
		t.Fatalf("%d /112s still held after their quarantine, want 0", n)
	}
}

// TestAPendingNetworkIsRetryable checks that a network whose pool core
// admitted, but that couldn't be added yet, is refused as retryable, not
// forbidden, until it is added or no longer pending.
func TestAPendingNetworkIsRetryable(t *testing.T) {
	f := newFixture(t)
	other := "project-1/other"
	f.a.MarkPending(other)
	_, err := f.a.Authorize(hostContext(), f.token("pending"), other)
	if _, retry := errors.AsType[*connectip.RetryAfterError](err); !retry || errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize for a pending network: %v, want retryable", err)
	}
	f.a.SetPending(nil)
	if _, err := f.a.Authorize(hostContext(), f.token("gone"), other); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Authorize once no longer pending: %v, want forbidden", err)
	}
}

// TestAReleasedGrantsTokenJoinsAgainAtOnce checks that a grant the adapter
// never admitted frees its token at once, rather than when the session would
// have gone idle.
func TestAReleasedGrantsTokenJoinsAgainAtOnce(t *testing.T) {
	f := newFixture(t)
	token := f.token("released")
	g, err := f.a.Authorize(hostContext(), token, testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if err := f.a.Release(hostContext(), g); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := f.a.Authorize(hostContext(), token, testVPC); err != nil {
		t.Fatalf("the released grant's token: %v", err)
	}
}

func TestExpiredSessionsAreSweptIntoQuarantine(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"a", "b", "c", "d"} {
		if _, err := f.a.Authorize(hostContext(), f.token(id), testVPC); err != nil {
			t.Fatalf("Authorize %s: %v", id, err)
		}
	}
	// Nothing calls Retire: the tokens expire, and the next join sweeps them.
	f.now = f.now.Add(testLifetime + time.Second)
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Authorize(hostContext(), f.token("e"), testVPC); err == nil {
		t.Fatal("Authorize reused a swept /112 before its quarantine ended")
	}
	f.a.mu.Lock()
	left := len(f.a.sessions)
	f.a.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d expired sessions are still recorded", left)
	}
	f.now = f.now.Add(DefaultQuarantine + time.Second)
	if _, err := f.a.Authorize(hostContext(), f.token("f"), testVPC); err != nil {
		t.Fatalf("Authorize after the quarantine: %v", err)
	}
}

func TestPrincipalEndsOnACharacterBoundary(t *testing.T) {
	long := workloadidentity.Decision{Issuer: strings.Repeat("i", maxPrincipalBytes-1) + "é"}
	if p := principal(long); len(p) > maxPrincipalBytes || !utf8.ValidString(p) {
		t.Fatalf("principal is %d bytes, valid UTF-8 %v", len(p), utf8.ValidString(p))
	}
}

func TestARefusedRefreshRetiresItsSession(t *testing.T) {
	f := newFixture(t)
	ids := []string{"a", "b", "c", "d"}
	grants := make([]masque.Grant, 0, len(ids))
	for _, id := range ids {
		g, err := f.a.Authorize(hostContext(), f.token(id), testVPC)
		if err != nil {
			t.Fatalf("Authorize %s: %v", id, err)
		}
		grants = append(grants, g)
	}
	// The pool is full. A refused Refresh frees its /112 into quarantine, with
	// no Retire.
	f.setConfig(f.now, true, testRoute, testOther)
	if _, err := f.a.Refresh(hostContext(), grants[0]); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Refresh after the routes changed: %v, want forbidden", err)
	}
	f.a.mu.Lock()
	_, recorded := f.a.sessions[grants[0].Authorization]
	_, held := f.a.networks[testVPC].pool.held[grants[0].Prefix]
	f.a.mu.Unlock()
	if recorded || !held {
		t.Fatalf("after the refusal: session recorded %v, /112 in quarantine %v", recorded, held)
	}
	f.now = f.now.Add(DefaultQuarantine + time.Second)
	g, err := f.a.Authorize(hostContext(), f.token("e"), testVPC)
	if err != nil {
		t.Fatalf("Authorize after the quarantine: %v", err)
	}
	if g.Prefix != grants[0].Prefix {
		t.Fatalf("prefix %s, want the refused session's %s", g.Prefix, grants[0].Prefix)
	}
}

func TestARemovedPoolIsForgottenAfterItsQuarantine(t *testing.T) {
	f := newFixture(t)
	if _, err := f.a.Authorize(hostContext(), f.token("one"), testVPC); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.a.RemoveNetwork(testVPC)
	sweep := func() int {
		f.a.mu.Lock()
		defer f.a.mu.Unlock()
		f.a.lastSweep = time.Time{}
		f.a.sweep(f.now)
		return len(f.a.removed)
	}
	if n := sweep(); n != 1 {
		t.Fatalf("%d removed pools kept during the quarantine, want 1", n)
	}
	f.now = f.now.Add(DefaultQuarantine)
	if n := sweep(); n != 0 {
		t.Fatalf("%d removed pools kept after the quarantine, want 0", n)
	}
}

func TestAPoolsValidUntilBoundsItsSessions(t *testing.T) {
	f := newFixture(t)
	network := testNetwork()
	network.ValidUntil = testNow.Add(30 * time.Minute)
	if err := f.a.SetNetwork(network); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if !g.NotAfter.Equal(network.ValidUntil) {
		t.Fatalf("NotAfter %s, want the pool's validUntil %s", g.NotAfter, network.ValidUntil)
	}

	// A renewal moves the deadline, never past the token's expiry.
	network.ValidUntil = testNow.Add(3 * time.Hour)
	if err := f.a.SetNetwork(network); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	f.now = testNow.Add(time.Minute)
	r, err := f.a.Refresh(hostContext(), g)
	if err != nil || !r.NotAfter.Equal(testNow.Add(testLifetime)) {
		t.Fatalf("Refresh after a renewal = %s, %v; want the token's expiry", r.NotAfter, err)
	}

	// Within the skew of a lapse, nothing new is admitted, and the session
	// ends.
	network.ValidUntil = f.now.Add(time.Second)
	if err := f.a.SetNetwork(network); err != nil {
		t.Fatalf("SetNetwork: %v", err)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("two"), testVPC); err == nil ||
		errors.Is(err, connectip.ErrUnauthenticated) || errors.Is(err, connectip.ErrForbidden) ||
		!strings.Contains(err.Error(), "lapsed") {
		t.Fatalf("Authorize as the pool lapses: %v, want a retryable refusal", err)
	}
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Refresh as the pool lapses: %v, want forbidden", err)
	}
	if _, err := f.a.Refresh(hostContext(), g); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("a second Refresh: %v, want the session retired", err)
	}
}

// A token counts only on the host its audience names: the host each request
// was sent to, as connectip passes it.
func TestATokenCountsOnlyOnItsAudiencesHost(t *testing.T) {
	f := newFixture(t)
	own := connectip.WithRequestHost(hostContext(), "gateway.example:443")
	if _, err := f.a.Authorize(own, f.token("own"), testVPC); err != nil {
		t.Fatalf("Authorize on the audience's host: %v", err)
	}
	other := connectip.WithRequestHost(hostContext(), "other.example")
	_, err := f.a.Authorize(other, f.token("other"), testVPC)
	if !errors.Is(err, connectip.ErrUnauthenticated) || !strings.Contains(err.Error(), "wrong_audience") {
		t.Fatalf("Authorize on another host: %v, want unauthenticated, wrong_audience", err)
	}
}

// A bearer token's ID is spent while a session holds it, and released when
// the session ends: when it is retired, or once it goes IdleAfter without a
// refresh, as the adapter stops refreshing a request that ended. So a
// workload that reuses its token, as a Kubernetes pod does until its token is
// refreshed, can join again, but a copy can't displace a live session.
func TestATokenJoinsAgainOnceItsSessionEnds(t *testing.T) {
	f := newFixture(t)
	token := f.token("again")
	first, err := f.a.Authorize(hostContext(), token, testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	refusedWhileHeld := func(when string) {
		t.Helper()
		_, err := f.a.Authorize(hostContext(), token, testVPC)
		var refusal workloadidentity.RefusalError
		_, isRetry := errors.AsType[*connectip.RetryAfterError](err)
		if err == nil || !isRetry || errors.Is(err, connectip.ErrUnauthenticated) ||
			!errors.As(err, &refusal) || refusal.Reason != reasonReused || !errors.Is(err, connectip.ErrTokenInUse) {
			t.Fatalf("Authorize %s: %v, want a retryable refusal, reused", when, err)
		}
	}
	refusedWhileHeld("while the first session is live")

	if err := f.a.Retire(hostContext(), first); err != nil {
		t.Fatal(err)
	}
	second, err := f.a.Authorize(hostContext(), token, testVPC)
	if err != nil {
		t.Fatalf("Authorize after the first session was retired: %v", err)
	}

	// Refreshed within IdleAfter, the second session still holds the ID.
	f.now = testNow.Add(DefaultIdleAfter - 5*time.Second)
	if _, err := f.a.Refresh(hostContext(), second); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	f.now = f.now.Add(DefaultIdleAfter - time.Second)
	refusedWhileHeld("while the second session is refreshed")

	// Unrefreshed for IdleAfter, it has ended: the token joins again, and the
	// ended session's grant is retired.
	f.now = f.now.Add(2 * time.Second)
	if _, err := f.a.Authorize(hostContext(), token, testVPC); err != nil {
		t.Fatalf("Authorize after the second session went idle: %v", err)
	}
	if _, err := f.a.Refresh(hostContext(), second); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Refresh of the idle session: %v, want unauthenticated", err)
	}
}

// An expired token's ID stays spent when its session is swept at its deadline,
// so it can't join again within the verifier's leeway after its expiry.
// TestAnExpiredTokenNeverJoinsAgain checks that a token whose session ended at
// its expiry is refused within the verifier's clock skew allowance too.
func TestAnExpiredTokenNeverJoinsAgain(t *testing.T) {
	f := newFixture(t)
	short := f.tokenExpiring("short", testNow.Add(30*time.Second))
	if _, err := f.a.Authorize(hostContext(), short, testVPC); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	// Past its expiry, another admission sweeps the session.
	f.now = testNow.Add(31 * time.Second)
	if _, err := f.a.Authorize(hostContext(), f.token("other"), testVPC); err != nil {
		t.Fatalf("Authorize another token: %v", err)
	}
	f.now = testNow.Add(40 * time.Second)
	_, err := f.a.Authorize(hostContext(), short, testVPC)
	if !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Authorize of the expired token within the leeway: %v, want unauthenticated", err)
	}
}

// TestARequestWithNoHostIsRefused checks that token admission never accepts a
// token without the host it was sent to, whether one endpoint serves the
// network or several: it never asks the verifier for any audience.
func TestARequestWithNoHostIsRefused(t *testing.T) {
	f := newFixture(t)
	check := func(what, id string) {
		t.Helper()
		_, err := f.a.Authorize(context.Background(), f.token(id), testVPC)
		if !errors.Is(err, connectip.ErrUnauthenticated) || !strings.Contains(err.Error(), "wrong_audience") {
			t.Fatalf("Authorize with no host and %s: %v, want unauthenticated, wrong_audience", what, err)
		}
	}
	check("one audience", "one-endpoint")
	var file map[string]any
	if err := json.Unmarshal(f.configJSON(testNow.Add(-time.Minute), true, testRoute), &file); err != nil {
		t.Fatal(err)
	}
	file["audiences"] = []string{"https://second.example/projects/project-1"}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := workloadidentity.LoadConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.a.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	check("two audiences", "two-endpoints")
	if _, err := f.a.Authorize(hostContext(), f.token("with-host"), testVPC); err != nil {
		t.Fatalf("Authorize with the first endpoint's host: %v", err)
	}
}

// A session ends at its next refresh once the key that signed its token has
// left its issuer's key set, while the issuer stays listed. The key is what's
// rechecked, not its kid: the same key published again under another kid
// keeps the session.
func TestRefreshEndsASessionWhoseSigningKeyLeaves(t *testing.T) {
	f := newFixture(t)
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	_, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing := f.key.Public().(ed25519.PublicKey)
	replacement := newKey.Public().(ed25519.PublicKey)

	f.keys = []any{publicJWK("k2", signing), publicJWK("k1", replacement)}
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), g); err != nil {
		t.Fatalf("Refresh with the signing key under another kid, beside a new key: %v", err)
	}

	f.keys = []any{publicJWK("k1", replacement)}
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrUnauthenticated) ||
		!strings.Contains(err.Error(), "key set") {
		t.Fatalf("Refresh after the signing key left: %v, want unauthenticated for that reason", err)
	}
	if _, err := f.a.Authorize(hostContext(), f.token("two"), testVPC); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Authorize with a token from the removed key: %v, want unauthenticated", err)
	}
}

// A session ends at its next refresh once the claims its issuer requires
// change: its token, which they were checked against, is gone. The same
// claims rendered again keep it.
func TestRefreshEndsASessionWhoseRequiredClaimsChange(t *testing.T) {
	const claimTenant, claimEnv, envProd = "tenant_id", "env", "prod"
	f := newFixture(t)
	tenant := func(id, value string) string {
		return f.tokenWith(id, f.now, f.now.Add(testLifetime), map[string]any{claimTenant: value, claimEnv: envProd})
	}
	f.claims = map[string]string{claimTenant: "cust-1", claimEnv: envProd}
	f.setConfig(f.now, true, testRoute)
	g, err := f.a.Authorize(hostContext(), tenant("one", "cust-1"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), g); err != nil {
		t.Fatalf("Refresh with the same required claims, rendered again: %v", err)
	}

	f.claims = map[string]string{claimTenant: "cust-2", claimEnv: envProd}
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrForbidden) ||
		!strings.Contains(err.Error(), "requires changed") {
		t.Fatalf("Refresh after a required claim's value changed: %v, want forbidden for that reason", err)
	}

	// Requiring one claim fewer ends a session too: the digest is all that's
	// kept, so a change either way is a change.
	other, err := f.a.Authorize(hostContext(), tenant("two", "cust-2"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.claims = map[string]string{claimTenant: "cust-2"}
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), other); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("Refresh after a required claim was dropped: %v, want forbidden", err)
	}
}

// A session ends at its next refresh once a rule that admitted it is no
// longer listed, as when a rule is deleted and created again under another
// name with the same routes. The same rules in another order keep it, and so
// does a rule added with the same routes.
func TestRefreshEndsASessionWhoseRuleLeaves(t *testing.T) {
	f := newFixture(t)
	const first, second = "rule/a/uid-a", "rule/b/uid-b"
	f.rules = []string{first, second}
	f.setConfig(f.now, true, testRoute)
	g, err := f.a.Authorize(hostContext(), f.token("one"), testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	for _, rules := range [][]string{{second, first}, {first, second, "rule/c/uid-c"}} {
		f.rules = rules
		f.setConfig(f.now, true, testRoute)
		if _, err := f.a.Refresh(hostContext(), g); err != nil {
			t.Fatalf("Refresh with rules %v: %v", rules, err)
		}
	}

	f.rules = []string{first, "rule/b/uid-b2"}
	f.setConfig(f.now, true, testRoute)
	if _, err := f.a.Refresh(hostContext(), g); !errors.Is(err, connectip.ErrForbidden) ||
		!strings.Contains(err.Error(), "no longer listed") {
		t.Fatalf("Refresh after an admitting rule was replaced: %v, want forbidden for that reason", err)
	}
}

// Each authorized token is logged once, with the rules that admitted it,
// sorted, and the configuration's revision, under the connector the adapter
// logs too; a refusal logs nothing here, and no line carries the token.
func TestAnAdmissionIsLoggedWithItsRules(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	var err error
	if f.a, err = New([]Network{testNetwork()}, Options{Now: func() time.Time { return f.now },
		Log: slog.New(slog.NewJSONHandler(&buf, nil))}); err != nil {
		t.Fatalf("New: %v", err)
	}
	f.rules = []string{"rule/b/uid-b", "rule/a/uid-a"}
	f.setConfig(f.now, true, testRoute)
	token := f.token("one")
	g, err := f.a.Authorize(hostContext(), token, testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if _, err := f.a.Authorize(hostContext(), token, testVPC); err == nil {
		t.Fatal("Authorize with a live session's token succeeded")
	}

	raw := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	lines := make([]map[string]any, 0, len(raw))
	for _, line := range raw {
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		lines = append(lines, entry)
	}
	if len(lines) != 1 {
		t.Fatalf("got %d log lines, want 1: %s", len(lines), buf.String())
	}
	want := map[string]any{"msg": "workload identity token authorized", "connector": g.Connector, "vpc": testVPC,
		"prefix": g.Prefix.String(), "revision": float64(1),
		"rules": []any{"rule/a/uid-a", "rule/b/uid-b"}}
	for key, value := range want {
		if !reflect.DeepEqual(lines[0][key], value) {
			t.Errorf("log %s = %v, want %v", key, lines[0][key], value)
		}
	}
	if signature := token[strings.LastIndex(token, ".")+1:]; strings.Contains(buf.String(), signature) {
		t.Fatal("the log carries the token")
	}
}

// A configuration replaced while a token is verified isn't the one the token
// was verified against: the admission is asked to retry, never admitted under
// settings no longer in force, and the retry is judged against the new ones.
func TestAnAdmissionRetriesWhenItsConfigurationChangesMeanwhile(t *testing.T) {
	f := newFixture(t)
	f.setConfig(f.now, true, testRoute)
	f.a.beforeGrant = func() {
		f.a.beforeGrant = nil
		f.setConfig(f.now, false, testRoute)
	}
	token := f.token("one")
	_, err := f.a.Authorize(hostContext(), token, testVPC)
	if _, retry := errors.AsType[*connectip.RetryAfterError](err); !retry ||
		!strings.Contains(err.Error(), "configuration") {
		t.Fatalf("Authorize as its issuer was removed: %v, want a retry because the configuration changed", err)
	}
	if _, err := f.a.Authorize(hostContext(), token, testVPC); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Authorize again: %v, want refused under the configuration in force", err)
	}
}

// addProject adds a network named name of project, with a configuration like
// the fixture's own but for its audience, and returns its VPC selector and a
// function that makes tokens for it.
func (f *fixture) addProject(project, name string) (string, func(id string) string) {
	f.t.Helper()
	n := testNetwork()
	n.VPC, n.VPCUID, n.VPCID = project+"/"+name, "uid-"+project+"-"+name, "id-"+project+"-"+name
	if err := f.a.SetNetwork(n); err != nil {
		f.t.Fatal(err)
	}
	var file map[string]any
	if err := json.Unmarshal(f.configJSON(f.now.Add(-time.Minute), true, testRoute), &file); err != nil {
		f.t.Fatal(err)
	}
	audience := "https://" + testHost + "/projects/" + project
	file["network"] = workloadidentity.NetworkRef{Namespace: project, Name: name, UID: n.VPCUID}
	file["audience"] = audience
	data, err := json.Marshal(file)
	if err != nil {
		f.t.Fatal(err)
	}
	cfg, err := workloadidentity.LoadConfig(data)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.a.SetConfig(cfg); err != nil {
		f.t.Fatal(err)
	}
	return n.VPC, func(id string) string {
		return f.tokenWith(id, f.now, f.now.Add(testLifetime), map[string]any{claimAudience: audience})
	}
}

// limit replaces the fixture's Authorizer with one that admits sessions
// workloads, perTenant of one project.
func (f *fixture) limit(sessions, perTenant int) {
	f.t.Helper()
	var err error
	if f.a, err = New([]Network{testNetwork()}, Options{Now: func() time.Time { return f.now },
		MaxSessions: sessions, MaxSessionsPerTenant: perTenant}); err != nil {
		f.t.Fatal(err)
	}
	f.setConfig(f.now.Add(-time.Minute), true, testRoute)
}

// A full record of spent token IDs is the gateway's own trouble, so the refusal
// passes for neither a token in use nor a limit.
func TestAFullTokenRecordIsNotATokenInUse(t *testing.T) {
	f := newFixture(t)
	f.a.spent = workloadidentity.NewSpentTokenIDs(1)
	if _, err := f.a.Authorize(hostContext(), f.token("1"), testVPC); err != nil {
		t.Fatal(err)
	}
	_, err := f.a.Authorize(hostContext(), f.token("2"), testVPC)
	if err == nil || errors.Is(err, connectip.ErrTokenInUse) || errors.Is(err, connectip.ErrLimited) {
		t.Fatalf("a second token with the record full: %v, want another refusal", err)
	}
}

// noPlace fails unless err asks a workload with a good token to retry in 30 s,
// and tells its client which limit it met.
func noPlace(t *testing.T, when string, err error, reason string) {
	t.Helper()
	retry, isRetry := errors.AsType[*connectip.RetryAfterError](err)
	limit, isLimit := errors.AsType[*limitError](err)
	cause, isCause := errors.AsType[*connectip.CauseError](err)
	if !isRetry || retry.After != 30*time.Second || !isLimit || limit.reason != reason ||
		!errors.Is(err, connectip.ErrLimited) || !isCause || cause.Details != limit.detail ||
		errors.Is(err, connectip.ErrUnauthenticated) || errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("%s: %v, want a retryable refusal, %s", when, err, reason)
	}
}

// One project takes at most its share of the provider's workload sessions, over
// all its networks, and all projects together at most the provider's limit. A
// refusal spends neither the token nor an address, and a session that ends
// gives its place back.
func TestAProjectTakesOnlyItsShare(t *testing.T) {
	f := newFixture(t)
	f.limit(3, 2)
	second, secondToken := f.addProject(testNamespace, "second")
	other, otherToken := f.addProject("project-2", "default")
	join := func(vpc, token string) (masque.Grant, error) { return f.a.Authorize(hostContext(), token, vpc) }
	first, err := join(testVPC, f.token("1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := join(second, secondToken("2")); err != nil {
		t.Fatal(err)
	}
	waiting := f.token("3")
	_, err = join(testVPC, waiting)
	noPlace(t, "a project's third session", err, refusedTenantFull)
	_, err = join(second, secondToken("4"))
	noPlace(t, "its third, in its other network", err, refusedTenantFull)
	if n := len(f.a.networks[testVPC].pool.inUse); n != 1 {
		t.Fatalf("%d addresses in use after the refusals, want 1", n)
	}
	if _, err := join(other, otherToken("5")); err != nil {
		t.Fatalf("another project: %v", err)
	}
	_, err = join(other, otherToken("6"))
	noPlace(t, "with the provider full", err, refusedFull)
	if err := f.a.Retire(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := join(testVPC, waiting); err != nil {
		t.Fatalf("the refused token once a session ended: %v", err)
	}
}

// A workload that lost its connection and returns with a new token finds its
// project full, partly of its own earlier session. Once that session's client
// has gone silent the workload is asked back soon, since the session is about
// to end. Nobody else is: not a workload with another subject, issuer or
// project, nor one whose subject has only sessions that still answer. Its
// token isn't spent, and a credential that fails its checks is refused as if
// there were no such session.
func TestAWorkloadItsOwnDeadSessionKeepsOutIsAskedBackSoon(t *testing.T) {
	f := newFixture(t)
	f.limit(10, 2)
	other, _ := f.addProject("project-2", "default")
	gone := map[string]*bool{}
	token := func(id, subject, project string) string {
		return f.tokenWith(id, f.now, f.now.Add(testLifetime), map[string]any{claimSubject: subject,
			claimAudience: "https://" + testHost + "/projects/" + project})
	}
	join := func(vpc, id, subject, project string) (masque.Grant, error) {
		gone[id] = new(bool)
		ctx := connectip.WithSilence(hostContext(), func() bool { return *gone[id] })
		return f.a.Authorize(ctx, token(id, subject, project), vpc)
	}
	const mover, stranger = "mover", "stranger"
	first, err := join(testVPC, "1", mover, testNamespace)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range [][4]string{{testVPC, "2", mover, testNamespace}, {other, "3", stranger, "project-2"},
		{other, "4", stranger, "project-2"}} {
		if _, err := join(s[0], s[1], s[2], s[3]); err != nil {
			t.Fatal(err)
		}
	}
	askedBack := func(when, vpc, subject, project string, after time.Duration) {
		t.Helper()
		_, err := join(vpc, "waiting", subject, project)
		retry, isRetry := errors.AsType[*connectip.RetryAfterError](err)
		limit, isLimit := errors.AsType[*limitError](err)
		if !isRetry || retry.After != after || !isLimit || limit.reason != refusedTenantFull {
			t.Fatalf("%s: %v, want %s after %v", when, err, refusedTenantFull, after)
		}
	}
	askedBack("every session answers", testVPC, mover, testNamespace, 30*time.Second)
	*gone["1"] = true
	askedBack("its session is silent", testVPC, mover, testNamespace, 5*time.Second)
	askedBack("another subject", testVPC, stranger, testNamespace, 30*time.Second)
	askedBack("another project", other, mover, "project-2", 30*time.Second)
	f.a.sessions[first.Authorization].issuer = "https://another.example"
	askedBack("another issuer", testVPC, mover, testNamespace, 30*time.Second)
	f.a.sessions[first.Authorization].issuer = testIssuer

	forged := newFixture(t)
	for when, bad := range map[string]string{
		"a forged token": forged.tokenWith("forged", f.now, f.now.Add(testLifetime), map[string]any{claimSubject: mover}),
		"an expired token": f.tokenWith("expired", f.now.Add(-testLifetime), f.now.Add(-time.Hour),
			map[string]any{claimSubject: mover}),
	} {
		_, err := f.a.Authorize(hostContext(), bad, testVPC)
		if _, retry := errors.AsType[*connectip.RetryAfterError](err); retry ||
			!errors.Is(err, connectip.ErrUnauthenticated) {
			t.Fatalf("%s: %v, want unauthenticated with no retry", when, err)
		}
	}

	if err := f.a.Retire(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := join(testVPC, "waiting", mover, testNamespace); err != nil {
		t.Fatalf("the refused token once the dead session ended: %v", err)
	}
}

// A token with no subject says nothing about whose session has gone silent.
func TestATokenWithNoSubjectIsAskedBackLater(t *testing.T) {
	f := newFixture(t)
	f.limit(1, 1)
	silent := connectip.WithSilence(hostContext(), func() bool { return true })
	without := func(id string) string {
		return f.tokenWith(id, f.now, f.now.Add(testLifetime), map[string]any{claimSubject: ""})
	}
	if _, err := f.a.Authorize(silent, without("1"), testVPC); err != nil {
		t.Fatal(err)
	}
	_, err := f.a.Authorize(silent, without("2"), testVPC)
	noPlace(t, "with a silent session that has no subject either", err, refusedTenantFull)
}

// The defaults admit half as many workloads as a provider serves sessions.
func TestWorkloadsTakeHalfTheSessionsByDefault(t *testing.T) {
	f := newFixture(t)
	if f.a.maxSessions != 32 || f.a.maxPerTenant != 16 || f.a.maxSessions*2 != connectip.DefaultMaxSessions {
		t.Fatalf("%d sessions, %d for one project", f.a.maxSessions, f.a.maxPerTenant)
	}
}
