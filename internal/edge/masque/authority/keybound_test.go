// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
)

var keyRoutes = []netip.Prefix{netip.MustParsePrefix("fd20:a1b:2c3d::/48")}

func TestKeyBoundGrantLifecycle(t *testing.T) { //nolint:gocyclo // one ordered scenario
	grants, ref := faultyGrants(t, func() error { return nil })
	ctx := t.Context()
	key := publicHex(vectorKey())
	for name, bad := range map[string]string{
		"empty": "", "uppercase": strings.ToUpper(key), "short": key[:62], "not hex": strings.Repeat("g", 64),
	} {
		if _, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: bad}); err == nil {
			t.Fatalf("%s key accepted", name)
		}
	}
	if _, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: key,
		Lifetime: -time.Second}); err == nil {
		t.Fatal("negative lifetime accepted")
	}
	if len(grants.entries(t)) != 0 {
		t.Fatal("a refused grant allocated a /96")
	}

	kb, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: key, Routes: keyRoutes})
	if err != nil {
		t.Fatal(err)
	}
	entries := grants.entries(t)
	if len(entries) != 1 || entries[0].Connector != kb.Connector || entries[0].Prefix != kb.Prefix ||
		kb.Prefix.Bits() != 96 || !kb.Enabled || kb.Revision != 1 || !kb.Expires.IsZero() ||
		kb.PublicKey != key || kb.VPC != vpcSelector || !slices.Equal(kb.Routes, keyRoutes) {
		t.Fatalf("created %+v with ledger %+v", kb, entries)
	}
	if _, err := uuid.Parse(kb.Connector); err != nil {
		t.Fatalf("connector %q: %v", kb.Connector, err)
	}
	r, s, err := readRecord(ctx, grants.Client, testNS, kb.Connector)
	if err != nil {
		t.Fatal(err)
	}
	if r.Digest != "" || r.PublicKey != key || strings.Contains(string(s.Data[recordKey]), `"digest"`) ||
		strings.Contains(string(s.Data[recordKey]), `"expires"`) {
		t.Fatalf("stored record %s", s.Data[recordKey])
	}
	if got, err := grants.KeyBound(ctx, kb.Connector); err != nil || got.Prefix != kb.Prefix ||
		got.Connector != kb.Connector {
		t.Fatalf("KeyBound = %+v, %v", got, err)
	}

	t.Run("one connector per key and VPC", func(t *testing.T) {
		if _, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: key}); err == nil {
			t.Fatal("a second connector took the same key for the VPC")
		}
		other, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: publicHex(otherKey()),
			Lifetime: 72 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		if other.Prefix == kb.Prefix || !other.Expires.Equal(grants.Now().Add(72*time.Hour).UTC().Truncate(time.Second)) {
			t.Fatalf("second key-bound grant %+v", other)
		}
		if err := grants.Delete(ctx, other.Connector); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("update", func(t *testing.T) {
		routes := []netip.Prefix{netip.MustParsePrefix("fd20:a1b:2c3d:1::/64")}
		got, err := grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Routes: &routes})
		if err != nil || !slices.Equal(got.Routes, routes) || got.Revision != 1 || got.Prefix != kb.Prefix {
			t.Fatalf("route update = %+v, %v", got, err)
		}
		disabled, enabled := false, true
		if got, err = grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &disabled}); err != nil ||
			got.Enabled || got.Revision != 2 {
			t.Fatalf("disable = %+v, %v", got, err)
		}
		if got, err = grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &enabled}); err != nil ||
			!got.Enabled || got.Revision != 3 {
			t.Fatalf("enable = %+v, %v", got, err)
		}
		lifetime, none := 48*time.Hour, time.Duration(0)
		if got, err = grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Lifetime: &lifetime}); err != nil ||
			got.Expires.IsZero() {
			t.Fatalf("lifetime beyond MaxLifetime = %+v, %v", got, err)
		}
		if got, err = grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Lifetime: &none}); err != nil ||
			!got.Expires.IsZero() || got.Revision != 3 {
			t.Fatalf("removing the expiry = %+v, %v", got, err)
		}
		bad := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		if _, err := grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Routes: &bad}); err == nil {
			t.Fatal("IPv4 route accepted")
		}
		if _, err := grants.Rotate(ctx, kb.Connector, time.Hour); err == nil {
			t.Fatal("rotated a key-bound grant")
		}
		if err := grants.Disable(ctx, kb.Connector); err != nil {
			t.Fatal(err)
		}
		if got, _ := grants.KeyBound(ctx, kb.Connector); got.Enabled || got.Revision != 4 {
			t.Fatalf("Disable left %+v", got)
		}
		if _, err := grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &enabled}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("other cells cannot touch it", func(t *testing.T) {
		for _, cell := range []string{"", cell2} {
			foreign := grants
			foreign.Cell = cell
			enabled := false
			if _, err := foreign.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &enabled}); err == nil {
				t.Fatal("foreign cell updated the grant")
			}
			if _, err := foreign.KeyBound(ctx, kb.Connector); err == nil {
				t.Fatal("foreign cell read the grant")
			}
			if err := foreign.Delete(ctx, kb.Connector); err == nil {
				t.Fatal("foreign cell deleted the grant")
			}
		}
	})
	t.Run("credential grants are unchanged", func(t *testing.T) {
		issued, err := grants.Create(ctx, CreateRequest{VPC: ref, Lifetime: time.Hour})
		if err != nil || !wellFormed(issued.Credential) {
			t.Fatalf("Create = %+v, %v", issued, err)
		}
		r, _, err := readRecord(ctx, grants.Client, testNS, issued.Connector)
		if err != nil || r.Digest != Digest(issued.Credential) || r.PublicKey != "" || r.Expires.IsZero() {
			t.Fatalf("credential record %+v, %v", r, err)
		}
		if _, err := grants.KeyBound(ctx, issued.Connector); err == nil {
			t.Fatal("read a credential grant as key-bound")
		}
		routes := []netip.Prefix{}
		if _, err := grants.UpdateKeyBound(ctx, issued.Connector, KeyBoundUpdate{Routes: &routes}); err == nil {
			t.Fatal("updated a credential grant as key-bound")
		}
		if _, err := grants.Rotate(ctx, issued.Connector, time.Hour); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("delete", func(t *testing.T) {
		if err := grants.Delete(ctx, kb.Connector); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readRecord(ctx, grants.Client, testNS, kb.Connector); !apierrors.IsNotFound(err) {
			t.Fatalf("record after Delete: %v", err)
		}
		retired := false
		for _, e := range grants.entries(t) {
			retired = retired || e.Connector == kb.Connector && e.Retired && e.Prefix == kb.Prefix
		}
		if !retired {
			t.Fatal("Delete did not tombstone the /96")
		}
		if err := grants.Delete(ctx, kb.Connector); err != nil {
			t.Fatalf("second Delete: %v", err)
		}
		if err := grants.Delete(ctx, uuid.NewString()); err != nil {
			t.Fatalf("Delete of an unknown connector: %v", err)
		}
		if _, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: key,
			Connector: kb.Connector}); err == nil {
			t.Fatal("a deleted connector's UUID was granted again")
		}
		again, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: key})
		if err != nil || again.Prefix == kb.Prefix {
			t.Fatalf("the key under a new connector = %+v, %v", again, err)
		}
	})
}

// writeRecord stores r directly, for records Grants never writes.
func writeRecord(t *testing.T, c client.Client, r *Record) {
	t.Helper()
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNS}}
	if err := encodeRecord(s, r); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

func TestMatchKey(t *testing.T) {
	grants, ref := faultyGrants(t, func() error { return nil })
	ctx := t.Context()
	key := vectorKey()
	kb, err := grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: ref, PublicKey: publicHex(key)})
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{Client: grants.Client, Namespace: testNS, Provider: testProvider, Cell: testCell}
	now := vectorIssued
	request := func(token, vpc, host string) AuthorizeRequest {
		return AuthorizeRequest{Credential: token, VPC: vpc, Authority: host}
	}
	r, err := a.matchKey(ctx, request(newToken(t, key, now), vectorVPC, "Gateway.Example.com:443"), now)
	if err != nil || r.Connector != kb.Connector {
		t.Fatalf("matchKey = %+v, %v", r, err)
	}
	// A token another key signed, claiming this key.
	forged := signToken(otherKey(), claimsJSON(t, key, vectorVPC, now, time.Minute, nil))
	otherVPC := signToken(key, claimsJSON(t, key, "tenant/other", now, time.Minute, nil))
	valid, unknown := newToken(t, key, now), newToken(t, otherKey(), now)
	expired, early := newToken(t, key, now.Add(-3*time.Minute)), newToken(t, key, now.Add(2*time.Minute))
	unauthenticated, forbidden := connectip.ErrUnauthenticated, connectip.ErrForbidden
	for name, tc := range map[string]struct {
		req  AuthorizeRequest
		want error
	}{
		"key no record holds":     {request(unknown, vectorVPC, vectorHost), unauthenticated},
		"signed by another key":   {request(forged, vectorVPC, vectorHost), unauthenticated},
		"token for another VPC":   {request(valid, "tenant/other", vectorHost), unauthenticated},
		"key not granted the VPC": {request(otherVPC, "tenant/other", vectorHost), forbidden},
		"another gateway":         {request(valid, vectorVPC, "other.example.com"), unauthenticated},
		"no request host":         {request(valid, vectorVPC, ""), unauthenticated},
		"expired":                 {request(expired, vectorVPC, vectorHost), unauthenticated},
		"not yet valid":           {request(early, vectorVPC, vectorHost), unauthenticated},
		"malformed":               {request(ConnectorTokenPrefix+"x.y", vectorVPC, vectorHost), unauthenticated},
	} {
		_, err := a.matchKey(ctx, tc.req, now)
		expectErr(t, name, err, tc.want)
	}
	if _, err := a.match(ctx, NewCredential()); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("an opaque credential matched a key-bound record: %v", err)
	}

	t.Run("disabled", func(t *testing.T) {
		if err := grants.Disable(ctx, kb.Connector); err != nil {
			t.Fatal(err)
		}
		r, err := a.matchKey(ctx, request(newToken(t, key, now), vectorVPC, vectorHost), now)
		if err != nil {
			t.Fatal(err)
		}
		expectErr(t, "current", a.current(r, now), connectip.ErrForbidden)
		enabled := true
		if _, err := grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &enabled}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another cell's record is ignored", func(t *testing.T) {
		foreign := otherKey()
		writeRecord(t, grants.Client, &Record{Connector: uuid.NewString(), Cell: cell2, Revision: 1, Enabled: true,
			PublicKey: publicHex(foreign), VPC: VPCRef{Namespace: tenantNS, Name: vpcName, UID: "u"}})
		_, err := a.matchKey(ctx, request(newToken(t, foreign, now), vectorVPC, vectorHost), now)
		expectErr(t, "foreign cell key", err, connectip.ErrUnauthenticated)
	})
	t.Run("the grant's endpoint hostname binds the audience", func(t *testing.T) {
		bound := seededKey(7)
		writeRecord(t, grants.Client, &Record{Connector: uuid.NewString(), Cell: testCell, Revision: 1, Enabled: true,
			PublicKey: publicHex(bound), VPC: VPCRef{Namespace: tenantNS, Name: vpcName, UID: "u"},
			EndpointRef:      &galacticv1alpha1.MASQUEEndpointReference{Namespace: testNS, Name: "bound-endpoint"},
			EndpointHostname: "other.example.com", EndpointRevision: 1})
		_, err := a.matchKey(ctx, request(newToken(t, bound, now), vectorVPC, vectorHost), now)
		expectErr(t, "token for the request host but not the grant's endpoint", err, connectip.ErrUnauthenticated)
	})
}
