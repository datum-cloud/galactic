// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"slices"
	"testing"

	"go.datum.net/galactic/internal/edge/masque"
)

// recorder is a masque.Authorizer that records which calls reached it.
type recorder struct{ calls []string }

func (r *recorder) Authorize(_ context.Context, credential, _ string) (masque.Grant, error) {
	r.calls = append(r.calls, "Authorize "+credential)
	return masque.Grant{}, nil
}

func (r *recorder) Refresh(_ context.Context, g masque.Grant) (masque.Grant, error) {
	r.calls = append(r.calls, "Refresh "+g.Authorization)
	return g, nil
}

func (r *recorder) Retire(_ context.Context, g masque.Grant) error {
	r.calls = append(r.calls, "Retire "+g.Authorization)
	return nil
}

func TestRouterSendsEachCredentialToItsAuthorizer(t *testing.T) {
	tokens, grants := &recorder{}, &recorder{}
	r := Router{Tokens: tokens, Grants: grants}
	ctx := context.Background()
	// The grant authority's credentials are 32 random bytes in base64url.
	grantCredential := "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq83"
	token := "eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIn0.c2lnbmF0dXJl"
	// The grant authority's key tokens have three parts too, but no JWS
	// header.
	keyToken := "dck1.eyJrZXkiOiJhYiIsInZwYyI6InRlbmFudC9kZW1vIn0.c2lnbmF0dXJl"
	ours := masque.Grant{Authorization: AuthorizationPrefix + "0123456789abcdef01234567"}
	theirs := masque.Grant{Authorization: "0123456789abcdef01234567"}

	_, _ = r.Authorize(ctx, token, testVPC)
	_, _ = r.Authorize(ctx, grantCredential, testVPC)
	_, _ = r.Authorize(ctx, keyToken, testVPC)
	_, _ = r.Authorize(ctx, "one.dot", testVPC)
	_, _ = r.Refresh(ctx, ours)
	_, _ = r.Refresh(ctx, theirs)
	_ = r.Retire(ctx, ours)
	_ = r.Retire(ctx, theirs)

	wantTokens := []string{"Authorize " + token, "Refresh " + ours.Authorization, "Retire " + ours.Authorization}
	wantGrants := []string{
		"Authorize " + grantCredential, "Authorize " + keyToken, "Authorize one.dot",
		"Refresh " + theirs.Authorization, "Retire " + theirs.Authorization,
	}
	if !slices.Equal(tokens.calls, wantTokens) {
		t.Errorf("Tokens got %q, want %q", tokens.calls, wantTokens)
	}
	if !slices.Equal(grants.calls, wantGrants) {
		t.Errorf("Grants got %q, want %q", grants.calls, wantGrants)
	}
}
