// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"

	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

// Router is a masque.Authorizer that sends workload identity tokens to Tokens,
// and every other credential, such as the grant authority's, to Grants,
// unchanged. It reads only a credential's shape, and a grant's Authorization,
// never a token's content, so the checks stay in one place wherever they run.
type Router struct {
	// Tokens admits workload identity tokens: an Authorizer from New.
	Tokens masque.Authorizer
	// Grants admits every other credential: the grant authority's client.
	Grants masque.Authorizer
}

// Authorize sends a token to Tokens, and any other credential to Grants.
func (r Router) Authorize(ctx context.Context, credential, vpc string) (masque.Grant, error) {
	if workloadidentity.IsToken(credential) {
		return r.Tokens.Authorize(ctx, credential, vpc)
	}
	return r.Grants.Authorize(ctx, credential, vpc)
}

// Refresh sends g to the Authorizer that issued it.
func (r Router) Refresh(ctx context.Context, g masque.Grant) (masque.Grant, error) {
	if Owns(g) {
		return r.Tokens.Refresh(ctx, g)
	}
	return r.Grants.Refresh(ctx, g)
}

// Retire sends g to the Authorizer that issued it.
func (r Router) Retire(ctx context.Context, g masque.Grant) error {
	if Owns(g) {
		return r.Tokens.Retire(ctx, g)
	}
	return r.Grants.Retire(ctx, g)
}

// Release passes a grant that was never admitted to the Authorizer that
// issued it, when that one implements masque.Releaser.
func (r Router) Release(ctx context.Context, g masque.Grant) error {
	target := r.Grants
	if Owns(g) {
		target = r.Tokens
	}
	if rel, ok := target.(masque.Releaser); ok {
		return rel.Release(ctx, g)
	}
	return nil
}
