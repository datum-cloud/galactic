// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.datum.net/galactic/internal/edge/connectip"
)

func TestKeyTokenOpensOneSession(t *testing.T) {
	f := startKeyFixture(t)
	ctx := context.Background()
	key := vectorKey()
	f.create(authorizedKey("key", "", publicHex(key)))
	f.sync()
	authorize := func(pod, token, nonce string) (Grant, error) {
		req := f.req(token, vpcSelector, nonce)
		req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
		return f.auth.Authorize(ctx, podID(pod), req)
	}
	first := newToken(t, key, f.clock())
	live, err := authorize(testPodA, first, "nonceR0000000001")
	if err != nil {
		t.Fatal(err)
	}
	stillLive := func() {
		t.Helper()
		if _, err := f.auth.Refresh(ctx, podID(testPodA), live.Authorization, live.Revision, live.Service); err != nil {
			t.Fatalf("Refresh of the live session = %v", err)
		}
	}

	for name, attempt := range map[string]struct{ pod, nonce string }{
		"same gateway pod":    {testPodA, "nonceR0000000002"},
		"another gateway pod": {testPodB, "nonceR0000000003"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := authorize(attempt.pod, first, attempt.nonce)
			expectErr(t, "Authorize with a used token", err, connectip.ErrTokenInUse)
			if errors.Is(err, connectip.ErrUnauthenticated) || errors.Is(err, connectip.ErrForbidden) {
				t.Fatalf("Authorize with a used token = %v, want a retryable refusal", err)
			}
			if _, ok := errors.AsType[*connectip.RetryAfterError](err); !ok {
				t.Fatalf("Authorize with a used token = %v, want a RetryAfterError", err)
			}
			stillLive()
		})
	}
	t.Run("a retry of the same call", func(t *testing.T) {
		again, err := authorize(testPodA, first, "nonceR0000000001")
		if err != nil || again.Authorization != live.Authorization {
			t.Fatalf("retry = %+v, %v, want authorization %s", again, err, live.Authorization)
		}
	})
	t.Run("a reconnect with a new token", func(t *testing.T) {
		again, err := authorize(testPodA, newToken(t, key, f.clock()), "nonceR0000000004")
		if err != nil || again.Authorization != live.Authorization {
			t.Fatalf("reconnect = %+v, %v, want authorization %s", again, err, live.Authorization)
		}
	})
	t.Run("a restarted authority", func(t *testing.T) {
		before := f.auth
		defer func() { f.auth = before }()
		f.advance(time.Second)
		f.auth = &Authority{Client: before.Client, Namespace: before.Namespace, Provider: before.Provider,
			ProviderServiceAccount: before.ProviderServiceAccount, Cell: before.Cell, Now: before.Now,
			Log: before.Log, Started: f.clock()}
		_, err := authorize(testPodB, first, "nonceR0000000005")
		expectErr(t, "Authorize with a token from before the restart", err, connectip.ErrTokenInUse)
		stillLive()
		if _, err := authorize(testPodA, newToken(t, key, f.clock()), "nonceR0000000006"); err != nil {
			t.Fatalf("Authorize with a token from after the restart = %v", err)
		}
	})
	t.Run("a move to another gateway pod", func(t *testing.T) {
		moved := newToken(t, key, f.clock())
		_, err := authorize(testPodB, moved, "nonceR0000000007")
		expectErr(t, "Authorize on another pod", err, connectip.ErrReleasePending)
		pending, _ := errors.AsType[*connectip.RetryAfterError](err)
		_, err = authorize(testPodB, moved, "nonceR0000000008")
		expectErr(t, "Authorize with the same token over the other transport", err, connectip.ErrTokenInUse)
		reused, ok := errors.AsType[*connectip.RetryAfterError](err)
		if !ok || reused.After != pending.After {
			t.Fatalf("reused token = %#v, want Retry-After %v", err, pending.After)
		}
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		if _, err := authorize(testPodB, newToken(t, key, f.clock()), "nonceR0000000009"); err != nil {
			t.Fatalf("Authorize after the release = %v", err)
		}
	})
}
