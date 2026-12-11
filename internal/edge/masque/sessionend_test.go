// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/edge/connectip"
)

// TestClientEndReason maps every way a request ends to what its client is
// told: replaced by another client or by a newer request of its own,
// revoked for a grant that is revoked, refused on refresh or
// expired, and no reason otherwise.
func TestClientEndReason(t *testing.T) {
	want := map[string]connectip.EndReason{
		reasonReplaced:     connectip.EndReasonReplaced,
		reasonNewerSession: connectip.EndReasonNewerSession,
		reasonRevoked:      connectip.EndReasonRevoked,
		reasonGrantRevoked: connectip.EndReasonRevoked,
		reasonGrantExpired: connectip.EndReasonRevoked,
	}
	for reason := range endReasons {
		if got := clientEndReason(reason); got != want[reason] {
			t.Errorf("clientEndReason(%q) = %d, want %d", reason, got, want[reason])
		}
	}
}

// TestSessionEndReason ends requests the ways the provider ends them on
// purpose and checks the reason each lease reports once Done is closed.
func TestSessionEndReason(t *testing.T) {
	setRefresh := func(h *harness, f func(Grant) (Grant, error)) {
		h.mu.Lock()
		h.refresh = f
		h.mu.Unlock()
	}
	for _, tc := range []struct {
		name string
		// refresh refreshes the grant every 2 ms instead of the default.
		refresh bool
		end     func(*testing.T, *harness, connectip.Lease)
		want    connectip.EndReason
	}{
		{
			name: "replaced",
			end: func(t *testing.T, h *harness, _ connectip.Lease) {
				l2 := h.admit(credA1)
				t.Cleanup(func() { _ = l2.Close() })
			},
			want: connectip.EndReasonReplaced,
		},
		{
			name: "revoked",
			end:  func(_ *testing.T, h *harness, _ connectip.Lease) { h.a.Revoke("a1") },
			want: connectip.EndReasonRevoked,
		},
		{
			name:    "refused on refresh",
			refresh: true,
			end: func(_ *testing.T, h *harness, _ connectip.Lease) {
				setRefresh(h, func(Grant) (Grant, error) { return Grant{}, connectip.ErrForbidden })
			},
			want: connectip.EndReasonRevoked,
		},
		{
			name: "grant expired",
			end: func(t *testing.T, h *harness, l connectip.Lease) {
				s, err := h.a.Open(context.Background(), l.Info())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				h.mu.Lock()
				h.now = h.now.Add(2 * time.Hour)
				h.mu.Unlock()
				_ = s.WritePacket(packet("fd00:10::5"))
			},
			want: connectip.EndReasonRevoked,
		},
		{
			name:    "grant changed",
			refresh: true,
			end: func(_ *testing.T, h *harness, _ connectip.Lease) {
				setRefresh(h, func(g Grant) (Grant, error) {
					g.Prefix, g.NotAfter = netip.MustParsePrefix("fd00:10:0:1:9::/96"), g.NotAfter.Add(time.Hour)
					return g, nil
				})
			},
			want: connectip.EndReasonNone,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			if tc.refresh {
				h.a.cfg.Refresh = 2 * time.Millisecond
			}
			l := h.admit(credA1)
			// Close the request once it ends, as its transport would, so a
			// replacement does not wait for it.
			serve(l, nil)
			t.Cleanup(func() { _ = l.Close() })
			r, ok := l.(connectip.EndReasoner)
			if !ok {
				t.Fatal("the lease does not report an end reason")
			}
			if got := r.EndReason(); got != connectip.EndReasonNone {
				t.Fatalf("an open request's end reason = %d, want none", got)
			}
			tc.end(t, h, l)
			expectDone(t, l, tc.name)
			if got := r.EndReason(); got != tc.want {
				t.Fatalf("end reason = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestReplacementEndReason replaces a connector's request and checks the
// old request's end reason and how it is counted: a newer request of the
// same client gives reason 3, counted as replaced_same_client, whatever the
// transports, and another client's, or one where either side sent no
// client ID, gives reason 1, counted as replaced.
func TestReplacementEndReason(t *testing.T) {
	const (
		clientA = "AAAAAAAAAAAAAAAAAAAAAA"
		clientB = "BBBBBBBBBBBBBBBBBBBBBA"
	)
	for _, tc := range []struct {
		name                 string
		oldTransport         string
		newTransport         string
		oldClient, newClient string
		want                 connectip.EndReason
	}{
		{"same client, h2 to h3", "h2", "h3", clientA, clientA, connectip.EndReasonNewerSession},
		{"same client, h3 to h3", "h3", "h3", clientA, clientA, connectip.EndReasonNewerSession},
		{"another client", "h3", "h3", clientA, clientB, connectip.EndReasonReplaced},
		{"old request sent no ID", "h2", "h3", "", clientA, connectip.EndReasonReplaced},
		{"new request sent no ID", "h2", "h3", clientA, "", connectip.EndReasonReplaced},
		{"neither sent an ID", "h3", "h3", "", "", connectip.EndReasonReplaced},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			admit := func(transport, clientID string) connectip.Lease {
				t.Helper()
				ctx := connectip.WithClientID(connectip.WithTransport(context.Background(), transport), clientID)
				l, err := h.a.Admit(ctx, credA1, testVPCName)
				if err != nil {
					t.Fatalf("admit: %v", err)
				}
				return l
			}
			l1 := admit(tc.oldTransport, tc.oldClient)
			serve(l1, nil)
			t.Cleanup(func() { _ = l1.Close() })
			label := endReplaced
			if tc.want == connectip.EndReasonNewerSession {
				label = endReplacedSameClient
			}
			before := ends(label)
			l2 := admit(tc.newTransport, tc.newClient)
			t.Cleanup(func() { _ = l2.Close() })
			expectDone(t, l1, "the replacement")
			if got := l1.(connectip.EndReasoner).EndReason(); got != tc.want {
				t.Fatalf("replaced request's end reason = %d, want %d", got, tc.want)
			}
			if got := ends(label) - before; got != 1 {
				t.Errorf("%s request ends rose by %v, want 1", label, got)
			}
			expectLive(t, l2, "the replacement")
		})
	}
}
