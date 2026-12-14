// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
)

// TestAbandonedAdmissionFreesTheConnector abandons an admission after
// Authorize issued a fresh authorization, as a client does when its own
// deadline passes while the route's first claim waits. The provider retires
// the authorization and deletes the attachment that never carried a
// request, at once: Config.Idle is an hour, so waiting it out would fail
// the test. The authority refuses a connector's next Authorize until the
// authorization and the attachment's allocation are gone.
func TestAbandonedAdmissionFreesTheConnector(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
		probe  func(context.Context) error
	}{
		{name: "route never accepted"},
		{name: "client gave up", cancel: true},
		{name: "path probe failed", probe: func(context.Context) error { return errors.New("no probe acknowledged") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			h.a.cfg.Prepare = 300 * time.Millisecond
			if tc.probe == nil {
				h.setCore(h.programmed, nil)
			}
			ctx := context.Background()
			if tc.probe != nil {
				ctx = connectip.WithPathProbe(ctx, tc.probe)
			}
			if tc.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				time.AfterFunc(50*time.Millisecond, cancel)
			}
			start := time.Now()
			if l, err := h.a.Admit(ctx, credA1, testVPCName); err == nil {
				_ = l.Close()
				t.Fatal("the admission succeeded, want it refused")
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("the admission took %v", d)
			}
			h.mu.Lock()
			calls := strings.Join(h.calls, ", ")
			h.mu.Unlock()
			if !strings.Contains(calls, "retired a1") {
				t.Fatalf("the abandoned admission did %q, want its authorization retired", calls)
			}
			var att galacticv1alpha1.EdgeAttachment
			err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS,
				Name: provider.AttachmentName(svcA.UID, testPod)}, &att)
			if !apierrors.IsNotFound(err) {
				t.Fatalf("attachment after the abandoned admission: %v, want it deleted", err)
			}
		})
	}
}
