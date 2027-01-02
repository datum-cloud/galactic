// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package worker

import (
	"sync/atomic"
	"testing"
	"time"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/worker/module"
	"go.datum.net/galactic/internal/worker/module/fake"
)

// settlerModule is a fake Local module that counts the settles it is told of.
type settlerModule struct {
	*fake.Module
	settled atomic.Int64
}

func (s *settlerModule) Settled() { s.settled.Add(1) }

var _ module.Settler = (*settlerModule)(nil)

// settleEnv makes the next incarnation's Local module a settlerModule, paused
// at Plan when pause is set, and returns a function that reads it.
func settleEnv(e *env, pause bool) (get func() *settlerModule, entered func() <-chan struct{}) {
	var sm *settlerModule
	var ch <-chan struct{}
	e.modules = func(h *fake.Host) []module.Module {
		sm = &settlerModule{Module: fake.New("local", workerv1alpha1.Mode_MODE_LOCAL, h)}
		if pause {
			ch = sm.PausePlan()
		}
		return []module.Module{sm, fake.New("fabric", workerv1alpha1.Mode_MODE_FABRIC, h)}
	}
	return func() *settlerModule { return sm }, func() <-chan struct{} { return ch }
}

// twoScopes starts an incarnation, readies a claim in each of two VPCs and
// stops it, leaving two scopes for the next start to reconcile.
func twoScopes(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.start()
	e.mustOK(e.request(natSA, key(vpcA, "svc-a"), 1, veth("guest-a1")))
	e.mustOK(e.request(natSA, key(vpcB, "svc-b"), 1, veth("guest-b1")))
	e.waitReady(mkey(vpcA, "svc-a"), 1)
	e.waitReady(mkey(vpcB, "svc-b"), 1)
	e.crash()
	return e
}

// TestSettleAfterEveryScopeReconciles checks that a restarted Worker tells
// its modules to settle only once every scope has reconciled, once, and then
// reconciles every scope again so what the module held back applies.
func TestSettleAfterEveryScopeReconciles(t *testing.T) {
	e := twoScopes(t)
	get, entered := settleEnv(e, true)
	e.start()
	<-entered()
	sm := get()
	if n := sm.settled.Load(); n != 0 {
		t.Fatalf("settled %d times before any scope reconciled", n)
	}
	sm.ResumePlan()
	e.eventually("modules settled", func() bool { return sm.settled.Load() == 1 })
	e.eventually("every scope reconciled again", func() bool { return sm.PlanCalls.Load() >= 4 })
	e.idle()
	if n := sm.settled.Load(); n != 1 {
		t.Fatalf("settled %d times, want once", n)
	}
}

// TestSettleAfterTimeout checks that a scope that does not reconcile cannot
// hold the modules back for good: Worker settles them after SettleTimeout.
func TestSettleAfterTimeout(t *testing.T) {
	e := twoScopes(t)
	e.cfg.SettleTimeout = 50 * time.Millisecond
	get, entered := settleEnv(e, true)
	e.start()
	<-entered()
	sm := get()
	e.eventually("modules settled with the scopes still unreconciled", func() bool { return sm.settled.Load() == 1 })
	sm.ResumePlan()
	e.idle()
	if n := sm.settled.Load(); n != 1 {
		t.Fatalf("settled %d times, want once", n)
	}
}

// TestSettleWithNoScopes checks that a Worker with nothing to reconcile
// settles its modules at once.
func TestSettleWithNoScopes(t *testing.T) {
	e := newEnv(t)
	get, _ := settleEnv(e, false)
	e.start()
	if n := get().settled.Load(); n != 1 {
		t.Fatalf("settled %d times at start, want once", n)
	}
}
