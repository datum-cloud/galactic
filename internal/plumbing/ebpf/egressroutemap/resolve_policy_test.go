// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package egressroutemap

import (
	"net"
	"net/netip"
	"sync"
	"testing"
)

// policyRecorder replaces resolveLinkAndL2Fn with a resolver that succeeds for
// every SID and records the default-route policy each SID was resolved with.
type policyRecorder struct {
	mu   sync.Mutex
	seen map[string][]defaultRoutePolicy
}

func recordPolicies(t *testing.T) *policyRecorder {
	t.Helper()
	r := &policyRecorder{seen: map[string][]defaultRoutePolicy{}}
	prev := resolveLinkAndL2Fn
	resolveLinkAndL2Fn = func(sid net.IP, policy defaultRoutePolicy) (int, net.HardwareAddr, net.HardwareAddr, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.seen[sid.String()] = append(r.seen[sid.String()], policy)
		return fakeLinkIndex, fakeDmac, fakeSmac, nil
	}
	t.Cleanup(func() { resolveLinkAndL2Fn = prev })
	return r
}

// want fails the test unless sid was resolved at least once and every time
// with policy.
func (r *policyRecorder) want(t *testing.T, caller string, sid net.IP, policy defaultRoutePolicy) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	got := r.seen[sid.String()]
	if len(got) == 0 {
		t.Errorf("%s: %s was never resolved", caller, sid)
		return
	}
	for _, p := range got {
		if p != policy {
			t.Errorf("%s: %s resolved with allowDefault=%t, want %t", caller, sid, bool(p), bool(policy))
		}
	}
}

func (r *policyRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = map[string][]defaultRoutePolicy{}
}

// TestResolvePolicyPerCaller pins which callers reject a SID matched only by a
// default route (#1853). Shard selection rejects it, since a shard's fabric
// route being withdrawn is how its death shows. A remote node's SID accepts it
// when the caller asks, since a site reached over the Internet is only ever
// matched by the default.
func TestResolvePolicyPerCaller(t *testing.T) {
	rec := recordPolicies(t)
	shard := net.ParseIP("2001:db8:ff02:9:e001::")
	remote := net.ParseIP("2001:db8:200:1:e00d::")
	_, host, _ := net.ParseCIDR("2001:db8:a::1/128")

	t.Run("Register without options rejects default routes", func(t *testing.T) {
		rec.reset()
		if err := NewEgressRouteTable(newFakeTable()).Register(1, DefaultPrefix, shard); err != nil {
			t.Fatal(err)
		}
		rec.want(t, "Register", shard, rejectDefault)
	})

	t.Run("Register with AllowDefaultRoute allows them", func(t *testing.T) {
		rec.reset()
		if err := NewEgressRouteTable(newFakeTable()).Register(1, host, remote, AllowDefaultRoute()); err != nil {
			t.Fatal(err)
		}
		rec.want(t, "Register(AllowDefaultRoute)", remote, allowDefault)
	})

	t.Run("RegisterECMP honours the option", func(t *testing.T) {
		rec.reset()
		if err := NewEgressRouteTable(newFakeTable()).RegisterECMP(1, host, []net.IP{remote}); err != nil {
			t.Fatal(err)
		}
		rec.want(t, "RegisterECMP", remote, rejectDefault)

		rec.reset()
		if err := NewEgressRouteTable(newFakeTable()).RegisterECMP(
			1, host, []net.IP{remote}, AllowDefaultRoute()); err != nil {
			t.Fatal(err)
		}
		rec.want(t, "RegisterECMP(AllowDefaultRoute)", remote, allowDefault)
	})

	t.Run("Refresh rejects for shard entries and allows for the rest", func(t *testing.T) {
		tbl := NewEgressRouteTable(newFakeTable())
		if err := tbl.Register(1, DefaultPrefix, shard); err != nil {
			t.Fatal(err)
		}
		if err := tbl.Register(1, host, remote, AllowDefaultRoute()); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		if _, err := tbl.Refresh(nil, []net.IP{shard}); err != nil {
			t.Fatal(err)
		}
		rec.want(t, "Refresh shard entry", shard, rejectDefault)
		rec.want(t, "Refresh remote entry", remote, allowDefault)
	})

	t.Run("shard group resolution rejects default routes", func(t *testing.T) {
		rec.reset()
		resolveShards([]candidate{{sid: netip.MustParseAddr(shard.String())}})
		rec.want(t, "resolveShards", shard, rejectDefault)
	})
}
