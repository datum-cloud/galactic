// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"errors"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

// fakeTCX is a TCX link that records being closed.
type fakeTCX struct {
	link.Link
	ifindex int
	closed  bool
}

func (f *fakeTCX) Close() error { f.closed = true; return nil }

// TestNeighSet_FollowsTargets drives NeighSet against a fake netlink view: it
// attaches to new targets, retries a failed attach, re-attaches an interface
// replaced under the same name, and detaches from one no longer wanted.
func TestNeighSet_FollowsTargets(t *testing.T) {
	ifaces := map[string]int{"a": 1, "b": 2}
	origLink, origAttach := linkByNameFn, tcxAttachFn
	t.Cleanup(func() { linkByNameFn, tcxAttachFn = origLink, origAttach })
	linkByNameFn = func(name string) (netlink.Link, error) {
		idx, ok := ifaces[name]
		if !ok {
			return nil, errors.New("no such link")
		}
		return &fakeLink{attrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
	}
	var (
		attached []*fakeTCX
		failOn   = map[int]bool{2: true}
	)
	tcxAttachFn = func(_ *ebpf.Program, ifindex int) (link.Link, error) {
		if failOn[ifindex] {
			return nil, errors.New("attach refused")
		}
		l := &fakeTCX{ifindex: ifindex}
		attached = append(attached, l)
		return l, nil
	}
	held := func(s *NeighSet) []string {
		got := s.Attached()
		slices.Sort(got)
		return got
	}

	s := NewNeighSet(nil)
	missing, err := s.Reconcile([]string{"a", "b"})
	if err == nil || !slices.Equal(missing, []string{"b"}) {
		t.Fatalf("first Reconcile = %v, %v; want [b] and an error", missing, err)
	}
	if got := held(s); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("attached %v, want [a]", got)
	}

	failOn[2] = false
	if missing, err := s.Reconcile([]string{"a", "b"}); err != nil || len(missing) != 0 {
		t.Fatalf("retry Reconcile = %v, %v; want nothing missing", missing, err)
	}
	if len(attached) != 2 {
		t.Fatalf("%d attaches, want 2: a held link is not attached again", len(attached))
	}

	ifaces["a"] = 7 // a replaced under the same name
	if _, err := s.Reconcile([]string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if !attached[0].closed || len(attached) != 3 || attached[2].ifindex != 7 {
		t.Fatalf("replaced interface: old closed=%v, attaches %d; want the old link closed and a new one on 7",
			attached[0].closed, len(attached))
	}

	if _, err := s.Reconcile([]string{"a"}); err != nil {
		t.Fatal(err)
	}
	if !attached[1].closed || !slices.Equal(held(s), []string{"a"}) {
		t.Fatalf("after dropping b: b closed=%v, attached %v; want b detached", attached[1].closed, held(s))
	}

	if err := s.Close(); err != nil || !attached[2].closed || len(s.Attached()) != 0 {
		t.Fatalf("Close = %v, a closed=%v, attached %v", err, attached[2].closed, s.Attached())
	}
}
