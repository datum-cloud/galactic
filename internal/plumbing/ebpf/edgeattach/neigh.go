// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// tcxAttachFn is an override point so NeighSet's tests need no root.
var tcxAttachFn = func(program *ebpf.Program, ifindex int) (link.Link, error) {
	return link.AttachTCX(link.TCXOptions{
		Program:   program,
		Interface: ifindex,
		Attach:    ebpf.AttachTCXIngress,
		Anchor:    link.Head(),
	})
}

type neighLink struct {
	link    link.Link
	ifindex int
}

// NeighSet keeps edge_return_neigh on the TCX ingress hook of the interfaces
// edge_return runs on, where it delivers the replies edge_return hands to the
// kernel for an unresolved next hop before netfilter can drop them (see
// edgedsr.c). It goes first on the hook and claims only VIP-sourced replies,
// which edge_return already claims at XDP.
//
// The links are not pinned: they come off when the process exits, and the
// next process attaches its own. Unlike XDP, a TCX attach does not reset the
// interface, so the set follows the targets exactly.
//
// A NeighSet is safe for concurrent use.
type NeighSet struct {
	mu      sync.Mutex
	program *ebpf.Program
	links   map[string]neighLink
}

// NewNeighSet returns an empty NeighSet for program, edgeprog's
// EdgeReturnNeigh.
func NewNeighSet(program *ebpf.Program) *NeighSet {
	return &NeighSet{program: program, links: map[string]neighLink{}}
}

// Reconcile attaches the program to every interface in desired that does not
// hold it, re-attaches it where an interface was replaced under the same
// name, and takes it off every other interface. It returns the interfaces it
// could not attach to, with the errors joined; the next call retries them.
func (s *NeighSet) Reconcile(desired []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]int{}
	lookupErr := map[string]error{}
	for _, name := range desired {
		l, err := linkByNameFn(name)
		if err != nil {
			lookupErr[name] = err // gone: dropped below, attached once it is back
			continue
		}
		want[name] = l.Attrs().Index
	}
	for name, held := range s.links {
		if idx, ok := want[name]; !ok || idx != held.ifindex {
			_ = held.link.Close() // a vanished interface took the attachment with it
			delete(s.links, name)
		}
	}
	var (
		missing []string
		errs    []error
	)
	for _, name := range desired {
		if _, ok := s.links[name]; ok {
			continue
		}
		idx, ok := want[name]
		if !ok {
			missing = append(missing, name)
			errs = append(errs, fmt.Errorf("edgeattach: find link %q: %w", name, lookupErr[name]))
			continue
		}
		l, err := tcxAttachFn(s.program, idx)
		if err != nil {
			missing = append(missing, name)
			errs = append(errs, fmt.Errorf("edgeattach: attach edge_return_neigh to %q: %w", name, err))
			continue
		}
		s.links[name] = neighLink{link: l, ifindex: idx}
	}
	return missing, errors.Join(errs...)
}

// Attached returns the interfaces holding the program, in no order.
func (s *NeighSet) Attached() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.links))
	for name := range s.links {
		out = append(out, name)
	}
	return out
}

// Close takes the program off every interface.
func (s *NeighSet) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := make([]error, 0, len(s.links))
	for name, held := range s.links {
		errs = append(errs, held.link.Close())
		delete(s.links, name)
	}
	return errors.Join(errs...)
}
