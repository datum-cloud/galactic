// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/edgepreflight"
	"go.datum.net/galactic/internal/plumbing/ebpf/natattach"
)

// reasonEgressXDPTransmitUnsupported is the local handoff readiness reason
// while an uplink cannot take the native XDP redirects that carry a local
// pair's translated packets out of the node.
const reasonEgressXDPTransmitUnsupported = "EgressXDPTransmitUnsupported"

// egressXmitGate checks that every uplink accepts native XDP redirects.
// nat_ingress runs native on a pair's NAT end, so each packet it translates
// leaves through a native XDP_REDIRECT to the uplink the FIB picks. An
// uplink that cannot take one, such as a veth whose peer has neither an XDP
// program nor GRO, drops every such packet after the program counted it
// redirected. While any uplink cannot, the shard claims no pair, so its
// node's tenants keep reaching it, or another shard, over the fabric.
type egressXmitGate struct {
	// uplinks returns the shard's logical uplinks.
	uplinks func() ([]string, error)
	// target returns the interface a packet leaving through an uplink is
	// redirected to.
	target func(uplink string) (string, error)
	// accepts reports whether an interface accepts native XDP redirects.
	accepts func(iface string) (bool, error)

	mu sync.Mutex
	// unknown is the last "cannot tell" condition logged, so it is logged
	// once while it persists.
	unknown string
}

func newEgressXmitGate(override []string) *egressXmitGate {
	return &egressXmitGate{
		uplinks: func() ([]string, error) { return natattach.SelectUplinks(override) },
		target:  redirectTarget,
		accepts: edgepreflight.InterfaceAcceptsXDPRedirect,
	}
}

// blocked returns why the shard's local pairs cannot send their translated
// packets out, or "" when every uplink accepts native XDP redirects. An
// uplink whose support cannot be read does not block: it is logged once.
func (g *egressXmitGate) blocked() string {
	uplinks, err := g.uplinks()
	if err != nil {
		g.noteUnknown(fmt.Sprintf("cannot select the uplinks: %v", err))
		return ""
	}
	var unknown []string
	for _, u := range uplinks {
		t, err := g.target(u)
		if err != nil {
			unknown = append(unknown, err.Error())
			continue
		}
		ok, err := g.accepts(t)
		switch {
		case err != nil:
			unknown = append(unknown, fmt.Sprintf("%s: %v", t, err))
		case !ok && t == u:
			return fmt.Sprintf("uplink %s does not accept native XDP redirects", u)
		case !ok:
			return fmt.Sprintf("uplink %s's lower device %s does not accept native XDP redirects", u, t)
		}
	}
	msg := ""
	if len(unknown) > 0 {
		msg = fmt.Sprint(unknown)
	}
	g.noteUnknown(msg)
	return ""
}

func (g *egressXmitGate) noteUnknown(msg string) {
	g.mu.Lock()
	changed := g.unknown != msg
	g.unknown = msg
	g.mu.Unlock()
	if changed && msg != "" {
		slog.Warn("Cannot tell whether every uplink accepts native XDP redirects; serving local pairs "+
			"without that check", "detail", msg)
	}
}

// redirectTarget returns the interface nat_ingress redirects a packet
// leaving through uplink to: a VLAN uplink's lower device, since nat.c
// pushes the tag itself and redirects there, and otherwise uplink itself.
func redirectTarget(uplink string) (string, error) {
	l, err := netlink.LinkByName(uplink)
	if err != nil {
		return "", fmt.Errorf("find uplink %s: %w", uplink, err)
	}
	v, ok := l.(*netlink.Vlan)
	if !ok {
		return uplink, nil
	}
	if v.ParentIndex <= 0 {
		return "", errors.New("VLAN uplink " + uplink + " has no lower device in this namespace")
	}
	lower, err := netlink.LinkByIndex(v.ParentIndex)
	if err != nil {
		return "", fmt.Errorf("find the lower device of VLAN uplink %s: %w", uplink, err)
	}
	return lower.Attrs().Name, nil
}
