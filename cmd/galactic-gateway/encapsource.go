// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// Backoff bounds for waiting on this node's BGPRouter at startup.
const (
	encapSourceRetryInitial = time.Second
	encapSourceRetryMax     = 30 * time.Second
)

// noRouterYetError reports that no BGPRouter targeting this node carries an SRv6
// locator and node ID yet. resolveEncapSource retries it, as it does
// listRoutersError; every other error is returned.
type noRouterYetError struct{ nodeName string }

func (e noRouterYetError) Error() string {
	return "no BGPRouter with an SRv6 locator and node ID targets node " + e.nodeName
}

// listRoutersError reports that listing BGPRouters failed: the API server was
// unreachable, timed out, refused the request, or does not serve the kind.
// resolveEncapSource retries it, logging the error on every attempt.
type listRoutersError struct{ err error }

func (e listRoutersError) Error() string { return "list BGPRouters: " + e.err.Error() }

func (e listRoutersError) Unwrap() error { return e.err }

// resolveEncapSource returns the outer-header source the edge datapath writes
// on every packet it encapsulates: configured when it is set, and otherwise
// this node's locator address, derived from the BGPRouter targeting it (#707).
// The derived value is what deployments used to set by hand, so leaving the
// setting unset changes nothing on the wire.
//
// It runs before the manager starts, so reader must be uncached
// (mgr.GetAPIReader()). The lookup spans every namespace: the gateway has no
// namespace setting of its own, and its ClusterRole already lists BGPRouters
// cluster-wide.
//
// A node whose router is missing or still lacks a locator or node ID is
// waited on, with backoff, until ctx is done, and so is a failed list of
// BGPRouters. Each failed list is logged as a warning, so an error that
// persists, such as a missing RBAC grant, stays visible while it is retried.
// The gateway cannot advertise a VIP without that router anyway, and
// both health services stay NOT_SERVING meanwhile, so the wait is bounded by
// the caller's startup probe: the kubelet restarts the container when it
// expires, and the wait starts over.
// Two routers for this node that disagree on the address are an error, never
// a guess.
func resolveEncapSource(ctx context.Context, reader client.Reader, nodeName, configured string) (string, error) {
	if configured != "" {
		slog.Info("Using the configured edge gateway SRv6 encapsulation source", "address", configured)
		return configured, nil
	}

	delay := encapSourceRetryInitial
	for {
		addr, err := encapSourceFromRouters(ctx, reader, nodeName)
		if err == nil {
			slog.Info("Derived the edge gateway SRv6 encapsulation source from this node's BGPRouter",
				"address", addr)
			return addr.String(), nil
		}
		switch {
		case errors.As(err, &listRoutersError{}):
			slog.Warn("Listing BGPRouters to derive the edge gateway SRv6 encapsulation source failed; retrying",
				"nodeName", nodeName, "retryIn", delay, "error", err)
		case errors.As(err, &noRouterYetError{}):
			slog.Info("Waiting for this node's BGPRouter to derive the edge gateway SRv6 encapsulation source",
				"nodeName", nodeName, "retryIn", delay)
		default:
			return "", err
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", fmt.Errorf("derive SRv6 encapsulation source: %w (last: %w)", ctx.Err(), err)
		case <-timer.C:
		}
		delay = min(2*delay, encapSourceRetryMax)
	}
}

// encapSourceFromRouters derives this node's locator address from every
// Galactic-owned BGPRouter (one with no routerClassName) whose target is the
// Node nodeName (an empty kind counts as Node) and that carries a locator and
// node ID. It returns noRouterYetError when
// there is none, and listRoutersError when the list fails.
func encapSourceFromRouters(ctx context.Context, reader client.Reader, nodeName string) (netip.Addr, error) {
	list := &bgpv1alpha1.BGPRouterList{}
	if err := reader.List(ctx, list); err != nil {
		return netip.Addr{}, listRoutersError{err: err}
	}

	var (
		found netip.Addr
		from  string
	)
	for i := range list.Items {
		router := &list.Items[i]
		if router.Spec.TargetRef.Name != nodeName || !bgpv1alpha1.IsLegacyOwned(router) {
			continue
		}
		if kind := router.Spec.TargetRef.Kind; kind != "" && kind != "Node" {
			continue
		}
		if router.Spec.SRv6Locator == "" || router.Spec.NodeID == 0 {
			continue
		}
		addr, err := srv6.NodeLocatorAddress(router.Spec.SRv6Locator, router.Spec.NodeID)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("derive SRv6 encapsulation source from BGPRouter %s/%s: %w",
				router.Namespace, router.Name, err)
		}
		name := router.Namespace + "/" + router.Name
		if found.IsValid() && found != addr {
			return netip.Addr{}, fmt.Errorf(
				"BGPRouters %s and %s both target node %s but derive different SRv6 encapsulation sources "+
					"(%s, %s); set %s or remove one", from, name, nodeName, found, addr, config.EnvGatewaySRv6Address)
		}
		found, from = addr, name
	}
	if !found.IsValid() {
		return netip.Addr{}, noRouterYetError{nodeName: nodeName}
	}
	return found, nil
}

// encapSourceIsNodeLocator reports whether encapSrc, as resolveEncapSource
// returned it, names this node: whether its first 64 bits, the Block and Node
// ID, are those of this node's locator address. edge_lb treats a backend uSID
// with those bits as local and delivers it through the node's own uplink, so
// the gateway reports LocalDelivery only when this holds.
//
// A derived source is the node's locator address by construction. A
// configured one is compared against the BGPRouter targeting this node: one
// that differs, or a router not readable yet, reports false and is logged,
// and nodeLocatorCheck asks again later.
func encapSourceIsNodeLocator(
	ctx context.Context, reader client.Reader, nodeName, configured, encapSrc string,
) bool {
	if configured == "" {
		return true
	}
	src, err := netip.ParseAddr(encapSrc)
	if err != nil {
		return false
	}
	node, err := encapSourceFromRouters(ctx, reader, nodeName)
	if err != nil {
		slog.Warn("Not delivering to backends on this node: its locator could not be read",
			"nodeName", nodeName, "error", err)
		return false
	}
	if a, b := src.As16(), node.As16(); [8]byte(a[:8]) != [8]byte(b[:8]) {
		slog.Warn("Not delivering to backends on this node: the configured SRv6 encapsulation source "+
			"is outside this node's locator", "configured", src, "locator", node)
		return false
	}
	return true
}

// usidIngressAttachedToAll reports whether attached holds for every one of
// ifaces, and there is at least one. edge_lb runs on every public uplink, so a
// flow for a backend on this node can arrive on any of them, and one arriving
// where usid_ingress is not receiving meets the discard route for the node's
// own locator. Local delivery is reported only once every uplink hands such a
// flow up.
func usidIngressAttachedToAll(ifaces []string, attached func(string) bool) bool {
	return len(ifaces) > 0 && !slices.ContainsFunc(ifaces, func(iface string) bool { return !attached(iface) })
}

// usidIngressAttached reports whether usid_ingress receives the traffic on
// iface, the public interface edge_lb runs on, where a flow for a backend on
// this node is handed up. Attached behind another tcx program is not enough.
// Without it the packet meets the discard route for the node's own locator,
// so the gateway must not report LocalDelivery. A failure is logged at debug
// level: it is asked on every status write and is expected until galactic-cni
// attaches, or moves its link back to the head of the chain.
func usidIngressAttached(iface string) bool {
	if iface == "" {
		return false
	}
	if err := attach.IngressAttachedTo(iface); err != nil {
		slog.Debug("Not delivering to backends on this node: usid_ingress does not receive the public interface's traffic",
			"interface", iface, "error", err)
		return false
	}
	return true
}

// nodeLocatorRecheck is how often nodeLocatorCheck asks again while its answer
// is false.
const nodeLocatorRecheck = 30 * time.Second

// nodeLocatorCheck answers encapSourceIsNodeLocator for the gateway's life,
// since the gateway asks on every status write: it keeps a true answer, and
// while the answer is false asks again at most every interval, so a router
// that becomes readable after startup turns local delivery on without a
// restart.
type nodeLocatorCheck struct {
	check    func() bool
	interval time.Duration
	now      func() time.Time

	mu    sync.Mutex
	ok    bool
	asked time.Time
}

// holds reports the current answer, asking check when it is due.
func (c *nodeLocatorCheck) holds() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok {
		return true
	}
	now := c.now()
	if !c.asked.IsZero() && now.Sub(c.asked) < c.interval {
		return false
	}
	c.asked = now
	c.ok = c.check()
	return c.ok
}
