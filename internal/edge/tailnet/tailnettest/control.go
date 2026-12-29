// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tailnettest runs a tailnet control server for tests, standing in
// for a tailnet Datum does not run, such as one on Tailscale's service.
package tailnettest

import (
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// CustomerControl is testcontrol plus the route approval and primary
// election a tailnet's control server does. testcontrol assigns every node
// Tailscale-range addresses, requires an auth key, and grants the tags a
// node requests, but approves no route and chooses no primary router.
//
// A node is online while it has a map stream open. For each approved
// prefix, the primary is the online node advertising it that registered
// first, and it keeps the prefix until it goes offline or stops
// advertising it, as Tailscale's default active-passive route selection
// does. Tailscale removes an ephemeral node from the tailnet once it is
// offline, so a node that is not online is not a member of the tailnet.
type CustomerControl struct {
	// Server is the underlying control server. Tests may set its hooks
	// before any node registers.
	Server *testcontrol.Server

	mu         sync.Mutex
	approved   []netip.Prefix
	advertised map[key.NodePublic][]netip.Prefix
	hostnames  map[key.NodePublic]string
	streams    map[key.NodePublic]int
	joined     map[key.NodePublic]int
	primary    map[netip.Prefix]key.NodePublic
	served     map[key.NodePublic][]netip.Prefix
}

var disablePortmapper sync.Once

// DisablePortmapper turns the Tailscale port mapper off for the rest of the
// process. A test cannot restore the setting at its end: a port mapper
// goroutine that outlives a closed client can still read it, which the race
// detector reports as a race with the restore.
func DisablePortmapper() {
	disablePortmapper.Do(func() { envknob.Setenv("TS_DISABLE_PORTMAPPER", "true") })
}

// New starts a control server that accepts only authKey and grants the
// tags. It stops when t ends.
func New(t testing.TB, authKey string, tags ...string) *CustomerControl {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	DisablePortmapper()
	c := &CustomerControl{
		advertised: map[key.NodePublic][]netip.Prefix{},
		hostnames:  map[key.NodePublic]string{},
		streams:    map[key.NodePublic]int{},
		joined:     map[key.NodePublic]int{},
		primary:    map[netip.Prefix]key.NodePublic{},
		served:     map[key.NodePublic][]netip.Prefix{},
	}
	owners := map[string][]string{}
	for _, tag := range tags {
		owners[tag] = nil
	}
	c.Server = &testcontrol.Server{
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		Logf:           logger.Discard,
		RequireAuthKey: authKey,
		// A non-nil TagOwners grants the tags a node requests when it
		// registers, as the tags an auth key carries are granted.
		TagOwners:      owners,
		AllOnline:      true,
		HoldMapRequest: c.mapRequest,
	}
	c.Server.HTTPTestServer = httptest.NewServer(c.Server)
	t.Cleanup(c.Server.HTTPTestServer.Close)
	return c
}

// URL is the control server's URL.
func (c *CustomerControl) URL() string { return c.Server.HTTPTestServer.URL }

// mapRequest records what a map request says about its node, and whether
// it opens a stream, then elects primaries again. It returns the hook
// testcontrol calls when the request ends: for a stream, when the node
// goes offline.
func (c *CustomerControl) mapRequest(req *tailcfg.MapRequest) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	nk := req.NodeKey
	if _, ok := c.joined[nk]; !ok {
		c.joined[nk] = len(c.joined)
	}
	if req.Hostinfo != nil {
		c.advertised[nk] = slices.Clone(req.Hostinfo.RoutableIPs)
		c.hostnames[nk] = req.Hostinfo.Hostname
	}
	if req.Stream {
		c.streams[nk]++
	}
	c.electLocked()
	if !req.Stream {
		return nil
	}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.streams[nk]--
		c.electLocked()
	}
}

// Approve approves prefix, as a tailnet admin or an autoApprovers rule
// does.
func (c *CustomerControl) Approve(prefix netip.Prefix) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approved = append(c.approved, prefix)
	c.electLocked()
}

// Members returns the hostnames of the nodes online now, sorted. A
// hostname appears once for each online node using it.
func (c *CustomerControl) Members() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var names []string
	for nk, n := range c.streams {
		if n > 0 {
			names = append(names, c.hostnames[nk])
		}
	}
	slices.Sort(names)
	return names
}

// Advertised returns the routes the online node named hostname last
// advertised, and whether such a node is online.
func (c *CustomerControl) Advertised(hostname string) ([]netip.Prefix, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for nk, name := range c.hostnames {
		if name == hostname && c.streams[nk] > 0 {
			return slices.Clone(c.advertised[nk]), true
		}
	}
	return nil, false
}

// Tags returns the ACL tags the control server granted the online node
// named hostname, and whether such a node is online.
func (c *CustomerControl) Tags(hostname string) ([]string, bool) {
	c.mu.Lock()
	var nk key.NodePublic
	found := false
	for k, name := range c.hostnames {
		if name == hostname && c.streams[k] > 0 {
			nk, found = k, true
			break
		}
	}
	c.mu.Unlock()
	if !found {
		return nil, false
	}
	n := c.Server.Node(nk)
	if n == nil {
		return nil, false
	}
	return slices.Clone(n.Tags), true
}

func (c *CustomerControl) eligibleLocked(nk key.NodePublic, p netip.Prefix) bool {
	return c.streams[nk] > 0 && slices.Contains(c.advertised[nk], p)
}

// electLocked chooses the primary for every approved prefix and tells
// testcontrol which routes each node serves. testcontrol puts a node's
// served routes in its PrimaryRoutes and in its own and its peers'
// AllowedIPs.
func (c *CustomerControl) electLocked() {
	for _, p := range c.approved {
		if cur, ok := c.primary[p]; ok && c.eligibleLocked(cur, p) {
			continue
		}
		delete(c.primary, p)
		var best key.NodePublic
		found := false
		for nk := range c.advertised {
			if c.eligibleLocked(nk, p) && (!found || c.joined[nk] < c.joined[best]) {
				best, found = nk, true
			}
		}
		if found {
			c.primary[p] = best
		}
	}
	served := map[key.NodePublic][]netip.Prefix{}
	for p, nk := range c.primary {
		served[nk] = append(served[nk], p)
	}
	for nk := range c.advertised {
		routes := served[nk]
		slices.SortFunc(routes, netip.Prefix.Compare)
		if !slices.Equal(routes, c.served[nk]) {
			c.served[nk] = routes
			c.Server.SetSubnetRoutes(nk, routes)
		}
	}
}
