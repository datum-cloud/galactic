package connectip

import (
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// ResolverGrant is a single-writer session's independently renewable packet grant.
type ResolverGrant struct {
	now   func() time.Time
	state atomic.Pointer[resolverSnapshot]
}

type resolverSnapshot struct {
	host    netip.Prefix
	until   time.Time
	changed chan struct{}
}

func NewResolverGrant(now func() time.Time) *ResolverGrant {
	grant := &ResolverGrant{now: now}
	grant.state.Store(&resolverSnapshot{changed: make(chan struct{})})
	return grant
}

func ResolverHost(route *galacticv1alpha1.MASQUEResolverRoute, baseline []netip.Prefix) (netip.Prefix, error) {
	if route == nil {
		return netip.Prefix{}, nil
	}
	host, err := netip.ParsePrefix(route.Host)
	if err != nil || host.Bits() != 128 || host.Addr().Is4In6() || !host.Addr().IsGlobalUnicast() ||
		route.NotAfter.IsZero() || slices.ContainsFunc(baseline, func(prefix netip.Prefix) bool {
		return prefix.Contains(host.Addr())
	}) {
		return netip.Prefix{}, fmt.Errorf("invalid or baseline-covered resolver host %q", route.Host)
	}
	return host, nil
}

func (grant *ResolverGrant) Update(route *galacticv1alpha1.MASQUEResolverRoute, baseline []netip.Prefix) {
	host, _ := ResolverHost(route, baseline)
	var until time.Time
	if host.IsValid() {
		until = route.NotAfter.Time
	}
	previous := grant.state.Load()
	if previous.host == host && previous.until.Equal(until) {
		return
	}
	grant.state.Store(&resolverSnapshot{host: host, until: until, changed: make(chan struct{})})
	close(previous.changed)
}

func (grant *ResolverGrant) current(state *resolverSnapshot) bool {
	return state.host.IsValid() && grant.now().Before(state.until)
}

func (grant *ResolverGrant) advertised(base []netip.Prefix, state *resolverSnapshot) []netip.Prefix {
	if grant.current(state) {
		return append(slices.Clip(base), state.host)
	}
	return base
}
