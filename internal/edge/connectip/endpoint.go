package connectip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

type endpointContextKey struct{}

type remoteContextKey struct{}

type requestHostContextKey struct{}

func WithEndpoint(ctx context.Context, endpoint galacticv1alpha1.MASQUEEndpointReference) context.Context {
	return context.WithValue(ctx, endpointContextKey{}, endpoint)
}

func EndpointFromContext(ctx context.Context) *galacticv1alpha1.MASQUEEndpointReference {
	endpoint, ok := ctx.Value(endpointContextKey{}).(galacticv1alpha1.MASQUEEndpointReference)
	if !ok {
		return nil
	}
	return &endpoint
}

// WithRemote returns ctx carrying the remote address a request came from,
// so an Admission can log where a refused client is.
func WithRemote(ctx context.Context, remote string) context.Context {
	return context.WithValue(ctx, remoteContextKey{}, remote)
}

// RemoteFromContext returns the remote address WithRemote stored, or "".
func RemoteFromContext(ctx context.Context) string {
	remote, _ := ctx.Value(remoteContextKey{}).(string)
	return remote
}

// WithRequestHost returns ctx carrying the host a request was sent to, its
// :authority or Host without the port, lowercased. An Authorizer passes it
// on so that a credential bound to one gateway hostname is refused on
// another.
func WithRequestHost(ctx context.Context, authority string) context.Context {
	return context.WithValue(ctx, requestHostContextKey{}, RequestHost(authority))
}

// RequestHostFromContext returns the host WithRequestHost stored, or "".
func RequestHostFromContext(ctx context.Context) string {
	host, _ := ctx.Value(requestHostContextKey{}).(string)
	return host
}

// RequestHost returns the lowercased host of authority, a host[:port],
// without the port or the brackets of an IPv6 literal.
func RequestHost(authority string) string {
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
}

type transportContextKey struct{}

// WithTransport returns ctx carrying the transport a request arrived over,
// h3 or h2, so an Authorizer can report it with the session it admits.
func WithTransport(ctx context.Context, transport string) context.Context {
	return context.WithValue(ctx, transportContextKey{}, transport)
}

// TransportFromContext returns the transport WithTransport stored, or "".
func TransportFromContext(ctx context.Context) string {
	transport, _ := ctx.Value(transportContextKey{}).(string)
	return transport
}

// ErrPathMTU indicates that the path toward the client cannot carry a
// MinInnerMTU packet.
var ErrPathMTU = errors.New("path cannot carry the minimum inner MTU")

type pathProbeContextKey struct{}

// pathProbe runs a request's path probe at most once and keeps its result.
type pathProbe struct {
	once  sync.Once
	probe func(context.Context) error
	err   error
}

// run probes the path once; later calls return the first result. A probe
// cut short by ctx returns ctx's error, not ErrPathMTU, since it says
// nothing about the path.
func (p *pathProbe) run(ctx context.Context) error {
	p.once.Do(func() {
		err := p.probe(ctx)
		switch {
		case err == nil:
		case ctx.Err() != nil:
			p.err = fmt.Errorf("path probe stopped: %w", context.Cause(ctx))
		default:
			p.err = fmt.Errorf("%w: %w", ErrPathMTU, err)
		}
	})
	return p.err
}

// withPathProbe returns ctx carrying p, for ProbePath.
func withPathProbe(ctx context.Context, p *pathProbe) context.Context {
	return context.WithValue(ctx, pathProbeContextKey{}, p)
}

// WithPathProbe returns ctx carrying probe, which ProbePath runs at most
// once. The server installs its transport's probe this way; an Admission's
// tests can install their own.
func WithPathProbe(ctx context.Context, probe func(context.Context) error) context.Context {
	return withPathProbe(ctx, &pathProbe{probe: probe})
}

// ProbePath checks that the path toward the client of the request ctx
// belongs to can carry a MinInnerMTU packet, and returns an error wrapping
// ErrPathMTU when it cannot. An Admission calls it once the client is
// authorized and before the admission ends another request, so a request
// whose path fails the probe leaves the connector's open request
// forwarding. The server probes a request whose Admission did not call it
// before accepting it. It returns nil for a ctx that carries no probe.
func ProbePath(ctx context.Context) error {
	p, ok := ctx.Value(pathProbeContextKey{}).(*pathProbe)
	if !ok {
		return nil
	}
	return p.run(ctx)
}
