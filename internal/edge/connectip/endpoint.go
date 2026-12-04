package connectip

import (
	"context"
	"net"
	"strings"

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
