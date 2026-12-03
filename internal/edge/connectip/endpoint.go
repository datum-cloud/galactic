package connectip

import (
	"context"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

type endpointContextKey struct{}

type remoteContextKey struct{}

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
