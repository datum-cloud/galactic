package connectip

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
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

type silenceContextKey struct{}

// WithSilence returns ctx carrying silent, which reports whether the client of
// a request's connection has gone silent: it has sent nothing for so long that
// it left a ping unanswered, so it has probably gone. An Authorizer can keep
// silent and call it for as long as the session it admits lasts.
func WithSilence(ctx context.Context, silent func() bool) context.Context {
	return context.WithValue(ctx, silenceContextKey{}, silent)
}

// SilenceFromContext returns the function WithSilence stored, or one that
// always reports false.
func SilenceFromContext(ctx context.Context) func() bool {
	if silent, ok := ctx.Value(silenceContextKey{}).(func() bool); ok {
		return silent
	}
	return func() bool { return false }
}

// ErrPathMTU indicates that the path toward the client cannot carry a
// MinInnerMTU packet.
var ErrPathMTU = errors.New("path cannot carry the minimum inner MTU")

// ErrProbeLimited indicates that the server's budget of path probes, its
// own or the credential's, is in use. The refusal is temporary and carries
// a RetryAfterError.
var ErrProbeLimited = errors.New("too many path probes in progress")

type pathProbeContextKey struct{}

// pathProbe runs a request's path probe at most once and keeps its result.
type pathProbe struct {
	once  sync.Once
	probe func(context.Context) error
	// start, when set, runs before the probe. It returns the function that
	// ends what it took, or an error that refuses the probe without
	// running it.
	start func() (func(), error)
	// done, when set, receives the probe's result once the probe has run
	// to a conclusion about the path: nil or an error wrapping ErrPathMTU.
	done func(error)
	err  error
}

// run probes the path once; later calls return the first result. A probe
// cut short by ctx returns ctx's error, not ErrPathMTU, since it says
// nothing about the path.
func (p *pathProbe) run(ctx context.Context) error {
	p.once.Do(func() {
		if p.start != nil {
			end, err := p.start()
			if err != nil {
				p.err = err
				return
			}
			defer end()
		}
		err := p.probe(ctx)
		switch {
		case err == nil:
		case ctx.Err() != nil:
			p.err = fmt.Errorf("path probe stopped: %w", context.Cause(ctx))
			return
		default:
			p.err = fmt.Errorf("%w: %w", ErrPathMTU, err)
		}
		if p.done != nil {
			p.done(p.err)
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
// ErrPathMTU when it cannot, or ErrProbeLimited when the server has no
// probe budget free. An Admission calls it once the client is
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

// ClientIDHeader names the request header carrying the client's identifier,
// the same on every session of one client: 16 random bytes in unpadded
// base64url, 22 characters.
const ClientIDHeader = "Galactic-Client-Id"

type clientIDContextKey struct{}

// WithClientID returns ctx carrying the client ID of a request, so the
// Admission can tell a client's own new session from another client's. The
// ID is the client's claim alone: it decides only which SESSION_END reason
// a replaced session gets, never whether a request is admitted.
func WithClientID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, clientIDContextKey{}, id)
}

// ClientIDFromContext returns the client ID WithClientID stored, or "".
func ClientIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(clientIDContextKey{}).(string)
	return id
}

// requestClientID returns r's ClientIDHeader when it is exactly one
// well-formed ID, and "" otherwise.
func requestClientID(r *http.Request) string {
	values := r.Header.Values(ClientIDHeader)
	if len(values) != 1 || len(values[0]) != 22 {
		return ""
	}
	if b, err := base64.RawURLEncoding.Strict().DecodeString(values[0]); err != nil || len(b) != 16 {
		return ""
	}
	return values[0]
}
