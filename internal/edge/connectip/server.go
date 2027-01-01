// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/yosida95/uritemplate/v3"
)

const (
	// TemplatePath is the :path of every CONNECT-IP request the server
	// accepts.
	TemplatePath = "/.well-known/masque/ip/*/*/"
	// VPCHeader names the request header that selects the request's VPC.
	VPCHeader = "Galactic-VPC"
	// ContractVersionHeader names the request header carrying the Datum
	// Connect contract version the client meets, such as 0.3.
	ContractVersionHeader = "Galactic-Contract-Version"
	// ContractVersionsHeader names the response header of a refused
	// contract version. It lists SupportedContractVersions.
	ContractVersionsHeader = "Galactic-Contract-Versions"

	// MinInnerMTU is the smallest inner packet every accepted request must be
	// able to carry toward the client.
	MinInnerMTU = 1280

	// DefaultInitialPacketSize is the QUIC packet size the server uses when
	// Config.QUICConfig is nil. It leaves room for a MinInnerMTU packet
	// plus QUIC, HTTP Datagram and context ID overhead. The server never
	// grows it; see pathwatch.go.
	DefaultInitialPacketSize = 1350

	connectIPProtocol = "connect-ip"

	// probeContextID is a proxy-allocated context ID that is never
	// registered, so a client drops a datagram carrying it.
	probeContextID = 1

	maxPacketSize = 65535

	// errExcessiveLoad is the HTTP/3 H3_EXCESSIVE_LOAD error code.
	errExcessiveLoad = 0x0107
)

// deliveryTimeout bounds one write toward a client, a packet or an HTTP/2
// capsule. A client that stops receiving for longer ends its own session.
// Tests shorten it.
var deliveryTimeout = 5 * time.Second

// Default limits apply to each zero field of Limits. They are the initial
// per-pod targets in docs/designs/masque/contract.md; MaxSessions covers
// 32 active connectors plus 32 replacements, and the alerts
// GalacticMasqueNearlyFull and GalacticMasqueUpdateWontFit are set for
// that many. DefaultMaxConnectionsPerSource fits those 32 connectors
// behind one NAT address plus 8 more, so a quarter of them can hold a
// second connection while moving from HTTP/2 back to HTTP/3. At 40, four
// sources are still needed to fill the 128 connections, as at 32; 43 would
// let three do it.
const (
	DefaultMaxConnections             = 128
	DefaultMaxConnectionsPerSource    = 40
	DefaultMaxStreamsPerConn          = 2
	DefaultMaxHeaderBytes             = 8 << 10
	DefaultHandshakeTimeout           = 5 * time.Second
	DefaultMaxAdmissions              = 16
	DefaultMaxAdmissionsPerCredential = 2
	DefaultMaxSessions                = 64
	DefaultMaxProbes                  = 32
	DefaultMaxProbesPerCredential     = 2
)

// Limits bound the work any client can make the server do before and after
// admission. A zero field takes its default.
type Limits struct {
	// MaxConnections caps open QUIC and TCP connections together. The
	// server closes a QUIC connection over the cap with H3_EXCESSIVE_LOAD,
	// and a TCP connection as soon as it is accepted.
	MaxConnections int
	// MaxConnectionsPerSource caps the open QUIC and TCP connections from
	// one source, an IPv4 address or an IPv6 /64, closing the rest the same
	// way. A QUIC connection counts once its handshake completes, a TCP
	// connection once it is accepted. Clients behind one NAT share it, and
	// a client moving from HTTP/2 back to HTTP/3 briefly holds two
	// connections.
	// It must be at most half of MaxConnections, so at least two sources
	// are needed to fill the server and the limit never turns off; the
	// default is lowered to that bound when MaxConnections is small.
	MaxConnectionsPerSource int
	// MaxStreamsPerConn caps the concurrent request streams of one
	// connection. It is QUIC's MaxIncomingStreams and HTTP/2's
	// SETTINGS_MAX_CONCURRENT_STREAMS.
	MaxStreamsPerConn int
	// MaxHeaderBytes caps the size of a request's header section.
	MaxHeaderBytes int
	// HandshakeTimeout bounds a QUIC handshake from the client's first
	// packet, and a TLS handshake on TCP. quic-go allows a handshake twice
	// its HandshakeIdleTimeout, so that is set to half of HandshakeTimeout.
	HandshakeTimeout time.Duration
	// MaxAdmissions caps the requests waiting on Admission.Admit at once. A
	// request leaves it, and MaxAdmissionsPerCredential, when it starts its
	// path probe, so probes over paths that never answer cannot hold every
	// admission slot. What Admit does after the probe, such as replacing the
	// connector's open request, is then bounded by MaxSessions alone.
	MaxAdmissions int
	// MaxAdmissionsPerCredential caps the requests waiting on
	// Admission.Admit at once with one bearer credential. It is checked
	// after MaxSessions and MaxAdmissions.
	MaxAdmissionsPerCredential int
	// MaxSessions caps the requests admitted at once.
	MaxSessions int
	// MaxProbes caps the HTTP/3 path probes running at once. A probe over
	// the cap is refused with 503 and Retry-After.
	MaxProbes int
	// MaxProbesPerCredential caps the HTTP/3 path probes running at once
	// for one bearer credential, refusing the rest the same way.
	MaxProbesPerCredential int
}

// withDefaults fills each zero field with its default. The default
// MaxConnectionsPerSource is lowered to the ceiling when a small
// MaxConnections puts the ceiling under it.
func (l Limits) withDefaults() Limits {
	maxConns := cmp.Or(l.MaxConnections, DefaultMaxConnections)
	return Limits{
		MaxConnections: maxConns,
		MaxConnectionsPerSource: cmp.Or(l.MaxConnectionsPerSource,
			min(DefaultMaxConnectionsPerSource, Limits{MaxConnections: maxConns}.perSourceCeiling())),
		MaxStreamsPerConn:          cmp.Or(l.MaxStreamsPerConn, DefaultMaxStreamsPerConn),
		MaxHeaderBytes:             cmp.Or(l.MaxHeaderBytes, DefaultMaxHeaderBytes),
		HandshakeTimeout:           cmp.Or(l.HandshakeTimeout, DefaultHandshakeTimeout),
		MaxAdmissions:              cmp.Or(l.MaxAdmissions, DefaultMaxAdmissions),
		MaxAdmissionsPerCredential: cmp.Or(l.MaxAdmissionsPerCredential, DefaultMaxAdmissionsPerCredential),
		MaxSessions:                cmp.Or(l.MaxSessions, DefaultMaxSessions),
		MaxProbes:                  cmp.Or(l.MaxProbes, DefaultMaxProbes),
		MaxProbesPerCredential:     cmp.Or(l.MaxProbesPerCredential, DefaultMaxProbesPerCredential),
	}
}

// perSourceCeiling is the highest MaxConnectionsPerSource allowed: half of
// MaxConnections, so at least two sources are needed to fill the server and
// the per-source limit never turns off, and at least 1.
func (l Limits) perSourceCeiling() int {
	return max(1, l.MaxConnections/2)
}

// Config configures a Server.
type Config struct {
	ResolveEndpoint func(*http.Request) (context.Context, func(), error)
	// Authority is the host[:port] clients send as :authority.
	Authority string
	// TLSConfig holds the server certificate.
	TLSConfig *tls.Config
	// QUICConfig is optional; datagrams are always enabled, path MTU
	// discovery is always disabled, and MaxIncomingStreams and
	// HandshakeIdleTimeout come from Limits. Its InitialPacketSize is the
	// fixed QUIC packet size, DefaultInitialPacketSize when nil or 0. Its
	// KeepAlivePeriod and MaxIdleTimeout are 5 s and 20 s when nil or 0; see
	// livenessTimers. A Tracer still receives every event.
	QUICConfig *quic.Config
	// Limits is optional; see Limits for the defaults.
	Limits Limits
	// Admission authenticates requests and supplies an authorized prefix lease.
	Admission Admission
	// RequestContext is optional. Given a request, it returns the context
	// the request is served and admitted with, derived from the request's
	// own. It passes Admission what a request carries beyond its credential
	// and VPC, such as a proof bound to the request's TLS connection. It
	// runs after ResolveEndpoint, on the context that returns.
	RequestContext func(*http.Request) context.Context
	Backend        PacketBackend
	// Logger is optional and defaults to slog.Default().
	Logger *slog.Logger
}

// Server terminates CONNECT-IP requests over HTTP/3 and HTTP/2.
type Server struct {
	resolveEndpoint func(*http.Request) (context.Context, func(), error)
	authority       string
	template        *uritemplate.Template
	admission       Admission
	requestContext  func(*http.Request) context.Context
	backend         PacketBackend
	log             *slog.Logger
	h3              *http3.Server
	h2              *http.Server

	// limits has every default applied. conns counts open QUIC
	// connections; admitting, probing and active hold one token per request
	// in Admit before its probe, per running probe and per admitted request.
	limits    Limits
	conns     atomic.Int64
	admitting chan struct{}
	probing   chan struct{}
	active    chan struct{}

	// countMu guards the open connections of each source, keyed by
	// sourceKey, and the requests in Admit and the running probes of each
	// credential digest.
	countMu    sync.Mutex
	sources    map[netip.Prefix]int
	credential map[[sha256.Size]byte]int
	probes     map[[sha256.Size]byte]int

	// backoff refuses the HTTP/3 requests of credentials whose path
	// recently failed the probe.
	backoff *probeBackoff

	mu        sync.Mutex
	closed    bool
	listeners []*quic.EarlyListener
	sessions  sync.WaitGroup
}

// requestContextMark marks a request's context before Config.RequestContext
// runs, so that ServeHTTP can tell the hook returned a context derived from
// it.
type requestContextMark struct{}

type quicConnKey struct{}

// pathWatchKey is the request context key of its connection's pathWatch.
type pathWatchKey struct{}

// NewServer validates cfg and returns a Server. It returns an error when the
// authority, TLS config, admission authority or backend is missing, or when
// Limits.MaxConnectionsPerSource is negative or over half of
// MaxConnections.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Authority == "" && cfg.ResolveEndpoint == nil {
		return nil, errors.New("authority is required")
	}
	if cfg.TLSConfig == nil {
		return nil, errors.New("TLS config is required")
	}
	if cfg.Admission == nil {
		return nil, errors.New("admission is required")
	}
	if cfg.Backend == nil {
		return nil, errors.New("backend is required")
	}
	template, err := uritemplate.New("https://" + cfg.Authority + TemplatePath)
	if err != nil {
		return nil, fmt.Errorf("could not parse URI template: %w", err)
	}
	ceiling := cfg.Limits.withDefaults().perSourceCeiling()
	if n := cfg.Limits.MaxConnectionsPerSource; n < 0 || n > ceiling {
		return nil, fmt.Errorf("MaxConnectionsPerSource %d must be between 1 and %d, half of MaxConnections, "+
			"or 0 for the default", n, ceiling)
	}

	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	quicConf := &quic.Config{}
	if cfg.QUICConfig != nil {
		quicConf = cfg.QUICConfig.Clone()
	}
	if quicConf.InitialPacketSize == 0 {
		quicConf.InitialPacketSize = DefaultInitialPacketSize
	}
	quicConf.KeepAlivePeriod = cmp.Or(quicConf.KeepAlivePeriod, liveness.quicPing)
	quicConf.MaxIdleTimeout = cmp.Or(quicConf.MaxIdleTimeout, liveness.quicIdle)
	limits := cfg.Limits.withDefaults()
	quicConf.EnableDatagrams = true
	// quic-go never shrinks a size it discovered, so a path that shrank
	// would drop packets the Packet Too Big check let through.
	quicConf.DisablePathMTUDiscovery = true
	innerTracer := quicConf.Tracer
	quicConf.Tracer = func(ctx context.Context, isClient bool, id quic.ConnectionID) qlogwriter.Trace {
		var inner qlogwriter.Trace
		if innerTracer != nil {
			inner = innerTracer(ctx, isClient, id)
		}
		return newPathWatch(inner, log)
	}
	quicConf.MaxIncomingStreams = int64(limits.MaxStreamsPerConn)
	quicConf.HandshakeIdleTimeout = limits.HandshakeTimeout / 2

	s := &Server{
		resolveEndpoint: cfg.ResolveEndpoint,
		authority:       cfg.Authority,
		template:        template,
		admission:       cfg.Admission,
		requestContext:  cfg.RequestContext,
		backend:         cfg.Backend,
		log:             log,
		limits:          limits,
		admitting:       make(chan struct{}, limits.MaxAdmissions),
		probing:         make(chan struct{}, limits.MaxProbes),
		active:          make(chan struct{}, limits.MaxSessions),
		sources:         map[netip.Prefix]int{},
		credential:      map[[sha256.Size]byte]int{},
		probes:          map[[sha256.Size]byte]int{},
		backoff:         newProbeBackoff(),
	}
	s.h3 = &http3.Server{
		Handler:         s,
		EnableDatagrams: true,
		MaxHeaderBytes:  limits.MaxHeaderBytes,
		IdleTimeout:     liveness.noRequest,
		TLSConfig:       http3.ConfigureTLSConfig(cfg.TLSConfig),
		QUICConfig:      quicConf,
		Logger:          log,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			s.countConn(c)
			if w, ok := c.QlogTrace().(*pathWatch); ok {
				w.attach(c)
				ctx = context.WithValue(ctx, pathWatchKey{}, w)
				ctx = context.WithValue(ctx, lastHeardKey{}, &w.heard)
			}
			return context.WithValue(ctx, quicConnKey{}, c)
		},
	}
	var h2Only http.Protocols
	h2Only.SetHTTP2(true)
	h2TLS := cfg.TLSConfig.Clone()
	h2TLS.NextProtos = []string{"h2"}
	s.h2 = &http.Server{
		Handler:   s,
		TLSConfig: h2TLS,
		Protocols: &h2Only,
		// net/http bounds the TLS handshake by ReadHeaderTimeout. HTTP/2
		// streams then run without a read or write deadline.
		ReadHeaderTimeout: limits.HandshakeTimeout,
		IdleTimeout:       liveness.noRequest,
		MaxHeaderBytes:    limits.MaxHeaderBytes,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: limits.MaxStreamsPerConn,
			SendPingTimeout:      liveness.h2Ping,
			PingTimeout:          liveness.h2PingWait,
		},
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tlsConn, ok := c.(*tls.Conn); ok {
				if counted, ok := tlsConn.NetConn().(*countedConn); ok {
					return context.WithValue(ctx, lastHeardKey{}, &counted.heard)
				}
			}
			return ctx
		},
	}
	return s, nil
}

// Serve serves CONNECT-IP over HTTP/3 on conn until the server is closed.
//
// The server owns the QUIC listener, not the HTTP/3 server, so that Close can
// close the connections still waiting in its accept queue; see
// drainAcceptQueue. http3.Server does not wrap the session tickets of a
// listener it did not create, so the settings check that guards 0-RTT resumption
// does not run here; 0-RTT is off unless Config.QUICConfig turns it on.
func (s *Server) Serve(conn net.PacketConn) error {
	quicConf := s.h3.QUICConfig.Clone()
	quicConf.EnableDatagrams = s.h3.EnableDatagrams
	ln, err := quic.ListenEarly(conn, http3.ConfigureTLSConfig(s.h3.TLSConfig), quicConf)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return http.ErrServerClosed
	}
	s.listeners = append(s.listeners, ln)
	s.mu.Unlock()
	return s.h3.ServeListener(ln)
}

// Close closes every listener and connection and waits for every session to
// end.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	listeners := s.listeners
	s.listeners = nil
	s.mu.Unlock()
	// Close and drain the listeners before the HTTP/3 server: its Close waits
	// for every connection handler, and until the listener is closed new
	// handshakes keep landing in the accept queue.
	var err error
	for _, ln := range listeners {
		err = errors.Join(err, ln.Close())
		ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		drainAcceptQueue(ctx, ln)
		cancel()
	}
	err = errors.Join(err, s.h3.Close(), s.h2.Close())
	s.sessions.Wait()
	return err
}

// drainTimeout bounds how long Close waits for a closed listener's accept
// queue to empty.
const drainTimeout = 5 * time.Second

// drainAcceptQueue closes every connection that finished its handshake and is
// still waiting in the accept queue of ln, which must already be closed. After
// a close, Accept returns the queued connections and then ErrServerClosed. The
// HTTP/3 server stops accepting when it closes, so without this a client that
// completed its handshake just before the close is never told, and waits for
// its own idle timeout.
func drainAcceptQueue(ctx context.Context, ln interface {
	Accept(context.Context) (*quic.Conn, error)
}) {
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server closed")
	}
}

// ServeHTTP admits a CONNECT-IP request over HTTP/3 or HTTP/2 and, once
// admitted, proxies its packets until the request or its connection ends.
// Both transports share every step after parsing: limits, admission, grant
// checks, the backend session and the packet policy.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.resolveEndpoint != nil {
		ctx, release, err := s.resolveEndpoint(r)
		if err != nil {
			s.reject(w, r, http.StatusMisdirectedRequest, outcomeBadRequest, "unknown or unavailable endpoint", nil)
			return
		}
		defer release()
		r = r.WithContext(ctx)
	}
	if s.requestContext != nil {
		// The hook must derive its context from the request's, keeping the
		// request's cancellation and what endpoint resolution added: a
		// marker put in first must come back.
		ctx := s.requestContext(r.WithContext(context.WithValue(r.Context(), requestContextMark{}, true)))
		if marked, _ := ctx.Value(requestContextMark{}).(bool); !marked {
			s.reject(w, r, http.StatusServiceUnavailable, outcomeUnavailable,
				"request context not derived from the request", nil)
			return
		}
		r = r.WithContext(ctx)
	}
	switch r.ProtoMajor {
	case 3:
		s.serveH3(w, r)
	case 2:
		s.serveH2(w, r)
	default:
		s.reject(w, r, http.StatusHTTPVersionNotSupported, outcomeBadRequest, "CONNECT-IP needs HTTP/3 or HTTP/2", nil)
	}
}

func (s *Server) serveH3(w http.ResponseWriter, r *http.Request) {
	// The connect-ip upgrade token implies the Capsule Protocol, so RFC 9484
	// does not require clients to send Capsule-Protocol, but the parser does.
	if _, ok := r.Header[http3.CapsuleProtocolHeader]; !ok && r.Proto == connectIPProtocol {
		r.Header.Set(http3.CapsuleProtocolHeader, "?1")
	}
	template := s.template
	if s.resolveEndpoint != nil {
		template = uritemplate.MustNew("https://" + r.Host + TemplatePath)
	}
	_, err := connectip.ParseProxyRequest(r, template)
	if err != nil {
		status := http.StatusBadRequest
		if perr, ok := errors.AsType[*connectip.ProxyRequestParseError](err); ok {
			status = perr.HTTPStatus
		}
		s.reject(w, r, status, outcomeBadRequest, "invalid CONNECT-IP request", err)
		return
	}
	if r.URL.Path != TemplatePath {
		s.reject(w, r, http.StatusNotFound, outcomeBadRequest, "unknown path", nil)
		return
	}
	s.serve(w, r, &h3Request{r: r})
}

// transport is what one request's HTTP version supplies to serve.
type transport interface {
	// probe checks, after admission, that the path can carry a
	// MinInnerMTU packet toward the client.
	probe(ctx context.Context) error
	// accept answers the request with 2xx and returns its tunnel.
	accept(w http.ResponseWriter) (tunnel, error)
}

// tunnel is an accepted CONNECT-IP request. ReadPacket returns client
// packets and WritePacket sends packets to the client, returning an ICMP
// error for the backend when the packet cannot be sent. Close must be
// idempotent and unblock every other method.
type tunnel interface {
	ReadPacket(b []byte) (int, error)
	WritePacket(b []byte) (icmp []byte, err error)
	AssignAddresses(prefixes []netip.Prefix) error
	AdvertiseRoute(routes []connectip.IPRoute) error
	receiveAddressRequest(ctx context.Context) (addressRequest, error)
	// pathLost returns a channel closed once the path toward the client
	// stops carrying MinInnerMTU packets, or nil when the transport cannot
	// lose them silently.
	pathLost() <-chan struct{}
	// sendSessionEnd sends a SESSION_END carrying reason, without waiting
	// long for a client that stopped reading.
	sendSessionEnd(reason EndReason) error
	Close() error
	// abort closes whatever must close to unblock a WritePacket that the
	// client has stopped draining.
	abort()
}

// addressRequest is one ADDRESS_REQUEST. respond takes one assignment per
// requested prefix, where the zero Prefix rejects it, and any unsolicited
// assignments.
type addressRequest struct {
	prefixes []netip.Prefix
	respond  func(assigned, additional []netip.Prefix) error
}

// serve runs the transport-neutral part of a parsed request.
func (s *Server) serve(w http.ResponseWriter, r *http.Request, t transport) {
	if !supportedContract(r) {
		w.Header().Set(ContractVersionsHeader, strings.Join(SupportedContractVersions, ", "))
		s.reject(w, r, http.StatusBadRequest, outcomeIncompatible, "unsupported contract version", nil)
		return
	}
	token, ok := bearerToken(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		s.reject(w, r, http.StatusUnauthorized, outcomeUnauthenticated, "missing or unknown credential", nil)
		return
	}
	vpcName, ok := requestedVPC(r)
	if !ok {
		s.reject(w, r, http.StatusBadRequest, outcomeBadRequest, "request must name exactly one VPC", nil)
		return
	}
	if !s.startSession() {
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeUnavailable, "server is closing", nil)
		return
	}
	defer s.sessions.Done()
	// Every cap is taken before Admit, so an unauthenticated client cannot
	// queue work behind them. The global caps come first, so a flood of
	// credentials spends no digest work.
	if !tryAcquire(s.active) {
		capRefusals.WithLabelValues(capSessions).Inc()
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeLimited, "too many sessions", nil)
		return
	}
	defer release(s.active)
	if !tryAcquire(s.admitting) {
		capRefusals.WithLabelValues(capAdmissions).Inc()
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeLimited, "too many admissions in progress", nil)
		return
	}
	transport := transportOf(r)
	// The Admission runs the probe through ProbePath before it replaces the
	// connector's open request, so a path that fails it ends nothing.
	probe := &pathProbe{probe: t.probe}
	actx := WithTransport(WithRequestHost(WithRemote(r.Context(), r.RemoteAddr), r.Host), transport)
	actx = WithClientID(actx, requestClientID(r))
	actx = withPathProbe(actx, probe)
	if heard, ok := r.Context().Value(lastHeardKey{}).(*lastHeard); ok {
		actx = WithSilence(actx, heard.silent)
	}
	lease, admitted, err := s.admit(actx, transport, token, vpcName, probe)
	if errors.Is(err, errProbeBackoff) {
		s.reject(w, r, http.StatusServiceUnavailable, outcomeMTUBackoff,
			"path recently failed the minimum inner MTU probe", nil)
		return
	}
	if !admitted {
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeLimited,
			"too many admissions in progress for one credential", nil)
		return
	}
	if s.rejectProbe(w, r, err) {
		return
	}
	if err != nil {
		status, outcome := admissionStatus(w, err)
		s.reject(w, r, status, outcome, "admission rejected", err)
		return
	}
	if lease == nil {
		s.reject(w, r, http.StatusServiceUnavailable, outcomeInvalidGrant, "missing admission lease", nil)
		return
	}
	defer func() {
		if err := lease.Close(); err != nil {
			s.log.Warn("could not release admission lease", "remote", r.RemoteAddr, "error", err)
		}
	}()
	info := lease.Info()
	routes, err := routeRanges(lease.Routes())
	if err != nil || !validGrant(info, lease.Routes(), vpcName) || lease.Done() == nil {
		s.reject(w, r, http.StatusServiceUnavailable, outcomeInvalidGrant, "invalid admission grant", err)
		return
	}
	select {
	case <-lease.Done():
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeExpired, "admission expired", nil)
		return
	default:
	}
	// Only an admitted client may receive the probe datagram. An Admission
	// that already ran the probe through ProbePath returns its result here.
	if err := probe.run(r.Context()); err != nil {
		if !s.rejectProbe(w, r, err) {
			s.reject(w, r, http.StatusServiceUnavailable, outcomeMTU, "path cannot carry the minimum inner MTU", err)
		}
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ender := &sessionEnder{lease: lease}
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-lease.Done():
			// The client learns why before the tunnel closes.
			ender.leaseEnded()
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() { cancel(); <-watchDone }()
	log := s.log.With("transport", transport, "remote", r.RemoteAddr,
		"session", info.ID, "connector", info.Connector, "principal", info.Principal,
		"vpc", info.VPC, "prefix", info.Prefix, "attachment", info.Attachment,
		"claim", info.Claim, "epoch", info.Epoch)
	sess, err := s.backend.Open(ctx, info)
	if err != nil {
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeBackendUnavailable, "backend unavailable", err)
		return
	}
	defer func() {
		if err := sess.Close(); err != nil {
			log.Warn("could not close backend session", "error", err)
		}
	}()

	if err := ctx.Err(); err != nil {
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeExpired, "admission expired during setup", err)
		return
	}
	conn, err := t.accept(w)
	if err != nil {
		requestsTotal.WithLabelValues(transport, outcomeAcceptFailed).Inc()
		log.Warn("could not accept request", "outcome", outcomeAcceptFailed, "error", err)
		return
	}
	requestsTotal.WithLabelValues(transport, outcomeAccepted).Inc()
	ender.accepted(conn, log)
	tunnels := openTunnels.WithLabelValues(transport)
	tunnels.Inc()
	defer tunnels.Dec()
	accepted := time.Now()
	cause := causeSetupFailed
	defer func() {
		cause = s.endCause(lease, cause)
		tunnelEnds.WithLabelValues(transport, cause).Inc()
		log.Info("CONNECT-IP request ended", "cause", cause, "duration", time.Since(accepted))
	}()
	defer func() {
		if err := conn.Close(); err != nil {
			log.Debug("could not close CONNECT-IP stream cleanly", "error", err)
		}
	}()
	// Expiry must also unblock capsule writes before packet workers start.
	stopExpiry := context.AfterFunc(ctx, func() {
		if err := conn.Close(); err != nil {
			log.Debug("could not close expired tunnel", "error", err)
		}
	})
	defer stopExpiry()
	if err := conn.AssignAddresses([]netip.Prefix{info.Prefix}); err != nil {
		log.Warn("could not assign address", "error", err)
		return
	}
	if err := conn.AdvertiseRoute(routes); err != nil {
		log.Warn("could not advertise routes", "error", err)
		return
	}
	log.Info("CONNECT-IP request accepted")
	cause = s.proxySession(ctx, log, conn, sess, newPacketPolicy(info.Prefix, lease.Routes()),
		newForwardCounters(transport))
}

// endCause returns why an accepted request ended: the lease ending or the
// server closing, which also break the tunnel, take precedence over cause,
// what the tunnel itself saw.
func (s *Server) endCause(lease Lease, cause string) string {
	select {
	case <-lease.Done():
		return causeLeaseEnded
	default:
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return causeServerClosed
	}
	return cause
}

// countConn counts c until it closes, and closes it at once when it would
// exceed the connection cap. Its source address counts only once the
// handshake completes, which proves the client receives at that address, so
// spoofed Initial packets cannot spend a victim's per-source slots.
func (s *Server) countConn(c *quic.Conn) {
	n := s.conns.Add(1)
	open := openConnections.WithLabelValues(transportH3)
	open.Inc()
	context.AfterFunc(c.Context(), func() {
		s.conns.Add(-1)
		open.Dec()
	})
	if n > int64(s.limits.MaxConnections) {
		s.closeConn(c, connReasonTotal)
		return
	}
	go func() {
		select {
		case <-c.HandshakeComplete():
		case <-c.Context().Done():
			return
		}
		src := sourceKey(c.RemoteAddr())
		s.countMu.Lock()
		s.sources[src]++
		fromSrc := s.sources[src]
		s.countMu.Unlock()
		context.AfterFunc(c.Context(), func() {
			s.countMu.Lock()
			defer s.countMu.Unlock()
			if s.sources[src]--; s.sources[src] == 0 {
				delete(s.sources, src)
			}
		})
		if fromSrc > s.limits.MaxConnectionsPerSource {
			s.closeConn(c, connReasonPerSource)
		}
	}()
}

func (s *Server) closeConn(c *quic.Conn, reason string) {
	connsRejected.WithLabelValues(transportH3, reason).Inc()
	s.log.Info("QUIC connection rejected", "reason", reason, "remote", c.RemoteAddr())
	_ = c.CloseWithError(errExcessiveLoad, reason)
}

// errProbeBackoff is an HTTP/3 request refused because its credential's
// path recently failed the probe; see probeBackoff.
var errProbeBackoff = errors.New("path recently failed the minimum inner MTU probe")

// admit calls Admission.Admit while holding one of the credential's
// admission slots, and releases it and the global admission slot the caller
// took, even if Admit panics. Over HTTP/3 the slots are released instead
// when probe starts, which then holds a probe slot of the server and of the
// credential, and probe's result feeds the credential's backoff. admitted
// is false when the credential has no slot free; Admit then did not run.
// err is errProbeBackoff when the credential's HTTP/3 requests are refused
// for now; Admit did not run either.
func (s *Server) admit(
	ctx context.Context, transport, token, vpc string, probe *pathProbe,
) (lease Lease, admitted bool, err error) {
	digest := sha256.Sum256([]byte(token))
	h3 := transport == transportH3
	if h3 && s.backoff.refused(digest) {
		release(s.admitting)
		return nil, true, errProbeBackoff
	}
	if !s.acquireCredential(digest) {
		release(s.admitting)
		return nil, false, nil
	}
	var leave sync.Once
	leaveAdmission := func() {
		leave.Do(func() {
			s.releaseCredential(digest)
			release(s.admitting)
		})
	}
	defer leaveAdmission()
	if h3 {
		probe.start = func() (func(), error) {
			leaveAdmission()
			return s.acquireProbe(digest)
		}
		probe.done = func(err error) { s.backoff.record(digest, err) }
	}
	inProgress := admissionsInProgress.WithLabelValues(transport)
	inProgress.Inc()
	defer inProgress.Dec()
	start := time.Now()
	defer func() { admissionSeconds.WithLabelValues(transport).Observe(time.Since(start).Seconds()) }()
	lease, err = s.admission.Admit(ctx, token, vpc)
	return lease, true, err
}

// sourceKey returns the source a connection counts against for
// MaxConnectionsPerSource: the IPv4 address, or the /64 of an IPv6 address.
// One IPv6 host is routinely given a whole /64, so counting each address
// separately would let it open unlimited sources. An IPv4-mapped IPv6
// address is unmapped first, so one client counts once.
func sourceKey(a net.Addr) netip.Prefix {
	var addr netip.Addr
	switch a := a.(type) {
	case *net.UDPAddr:
		addr = a.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		addr = a.AddrPort().Addr().Unmap()
	default:
		return netip.Prefix{}
	}
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(addr.WithZone(""), bits).Masked()
}

// acquireCredential takes one of digest's admission slots without waiting.
func (s *Server) acquireCredential(digest [sha256.Size]byte) bool {
	s.countMu.Lock()
	defer s.countMu.Unlock()
	if s.credential[digest] >= s.limits.MaxAdmissionsPerCredential {
		return false
	}
	s.credential[digest]++
	return true
}

// acquireProbe takes a probe slot of the server and of digest without
// waiting, and returns the function that releases both. It returns an
// error wrapping ErrProbeLimited when either has none free.
func (s *Server) acquireProbe(digest [sha256.Size]byte) (func(), error) {
	limited := WithCause(ErrProbeLimited, "too many path probes in progress", retrySoon)
	if !tryAcquire(s.probing) {
		capRefusals.WithLabelValues(capProbes).Inc()
		return nil, limited
	}
	s.countMu.Lock()
	defer s.countMu.Unlock()
	if s.probes[digest] >= s.limits.MaxProbesPerCredential {
		release(s.probing)
		return nil, limited
	}
	s.probes[digest]++
	return func() {
		s.countMu.Lock()
		if s.probes[digest]--; s.probes[digest] == 0 {
			delete(s.probes, digest)
		}
		s.countMu.Unlock()
		release(s.probing)
	}, nil
}

// rejectProbe answers a request whose path probe failed or was refused,
// and reports whether err was one. Any other error is left to the caller.
func (s *Server) rejectProbe(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, ErrProbeLimited):
		setRetryAfter(w.Header(), retrySoon)
		s.reject(w, r, http.StatusServiceUnavailable, outcomeLimited, "too many path probes in progress", err)
	case errors.Is(err, ErrPathMTU):
		s.reject(w, r, http.StatusServiceUnavailable, outcomeMTU, "path cannot carry the minimum inner MTU", err)
	default:
		return false
	}
	return true
}

func (s *Server) releaseCredential(digest [sha256.Size]byte) {
	s.countMu.Lock()
	defer s.countMu.Unlock()
	if s.credential[digest]--; s.credential[digest] == 0 {
		delete(s.credential, digest)
	}
}

// tryAcquire takes a token from sem without waiting.
func tryAcquire(sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func release(sem chan struct{}) { <-sem }

// startSession registers a session with Close, or returns false once the
// server is closing.
func (s *Server) startSession() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.sessions.Add(1)
	return true
}

// proxySession forwards the packets policy allows in both directions and
// answers address requests until any of them stops, which happens when the
// request stream or its connection ends. A refused packet is dropped and
// counted. It returns the cause of the first direction to stop:
// causeLeaseEnded, causePathMTU, causeSlowClient, causeBackendError or
// causeClientClosed.
func (s *Server) proxySession(
	ctx context.Context, log *slog.Logger, conn tunnel, sess BackendSession, policy *packetPolicy,
	fwd forwardCounters,
) string {
	ctx, cancel := context.WithCancel(ctx)
	var causeOnce sync.Once
	cause := causeClientClosed
	stop := func(c string) {
		causeOnce.Do(func() { cause = c })
		cancel()
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		defer cancel()
		answerAddressRequests(ctx, log, conn, policy.prefix)
	})
	wg.Go(func() {
		defer cancel()
		buf := make([]byte, maxPacketSize)
		for {
			n, err := conn.ReadPacket(buf)
			if err != nil {
				stop(causeClientClosed)
				return
			}
			if reason := policy.fromClient(buf[:n]); reason != "" {
				deny(toVPC, reason)
				continue
			}
			if err := sess.WritePacket(buf[:n]); err != nil {
				stop(backendCause(log, "could not write packet to backend", err))
				return
			}
			fwd.toVPC(n)
		}
	})
	if lost := conn.pathLost(); lost != nil {
		wg.Go(func() {
			select {
			case <-ctx.Done():
			case <-lost:
				// The path drops MinInnerMTU packets without an error, so
				// the dropped packet is counted here, as one.
				deny(toClient, reasonPathMTU)
				log.Warn("ending CONNECT-IP session: path stopped carrying the minimum inner MTU",
					"minimum", MinInnerMTU)
				stop(causePathMTU)
			}
		})
	}
	clock := &deliveryClock{base: time.Now()}
	wg.Go(func() {
		defer cancel()
		watchDelivery(ctx, log, conn, clock, stop)
	})
	wg.Go(func() {
		defer cancel()
		buf := make([]byte, maxPacketSize)
		for {
			n, err := sess.ReadPacket(ctx, buf)
			if err != nil {
				// A cancelled context is another direction's stop, which
				// set the cause, or the request or lease ending, which
				// serve tells apart.
				if ctx.Err() != nil {
					stop(causeClientClosed)
				} else {
					stop(backendCause(log, "could not read packet from backend", err))
				}
				return
			}
			if reason := policy.toClient(buf[:n]); reason != "" {
				deny(toClient, reason)
				continue
			}
			clock.start()
			icmp, err := conn.WritePacket(buf[:n])
			clock.done()
			if err != nil {
				stop(causeClientClosed)
				return
			}
			if icmp == nil {
				fwd.toClient(n)
				continue
			}
			// A packet no larger than MinInnerMTU that does not fit means the
			// path can no longer carry the IPv6 minimum. Its sender cannot
			// go smaller, so a Packet Too Big would only black-hole it: RFC
			// 9484 section 10.1 ends the tunnel instead.
			if n <= MinInnerMTU {
				deny(toClient, reasonPathMTU)
				log.Warn("ending CONNECT-IP session: path cannot carry the minimum inner MTU",
					"packet", n, "minimum", MinInnerMTU)
				stop(causePathMTU)
				return
			}
			// The library's Packet Too Big comes from the client's address,
			// so it passes the same checks as the client's own packets.
			if reason := policy.fromClient(icmp); reason != "" {
				deny(toVPC, reason)
				continue
			}
			if err := sess.WritePacket(icmp); err != nil {
				stop(backendCause(log, "could not return ICMP error to backend", err))
				return
			}
			fwd.toVPC(len(icmp))
		}
	})
	<-ctx.Done()
	// ReadPacket only returns once the stream's receive side is closed.
	if err := conn.Close(); err != nil {
		log.Debug("could not close CONNECT-IP stream cleanly", "error", err)
	}
	if err := sess.Close(); err != nil {
		log.Warn("could not stop backend session", "error", err)
	}
	wg.Wait()
	return cause
}

// backendCause returns the end cause of a backend read or write that failed
// with err. A backend that stopped because the request's lease ended
// reports ErrLeaseEnded, which is the lease's end and not a device fault.
func backendCause(log *slog.Logger, msg string, err error) string {
	if errors.Is(err, ErrLeaseEnded) {
		log.Debug(msg, "error", err)
		return causeLeaseEnded
	}
	log.Warn(msg, "error", err)
	return causeBackendError
}

// deliveryClock times the writes toward one client for watchDelivery.
// Times are durations since base plus one, so 0 means unset.
//
// A stall is timed from the first write that waited, not from the first
// slow one. A slow write takes at least a quarter of deliveryTimeout, and a
// waiting write at least 1/256 of it. A QUIC connection to a client that
// stopped reading still drains a datagram per probe timeout, and those
// timeouts double from below the slow threshold, so a stall's first writes
// wait without being slow. Since they double, the writes before the first
// slow one span less than half of deliveryTimeout, which bounds how far back
// a stall is timed from.
type deliveryClock struct {
	base time.Time
	// writing is when the write in progress began.
	writing atomic.Int64
	// waiting is when the first waiting write of the current run began. The
	// run ends after promptStreak writes in a row that are not slow, after
	// quickStreak writes in a row that do not wait, or when the writer waits
	// a quarter of deliveryTimeout for a packet. Each QUIC probe timeout
	// frees two datagram slots, so a stalled client's waiting writes
	// alternate with ones that do not wait.
	waiting atomic.Int64
	// slowSince is when the run's stall began, once the run has a slow write.
	slowSince atomic.Int64
	// lastEnd is when the last write returned, prompt counts the writes in a
	// row since the run's last slow write that were not slow, and quick
	// counts the writes in a row that did not wait. Only the writer uses
	// them.
	lastEnd int64
	prompt  int
	quick   int
}

const (
	// promptStreak is how many prompt writes in a row end a run of slow ones.
	promptStreak = 16
	// quickStreak is how many writes in a row that do not wait end a run. A
	// stalled QUIC connection never returns two in a row.
	quickStreak = 3
)

func (c *deliveryClock) now() int64 { return int64(time.Since(c.base)) + 1 }

func (c *deliveryClock) start() {
	now := c.now()
	if c.lastEnd != 0 && time.Duration(now-c.lastEnd) >= deliveryTimeout/4 {
		c.endRun()
	}
	c.writing.Store(now)
}

func (c *deliveryClock) done() {
	now, began := c.now(), c.writing.Swap(0)
	c.lastEnd = now
	took := time.Duration(now - began)
	if took < deliveryTimeout/256 {
		if c.quick++; c.quick >= quickStreak {
			c.endRun()
			return
		}
	} else {
		c.quick = 0
		c.waiting.CompareAndSwap(0, began)
	}
	if took < deliveryTimeout/4 {
		if c.waiting.Load() != 0 {
			if c.prompt++; c.prompt >= promptStreak {
				c.endRun()
			}
		}
		return
	}
	c.prompt = 0
	c.slowSince.CompareAndSwap(0, c.stallStart(began))
}

func (c *deliveryClock) endRun() {
	c.waiting.Store(0)
	c.slowSince.Store(0)
	c.prompt = 0
	c.quick = 0
}

// stallStart returns when the stall around a slow write that began at began
// started: at the run's first waiting write, or at began when the run has
// none yet, and at most half of deliveryTimeout before began.
func (c *deliveryClock) stallStart(began int64) int64 {
	w := c.waiting.Load()
	if w == 0 {
		w = began
	}
	return max(w, began-int64(deliveryTimeout/2))
}

// blocked returns how long delivery has been stuck while a write is in
// progress: since the current stall began once the run or the write in
// progress is slow, or else since the write began.
func (c *deliveryClock) blocked() time.Duration {
	began := c.writing.Load()
	if began == 0 {
		return 0
	}
	now := c.now()
	if slow := c.slowSince.Load(); slow != 0 {
		return time.Duration(now - slow)
	}
	if time.Duration(now-began) >= deliveryTimeout/4 {
		return time.Duration(now - c.stallStart(began))
	}
	return time.Duration(now - began)
}

// watchDelivery ends a session whose delivery toward the client has been
// stuck for deliveryTimeout, checked every quarter of it, and counts it as
// denied with reason slow_client. Stuck means one write blocked that long,
// or back-to-back waiting writes, at least one of them slow, for that long:
// a QUIC connection to a client that stopped reading still drains one
// datagram per probe timeout, and those timeouts double from a fraction of a
// second; see deliveryClock.
// Over HTTP/3 ending the session closes the client's QUIC connection, since
// a blocked datagram waits on the connection's send queue; the
// connection's other request is stalled by the same client. It returns when
// ctx is done or the session is aborted.
func watchDelivery(
	ctx context.Context, log *slog.Logger, conn tunnel, clock *deliveryClock, stop func(cause string),
) {
	t := time.NewTicker(deliveryTimeout / 4)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if clock.blocked() < deliveryTimeout {
			continue
		}
		deny(toClient, reasonSlowClient)
		log.Warn("ending CONNECT-IP session: the client stopped receiving", "blocked", deliveryTimeout)
		stop(causeSlowClient)
		conn.abort()
		return
	}
}

// answerAddressRequests answers every ADDRESS_REQUEST with the request's one
// assigned prefix: the first IPv6 request receives it, every other request is
// rejected, and the prefix stays assigned either way. It returns when the
// stream closes or ctx is done.
func answerAddressRequests(ctx context.Context, log *slog.Logger, conn tunnel, assigned netip.Prefix) {
	for {
		req, err := conn.receiveAddressRequest(ctx)
		if err != nil {
			return
		}
		answers := make([]netip.Prefix, len(req.prefixes))
		var given bool
		for i, p := range req.prefixes {
			if !given && p.Addr().Is6() {
				answers[i] = assigned
				given = true
			}
		}
		var additional []netip.Prefix
		if !given {
			additional = []netip.Prefix{assigned}
		}
		if err := req.respond(answers, additional); err != nil {
			log.Warn("could not answer address request", "error", err)
			return
		}
	}
}

// admissionStatus returns the HTTP status and outcome for an Admit error,
// asks for a bearer credential when the error is ErrUnauthenticated, and
// sets Retry-After when it carries a RetryAfterError.
func admissionStatus(w http.ResponseWriter, err error) (int, string) {
	if retry, ok := errors.AsType[*RetryAfterError](err); ok {
		setRetryAfter(w.Header(), retry.After)
	}
	switch {
	case errors.Is(err, ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", "Bearer")
		return http.StatusUnauthorized, outcomeUnauthenticated
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, outcomeForbidden
	case errors.Is(err, ErrReleasePending):
		return http.StatusServiceUnavailable, outcomeReleasePending
	case errors.Is(err, ErrLimited):
		return http.StatusServiceUnavailable, outcomeLimited
	case errors.Is(err, ErrTokenInUse):
		return http.StatusServiceUnavailable, outcomeTokenInUse
	default:
		return http.StatusServiceUnavailable, outcomeUnavailable
	}
}

// reject answers r with status and counts it under outcome. Its
// Proxy-Status header names the cause: the details of a CauseError in err,
// or else reason. reason is also the log's free text, so it names no
// identity; err may carry identities and stays out of every metric and
// header.
func (s *Server) reject(w http.ResponseWriter, r *http.Request, status int, outcome, reason string, err error) {
	setProxyStatus(w.Header(), status, outcome, reason, err)
	transport := transportOf(r)
	requestsTotal.WithLabelValues(transport, outcome).Inc()
	s.log.Info("CONNECT-IP request rejected", "transport", transport, "remote", r.RemoteAddr,
		"status", status, "outcome", outcome,
		"reason", reason, "error", err)
	w.WriteHeader(status)
}

// bearerToken extracts exactly one nonempty bearer credential.
func bearerToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// validGrant reports whether admission returned a complete grant for vpc.
// Only IPv6 is carried, so a grant that routes IPv4 is refused rather than
// advertised.
func validGrant(info SessionInfo, routes []netip.Prefix, vpc string) bool {
	if slices.ContainsFunc(routes, func(r netip.Prefix) bool { return !r.Addr().Is6() || r.Addr().Is4In6() }) {
		return false
	}
	return info.VPC == vpc && info.Principal != "" && info.Connector != "" && info.Attachment != "" &&
		info.Claim != "" && info.Epoch != 0 && ValidPrefix(info.Prefix)
}

// SupportedContractVersions are the Datum Connect contract versions the
// server admits. Below version 1 each minor version is incompatible with
// the others, so each is listed.
var SupportedContractVersions = []string{"0.1", "0.2", "0.3"}

// supportedContract reports whether r may proceed under its contract
// version. A request without ContractVersionHeader is a generic CONNECT-IP
// client and proceeds. One with several values, or a version that is not
// compatible with SupportedContractVersions, does not.
func supportedContract(r *http.Request) bool {
	values := r.Header.Values(ContractVersionHeader)
	switch {
	case len(values) == 0:
		return true
	case len(values) > 1 || strings.Contains(values[0], ","):
		return false
	}
	want, ok := contractLine(strings.TrimSpace(values[0]))
	if !ok {
		return false
	}
	return slices.ContainsFunc(SupportedContractVersions, func(v string) bool {
		have, _ := contractLine(v)
		return have == want
	})
}

// contractLine returns the part of contract version v that decides
// compatibility: its major version, or below version 1 its major and minor
// versions, since there each minor version is incompatible with the others.
func contractLine(v string) (string, bool) {
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return "", false
	}
	for _, p := range parts {
		if p == "" || strings.TrimLeft(p, "0123456789") != "" || (len(p) > 1 && p[0] == '0') {
			return "", false
		}
	}
	if parts[0] == "0" {
		return parts[0] + "." + parts[1], true
	}
	return parts[0], true
}

// requestedVPC returns the single VPC named by the request.
func requestedVPC(r *http.Request) (string, bool) {
	values := r.Header.Values(VPCHeader)
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return "", false
	}
	name := strings.TrimSpace(values[0])
	return name, name != ""
}

// h3Request is a CONNECT-IP request over HTTP/3. connect-ip-go parses it;
// h3Tunnel serves it once accepted.
type h3Request struct {
	r *http.Request
}

// probe sends the client MinInnerMTU probes on the request's stream and
// waits until the path acknowledges one; see pathWatch.confirm.
func (h *h3Request) probe(ctx context.Context) error {
	w, ok := h.r.Context().Value(pathWatchKey{}).(*pathWatch)
	if !ok {
		return errors.New("request has no QUIC path watch")
	}
	id, err := requestStreamID(h.r)
	if err != nil {
		return err
	}
	return w.confirm(ctx, id)
}

// requestStreamID returns the QUIC stream ID of an HTTP/3 request.
func requestStreamID(r *http.Request) (quic.StreamID, error) {
	body, ok := r.Body.(interface{ StreamID() quic.StreamID })
	if !ok {
		return 0, errors.New("request has no stream ID")
	}
	return body.StreamID(), nil
}

// routeRanges converts prefixes into a route advertisement sorted as RFC 9484
// requires. It returns an error for an invalid or overlapping prefix.
func routeRanges(prefixes []netip.Prefix) ([]connectip.IPRoute, error) {
	sorted := slices.Clone(prefixes)
	for i, p := range sorted {
		if !p.IsValid() {
			return nil, fmt.Errorf("route %d is invalid", i)
		}
		sorted[i] = p.Masked()
	}
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(a.Addr().BitLen(), b.Addr().BitLen()), a.Addr().Compare(b.Addr()))
	})
	routes := make([]connectip.IPRoute, 0, len(sorted))
	for i, p := range sorted {
		if i > 0 && sorted[i-1].Overlaps(p) {
			return nil, fmt.Errorf("routes %s and %s overlap", sorted[i-1], p)
		}
		routes = append(routes, connectip.IPRoute{StartIP: p.Addr(), EndIP: lastAddr(p)})
	}
	return routes, nil
}

// lastAddr returns the highest address in the masked prefix p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	offset := 0
	if p.Addr().Is4() {
		offset = 96
	}
	for bit := offset + p.Bits(); bit < 128; bit++ {
		b[bit/8] |= 0x80 >> (bit % 8)
	}
	if p.Addr().Is4() {
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return netip.AddrFrom16(b)
}
