// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/zstdframe"

	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/tailnet"
)

const (
	// DefaultMinCapabilityVersion is the oldest client capability version
	// served: from 124 on, cryptokey routing is mandatory in the client,
	// which routing a gVPC destination through the shard holder relies on.
	DefaultMinCapabilityVersion tailcfg.CapabilityVersion = 124

	// DefaultKeepAlive is how often an idle map stream gets a keep-alive.
	DefaultKeepAlive = 50 * time.Second

	// msgLimit bounds a register or map request body.
	msgLimit = 1 << 20

	// maxMapSize bounds one map response.
	maxMapSize = 64 << 20

	// handshakeTimeout bounds the Noise handshake and each request's
	// headers inside the Noise connection.
	handshakeTimeout = 10 * time.Second

	// noiseIdleTimeout closes a Noise connection with no request open.
	noiseIdleTimeout = 5 * time.Minute

	// maxNoiseStreams bounds the concurrent requests on one Noise
	// connection.
	maxNoiseStreams = 16
)

// Config is a Server's dependencies and settings.
type Config struct {
	// Cache reads through the informer cache, with the indexes AddIndexes
	// registers. Its informers drive netmap pushes.
	Cache client.Reader
	// Direct reads and writes the API server without a cache. Every write,
	// and every read a write depends on, uses it.
	Direct client.Client
	// Reviewer authenticates provider pod tokens.
	Reviewer TokenReviewer
	// Key is the server's Noise private key.
	Key key.MachinePrivate
	// Provider is the EdgeProvider the tailnets' EdgeServices grant.
	Provider string
	// ProviderNamespace holds the provider's EdgeInstances and EdgeRoutes.
	ProviderNamespace string
	// ProviderServiceAccount is the only ServiceAccount provider pods may
	// register as.
	ProviderServiceAccount admission.ServiceAccount
	// MinCapabilityVersion is the oldest client capability version served.
	// Zero means DefaultMinCapabilityVersion.
	MinCapabilityVersion tailcfg.CapabilityVersion
	// Slots exposes each provider slot through its own UDP EdgeListener,
	// and gives devices their holder's slot address and port. Zero slots
	// leaves the provider's reported endpoints in the netmaps.
	Slots tailnet.SlotConfig
	// Clock drives registration expiry, session expiry and keep-alives.
	// Nil means the real clock.
	Clock clock.WithTicker
	// KeepAlive is the keep-alive interval. Zero means DefaultKeepAlive.
	KeepAlive time.Duration
	// Log receives the server's logs. Nil means slog.Default().
	Log *slog.Logger
}

// Server is the tailnet coordination server.
type Server struct {
	Config
	hub      *hub
	live     *liveStates
	sessions *sessions

	recentMu sync.Mutex
	recent   map[key.NodePublic]recentNode
}

// New returns a server for c.
func New(c Config) *Server {
	if c.MinCapabilityVersion == 0 {
		c.MinCapabilityVersion = DefaultMinCapabilityVersion
	}
	if c.Clock == nil {
		c.Clock = clock.RealClock{}
	}
	if c.KeepAlive == 0 {
		c.KeepAlive = DefaultKeepAlive
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	h := newHub()
	return &Server{Config: c, hub: h, live: newLiveStates(h), sessions: newSessions(),
		recent: map[key.NodePublic]recentNode{}}
}

// Kick makes every open map stream recompute its netmap. The informer
// handlers call it on every change to a resource a netmap reads.
func (s *Server) Kick() { s.hub.kick() }

// Handler serves the control protocol: /key, the /ts2021 Noise upgrade, and
// /machine/register and /machine/map inside the Noise connection.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /key", s.serveKey)
	mux.HandleFunc("/ts2021", s.serveNoiseUpgrade)
	return mux
}

// serveKey publishes the server's Noise public key. Only the JSON form is
// served: every client at the minimum capability version asks for it.
func (s *Server) serveKey(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("v") == "" {
		http.Error(w, "this server needs a client that sends ?v=", http.StatusBadRequest)
		return
	}
	pub := s.Key.Public()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&tailcfg.OverTLSPublicKeyResponse{LegacyPublicKey: pub, PublicKey: pub})
}

type machineKeyContext struct{}

// serveNoiseUpgrade completes the Noise handshake and serves HTTP/2 over
// the encrypted connection, with the client's machine key in each request's
// context.
func (s *Server) serveNoiseUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "POST or GET required", http.StatusMethodNotAllowed)
		return
	}
	// Only native clients are served. In the WebSocket path the handshake
	// context would also bound the connection's lifetime.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "WebSocket clients are not supported", http.StatusBadRequest)
		return
	}
	// A client that stalls the handshake holds a connection, so bound it.
	hctx, cancel := context.WithTimeout(r.Context(), handshakeTimeout)
	conn, err := controlhttpserver.AcceptHTTP(hctx, w, r, s.Key, nil)
	cancel()
	if err != nil {
		s.Log.Debug("noise upgrade refused", "remote", r.RemoteAddr, "error", err)
		return
	}
	defer func() { _ = conn.Close() }()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /machine/register", s.serveRegister)
	mux.HandleFunc("POST /machine/map", s.serveMap)
	mux.HandleFunc("POST /machine/update-health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, msgLimit))
		w.WriteHeader(http.StatusNoContent)
	})
	// The client speaks HTTP/2 with prior knowledge inside the Noise
	// connection.
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	ctx := context.WithValue(r.Context(), machineKeyContext{}, conn.Peer())
	l := newConnListener(conn)
	srv := &http.Server{
		Handler:   mux,
		Protocols: &protocols,
		// A node needs one map stream and a few short requests at a
		// time; the idle timeout applies only with no stream open.
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxNoiseStreams},
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       noiseIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
	}
	go func() { _ = srv.Serve(l) }()
	select {
	case <-l.closed:
	case <-ctx.Done():
	}
	_ = srv.Close()
}

// connListener is a listener that accepts one connection, then blocks
// until it closes. closed is closed with the connection.
type connListener struct {
	conn   chan net.Conn
	closed chan struct{}
	once   sync.Once
	addr   net.Addr
}

func newConnListener(c net.Conn) *connListener {
	l := &connListener{conn: make(chan net.Conn, 1), closed: make(chan struct{}), addr: c.LocalAddr()}
	l.conn <- &closeNotifyConn{Conn: c, l: l}
	return l
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *connListener) Addr() net.Addr { return l.addr }

type closeNotifyConn struct {
	net.Conn
	l *connListener
}

func (c *closeNotifyConn) Close() error {
	err := c.Conn.Close()
	_ = c.l.Close()
	return err
}

// machineKey returns the Noise peer's machine key.
func machineKey(r *http.Request) (key.MachinePublic, bool) {
	mk, ok := r.Context().Value(machineKeyContext{}).(key.MachinePublic)
	return mk, ok && !mk.IsZero()
}

// readJSON decodes a request body of at most msgLimit bytes into v.
func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, msgLimit+1))
	if err != nil {
		return err
	}
	if len(b) > msgLimit {
		return errors.New("request too large")
	}
	return json.Unmarshal(b, v)
}

// encode marshals v, compressing it with zstd when compress is set.
func encode(v any, compress bool) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if compress {
		b = zstdframe.AppendEncode(nil, b, zstdframe.FastestCompression)
	}
	return b, nil
}

// writeMapMessage frames b as one map stream message: a little-endian
// uint32 length, then b.
func writeMapMessage(w http.ResponseWriter, b []byte) error {
	if len(b) > maxMapSize {
		return fmt.Errorf("map message of %d bytes is too large", len(b))
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(b)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}
