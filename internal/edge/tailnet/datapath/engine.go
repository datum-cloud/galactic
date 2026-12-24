// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/logtail"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/usermetric"
)

// Netmap is what the control server's latest netmap says about the
// attachment's peers.
type Netmap struct {
	Peers []Peer
	// PrimaryRoutes are the advertised routes the control server has made
	// this engine the primary router for. The control server, not the
	// engine, chooses the primary among the nodes advertising a route.
	PrimaryRoutes []netip.Prefix
	// NodeID is the engine's stable node ID in the tailnet; empty before
	// it registers.
	NodeID string
	// Addresses are the addresses the tailnet gave the engine's node.
	Addresses []netip.Addr
	// ApprovedRoutes are the advertised routes the control server routes
	// to this engine: its own AllowedIPs other than its addresses. They
	// include PrimaryRoutes.
	ApprovedRoutes []netip.Prefix
}

// Peer is one peer in a netmap.
type Peer struct {
	Key key.NodePublic
	// NodeID is the peer's stable node ID in the tailnet. It outlives the
	// peer's node key and its addresses.
	NodeID string
	// Addresses are the peer's single-address AllowedIPs: on a hosted
	// tailnet, a device's gVPC /128. On a customer's tailnet they include
	// any /32 or /128 subnet route the peer serves, so they do not
	// identify the peer.
	Addresses []netip.Prefix
	// TailnetAddresses are the addresses the tailnet's control server
	// assigned the peer, its own identity on a customer's tailnet.
	TailnetAddresses []netip.Addr
	// PrimaryRoutes are the routes the control server has made the peer
	// the primary router for.
	PrimaryRoutes []netip.Prefix
}

// ErrCredentialsRejected marks a StartEngine error caused by the control
// server refusing the auth key: one that is unknown, expired or revoked.
var ErrCredentialsRejected = errors.New("control server rejected the credentials")

// upBackendError is how tsnet.Server.Up reports an error the client
// shows the user while the engine is logging in. The client keeps the
// error only as text, so its message is all there is to classify. In
// tailscale.com v1.102.5 three errors arrive this way: the register
// response's error, which refuses the key; a rate-limited registration;
// and a tailnet that requires the logging the engine turns off. Only the
// first is a rejected credential.
const upBackendError = "tsnet.Up: backend: "

// notCredentialErrors are the starts of the backend messages that are not
// a refusal of the key.
var notCredentialErrors = []string{
	// control/controlclient: an HTTP 429 to the register request. The
	// client retries after the delay it names.
	"node registration rate limited",
	// ipn/ipnlocal: the tailnet has network flow logs on, and the engine
	// runs with no logs, so the client stops.
	"tailnet requires logging to be enabled",
}

// classifyUpError maps tsnet.Server.Up's error to StartEngine's.
func classifyUpError(err error) error {
	msg, ok := strings.CutPrefix(err.Error(), upBackendError)
	if !ok || slices.ContainsFunc(notCredentialErrors, func(p string) bool { return strings.HasPrefix(msg, p) }) {
		return fmt.Errorf("start engine: %w", err)
	}
	return fmt.Errorf("start engine: %w: %s", ErrCredentialsRejected, msg)
}

// EngineConfig configures one attachment's engine.
type EngineConfig struct {
	// ControlURL is the tailnet control server's URL.
	ControlURL string
	// AuthKey registers the engine: on a hosted tailnet, as a provider node
	// with provider:<namespace>/<tailnet>:<token>; on an external tailnet,
	// with the customer's auth key.
	AuthKey string
	// Hostname is the node's name in the tailnet.
	Hostname string
	// Dir holds the engine's scratch files. Its node state is in memory, so
	// a restarted engine is a new node.
	Dir string
	// TUN is the device the engine reads and writes packets through.
	TUN *TUN
	// Routes are advertised so the engine's packet filter admits packets
	// to them: the tailnet's destinations. The TUN decides what forwards.
	Routes []netip.Prefix
	// Tags are the ACL tags the engine requests, such as tag:datum-edge.
	// A tailnet's control server grants them only if the auth key carries
	// them.
	Tags []string
	// Port is the UDP port WireGuard listens on; zero picks one.
	Port uint16
	// Logf receives the engine's logs; nil discards them.
	Logf logger.Logf
}

// Engine is one attachment's WireGuard engine and control client.
type Engine struct {
	srv *tsnet.Server
	tun *TUN
}

var disableUploads sync.Once

// StartEngine registers with the control server and returns once the
// engine is running. It never uploads logs to Tailscale. An error that
// wraps ErrCredentialsRejected means the control server refused the auth
// key; retrying with the same key fails the same way.
func StartEngine(ctx context.Context, cfg EngineConfig) (*Engine, error) {
	disableUploads.Do(func() {
		envknob.SetNoLogsNoSupport()
		logtail.Disable()
	})
	if cfg.TUN == nil || cfg.ControlURL == "" || cfg.Dir == "" {
		return nil, errors.New("datapath: an engine needs a TUN, a control URL and a directory")
	}
	logf := cfg.Logf
	if logf == nil {
		logf = logger.Discard
	}
	srv := &tsnet.Server{
		Dir: cfg.Dir, ControlURL: cfg.ControlURL, AuthKey: cfg.AuthKey, Hostname: cfg.Hostname,
		Ephemeral: true, Store: new(mem.Store), Tun: cfg.TUN, Port: cfg.Port, Logf: logf, UserLogf: logf,
		AdvertiseTags: slices.Clone(cfg.Tags),
	}
	e := &Engine{srv: srv, tun: cfg.TUN}
	if _, err := srv.Up(ctx); err != nil {
		_ = closeServer(srv)
		return nil, classifyUpError(err)
	}
	if err := e.SetRoutes(ctx, cfg.Routes); err != nil {
		_ = closeServer(srv)
		return nil, err
	}
	return e, nil
}

// SetRoutes sets the routes the engine advertises.
func (e *Engine) SetRoutes(ctx context.Context, routes []netip.Prefix) error {
	lc, err := e.srv.LocalClient()
	if err != nil {
		return err
	}
	routes = slices.Clone(routes)
	slices.SortFunc(routes, netip.Prefix.Compare)
	_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{AdvertiseRoutes: routes}, AdvertiseRoutesSet: true,
	})
	if err != nil {
		return fmt.Errorf("advertise routes: %w", err)
	}
	return nil
}

// Netmap returns the engine's current netmap. A peer's Addresses are its
// single-address AllowedIPs: for a device, exactly its /128. The client's
// own address list for a peer, TailnetAddresses, keeps only Tailscale-range
// addresses, so it cannot carry gVPC addresses. PrimaryRoutes, the engine's own and each
// peer's, are as the control server last sent them.
func (e *Engine) Netmap(ctx context.Context) (Netmap, error) {
	lc, err := e.srv.LocalClient()
	if err != nil {
		return Netmap{}, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return Netmap{}, err
	}
	return NetmapFromStatus(st), nil
}

// NetmapFromStatus converts the engine's status to a Netmap, as Netmap
// does.
func NetmapFromStatus(st *ipnstate.Status) Netmap {
	var nm Netmap
	if self := st.Self; self != nil {
		if self.PrimaryRoutes != nil {
			nm.PrimaryRoutes = self.PrimaryRoutes.AsSlice()
		}
		nm.NodeID = string(self.ID)
		nm.Addresses = slices.Clone(self.TailscaleIPs)
		if self.AllowedIPs != nil {
			for _, a := range self.AllowedIPs.All() {
				if !a.IsSingleIP() || !slices.Contains(nm.Addresses, a.Addr()) {
					nm.ApprovedRoutes = append(nm.ApprovedRoutes, a)
				}
			}
			slices.SortFunc(nm.ApprovedRoutes, netip.Prefix.Compare)
		}
	}
	for _, p := range st.Peer {
		peer := Peer{Key: p.PublicKey, NodeID: string(p.ID), TailnetAddresses: slices.Clone(p.TailscaleIPs)}
		if p.PrimaryRoutes != nil {
			peer.PrimaryRoutes = p.PrimaryRoutes.AsSlice()
		}
		if p.AllowedIPs != nil {
			for _, a := range p.AllowedIPs.All() {
				if a.IsSingleIP() {
					peer.Addresses = append(peer.Addresses, a)
				}
			}
		}
		nm.Peers = append(nm.Peers, peer)
	}
	slices.SortFunc(nm.Peers, func(a, b Peer) int { return a.Key.Compare(b.Key) })
	return nm
}

// InPoll reports whether the engine's map stream is up. The control server
// sends keep-alives on it, so it stays up while the server serves the
// node.
func (e *Engine) InPoll() bool {
	return e.srv.Sys().HealthTracker.Get().GetInPollNetMap()
}

// ACLDenied returns how many packets from the tailnet the engine's packet
// filter has dropped since it started because the tailnet's ACL denies
// them. They never reach the TUN.
func (e *Engine) ACLDenied() uint64 {
	v := e.srv.Sys().UserMetricsRegistry().DroppedPacketsInbound().Get(
		usermetric.DropLabels{Reason: usermetric.ReasonACL})
	if n, ok := v.(*expvar.Int); ok && n.Value() > 0 {
		return uint64(n.Value())
	}
	return 0
}

// NodeKey returns the engine's node key.
func (e *Engine) NodeKey(ctx context.Context) (key.NodePublic, error) {
	lc, err := e.srv.LocalClient()
	if err != nil {
		return key.NodePublic{}, err
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return key.NodePublic{}, err
	}
	if st.Self == nil {
		return key.NodePublic{}, errors.New("engine has no node key")
	}
	return st.Self.PublicKey, nil
}

// Logout logs the engine's node out of the tailnet, so the control server
// removes it at once rather than once it has been offline for a while.
// The engine stops serving; Close must still be called.
func (e *Engine) Logout(ctx context.Context) error {
	e.tun.Table().SetForwarding(false)
	lc, err := e.srv.LocalClient()
	if err != nil {
		return err
	}
	if err := lc.Logout(ctx); err != nil {
		return fmt.Errorf("log out: %w", err)
	}
	return nil
}

// Server returns the engine's tsnet server, for tests.
func (e *Engine) Server() *tsnet.Server { return e.srv }

// TUN returns the device the engine runs over.
func (e *Engine) TUN() *TUN { return e.tun }

// Close stops forwarding and the engine.
func (e *Engine) Close() error {
	e.tun.Table().SetForwarding(false)
	return closeServer(e.srv)
}

// disconnectTimeout bounds closeServer's wait for the control client to
// shut down.
const disconnectTimeout = 10 * time.Second

// closeServer stops srv, first detaching its control client.
//
// tsnet's Close shuts the control client down before the WireGuard engine
// but does not wait for a status update the client has already queued, and
// the backend applies such an update to the closed engine. When that update
// carries the first netmap, magicsock enables its relay client without ever
// storing the self node, and the next packet filter update dereferences the
// missing node and crashes the process. That is the window when an engine is
// closed as it starts, for example when the start's context is cancelled.
// Disconnecting the control client first makes the backend discard every
// later update as coming from an old client. It takes the backend's lock, so
// an update already being applied finishes first.
func closeServer(srv *tsnet.Server) error {
	if lc, err := srv.LocalClient(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), disconnectTimeout)
		// Best effort: on failure tsnet's own shutdown still runs.
		_ = lc.DisconnectControl(ctx)
		cancel()
	}
	return srv.Close()
}
