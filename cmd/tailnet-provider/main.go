// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

// Command tailnet-provider is the tailnet's Galactic Edge provider
// (internal/edge/tailnet/edgeprovider). It requests one PacketAccess
// attachment for each tailnet EdgeService of its provider and runs one
// WireGuard engine per attachment over the attachment's packet device. It
// serves /healthz, /readyz and /metrics on --health-listen.
//
// With --mode=hosted, the default, it serves Tailnets: each engine
// registers with tailnet-control as the tailnet's provider node, and the
// pod claims the EdgeRoute of each shard assigned to its StatefulSet slot.
// With --mode=external it serves ExternalTailnets: each engine joins the
// customer's tailnet on Tailscale's service as an ephemeral tagged node,
// with the auth key copy in the pod's namespace, advertises the gVPC
// prefixes and reports its state in an ExternalTailnetReport.
//
// SIGTERM stops forwarding, then releases the routes, deletes the
// attachments and releases the lease.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/service"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/edgeprovider"
	"go.datum.net/galactic/internal/edge/timing"
	"go.datum.net/galactic/internal/logging"
	"go.datum.net/galactic/internal/metadata"
)

func main() {
	if err := newRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}

type options struct {
	mode                                                    string
	provider, controlURL, tokenFile, stateDir, healthListen string
	slot, slots, mtu                                        int
	deviceLease                                             time.Duration
	slotNamespace, slotService                              string
	slotHealthPort                                          int
}

func newRootCommand() *cobra.Command {
	var logOpts logging.Options
	o := &options{}
	cmd := &cobra.Command{
		Use:          "tailnet-provider",
		Short:        "Forward tailnet devices into their gVPCs",
		Version:      metadata.Version,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		PreRunE: func(*cobra.Command, []string) error {
			if err := o.validate(); err != nil {
				return err
			}
			return logOpts.Setup()
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return run(cmd.Context(), o) },
	}
	logOpts.BindFlags(cmd.Flags())
	f := cmd.Flags()
	f.StringVar(&o.mode, "mode", string(edgeprovider.ModeHosted),
		"Tailnets to serve: hosted (Tailnet, through tailnet-control) or external (ExternalTailnet, on Tailscale's service)")
	f.StringVar(&o.provider, "provider", "", "EdgeProvider this pod runs as (required)")
	f.StringVar(&o.controlURL, "control-url", "", "URL of tailnet-control (required in hosted mode)")
	f.StringVar(&o.tokenFile, "control-token", "/var/run/secrets/tailnet-control/token",
		"Projected ServiceAccount token for tailnet-control's audience, reread on every registration (hosted mode)")
	f.StringVar(&o.stateDir, "state-dir", "/var/lib/tailnet-provider",
		"Directory for each engine's scratch files; node state is kept in memory")
	f.StringVar(&o.healthListen, "health-listen", ":9190", "TCP address serving /healthz, /readyz and /metrics")
	f.IntVar(&o.slot, "slot", -1, "This pod's slot; -1 takes the ordinal ending POD_NAME, as a StatefulSet names it")
	f.IntVar(&o.slots, "slots", 1, "How many provider slots share the shards")
	f.IntVar(&o.mtu, "mtu", datapath.DefaultMTU, "MTU the engines are told the packet devices have")
	f.DurationVar(&o.deviceLease, "device-lease", datapath.DefaultDeviceLease,
		"How long a device forwards after the netmap stream last renewed it")
	f.StringVar(&o.slotNamespace, "slot-namespace", "",
		"Namespace of the slot EdgeServices and EdgeListeners tailnet-control writes; empty turns the slot listener off")
	f.StringVar(&o.slotService, "slot-service", "",
		"Slot EdgeService to attach to; empty takes tailnet-slot-<slot>. A service of another slot is refused")
	f.IntVar(&o.slotHealthPort, "slot-health-port", 9191,
		"TCP port served on the slot attachment for the gateway's health check, as tailnet-control --slot-health-port")
	return cmd
}

func (o *options) validate() error {
	switch edgeprovider.Mode(o.mode) {
	case edgeprovider.ModeHosted:
		switch {
		case o.controlURL == "":
			return errors.New("--control-url is required in hosted mode")
		case !strings.HasPrefix(o.controlURL, "https://") && !strings.HasPrefix(o.controlURL, "http://"):
			return errors.New("--control-url must be an http:// or https:// URL")
		case o.tokenFile == "":
			return errors.New("--control-token must not be empty")
		}
	case edgeprovider.ModeExternal:
		// The ExternalTailnet names the control server, and the engines
		// dial out, so they take no slot listener.
		switch {
		case o.controlURL != "":
			return errors.New("--control-url is for hosted mode; an ExternalTailnet names its control server")
		case o.slotNamespace != "":
			return errors.New("--slot-namespace is for hosted mode")
		}
	default:
		return fmt.Errorf("--mode must be hosted or external, not %q", o.mode)
	}
	switch {
	case o.provider == "":
		return errors.New("--provider is required")
	case o.slots < 1 || o.slot < -1 || o.slot >= o.slots:
		return fmt.Errorf("--slot %d must be below --slots %d", o.slot, o.slots)
	case o.stateDir == "":
		return errors.New("--state-dir must not be empty")
	case o.mtu < 1280:
		return errors.New("--mtu must be at least 1280")
	case o.deviceLease <= 0:
		return errors.New("--device-lease must be positive")
	case o.slotNamespace != "" && (o.slotHealthPort < 1 || o.slotHealthPort > 65535):
		return errors.New("--slot-health-port must be a TCP port")
	}
	return nil
}

// slotFromPodName returns the ordinal a StatefulSet pod's name ends with.
func slotFromPodName(name string) (int, error) {
	n, err := tailnet.SlotFromPodName(name)
	if err != nil {
		return 0, fmt.Errorf("%w; set --slot", err)
	}
	return n, nil
}

// listenHealth opens a TCP listener on address port, bound to the VRF
// device vrf. Binding a socket to a device needs no capability as long as
// the socket is not already bound to one.
func listenHealth(ctx context.Context, vrf string, address netip.Addr, port uint16) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, vrf)
		}); err != nil {
			return err
		}
		return serr
	}}
	network := "tcp6"
	if address.Is4() {
		network = "tcp4"
	}
	ln, err := lc.Listen(ctx, network, net.JoinHostPort(address.String(), strconv.Itoa(int(port))))
	if err != nil {
		return nil, fmt.Errorf("listen on TCP %s port %d in VRF %s: %w", address, port, vrf, err)
	}
	return ln, nil
}

// authKey is the key a provider node registers into tailnet with:
// provider:<namespace>/<tailnet>:<token>.
func authKey(tokenFile string, p edgeprovider.EngineParams) (string, error) {
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", fmt.Errorf("read control token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", errors.New("the control token is empty")
	}
	return "provider:" + p.Tailnet.Namespace + "/" + p.Tailnet.Name + ":" + token, nil
}

// engineConfig is the engine configuration for an attachment's params. In
// hosted mode the engine registers with tailnet-control as the tailnet's
// provider node, named for its attachment; in external mode it registers
// with what the ExternalTailnet and its key copy give it.
func engineConfig(o *options, mode edgeprovider.Mode, p edgeprovider.EngineParams) (datapath.EngineConfig, error) {
	cfg := datapath.EngineConfig{Dir: filepath.Join(o.stateDir, p.Attachment), TUN: p.TUN, Routes: p.Routes}
	if mode == edgeprovider.ModeExternal {
		if p.ControlURL == "" || p.AuthKey == "" {
			return datapath.EngineConfig{}, errors.New("an external engine needs a control URL and an auth key")
		}
		cfg.ControlURL, cfg.AuthKey, cfg.Hostname, cfg.Tags = p.ControlURL, p.AuthKey, p.Hostname, p.Tags
		return cfg, nil
	}
	key, err := authKey(o.tokenFile, p)
	if err != nil {
		return datapath.EngineConfig{}, err
	}
	cfg.ControlURL, cfg.AuthKey, cfg.Hostname = o.controlURL, key, p.Attachment
	return cfg, nil
}

func run(parent context.Context, o *options) error {
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pod, err := service.PodFromEnv()
	if err != nil {
		return err
	}
	if o.slot < 0 {
		if o.slot, err = slotFromPodName(pod.Name); err != nil {
			return err
		}
		if o.slot >= o.slots {
			return fmt.Errorf("slot %d from the pod name must be below --slots %d", o.slot, o.slots)
		}
	}
	c, err := service.NewClient()
	if err != nil {
		return err
	}
	log := slog.Default().With("podName", pod.Name)
	engineLog := log.With("component", "engine")
	mode := edgeprovider.Mode(o.mode)
	p, err := edgeprovider.New(edgeprovider.Config{
		Client: c, Provider: o.provider, Mode: mode, Slot: o.slot, Slots: o.slots,
		Pod: edgeprovider.Pod{Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID, Node: pod.Node,
			BootID: pod.BootID, RunAsUser: pod.RunAsUser, RunAsGroup: pod.RunAsGroup},
		Claims: &claim.Instance{ID: rand.Text(),
			Clock: timing.BootClock, Params: timing.Params,
			Store: provider.InstanceStore{Client: c, Namespace: pod.Namespace, Duration: timing.Params.Duration}},
		OpenDevice: func(name string) (datapath.PacketDevice, error) { return masque.OpenTUN(name) },
		StartEngine: func(ctx context.Context, p edgeprovider.EngineParams) (edgeprovider.Engine, error) {
			cfg, err := engineConfig(o, mode, p)
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
				return nil, err
			}
			cfg.Logf = func(format string, args ...any) {
				engineLog.Debug(fmt.Sprintf(format, args...), "attachment", p.Attachment)
			}
			e, err := datapath.StartEngine(ctx, cfg)
			if err != nil {
				return nil, err
			}
			return e, nil
		},
		DeviceLease: o.deviceLease, MTU: o.mtu, Renew: timing.RenewInterval, Log: log,
		SlotListener: edgeprovider.SlotConfig{Namespace: o.slotNamespace, Service: o.slotService,
			HealthPort: uint16(o.slotHealthPort), ListenHealth: listenHealth},
	})
	if err != nil {
		return err
	}
	health, err := serveHealth(ctx, o.healthListen, p.Ready, log)
	if err != nil {
		return err
	}
	defer health.close()
	log.Info("serving tailnet devices", "mode", o.mode, "provider", o.provider, "controlURL", o.controlURL,
		"slot", o.slot, "slots", o.slots, "slotNamespace", o.slotNamespace)
	runErr := make(chan error, 1)
	go func() {
		runErr <- p.Run(ctx, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 20*time.Second)
		})
	}()
	select {
	case err := <-runErr:
		return err
	case err := <-health.errc:
		stop()
		return errors.Join(fmt.Errorf("health server stopped: %w", err), <-runErr)
	}
}

type healthServer struct {
	srv  *http.Server
	errc chan error
}

func serveHealth(ctx context.Context, addr string, ready func() bool, log *slog.Logger) (*healthServer, error) {
	h := &healthServer{errc: make(chan error, 1)}
	if addr == "" {
		return h, nil
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	h.srv = &http.Server{Handler: service.HealthHandler(ready), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := h.srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			h.errc <- err
		}
	}()
	log.Info("serving probes and metrics", "listen", addr)
	return h, nil
}

func (h *healthServer) close() {
	if h.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.srv.Shutdown(ctx)
}
