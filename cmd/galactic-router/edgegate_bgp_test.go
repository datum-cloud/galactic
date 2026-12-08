// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpserver "github.com/osrg/gobgp/v4/pkg/server"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/model"
	"go.datum.net/galactic/internal/reconcile"
	"go.datum.net/galactic/internal/runtime/gobgp"
)

const (
	// Synthetic addressing and private ASNs only.
	bgpTestRouterASN = 64512
	bgpTestPeerASN   = 64513
	bgpTestRouterID  = "192.0.2.1"
	bgpTestPeerID    = "192.0.2.2"
	bgpTestNextHop   = "2001:db8::1"
	bgpTestPrefix    = "2001:db8:e::/64"
	bgpTestEdgeAddr  = "2001:db8:f::1"
	bgpTestLocator   = "2001:db8:ff01::/48"
	bgpTestIfindex   = 7
	bgpTestLoopback  = "127.0.0.1"
	// withdrawBudget is the contract's bound on local route withdrawal after a
	// gate's deadline (docs/edge/provider-contract.md, timing).
	withdrawBudget = time.Second
)

// peerEVPNPaths counts the EVPN paths the test peer has received from the
// router, read from its Adj-RIB-In so the peer's import policy is not
// involved.
func peerEVPNPaths(t *testing.T, peer *gobgpserver.BgpServer) int {
	t.Helper()
	n := 0
	err := peer.ListPath(apiutil.ListPathRequest{
		TableType: api.TableType_TABLE_TYPE_ADJ_IN,
		Name:      bgpTestLoopback,
		Family:    bgp.RF_EVPN,
	}, func(_ bgp.NLRI, paths []*apiutil.Path) {
		for _, p := range paths {
			if !p.Withdrawal {
				n++
			}
		}
	})
	if err != nil {
		t.Fatalf("list peer Adj-RIB-In: %v", err)
	}
	return n
}

// waitForPeerPaths polls the peer until it holds want EVPN paths and returns
// how long that took; it fails the test after limit.
func waitForPeerPaths(t *testing.T, peer *gobgpserver.BgpServer, want int, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		if peerEVPNPaths(t, peer) == want {
			return time.Since(start)
		}
		if time.Since(start) > limit {
			t.Fatalf("peer holds %d EVPN paths %v after waiting, want %d", peerEVPNPaths(t, peer), limit, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestEdgeGateClosureWithdrawsFromBGPPeerWithinOneSecond is the provider
// contract's local withdrawal bound, end to end through the router's own
// code: a real edgeGate reading a gate table, the edgeGateWatch at its
// production poll interval, the reconciler's desired-state build, and the
// GoBGP runtime, with an in-process GoBGP speaker peered to the router over
// loopback.
//
// Positive control first: while the gate is open the peer receives the
// Edge prefix. Closing the gate (the gate clock passing the deadline, with
// no API event) must then withdraw it from the peer within withdrawBudget.
//
// The boundary: the gate clock is injected, so the test closes the gate
// without waiting out a lease, and the loop below stands in for the BGPRouter
// controller by rebuilding and applying on each wake-up, as
// internal/controller/bgprouter_controller.go does. The pinned eBPF map
// itself is replaced by a table with the same Open semantics (see
// fakeGates).
func TestEdgeGateClosureWithdrawsFromBGPPeerWithinOneSecond(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The peer: a passive in-process speaker on a loopback port.
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bgpTestLoopback, "0"))
	if err != nil {
		t.Fatalf("pick a loopback port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("release loopback port: %v", err)
	}
	peer := gobgpserver.NewBgpServer()
	go peer.Serve()
	t.Cleanup(peer.Stop)
	if err := peer.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: bgpTestPeerASN, RouterId: bgpTestPeerID,
		ListenPort: int32(port), ListenAddresses: []string{bgpTestLoopback},
	}}); err != nil {
		t.Fatalf("start peer: %v", err)
	}
	if err := peer.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: bgpTestLoopback, PeerAsn: bgpTestRouterASN},
		Transport: &api.Transport{PassiveMode: true},
		AfiSafis: []*api.AfiSafi{{Config: &api.AfiSafiConfig{
			Family: &api.Family{Afi: api.Family_AFI_L2VPN, Safi: api.Family_SAFI_EVPN},
		}}},
	}}); err != nil {
		t.Fatalf("add peer neighbor: %v", err)
	}

	// The router's inputs: one edge route advertisement on this node, whose
	// gate is open until a deadline on the injected gate clock.
	rtr := router("router-a", edgeTestNode)
	rtr.Spec.LocalASN, rtr.Spec.RouterID = bgpTestRouterASN, bgpTestRouterID
	rtr.Spec.NodeID, rtr.Spec.SRv6Locator = 1, bgpTestLocator
	function := bgpv1alpha1.SRv6FunctionEndDT46
	vrfID := int32(5)
	adv := edgeAdvertisement("edge-a", bgpTestPrefix, "gea", bgpTestEdgeAddr)
	adv.Spec.AddressFamily = bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN}
	adv.Spec.VRFID, adv.Spec.Function = &vrfID, &function
	scheme := runtime.NewScheme()
	if err := bgpv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	byRouter := func(obj client.Object) []string {
		switch o := obj.(type) {
		case *bgpv1alpha1.BGPAdvertisement:
			return []string{o.Spec.RouterRef.Name}
		case *bgpv1alpha1.BGPVRFInstance:
			return []string{o.Spec.RouterRef.Name}
		}
		return nil
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(rtr, adv).
		WithIndex(&bgpv1alpha1.BGPAdvertisement{}, ".spec.routerRef.name", byRouter).
		WithIndex(&bgpv1alpha1.BGPVRFInstance{}, ".spec.routerRef.name", byRouter).Build()

	deadline := 100 * time.Second
	var bootClock atomic.Int64
	bootClock.Store(int64(deadline - 15*time.Second))
	gate := &edgeGate{
		openTable: func() (gateTable, error) {
			return &fakeGates{ifindex: bgpTestIfindex, addr: netip.MustParseAddr(bgpTestEdgeAddr),
				gates: map[netip.Prefix]time.Duration{netip.MustParsePrefix(bgpTestPrefix): deadline}}, nil
		},
		clock:     func() time.Duration { return time.Duration(bootClock.Load()) },
		now:       time.Now,
		linkIndex: func(string) (int, error) { return bgpTestIfindex, nil },
	}
	rec := reconcile.New(c, edgeTestNode, bgpTestNextHop)
	rec.SetEdgeGate(gate)

	rt, err := gobgp.NewRuntimeFactory(-1, false, "", nil, gobgp.BMPConfig{})(
		types.NamespacedName{Namespace: edgeTestNamespace, Name: rtr.Name})
	if err != nil {
		t.Fatalf("new runtime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Stop(context.Background()) })

	// The router's side of the loop: each wake-up rebuilds the desired state
	// from the gate and applies it.
	wake := make(chan event.GenericEvent, 64)
	go func() {
		_ = (&edgeGateWatch{client: c, nodeName: edgeTestNode, gate: gate, interval: edgeGatePoll,
			wake: wake}).Start(ctx)
	}()
	applyErr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			}
			desired, err := rec.BuildDesiredRouter(ctx, rtr)
			if err == nil && desired == nil {
				err = context.Canceled // the router was skipped: a broken fixture
			}
			if err == nil {
				// The router's peer is the test speaker, not a BGPPeer object.
				desired.AddressFamilies = []model.AddressFamily{{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN}}
				desired.Peers = []model.DesiredPeer{{
					Name: "peer", PeerASN: bgpTestPeerASN, Address: bgpTestLoopback, RemotePort: int32(port),
					AddressFamilies: desired.AddressFamilies,
				}}
				err = rt.Apply(ctx, *desired)
			}
			if err != nil {
				select {
				case applyErr <- err:
				default:
				}
				return
			}
		}
	}()

	// Positive control: the open gate's prefix reaches the peer. The session
	// has to establish first, so this wait is not bounded by the budget.
	waitForPeerPaths(t, peer, 1, 30*time.Second)
	select {
	case err := <-applyErr:
		t.Fatalf("router apply: %v", err)
	default:
	}

	// The gate's deadline passes, with no API event.
	bootClock.Store(int64(deadline))
	took := waitForPeerPaths(t, peer, 0, 10*time.Second)
	t.Logf("peer saw the withdrawal %v after the gate closed", took)
	if took > withdrawBudget {
		t.Fatalf("peer saw the withdrawal %v after the gate closed, want within %v", took, withdrawBudget)
	}
	select {
	case err := <-applyErr:
		t.Fatalf("router apply: %v", err)
	default:
	}
}
