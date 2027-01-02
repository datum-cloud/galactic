// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package fabricconfig

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// defaultPeerStatusInterval is how often the agent reads FRR's session
// state. FRR reports FSM changes to no watcher, so reading on an interval is
// the only way to see them.
const defaultPeerStatusInterval = 15 * time.Second

// peerStatusTimeout bounds one ReportPeerStatus pass. The pass shares a
// goroutine with revision staging and activation, so a vtysh call that never
// returns would stop the node applying revisions, including one meant to fix
// FRR.
const peerStatusTimeout = 10 * time.Second

// peerStatusFailureLimit is how many reads of FRR in a row may fail before the
// agent stops vouching for each peer's last state.
const peerStatusFailureLimit = 3

// unknownState is the session state of a peer FRR no longer reports.
const unknownState networkv1alpha1.BGPPeerState = "Unknown"

// neighborStates maps `show bgp neighbors json` to each neighbor's BGP state
// by normalized address. A neighbor FRR names by interface, not address, has
// no entry.
func neighborStates(out []byte) (map[netip.Addr]networkv1alpha1.BGPPeerState, error) {
	neighbors, err := parseNeighbors(out)
	if err != nil {
		return nil, fmt.Errorf("parse BGP neighbors: %w", err)
	}
	states := make(map[netip.Addr]networkv1alpha1.BGPPeerState, len(neighbors))
	for _, n := range neighbors {
		if addr, err := netip.ParseAddr(n.Peer); err == nil {
			states[addr.Unmap()] = networkv1alpha1.BGPPeerState(n.BGPState)
		}
	}
	return states, nil
}

// peerStatusFor returns the status peer should carry given its session
// state, or nil when status is already current. Ready is True only for
// Established, as for a GoBGP-backed peer.
func peerStatusFor(
	peer *networkv1alpha1.BGPPeer, state networkv1alpha1.BGPPeerState,
) *networkv1alpha1.BGPPeerStatus {
	want := peer.Status.DeepCopy()
	want.SetSessionState(state, peer.Generation, "Idle")
	if equality.Semantic.DeepEqual(&peer.Status, want) {
		return nil
	}
	return want
}

// readNeighborStates reads FRR's neighbors and maps them to session states.
func (d *DeploymentAgent) readNeighborStates(ctx context.Context) (map[netip.Addr]networkv1alpha1.BGPPeerState, error) {
	out, err := d.BGP.Neighbors(ctx)
	if err != nil {
		return nil, fmt.Errorf("read BGP neighbors: %w", err)
	}
	return neighborStates(out)
}

// ReportPeerStatus makes one pass: it reads the session state of every
// neighbor in FRR and writes it to the status of the BGPPeers targeting this
// node's router, changing only those whose status differs. It does nothing
// before the node has a deployment, and skips a router without a class, whose
// peers galactic-router reports from GoBGP. The pass ends after
// peerStatusTimeout. When FRR cannot be read peerStatusFailureLimit times in a
// row, a peer that had a state becomes Unknown, as when FRR stops listing it.
func (d *DeploymentAgent) ReportPeerStatus(ctx context.Context) error {
	if d.NodeUID == "" {
		return nil
	}
	timeout := d.peerTimeout
	if timeout <= 0 {
		timeout = peerStatusTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dep, err := d.find(ctx)
	if err != nil || dep == nil {
		return err
	}
	var router networkv1alpha1.BGPRouter
	key := types.NamespacedName{Namespace: dep.Namespace, Name: dep.Spec.RouterRef.Name}
	if err := d.Client.Get(ctx, key, &router); err != nil {
		return client.IgnoreNotFound(err)
	}
	if router.Spec.RouterClassName == nil || string(router.UID) != dep.Spec.RouterRef.UID {
		return nil
	}
	states, readErr := d.readNeighborStates(ctx)
	switch {
	case readErr == nil:
		d.neighborFailures = 0
	case d.neighborFailures+1 < peerStatusFailureLimit:
		d.neighborFailures++
		return readErr
	default:
		// FRR has been unreadable for a while: report what that means for the
		// peers, an empty set, instead of the last state it gave.
		d.neighborFailures++
		states = nil
	}
	var peers networkv1alpha1.BGPPeerList
	if err := d.Client.List(ctx, &peers, client.InNamespace(router.Namespace)); err != nil {
		return errors.Join(readErr, fmt.Errorf("list BGPPeers: %w", err))
	}
	errs := []error{readErr}
	for i := range peers.Items {
		peer := &peers.Items[i]
		if !peer.RefersToRouter(&router) {
			continue
		}
		addr, err := netip.ParseAddr(peer.Spec.Address)
		if err != nil {
			continue
		}
		state, ok := states[addr.Unmap()]
		if !ok {
			// FRR no longer reports the session, as when it restarts or the
			// peer was removed. A peer that had a state must not keep it.
			if peer.Status.SessionState == "" {
				continue
			}
			state = unknownState
		}
		want := peerStatusFor(peer, state)
		if want == nil {
			continue
		}
		before := peer.DeepCopy()
		peer.Status = *want
		patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
		if err := d.Client.Status().Patch(ctx, peer, patch); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("write BGPPeer %s status: %w", peer.Name, err))
		}
	}
	return errors.Join(errs...)
}
