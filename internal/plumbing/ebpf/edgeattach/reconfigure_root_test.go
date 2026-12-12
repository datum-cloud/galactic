// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeattach

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/xdpattach"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
)

// vtAuto is an interface a datapath selected once and not after a restart.
const vtAuto = "auto0"

// vtXDPState returns, for each of names in the gateway namespace, the XDP
// program the kernel holds there and its mode, "-" for none, as `ip -d link`
// shows it.
func (l *vtLab) vtXDPState(names ...string) map[string]string {
	l.t.Helper()
	out := map[string]string{}
	in(l.t, l.gw, func() error {
		for _, name := range names {
			nl, err := netlink.LinkByName(name)
			if err != nil {
				return err
			}
			x := nl.Attrs().Xdp
			if x == nil || !x.Attached {
				out[name] = "-"
				continue
			}
			mode, _ := xdpmode.FromAttachMode(x.AttachMode)
			out[name] = fmt.Sprintf("%s prog %d", mode, x.ProgId)
		}
		return nil
	})
	return out
}

// restartPublic is one galactic-gateway start selecting public for edge_lb in
// dispatch mode: a fresh DispatchSet, as a new process builds, covers the
// targets and then retires the rest.
func (l *vtLab) restartPublic(public string) []string {
	l.t.Helper()
	var targets []string
	in(l.t, l.gw, func() error {
		var err error
		if targets, err = ResolveTargets(public); err != nil {
			return err
		}
		set, err := xdpattach.NewDispatchSet(l.dispatcher, xdpdispatch.SlotGatewayLB, xdpdispatch.RolePublicLB,
			l.objs.EdgeLb)
		if err != nil {
			return err
		}
		if missing := set.Reconcile(context.Background(), targets); len(missing) > 0 {
			return fmt.Errorf("dispatcher does not cover %v", missing)
		}
		if pending := set.Retire(context.Background(), targets); len(pending) > 0 {
			return fmt.Errorf("dispatcher still on %v", pending)
		}
		return nil
	})
	return targets
}

// claimed sends one VIP frame from iface in rtr and reports whether edge_lb
// claimed it.
func (l *vtLab) claimed(iface string) bool {
	l.t.Helper()
	m := marker("claim-" + iface)
	before := l.vipPackets()
	l.send(l.rtr, iface, vtFrame(l.gwPubMAC, vtClient, vtVIP, 40002, vtPort, m))
	_, reached := vtAwait(l.t, l.nhCap, m, 500*time.Millisecond)
	return reached || l.vipPackets() != before
}

// TestVLANTransport_ReconfigureLeavesNoStaleHook is issue #1552's acceptance
// test. The public side moves from tagged on a VLAN of a bond, to untagged on
// the bond itself, and back, one gateway restart per move, in each host mode.
// After each move Galactic XDP runs on the selected interfaces only: the bond
// member while untagged, the VLAN netdevice while tagged. A frame on another
// VLAN, or untagged, is not claimed while the side is tagged.
func TestVLANTransport_ReconfigureLeavesNoStaleHook(t *testing.T) {
	requireRoot(t)
	pubVLAN := fmt.Sprintf(vtPub+".%d", vtPubVID)
	otherVLAN := fmt.Sprintf(vtPub+".%d", vtOtherVID)
	watched := []string{vtPub, vtPubMember, pubVLAN, otherVLAN}
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{pubTagged: true, pubBond: true, fabTagged: true, dispatch: true}, mode)

			for i, public := range []string{pubVLAN, vtPub, pubVLAN} {
				targets := l.restartPublic(public)
				state := l.vtXDPState(watched...)
				t.Logf("move %d: public side %s, targets %v; XDP %v", i, public, targets, state)
				for _, name := range watched {
					want := slices.Contains(targets, name)
					if got := state[name] != "-"; got != want {
						t.Errorf("move %d to %s: %s holds XDP %q, want attached=%v", i, public, name, state[name], want)
					}
				}
				for _, target := range targets {
					want := mode
					if strings.Contains(target, ".") {
						want = xdpmode.Generic
					}
					if !strings.HasPrefix(state[target], want.String()) {
						t.Errorf("move %d: %s holds %q, want %s mode", i, target, state[target], want)
					}
				}

				if public == pubVLAN {
					for _, iface := range []string{fmt.Sprintf("%s.%d", vtRtr, vtOtherVID), vtRtr} {
						if l.claimed(iface) {
							t.Errorf("move %d: tagged public side claimed a VIP frame sent on %s", i, iface)
						}
					}
					if !l.claimed(l.rtrLogical) {
						t.Errorf("move %d: tagged public side did not claim a VIP frame on its own VLAN", i)
					}
				} else if !l.claimed(vtRtr) {
					t.Errorf("move %d: untagged public side did not claim an untagged VIP frame", i)
				}
			}
		})
	}
}

// TestVLANTransport_RestartDropsAnUnselectedInterface covers an interface a
// datapath selected once, such as one an earlier auto-detection picked, and
// does not select after a restart: it loses that datapath's role, and the
// dispatcher with it once no other role is left. The gateway's own interface
// keeps both.
func TestVLANTransport_RestartDropsAnUnselectedInterface(t *testing.T) {
	requireRoot(t)
	for modeName, mode := range vtHostModes(t) {
		t.Run(modeName, func(t *testing.T) {
			l := newVTLab(t, vtTopo{pubTagged: true, pubBond: true, fabTagged: true, dispatch: true}, mode)
			pubVLAN := l.restartPublic(fmt.Sprintf(vtPub+".%d", vtPubVID))[0]
			pass := vtPassProgram(t)

			var autoIdx, pubmIdx, vlanIdx int
			in(t, l.gw, func() error {
				if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: vtAuto},
					PeerName: vtAuto + "p"}); err != nil {
					return err
				}
				for _, n := range []string{vtAuto, vtAuto + "p"} {
					if err := vtUp(n); err != nil {
						return err
					}
				}
				autoIdx, pubmIdx, vlanIdx = mustIndex(vtAuto), mustIndex(vtPubMember), mustIndex(pubVLAN)

				// The first shard process selects auto0 and pubm.
				first, err := xdpattach.NewDispatchSet(l.dispatcher, xdpdispatch.SlotNAT, xdpdispatch.RoleEgress, pass)
				if err != nil {
					return err
				}
				first.Reconcile(context.Background(), []string{vtAuto, vtPubMember})
				// The restarted one selects pubm only.
				second, err := xdpattach.NewDispatchSet(l.dispatcher, xdpdispatch.SlotNAT, xdpdispatch.RoleEgress, pass)
				if err != nil {
					return err
				}
				second.Reconcile(context.Background(), []string{vtPubMember})
				if pending := second.Retire(context.Background(), []string{vtPubMember}); len(pending) > 0 {
					return fmt.Errorf("dispatcher still on %v", pending)
				}
				return nil
			})

			state := l.vtXDPState(vtAuto, vtPubMember, pubVLAN)
			t.Logf("after the restart: XDP %v", state)
			if state[vtAuto] != "-" {
				t.Errorf("auto0, no longer selected, still holds XDP %q", state[vtAuto])
			}
			if state[vtPubMember] == "-" || state[pubVLAN] == "-" {
				t.Errorf("a selected interface lost its hook: %v", state)
			}
			rows, err := l.dispatcher.RoleRows()
			if err != nil {
				t.Fatal(err)
			}
			want := map[int]xdpdispatch.Role{pubmIdx: xdpdispatch.RoleEgress, vlanIdx: xdpdispatch.RolePublicLB}
			for idx, role := range want {
				if rows[idx] != role {
					t.Errorf("ifindex %d roles %b, want %b", idx, rows[idx], role)
				}
			}
			if _, ok := rows[autoIdx]; ok {
				t.Errorf("auto0 kept a role row: %b", rows[autoIdx])
			}
			pinned, err := l.dispatcher.PinnedLinks()
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(pinned, autoIdx) {
				t.Errorf("auto0 kept its pinned dispatcher link")
			}
		})
	}
}
