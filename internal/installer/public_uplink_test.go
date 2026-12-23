// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
)

// uplinkTable is an in-memory public_uplink_table or public_uplink_slot_table.
type uplinkTable map[any]any

func (m uplinkTable) Put(key, value any) error { m[key] = value; return nil }

func (m uplinkTable) Lookup(key, out any) error {
	v, ok := m[key]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	reflect.ValueOf(out).Elem().Set(reflect.ValueOf(v))
	return nil
}

func (m uplinkTable) Delete(key any) error { delete(m, key); return nil }

func (m uplinkTable) Iterate() usidmap.Iterator { panic("not used") }

// TestRefreshPublicUplink: a table never written stays unwritten; with two
// uplinks, the row of one that lost its carrier or router goes down while the
// other stays, and comes back up on recovery; a pass that resolves nothing
// keeps the rows it has.
func TestRefreshPublicUplink(t *testing.T) {
	uplink := egressroutemap.NewPublicUplink(uplinkTable{}, uplinkTable{})
	smac := net.HardwareAddr{0xbb, 0, 0, 0, 0, 1}
	row := func(index int, last byte) egressroutemap.UplinkRow {
		return egressroutemap.UplinkRow{LinkIndex: index, DMAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, last}, SMAC: smac}
	}
	up0, up1 := row(3, 1), row(4, 2)
	resolveTo := func(rows ...egressroutemap.UplinkRow) func() ([]egressroutemap.UplinkRow, error) {
		return func() ([]egressroutemap.UplinkRow, error) { return rows, nil }
	}
	nothing := func() ([]egressroutemap.UplinkRow, error) { return nil, errors.New("no carrier") }
	wantRows := func(step string, want ...egressroutemap.UplinkRow) {
		t.Helper()
		got, _, err := uplink.Rows()
		if err != nil {
			t.Fatalf("%s: Rows: %v", step, err)
		}
		for i := range got {
			w := egressroutemap.UplinkRow{}
			if i < len(want) {
				w = want[i]
			}
			if got[i].Live() != w.Live() || got[i].LinkIndex != w.LinkIndex || got[i].DMAC.String() != w.DMAC.String() {
				t.Errorf("%s: row %d = %+v, want %+v", step, i, got[i], w)
			}
		}
	}

	if changed, err := refreshPublicUplink(uplink, resolveTo(up0, up1)); changed || err != nil {
		t.Fatalf("refresh of an unwritten table = %v, %v; want no write", changed, err)
	}
	if _, anyLive, _ := uplink.Rows(); anyLive {
		t.Fatal("refresh wrote rows CNI ADD never wrote")
	}

	if err := uplink.SetRows([]egressroutemap.UplinkRow{up0, up1}); err != nil {
		t.Fatalf("SetRows: %v", err)
	}
	if changed, err := refreshPublicUplink(uplink, resolveTo(up0, up1)); changed || err != nil {
		t.Errorf("refresh with the same uplinks = %v, %v; want no write", changed, err)
	}

	// The first uplink loses its carrier or router: its row goes down and the
	// second's stays.
	if changed, err := refreshPublicUplink(uplink, resolveTo(egressroutemap.UplinkRow{}, up1)); !changed || err != nil {
		t.Errorf("refresh after the first uplink went = %v, %v; want a write", changed, err)
	}
	wantRows("first uplink down", egressroutemap.UplinkRow{}, up1)

	// It recovers: its row is live again.
	if changed, err := refreshPublicUplink(uplink, resolveTo(up0, up1)); !changed || err != nil {
		t.Errorf("refresh after the first uplink recovered = %v, %v; want a write", changed, err)
	}
	wantRows("first uplink recovered", up0, up1)

	if changed, err := refreshPublicUplink(uplink, nothing); changed || err == nil {
		t.Errorf("refresh with nothing resolvable = %v, %v; want an error and no write", changed, err)
	}
	wantRows("nothing resolvable", up0, up1)
}

// TestRefreshPublicUplink_OneUplinkUnchanged: with one uplink, row 0 follows
// it as the single row did, and nothing resolvable keeps it.
func TestRefreshPublicUplink_OneUplinkUnchanged(t *testing.T) {
	uplink := egressroutemap.NewPublicUplink(uplinkTable{}, uplinkTable{})
	smac := net.HardwareAddr{0xbb, 0, 0, 0, 0, 1}
	first := egressroutemap.UplinkRow{LinkIndex: 3, DMAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}, SMAC: smac}
	moved := egressroutemap.UplinkRow{LinkIndex: 3, DMAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}, SMAC: smac}
	if err := uplink.SetRows([]egressroutemap.UplinkRow{first}); err != nil {
		t.Fatal(err)
	}
	resolve := func() ([]egressroutemap.UplinkRow, error) { return []egressroutemap.UplinkRow{moved}, nil }
	if changed, err := refreshPublicUplink(uplink, resolve); !changed || err != nil {
		t.Fatalf("refresh to a new router = %v, %v; want a write", changed, err)
	}
	if _, err := refreshPublicUplink(uplink, func() ([]egressroutemap.UplinkRow, error) {
		return nil, errors.New("no carrier")
	}); err == nil {
		t.Fatal("refresh with nothing resolvable = nil error")
	}
	rows, _, err := uplink.Rows()
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].LinkIndex != 3 || rows[0].DMAC.String() != moved.DMAC.String() {
		t.Errorf("row 0 = %+v, want %+v", rows[0], moved)
	}
	for i, r := range rows[1:] {
		if r.Live() {
			t.Errorf("row %d live with one uplink: %+v", i+1, r)
		}
	}
}

// TestWatchPublicUplinkOnce_SignalsOnLinkAndIPv6NeighborChanges: an uplink
// losing carrier shows as a link update, a lost neighbor as an IPv6 neighbor
// update and a new router as an IPv6 default route update, and each must
// refresh the row; IPv4 neighbors and other routes cannot move it.
func TestWatchPublicUplinkOnce_SignalsOnLinkAndIPv6NeighborChanges(t *testing.T) {
	links := make(chan chan<- netlink.LinkUpdate, 1)
	neighs := make(chan chan<- netlink.NeighUpdate, 1)
	routes := make(chan chan<- netlink.RouteUpdate, 1)
	origLink, origNeigh, origRoute := publicUplinkLinkSubscribe, publicUplinkNeighSubscribe, publicUplinkRouteSubscribe
	t.Cleanup(func() {
		publicUplinkLinkSubscribe, publicUplinkNeighSubscribe, publicUplinkRouteSubscribe = origLink, origNeigh, origRoute
	})
	publicUplinkLinkSubscribe = func(ch chan<- netlink.LinkUpdate, _ <-chan struct{},
		_ netlink.LinkSubscribeOptions,
	) error {
		links <- ch
		return nil
	}
	publicUplinkNeighSubscribe = func(ch chan<- netlink.NeighUpdate, _ <-chan struct{},
		_ netlink.NeighSubscribeOptions,
	) error {
		neighs <- ch
		return nil
	}
	publicUplinkRouteSubscribe = func(ch chan<- netlink.RouteUpdate, _ <-chan struct{},
		_ netlink.RouteSubscribeOptions,
	) error {
		routes <- ch
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trigger := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- watchPublicUplinkOnce(ctx, trigger) }()
	linkCh, neighCh, routeCh := <-links, <-neighs, <-routes

	expect := func(name string, want bool) {
		t.Helper()
		select {
		case <-trigger:
			if !want {
				t.Errorf("%s signalled a refresh, want none", name)
			}
		case <-time.After(100 * time.Millisecond):
			if want {
				t.Errorf("%s did not signal a refresh", name)
			}
		}
	}
	neighCh <- netlink.NeighUpdate{Neigh: netlink.Neigh{Family: netlink.FAMILY_V4}}
	expect("an IPv4 neighbor change", false)
	neighCh <- netlink.NeighUpdate{Neigh: netlink.Neigh{Family: netlink.FAMILY_V6}}
	expect("an IPv6 neighbor change", true)
	linkCh <- netlink.LinkUpdate{Link: &netlink.Bond{}}
	expect("a link change", true)
	_, prefix, _ := net.ParseCIDR("2001:db8::/64")
	routeCh <- netlink.RouteUpdate{Route: netlink.Route{Family: netlink.FAMILY_V6, Dst: prefix}}
	expect("an IPv6 prefix route change", false)
	routeCh <- netlink.RouteUpdate{Route: netlink.Route{Family: netlink.FAMILY_V4, Table: unix.RT_TABLE_MAIN}}
	expect("an IPv4 default route change", false)
	routeCh <- netlink.RouteUpdate{Route: netlink.Route{Family: netlink.FAMILY_V6, Table: 100}}
	expect("an IPv6 default route change in a VRF table", false)
	routeCh <- netlink.RouteUpdate{Route: netlink.Route{Family: netlink.FAMILY_V6, Table: unix.RT_TABLE_MAIN}}
	expect("an IPv6 default route change", true)

	cancel()
	if err := <-done; err != nil {
		t.Errorf("watchPublicUplinkOnce = %v, want nil once ctx ends", err)
	}
}
