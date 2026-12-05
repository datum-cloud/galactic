// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"tailscale.com/types/key"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

// Synthetic documentation addresses.
const (
	tenantNS     = "tenant"
	devicePrefix = "2001:db8:7:0:1::/80"
	reachable    = "2001:db8:7:1::/64"
	elsewhere    = "2001:db8:7:2::/64"
)

var (
	shard0 = netip.MustParsePrefix("2001:db8:7:0:1::/96")
	shard1 = netip.MustParsePrefix("2001:db8:7:0:1:1::/96")
	now    = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
)

func fixtureTailnet(next int64) *galacticv1alpha1.Tailnet {
	return &galacticv1alpha1.Tailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: "devices", UID: "tailnet-uid"},
		Spec: galacticv1alpha1.TailnetSpec{
			VPCRef:       galacticv1alpha1.EdgeVPCReference{Name: "vpc", UID: "vpc-uid"},
			DevicePrefix: devicePrefix, ShardPrefixLength: galacticv1alpha1.TailnetShardPrefixLength,
			Destinations: []string{reachable, elsewhere},
		},
		Status: galacticv1alpha1.TailnetStatus{NextDeviceIndex: next},
	}
}

func fixtureDevice(t *galacticv1alpha1.Tailnet, name string, k key.NodePublic, shard netip.Prefix,
	addr string, dests ...string) galacticv1alpha1.TailnetDevice {
	return galacticv1alpha1.TailnetDevice{
		ObjectMeta: metav1.ObjectMeta{Namespace: t.Namespace, Name: name},
		Spec: galacticv1alpha1.TailnetDeviceSpec{
			TailnetRef: tailnet.Reference(t), NodeKey: k.String(), Shard: shard.String(), Address: addr,
			AllowedDestinations: dests, Enabled: true, ExpiresAt: metav1.NewTime(now.Add(time.Hour)),
		},
	}
}

func peer(k key.NodePublic, addr string) datapath.Peer {
	return datapath.Peer{Key: k, Addresses: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(addr), 128)}}
}

func TestAssignedShards(t *testing.T) {
	tests := []struct {
		next        int64
		slot, slots int
		want        []netip.Prefix
	}{
		{next: 0, slot: 0, slots: 1},
		{next: 1, slot: 0, slots: 1, want: []netip.Prefix{shard0}},
		{next: tailnet.SlotsPerShard, slot: 0, slots: 1, want: []netip.Prefix{shard0}},
		{next: tailnet.SlotsPerShard + 1, slot: 0, slots: 1, want: []netip.Prefix{shard0, shard1}},
		{next: tailnet.SlotsPerShard + 1, slot: 1, slots: 2, want: []netip.Prefix{shard1}},
		{next: tailnet.SlotsPerShard + 1, slot: 0, slots: 2, want: []netip.Prefix{shard0}},
		{next: tailnet.SlotsPerShard + 1, slot: 2, slots: 3},
	}
	for _, tt := range tests {
		got, err := assignedShards(fixtureTailnet(tt.next), tt.slot, tt.slots)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("next %d, slot %d of %d: %v, want %v", tt.next, tt.slot, tt.slots, got, tt.want)
		}
	}
	all, _ := assignedShards(fixtureTailnet(tailnet.Capacity+5), 0, 1)
	if len(all) != tailnet.Shards {
		t.Errorf("an exhausted tailnet uses %d shards, want %d", len(all), tailnet.Shards)
	}
}

func TestJoinDevices(t *testing.T) {
	tn := fixtureTailnet(2)
	ka, kb, kc := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
	a := fixtureDevice(tn, "a", ka, shard0, "2001:db8:7:0:1::1", reachable, "2001:db8:9::/64")
	held := map[netip.Prefix]bool{shard0: true}
	nm := datapath.Netmap{Peers: []datapath.Peer{peer(ka, "2001:db8:7:0:1::1")}}

	got := joinDevices(tn, nm, []galacticv1alpha1.TailnetDevice{a}, held, now)
	want := []datapath.Device{{Key: ka, Address: netip.MustParseAddr("2001:db8:7:0:1::1"),
		Destinations: []netip.Prefix{netip.MustParsePrefix(reachable)}}}
	if len(got) != 1 || got[0].Key != want[0].Key || got[0].Address != want[0].Address ||
		!slices.Equal(got[0].Destinations, want[0].Destinations) {
		t.Fatalf("joined %+v, want %+v: destinations the tailnet does not list are left out", got, want)
	}

	disabled, expired, stale := a.DeepCopy(), a.DeepCopy(), a.DeepCopy()
	disabled.Spec.Enabled = false
	expired.Spec.ExpiresAt = metav1.NewTime(now)
	stale.Spec.TailnetRef.UID = "old-uid"
	outsideShard := fixtureDevice(tn, "c", kc, shard0, "2001:db8:7:0:1:1:0:1", reachable)
	one := func(d galacticv1alpha1.TailnetDevice) []galacticv1alpha1.TailnetDevice {
		return []galacticv1alpha1.TailnetDevice{d}
	}
	refused := []struct {
		name    string
		devices []galacticv1alpha1.TailnetDevice
		nm      datapath.Netmap
		held    map[netip.Prefix]bool
	}{
		{"not in the netmap", one(a), datapath.Netmap{}, held},
		{"no TailnetDevice", nil, nm, held},
		{"disabled", one(*disabled), nm, held},
		{"expired", one(*expired), nm, held},
		{"another tailnet object", one(*stale), nm, held},
		{"shard not held", one(a), nm, map[netip.Prefix]bool{shard1: true}},
		{"netmap address differs", one(a), datapath.Netmap{Peers: []datapath.Peer{peer(ka, "2001:db8:7:0:1::2")}}, held},
		{"another node key", one(a), datapath.Netmap{Peers: []datapath.Peer{peer(kb, "2001:db8:7:0:1::1")}}, held},
		{"address outside its shard", one(outsideShard),
			datapath.Netmap{Peers: []datapath.Peer{peer(kc, "2001:db8:7:0:1:1:0:1")}}, held},
	}
	for _, tt := range refused {
		if got := joinDevices(tn, tt.nm, tt.devices, tt.held, now); len(got) != 0 {
			t.Errorf("%s: joined %+v, want none", tt.name, got)
		}
	}
}
