// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"net/netip"
	"testing"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
)

func TestSlotPool(t *testing.T) {
	vpc := &cloudv1alpha1.VPC{Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{
		"10.0.0.0/24", "fd00:ffff:0:7::/64",
	}}}
	for slot, want := range map[int]string{0: "fd00:ffff:0:7::/120", 1: "fd00:ffff:0:7::100/120",
		255: "fd00:ffff:0:7::ff00/120"} {
		got, err := SlotPool(vpc, slot)
		if err != nil || got.String() != want {
			t.Errorf("SlotPool(%d) = %s, %v; want %s", slot, got, err, want)
		}
	}
	narrow := &cloudv1alpha1.VPC{Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00::/119"}}}
	if _, err := SlotPool(narrow, 2); err == nil {
		t.Error("a /119 has no third /120")
	}
	if _, err := SlotPool(&cloudv1alpha1.VPC{}, 0); err == nil {
		t.Error("a VPC without an IPv6 network has no pool")
	}
}

func TestSlotConfigValidate(t *testing.T) {
	ok := SlotConfig{Provider: "p", Namespace: "ns", Slots: 3, BasePort: 41641, HealthPort: 9191,
		Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*SlotConfig){
		"no addresses":    func(c *SlotConfig) { c.Addresses = nil },
		"two IPv6":        func(c *SlotConfig) { c.Addresses[1] = netip.MustParseAddr("2001:db8::2") },
		"no health port":  func(c *SlotConfig) { c.HealthPort = 0 },
		"ports overflow":  func(c *SlotConfig) { c.BasePort = 65534 },
		"too many slots":  func(c *SlotConfig) { c.Slots = MaxSlots + 1 },
		"no provider":     func(c *SlotConfig) { c.Provider = "" },
		"zoned address":   func(c *SlotConfig) { c.Addresses[0] = netip.MustParseAddr("fe80::1%eth0") },
		"invalid address": func(c *SlotConfig) { c.Addresses[0] = netip.Addr{} },
	} {
		c := ok
		c.Addresses = append([]netip.Addr(nil), ok.Addresses...)
		mutate(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if (SlotConfig{}).Validate() != nil {
		t.Error("zero slots must validate: the slots are off")
	}
}

func TestSlotEndpoints(t *testing.T) {
	c := SlotConfig{Slots: 2, BasePort: 41641,
		Addresses: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	got := c.Endpoints(1)
	if len(got) != 2 || got[0].String() != "192.0.2.1:41642" || got[1].String() != "[2001:db8::1]:41642" {
		t.Errorf("Endpoints(1) = %v", got)
	}
	if (SlotConfig{}).Endpoints(0) != nil {
		t.Error("no endpoints while slots are off")
	}
}

func TestSlotFromPodName(t *testing.T) {
	for name, want := range map[string]int{"tailnet-provider-0": 0, "tailnet-provider-12": 12} {
		if got, err := SlotFromPodName(name); err != nil || got != want {
			t.Errorf("SlotFromPodName(%q) = %d, %v", name, got, err)
		}
	}
	for _, name := range []string{"tailnet-provider", "tailnet-provider-x", "tailnet-provider-01", ""} {
		if _, err := SlotFromPodName(name); err == nil {
			t.Errorf("SlotFromPodName(%q) accepted", name)
		}
	}
}
