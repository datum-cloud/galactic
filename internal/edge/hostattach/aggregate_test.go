// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package hostattach

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// TestAggregatePrefixRoutesToClientSubdivisions is the packet half of the
// aggregate-routing acceptance row (M12). A connector's attachment holds one
// /96 and nothing finer. A same-node workload reaches addresses in two
// different /112 subdivisions the connector's clients manage, and every
// request arrives on the attachment's TUN device. An address outside the /96,
// including one in the adjacent /96, is refused inside the VPC and never
// reaches the device or the uplink.
func TestAggregatePrefixRoutesToClientSubdivisions(t *testing.T) {
	requireRoot(t)
	aggregate := netip.MustParsePrefix("2001:db8::/96")
	subdivisions := []netip.Prefix{
		netip.MustParsePrefix("2001:db8::1:0/112"),
		netip.MustParsePrefix("2001:db8::2:0/112"),
	}
	inside := []netip.Addr{
		netip.MustParseAddr("2001:db8::1:1"),
		netip.MustParseAddr("2001:db8::1:fffe"),
		netip.MustParseAddr("2001:db8::2:1"),
		netip.MustParseAddr("2001:db8::2:abcd"),
	}
	outside := []netip.Addr{
		netip.MustParseAddr("2001:db8::1:0:1"), // the adjacent /96
		netip.MustParseAddr("2001:db8:0:1::1"),
	}
	for _, a := range inside {
		if !aggregate.Contains(a) || (!subdivisions[0].Contains(a) && !subdivisions[1].Contains(a)) {
			t.Fatalf("test address %s is not in the aggregate and a subdivision", a)
		}
	}
	for _, a := range outside {
		if aggregate.Contains(a) {
			t.Fatalf("test address %s is inside the aggregate", a)
		}
	}

	host := newHost(t, vpcA)
	hostH := host.open(t)
	workload := newWorkload(t, host, vrfA, "wlA", workloadAddr.String())
	pod := newPod(t, host, "mgmt-pod3", 3)
	podH := pod.open(t)
	att := Attachment{
		ID: "uid-aggregate", HostVRF: vrfA, HostLink: "p3t", PodVRF: vrfA, PodTable: podTable,
		PodLink: "a0", PodIndex: podIndex, MTU: tenantMTU, Address: netip.MustParseAddr("fd00:aa::3"),
		Prefixes: []netip.Prefix{aggregate},
		TUN:      &TUN{Name: tunName, Owner: 65534, Group: 65534},
	}
	if _, err := Provision(hostH, podH, att); err != nil {
		t.Fatalf("provision the aggregate attachment: %v", err)
	}
	tun := newTUNResponder(t, pod)

	// Positive control: the attachment carries addresses of the aggregate.
	for _, dst := range inside {
		if err := ping(workload, dst, 128); err != nil {
			t.Fatalf("workload to %s inside the aggregate: %v", dst, err)
		}
	}
	if got := tun.destinations(); !slices.Equal(got, inside) {
		t.Fatalf("attachment received requests for %v, want %v in order", got, inside)
	}

	leaks := make([]*leakWatch, len(outside))
	for i, dst := range outside {
		leaks[i] = watchLeaks(t, host, uplinkName, dst)
	}
	for _, dst := range outside {
		if err := ping(workload, dst, 128); !errors.Is(err, errUnreachable) {
			t.Fatalf("workload to %s outside the aggregate = %v, want unreachable", dst, err)
		}
	}
	for i, w := range leaks {
		if got := w.stop(); got != 0 {
			t.Errorf("uplink transmitted %d packets for %s outside the aggregate", got, outside[i])
		}
	}
	if got := tun.destinations(); !slices.Equal(got, inside) {
		t.Fatalf("attachment received requests for %v after the outside probes, want only %v", got, inside)
	}
}
