// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/srcfiltermap"
	"go.datum.net/galactic/internal/srcfilter"
)

func TestConfiguredSourceFilterMode(t *testing.T) {
	const domain = "2001:db8::/32"
	enforce := srcfilter.ModeEnforce.String()
	cases := []struct {
		name    string
		env     map[string]string
		want    int
		invalid bool // LoadSettings rejects env, so the filter is left off
	}{
		{name: "unset", env: nil, want: 0},
		{name: "off", env: map[string]string{config.EnvCNISRv6SourceFilter: srcfilter.ModeOff.String()}, want: 0},
		{name: "audit, any case", env: map[string]string{
			config.EnvCNISRv6SourceFilter:   "Audit",
			config.EnvCNISRv6DomainPrefixes: domain,
		}, want: 1},
		{name: "enforce without domain prefixes", env: map[string]string{
			config.EnvCNISRv6SourceFilter:   enforce,
			config.EnvCNISRv6FabricNextHops: "fe80::/10",
		}, want: 2, invalid: true},
		{name: "enforce without fabric next hops", env: map[string]string{
			config.EnvCNISRv6SourceFilter:   enforce,
			config.EnvCNISRv6DomainPrefixes: domain,
		}, want: 2, invalid: true},
		{name: "enforce with a bad prefix", env: map[string]string{
			config.EnvCNISRv6SourceFilter:   enforce,
			config.EnvCNISRv6DomainPrefixes: domain,
			config.EnvCNISRv6FabricNextHops: "not-a-prefix",
		}, want: 2, invalid: true},
		{name: "unparsable mode", env: map[string]string{
			config.EnvCNISRv6SourceFilter:   "enforcing",
			config.EnvCNISRv6DomainPrefixes: domain,
		}, want: srcFilterModeUnparsable, invalid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			if got := configuredSourceFilterMode(getenv); got != tc.want {
				t.Errorf("configured mode = %d, want %d", got, tc.want)
			}
			// An invalid configuration leaves the filter off, so its configured
			// mode must differ from off for the mismatch alert to fire.
			if _, err := srcfilter.LoadSettings(getenv); (err != nil) != tc.invalid {
				t.Fatalf("LoadSettings error = %v, want invalid %v", err, tc.invalid)
			}
			if tc.invalid && tc.want == int(srcfilter.ModeOff) {
				t.Errorf("invalid configuration reports mode off; the mismatch alert could not fire")
			}
		})
	}
}

func srcFilterStatus(t *testing.T, h *health.Server) grpc_health_v1.HealthCheckResponse_ServingStatus {
	t.Helper()
	resp, err := h.Check(context.Background(),
		&grpc_health_v1.HealthCheckRequest{Service: srcFilterHealthServiceName})
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	return resp.GetStatus()
}

func TestSourceFilterPassReportsHealth(t *testing.T) {
	filter, _ := srcfiltermap.NewFake()
	peer := netip.MustParsePrefix("2001:db8:0:2::/64")
	routes := []netlink.Route{{
		Dst:       &net.IPNet{IP: peer.Addr().AsSlice(), Mask: net.CIDRMask(64, 128)},
		LinkIndex: 1,
		Table:     unix.RT_TABLE_MAIN,
		Type:      unix.RTN_UNICAST,
		Protocol:  unix.RTPROT_BGP,
	}}
	var routesErr error

	r, err := srcfilter.New(srcfilter.Options{
		Settings: srcfilter.Settings{
			Mode:           srcfilter.ModeAudit,
			DomainPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
		},
		Target: srcfilter.USIDTarget{Filter: filter},
		Routes: func() ([]netlink.Route, error) { return routes, routesErr },
		Links: func() ([]netlink.Link, error) {
			return []netlink.Link{&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "uplink0"}}}, nil
		},
		Uplinks: func() ([]string, error) { return []string{"uplink0"}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	h := health.NewServer()
	ctx := context.Background()

	lastErr := sourceFilterPass(ctx, r, h, "")
	if lastErr != "" || srcFilterStatus(t, h) != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("after success: lastErr %q, status %v", lastErr, srcFilterStatus(t, h))
	}

	routesErr = errors.New("netlink dump interrupted")
	lastErr = sourceFilterPass(ctx, r, h, lastErr)
	if lastErr == "" || srcFilterStatus(t, h) != grpc_health_v1.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("after failure: lastErr %q, status %v", lastErr, srcFilterStatus(t, h))
	}
	entries, err := filter.ListAllow()
	if err != nil || len(entries) != 1 {
		t.Fatalf("allow-list after failure = %v, %v; want the previous entry kept", entries, err)
	}

	routesErr = nil
	if lastErr = sourceFilterPass(ctx, r, h, lastErr); lastErr != "" {
		t.Fatalf("recovery pass failed: %s", lastErr)
	}
	if srcFilterStatus(t, h) != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatal("health did not recover")
	}
}

func TestStartSourceFilterWithoutDatapathIsNoOp(t *testing.T) {
	t.Setenv("GALACTIC_CNI_SRV6_SOURCE_FILTER", "enforce")
	h := health.NewServer()
	startSourceFilter(context.Background(), ebpfDatapathState{}, h, nil)
	if _, err := h.Check(context.Background(),
		&grpc_health_v1.HealthCheckRequest{Service: srcFilterHealthServiceName}); err == nil {
		t.Error("health service registered with no datapath loaded")
	}
}
