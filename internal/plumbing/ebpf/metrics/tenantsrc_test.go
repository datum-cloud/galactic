// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/tenantsrc"
)

// gatherTenantSrc registers c in a private registry and returns every
// galactic_usid_tenant_src_* sample keyed by "name{label=value,...}" with the
// labels sorted, so a test pins both a series' name and its label set.
func gatherTenantSrc(t *testing.T, cs ...prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(cs...)
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := make(map[string]float64)
	for _, mf := range families {
		if !strings.HasPrefix(mf.GetName(), "galactic_usid_tenant_src_") {
			continue
		}
		for _, m := range mf.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			slices.Sort(labels)
			key := mf.GetName()
			if len(labels) > 0 {
				key += "{" + strings.Join(labels, ",") + "}"
			}
			out[key] = metricValue(m)
		}
	}
	return out
}

func TestCollectorTenantSrcDatapathSeries(t *testing.T) {
	filter, tables := tenantsrcmap.NewFake()
	if err := filter.SetConfig(tenantsrcmap.Config{Mode: tenantsrcmap.ModeAudit, Generation: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := filter.SyncBlocks(map[uint32]tenantsrcmap.Block{
		1: {Prefix: netip.MustParsePrefix("fd20:0:7:a::/96")},
		2: {Prefix: netip.MustParsePrefix("fd20:0:7:b::/96"), Enforce: true},
		3: {Prefix: netip.MustParsePrefix("fd20:0:7:c::/96"), Enforce: true},
	}); err != nil {
		t.Fatal(err)
	}
	for slot, perCPU := range map[uint32][]uint64{
		prog.TenantSrcStatChecked:           {6, 4},
		prog.TenantSrcStatAllowed:           {3, 3},
		prog.TenantSrcStatDenyBlock:         {2, 0},
		prog.TenantSrcStatDropped:           {1, 0},
		prog.TenantSrcStatBypassUnpopulated: {1, 0},
		prog.TenantSrcStatExemptLocal:       {0, 1},
	} {
		if err := tables.Stats.Put(slot, perCPU); err != nil {
			t.Fatal(err)
		}
	}
	deniedKey := prog.UsidTenantSrcDeniedKey{Ifindex: 1}
	if err := tables.Denied.Put(deniedKey, prog.UsidTenantSrcDeniedValue{Count: 2}); err != nil {
		t.Fatal(err)
	}

	c := NewCollector(usidmap.NewVRFTable(newFakeTable()), nil, nil, nil).WithTenantSrc(filter)
	want := map[string]float64{
		"galactic_usid_tenant_src_packets_total{result=checked}":            10,
		"galactic_usid_tenant_src_packets_total{result=allowed}":            6,
		"galactic_usid_tenant_src_packets_total{result=deny_block}":         2,
		"galactic_usid_tenant_src_packets_total{result=dropped}":            1,
		"galactic_usid_tenant_src_packets_total{result=bypass_unpopulated}": 1,
		"galactic_usid_tenant_src_packets_total{result=exempt_local}":       1,
		"galactic_usid_tenant_src_mode":                                     1,
		"galactic_usid_tenant_src_entries":                                  3,
		"galactic_usid_tenant_src_enforced_entries":                         2,
		"galactic_usid_tenant_src_denied_sources":                           1,
	}
	if got := gatherTenantSrc(t, c); !maps.Equal(got, want) {
		t.Errorf("tenant source check series:\n got  %v\n want %v", got, want)
	}
}

func TestCollectorWithoutTenantSrcEmitsNone(t *testing.T) {
	c := NewCollector(usidmap.NewVRFTable(newFakeTable()), nil, nil, nil)
	if got := gatherTenantSrc(t, c); len(got) != 0 {
		t.Errorf("tenant source check series emitted without the check: %v", got)
	}
}

type fakeStatus struct{ snap tenantsrc.Snapshot }

func (f *fakeStatus) Snapshot() tenantsrc.Snapshot { return f.snap }

func TestTenantSrcStatusCollector(t *testing.T) {
	eligible := tenantsrc.Eligibility{Eligible: true}
	status := &fakeStatus{snap: tenantsrc.Snapshot{
		Running:  true,
		Mode:     tenantsrcmap.ModeAudit,
		LateRows: 3,
		Attachments: []tenantsrc.AttachmentStatus{
			{VPC: "v1", VPCAttachment: "plain", Eligibility: eligible, Mode: tenantsrcmap.ModeAudit},
			{VPC: "v1", VPCAttachment: "ruled", Eligibility: eligible, HoldsRule: true, Mode: tenantsrcmap.ModeEnforce},
			{VPC: "v2", VPCAttachment: "tap", Eligibility: tenantsrc.Eligibility{Reason: tenantsrc.ReasonSelfManagedAddresses}},
			{VPC: "v2", VPCAttachment: "tap2", Eligibility: tenantsrc.Eligibility{Reason: tenantsrc.ReasonSelfManagedAddresses}},
			{VPC: "v2", VPCAttachment: "v4", Eligibility: tenantsrc.Eligibility{Reason: tenantsrc.ReasonNoIPv6Block}},
			{
				VPC: "v3", VPCAttachment: "kept", HoldsRule: true, KeptRow: true, Mode: tenantsrcmap.ModeEnforce,
				Eligibility: tenantsrc.Eligibility{Reason: tenantsrc.ReasonMultipleIPv6Blocks},
			},
			{
				VPC: "v3", VPCAttachment: "bare", HoldsRule: true,
				Eligibility: tenantsrc.Eligibility{Reason: tenantsrc.ReasonNoIPv6Block},
			},
		},
	}}
	want := map[string]float64{
		"galactic_usid_tenant_src_configured_mode":                                       1,
		"galactic_usid_tenant_src_running":                                               1,
		"galactic_usid_tenant_src_late_rows_total":                                       3,
		"galactic_usid_tenant_src_attachment_mode{vpc=v1,vpc_attachment=plain}":          1,
		"galactic_usid_tenant_src_attachment_mode{vpc=v1,vpc_attachment=ruled}":          2,
		"galactic_usid_tenant_src_attachment_mode{vpc=v2,vpc_attachment=tap}":            0,
		"galactic_usid_tenant_src_attachment_mode{vpc=v2,vpc_attachment=tap2}":           0,
		"galactic_usid_tenant_src_attachment_mode{vpc=v2,vpc_attachment=v4}":             0,
		"galactic_usid_tenant_src_attachment_mode{vpc=v3,vpc_attachment=kept}":           2,
		"galactic_usid_tenant_src_attachment_mode{vpc=v3,vpc_attachment=bare}":           0,
		"galactic_usid_tenant_src_rule_holders_ineligible":                               2,
		"galactic_usid_tenant_src_ineligible_attachments{reason=self_managed_addresses}": 2,
		"galactic_usid_tenant_src_ineligible_attachments{reason=no_ipv6_block}":          2,
		"galactic_usid_tenant_src_ineligible_attachments{reason=multiple_ipv6_blocks}":   1,
	}
	if got := gatherTenantSrc(t, NewTenantSrcStatusCollector(status)); !maps.Equal(got, want) {
		t.Errorf("tenant source check status series:\n got  %v\n want %v", got, want)
	}

	// A detached attachment stops being reported on the next scrape.
	status.snap.Attachments = status.snap.Attachments[:1]
	got := gatherTenantSrc(t, NewTenantSrcStatusCollector(status))
	if _, ok := got["galactic_usid_tenant_src_attachment_mode{vpc=v1,vpc_attachment=ruled}"]; ok {
		t.Error("a detached attachment is still reported")
	}
}

func TestTenantSrcStatusCollectorWhenNotRunning(t *testing.T) {
	status := &fakeStatus{snap: tenantsrc.NotRunning(tenantsrcmap.ModeOff)}
	got := gatherTenantSrc(t, NewTenantSrcStatusCollector(status))
	if got["galactic_usid_tenant_src_running"] != 0 {
		t.Errorf("running = %v, want 0", got["galactic_usid_tenant_src_running"])
	}
	if v, ok := got["galactic_usid_tenant_src_configured_mode"]; !ok || v != 0 {
		t.Errorf("configured_mode = %v, %v; want it reported as 0 even when not running", v, ok)
	}
}

func TestTenantSrcCollectorsRegisterTogether(t *testing.T) {
	filter, _ := tenantsrcmap.NewFake()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(
		NewCollector(usidmap.NewVRFTable(newFakeTable()), nil, nil, nil).WithTenantSrc(filter),
		NewTenantSrcStatusCollector(&fakeStatus{}),
	)
}
