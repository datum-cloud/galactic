// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

// snapshotStore is a GroupStore over fixed snapshots.
type snapshotStore map[uint32]prog.UsidEgressShardGroupValue

func (s snapshotStore) Load(id uint32) (prog.UsidEgressShardGroupValue, bool, error) {
	v, ok := s[id]
	return v, ok, nil
}

func (s snapshotStore) Publish(id uint32, v prog.UsidEgressShardGroupValue) error {
	s[id] = v
	return nil
}

// perCPUTable answers a per-CPU lookup with a fixed slice per key.
type perCPUTable map[uint32]any

func (p perCPUTable) Lookup(key, out any) error {
	v, ok := p[key.(uint32)]
	if !ok {
		v = reflect.MakeSlice(reflect.TypeOf(out).Elem(), 2, 2).Interface()
	}
	reflect.ValueOf(out).Elem().Set(reflect.ValueOf(v))
	return nil
}

func sidBytes(s string) [16]byte { return netip.MustParseAddr(s).As16() }

func TestEgressShardCollector(t *testing.T) {
	nat66 := prog.UsidEgressShardGroupValue{Flags: 1, Candidates: 4, Active: 1, ClassKind: 1}
	nat66.Shards[0] = prog.UsidEgressShardMember{Sid: sidBytes("2001:db8:ff09:10:e000::"), Flags: 1, Generation: 1}
	nat66.Shards[1] = prog.UsidEgressShardMember{Sid: sidBytes("2001:db8:ff09:11:e000::"), Flags: 3, Generation: 2}
	nat66.Shards[4] = prog.UsidEgressShardMember{Sid: sidBytes("2001:db8:ff09:12:e000::"), Flags: 0, Generation: 3}
	nat66.Shards[5] = prog.UsidEgressShardMember{Sid: sidBytes("2001:db8:ff09:13:e000::"), Flags: 4, Generation: 4}
	// A NAT64 class no shard can serve, being retired: it forwards but is
	// not open.
	nat64 := prog.UsidEgressShardGroupValue{Flags: 1 | 4, Ineligible: 3, ClassKind: 2,
		ClassPrefix: sidBytes("2001:db8:64::")}
	// A NAT64 class its primary serves, with the standby held out.
	wkp := prog.UsidEgressShardGroupValue{Flags: 1, Candidates: 2, Active: 1, ClassKind: 2,
		ClassPrefix: sidBytes("64:ff9b::")}
	wkp.Shards[0] = prog.UsidEgressShardMember{Sid: sidBytes("2001:db8:ff09:20:e000::"), Flags: 1, Generation: 5}
	wkp.Shards[1] = prog.UsidEgressShardMember{Sid: sidBytes("2001:db8:ff09:21:e000::"), Flags: 8 | 16, Generation: 6}
	store := snapshotStore{0: nat66, 1: nat64, 2: {ClassKind: 2}, 3: wkp}
	counters := perCPUTable{
		uint32(0): []prog.UsidEgressShardCounter{{Packets: 3, Bytes: 300}, {Packets: 4, Bytes: 400}},
	}
	stats := perCPUTable{
		prog.EgressShardStatMaglev:     []uint64{5, 6},
		prog.EgressShardStatGroupEmpty: []uint64{1, 0},
	}
	c := NewEgressShardCollector(egressroutemap.NewShardGroupTable(store), counters, stats, 2)

	got := map[string]float64{}
	for _, m := range collectNamed(t, c) {
		got[m.name] = m.value
	}
	const nat64Class = `class="nat64:2001:db8:64::/96"`
	const wkpClass = `class="nat64:64:ff9b::/96"`
	want := map[string]float64{
		`galactic_cni_egress_pool_min_active`:                                                        2,
		`galactic_cni_egress_pool_enabled{class="nat66"}`:                                            1,
		`galactic_cni_egress_pool_enabled{` + nat64Class + `}`:                                       0,
		`galactic_cni_egress_pool_local_only{class="nat66"}`:                                         0,
		`galactic_cni_egress_pool_members{class="nat66",state="active"}`:                             1,
		`galactic_cni_egress_pool_members{class="nat66",state="draining"}`:                           1,
		`galactic_cni_egress_pool_members{class="nat66",state="unreachable"}`:                        1,
		`galactic_cni_egress_pool_members{class="nat66",state="local"}`:                              1,
		`galactic_cni_egress_pool_members{class="nat66",state="ineligible"}`:                         0,
		`galactic_cni_egress_pool_members{class="nat66",state="standby"}`:                            0,
		`galactic_cni_egress_pool_members{` + wkpClass + `,state="active"}`:                          1,
		`galactic_cni_egress_pool_members{` + wkpClass + `,state="standby"}`:                         1,
		`galactic_cni_egress_pool_members{` + wkpClass + `,state="unreachable"}`:                     0,
		`galactic_cni_egress_pool_members{` + nat64Class + `,state="active"}`:                        0,
		`galactic_cni_egress_pool_members{` + nat64Class + `,state="ineligible"}`:                    3,
		`galactic_cni_egress_shard_packets_total{class="nat66",shard_sid="2001:db8:ff09:10:e000::"}`: 7,
		`galactic_cni_egress_shard_bytes_total{class="nat66",shard_sid="2001:db8:ff09:10:e000::"}`:   700,
		`galactic_cni_egress_shard_packets_total{class="nat66",shard_sid="2001:db8:ff09:12:e000::"}`: 0,
		`galactic_cni_egress_shard_selections_total{result="maglev"}`:                                11,
		`galactic_cni_egress_shard_selections_total{result="group_empty"}`:                           1,
		`galactic_cni_egress_shard_selections_total{result="pin_hit"}`:                               0,
	}
	for name, value := range want {
		if v, ok := got[name]; !ok || v != value {
			t.Errorf("%s = %v (present %v), want %v", name, v, ok, value)
		}
	}
	for name := range got {
		if strings.Contains(name, `class="nat64:::/96"`) {
			t.Errorf("an empty, disabled group was reported: %s", name)
		}
	}
}

// TestEgressShardCollectorLocalOnly checks galactic_cni_egress_pool_local_only
// on a single-node site: 1 while the cluster's only EgressShard runs here and
// takes tenants in the local view, 0 once it drains, and 0 on a multi-node
// cluster whose other shard is not a candidate.
func TestEgressShardCollectorLocalOnly(t *testing.T) {
	const soleShard, local = 1 << 4, 1 << 2
	sid := sidBytes("2001:db8:ff09:10:e000::")
	base := func(flags uint32) prog.UsidEgressShardGroupValue {
		v := prog.UsidEgressShardGroupValue{Flags: 1 | flags, Candidates: 1, ClassKind: 1}
		v.Shards[0] = prog.UsidEgressShardMember{Sid: sid, Flags: local, Generation: 1}
		return v
	}
	view := func(active uint16) prog.UsidEgressShardGroupValue {
		v := prog.UsidEgressShardGroupValue{Flags: 1, Candidates: 1, Active: active, ClassKind: 1}
		v.Shards[0] = prog.UsidEgressShardMember{Sid: sid, Flags: local | 1, Generation: 1}
		return v
	}
	for name, tc := range map[string]struct {
		base, view prog.UsidEgressShardGroupValue
		want       float64
	}{
		"SingleNodeSite":  {base(soleShard), view(1), 1},
		"SoleShardDrains": {base(soleShard), view(0), 0},
		"MultiNode":       {base(0), view(1), 0},
	} {
		t.Run(name, func(t *testing.T) {
			groups := egressroutemap.NewShardGroupTable(snapshotStore{0: tc.base}).
				WithLocalView(snapshotStore{0: tc.view})
			c := NewEgressShardCollector(groups, perCPUTable{}, perCPUTable{}, 1)
			got := map[string]float64{}
			for _, m := range collectNamed(t, c) {
				got[m.name] = m.value
			}
			const series = `galactic_cni_egress_pool_local_only{class="nat66"}`
			if v, ok := got[series]; !ok || v != tc.want {
				t.Errorf("%s = %v (present %v), want %v", series, v, ok, tc.want)
			}
			if v := got[`galactic_cni_egress_pool_members{class="nat66",state="active"}`]; v != 0 {
				t.Errorf("active members = %v, want 0: the base view never makes a local member active", v)
			}
		})
	}
}

// TestEgressShardCollectorReportsNothingUnpublished checks that a node with no
// published group reports no pool series at all, rather than zeros that read
// as an empty but healthy pool.
func TestEgressShardCollectorReportsNothingUnpublished(t *testing.T) {
	c := NewEgressShardCollector(egressroutemap.NewShardGroupTable(snapshotStore{}), perCPUTable{}, perCPUTable{}, 1)
	for _, m := range collectNamed(t, c) {
		if strings.HasPrefix(m.name, "galactic_cni_egress_pool_members") ||
			strings.HasPrefix(m.name, "galactic_cni_egress_pool_enabled") {
			t.Errorf("unpublished node reported %s", m.name)
		}
	}
}

func TestEgressControlSeries(t *testing.T) {
	c := NewEgressControl()
	before := map[string]float64{}
	for _, m := range collectNamed(t, gathererCollector{ctrlmetrics.Registry}) {
		before[m.name] = m.value
	}
	c.SetMode("hashed", "ordered", "hashed")
	c.SetWatchSynced(false)
	c.SetGroupRoutes(map[string]int{"nat66": 4})
	c.SweepError("refresh")
	got := map[string]float64{}
	for _, m := range collectNamed(t, gathererCollector{ctrlmetrics.Registry}) {
		got[m.name] = m.value
	}
	const refreshErrors, applyErrors = `galactic_cni_egress_sweep_errors_total{stage="refresh"}`,
		`galactic_cni_egress_sweep_errors_total{stage="apply"}`
	for name, value := range map[string]float64{
		`galactic_cni_egress_mode{mode="hashed"}`:         1,
		`galactic_cni_egress_mode{mode="ordered"}`:        0,
		`galactic_cni_egress_shard_watch_synced`:          0,
		`galactic_cni_egress_group_routes{class="nat66"}`: 4,
		refreshErrors: before[refreshErrors] + 1,
		applyErrors:   before[applyErrors],
	} {
		if v, ok := got[name]; !ok || v != value {
			t.Errorf("%s = %v (present %v), want %v", name, v, ok, value)
		}
	}
	var nilControl *EgressControl
	nilControl.SweepError("apply") // must not panic
}

// gathererCollector adapts a gatherer to prometheus.Collector for
// collectNamed.
type gathererCollector struct{ g prometheus.Gatherer }

func (r gathererCollector) Describe(chan<- *prometheus.Desc) {}

func (r gathererCollector) Collect(ch chan<- prometheus.Metric) {
	families, _ := r.g.Gather()
	for _, f := range families {
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			names := make([]string, 0, len(m.GetLabel()))
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
				names = append(names, lp.GetName())
			}
			desc := prometheus.NewDesc(f.GetName(), f.GetHelp(), names, nil)
			values := make([]string, 0, len(names))
			for _, n := range names {
				values = append(values, labels[n])
			}
			v := m.GetGauge().GetValue()
			if m.GetCounter() != nil {
				v = m.GetCounter().GetValue()
			}
			ch <- prometheus.MustNewConstMetric(desc, prometheus.UntypedValue, v, values...)
		}
	}
}

type namedMetric struct {
	name  string
	value float64
}

// collectNamed collects c and names each metric as name{label="value",...}.
func collectNamed(t *testing.T, c prometheus.Collector) []namedMetric {
	t.Helper()
	ch := make(chan prometheus.Metric, 256)
	go func() {
		c.Collect(ch)
		close(ch)
	}()
	var out []namedMetric
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		desc := m.Desc().String()
		start := strings.Index(desc, `fqName: "`) + len(`fqName: "`)
		name := desc[start : start+strings.Index(desc[start:], `"`)]
		labels := make([]string, 0, len(pb.GetLabel()))
		for _, lp := range pb.GetLabel() {
			labels = append(labels, lp.GetName()+`="`+lp.GetValue()+`"`)
		}
		if len(labels) > 0 {
			name += "{" + strings.Join(labels, ",") + "}"
		}
		out = append(out, namedMetric{name: name, value: metricValue(&pb)})
	}
	return out
}
