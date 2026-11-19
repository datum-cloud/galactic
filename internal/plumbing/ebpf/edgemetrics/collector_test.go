// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgemetrics

import (
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"go.datum.net/galactic/internal/plumbing/ebpf/edgemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/edgeprog"
)

// fakeVIPTable is an in-memory edgemap.Table, the same technique
// internal/plumbing/ebpf/edgemap/viptable_test.go's identical fake uses
// (unexported there, so not reusable across package boundaries --
// reimplemented here rather than promoted, to keep that package's own test
// surface unchanged; same convention
// internal/plumbing/ebpf/metrics/faketable_test.go documents for its own
// duplicate).
type fakeVIPTable struct {
	entries map[edgeprog.EdgedsrVipKey]edgeprog.EdgedsrVipValue
}

func newFakeVIPTable() *fakeVIPTable {
	return &fakeVIPTable{entries: make(map[edgeprog.EdgedsrVipKey]edgeprog.EdgedsrVipValue)}
}

func (f *fakeVIPTable) Put(key, value any) error {
	f.entries[key.(edgeprog.EdgedsrVipKey)] = value.(edgeprog.EdgedsrVipValue)
	return nil
}

func (f *fakeVIPTable) Lookup(key, valueOut any) error {
	v, ok := f.entries[key.(edgeprog.EdgedsrVipKey)]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*valueOut.(*edgeprog.EdgedsrVipValue) = v
	return nil
}

func (f *fakeVIPTable) Delete(key any) error {
	k := key.(edgeprog.EdgedsrVipKey)
	if _, ok := f.entries[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(f.entries, k)
	return nil
}

func (f *fakeVIPTable) Iterate() edgemap.Iterator {
	keys := make([]edgeprog.EdgedsrVipKey, 0, len(f.entries))
	for k := range f.entries {
		keys = append(keys, k)
	}
	return &fakeVIPIterator{table: f, keys: keys}
}

type fakeVIPIterator struct {
	table *fakeVIPTable
	keys  []edgeprog.EdgedsrVipKey
	i     int
}

func (it *fakeVIPIterator) Next(keyOut, valueOut any) bool {
	if it.i >= len(it.keys) {
		return false
	}
	k := it.keys[it.i]
	it.i++
	*keyOut.(*edgeprog.EdgedsrVipKey) = k
	*valueOut.(*edgeprog.EdgedsrVipValue) = it.table.entries[k]
	return true
}

func (it *fakeVIPIterator) Err() error { return nil }

var _ edgemap.Table = (*fakeVIPTable)(nil)

// fakeStatsTable is an in-memory edgemap.Table standing in for
// vip_stats_table (issue #361's split-out counters map) -- same technique
// as fakeVIPTable, but keyed/valued for edgeprog.EdgedsrVipStatsValue.
type fakeStatsTable struct {
	entries map[edgeprog.EdgedsrVipKey]edgeprog.EdgedsrVipStatsValue
}

func newFakeStatsTable() *fakeStatsTable {
	return &fakeStatsTable{entries: make(map[edgeprog.EdgedsrVipKey]edgeprog.EdgedsrVipStatsValue)}
}

func (f *fakeStatsTable) Put(key, value any) error {
	f.entries[key.(edgeprog.EdgedsrVipKey)] = value.(edgeprog.EdgedsrVipStatsValue)
	return nil
}

func (f *fakeStatsTable) Lookup(key, valueOut any) error {
	v, ok := f.entries[key.(edgeprog.EdgedsrVipKey)]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*valueOut.(*edgeprog.EdgedsrVipStatsValue) = v
	return nil
}

func (f *fakeStatsTable) Delete(key any) error {
	k := key.(edgeprog.EdgedsrVipKey)
	if _, ok := f.entries[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(f.entries, k)
	return nil
}

func (f *fakeStatsTable) Iterate() edgemap.Iterator {
	keys := make([]edgeprog.EdgedsrVipKey, 0, len(f.entries))
	for k := range f.entries {
		keys = append(keys, k)
	}
	return &fakeStatsIterator{table: f, keys: keys}
}

type fakeStatsIterator struct {
	table *fakeStatsTable
	keys  []edgeprog.EdgedsrVipKey
	i     int
}

func (it *fakeStatsIterator) Next(keyOut, valueOut any) bool {
	if it.i >= len(it.keys) {
		return false
	}
	k := it.keys[it.i]
	it.i++
	*keyOut.(*edgeprog.EdgedsrVipKey) = k
	*valueOut.(*edgeprog.EdgedsrVipStatsValue) = it.table.entries[k]
	return true
}

func (it *fakeStatsIterator) Err() error { return nil }

var _ edgemap.Table = (*fakeStatsTable)(nil)

// fakeDropReasons is an in-memory DropReasonsReader for tests -- same
// shape as internal/plumbing/ebpf/metrics's identical fake.
// fakeReturnMap is an in-memory Table for the two return-path maps, which this
// package's tests need present but never assert against: the address set's own
// behaviour is edgemap's to test.
type fakeReturnMap[V any] struct {
	entries map[edgeprog.EdgedsrVipAddrKey]V
}

func newFakeReturnMap[V any]() *fakeReturnMap[V] {
	return &fakeReturnMap[V]{entries: make(map[edgeprog.EdgedsrVipAddrKey]V)}
}

func (f *fakeReturnMap[V]) Put(key, value any) error {
	f.entries[key.(edgeprog.EdgedsrVipAddrKey)] = value.(V)
	return nil
}

func (f *fakeReturnMap[V]) Lookup(key, valueOut any) error {
	v, ok := f.entries[key.(edgeprog.EdgedsrVipAddrKey)]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*valueOut.(*V) = v
	return nil
}

func (f *fakeReturnMap[V]) Delete(key any) error {
	k := key.(edgeprog.EdgedsrVipAddrKey)
	if _, ok := f.entries[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(f.entries, k)
	return nil
}

func (f *fakeReturnMap[V]) Iterate() edgemap.Iterator {
	keys := make([]edgeprog.EdgedsrVipAddrKey, 0, len(f.entries))
	for k := range f.entries {
		keys = append(keys, k)
	}
	return &fakeReturnIterator[V]{table: f, keys: keys}
}

type fakeReturnIterator[V any] struct {
	table *fakeReturnMap[V]
	keys  []edgeprog.EdgedsrVipAddrKey
	i     int
}

func (it *fakeReturnIterator[V]) Next(keyOut, valueOut any) bool {
	if it.i >= len(it.keys) {
		return false
	}
	k := it.keys[it.i]
	it.i++
	*keyOut.(*edgeprog.EdgedsrVipAddrKey) = k
	*valueOut.(*V) = it.table.entries[k]
	return true
}

func (it *fakeReturnIterator[V]) Err() error { return nil }

func newFakeAddrTable() *fakeReturnMap[edgeprog.EdgedsrVipAddrValue] {
	return newFakeReturnMap[edgeprog.EdgedsrVipAddrValue]()
}

// newFakeReturnStatsTable fakes vip_return_stats_table, keyed like
// vip_stats_table.
func newFakeReturnStatsTable() *fakeStatsTable {
	return newFakeStatsTable()
}

type fakeDropReasons map[uint32]uint64

func (f fakeDropReasons) Lookup(key, valueOut any) error {
	k := key.(uint32)
	out := valueOut.(*[]uint64)
	*out = []uint64{f[k]}
	return nil
}

var _ DropReasonsReader = fakeDropReasons{}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("netip.ParseAddr(%q): %v", s, err)
	}
	return a
}

// collectedMetric pairs a prometheus.Metric with its decoded protobuf
// form, so tests can filter by Desc() identity (distinguishing e.g.
// rulePacketsDesc from ruleBytesDesc even though both share the same
// label set) and then assert on the decoded value/labels.
type collectedMetric struct {
	desc *prometheus.Desc
	pb   *dto.Metric
}

// collect runs c's Collect method to completion and returns every emitted
// metric, decoded to its protobuf form alongside its Desc -- extends
// internal/plumbing/ebpf/metrics/collector_test.go's identical helper
// (which returns only the decoded form) with the Desc, since this
// package's per-rule metrics all share one label set (proto/port/vip)
// across five different Descs, unlike usid's Collector where every Desc
// carries visibly different values in these tests.
func collect(t *testing.T, c prometheus.Collector) []collectedMetric {
	t.Helper()
	ch := make(chan prometheus.Metric, 256)
	go func() {
		c.Collect(ch)
		close(ch)
	}()
	var out []collectedMetric
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("write metric: %v", err)
		}
		out = append(out, collectedMetric{desc: m.Desc(), pb: &pb})
	}
	return out
}

func labelValue(m *dto.Metric, name string) string {
	for _, lp := range m.GetLabel() {
		if lp.GetName() == name {
			return lp.GetValue()
		}
	}
	return ""
}

func metricValue(m *dto.Metric) float64 {
	switch {
	case m.Counter != nil:
		return m.Counter.GetValue()
	case m.Gauge != nil:
		return m.Gauge.GetValue()
	default:
		return 0
	}
}

// findMetric returns the single metric matching desc and, if labelName is
// non-empty, carrying labelVal for labelName. Fails the test if none or
// more than one match, so a broken disambiguation never silently passes.
func findMetric(
	t *testing.T, metrics []collectedMetric, desc *prometheus.Desc, labelName, labelVal string,
) *dto.Metric {
	t.Helper()
	var found *dto.Metric
	for _, m := range metrics {
		if m.desc != desc {
			continue
		}
		if labelName != "" && labelValue(m.pb, labelName) != labelVal {
			continue
		}
		if found != nil {
			t.Fatalf("multiple metrics matched desc %v with %s=%q", desc, labelName, labelVal)
		}
		found = m.pb
	}
	if found == nil {
		t.Fatalf("no metric found matching desc %v with %s=%q", desc, labelName, labelVal)
	}
	return found
}

func TestCollector_CollectsRuleCounters(t *testing.T) {
	table := newFakeVIPTable()
	statsTable := newFakeStatsTable()
	vt := edgemap.NewVIPTable(table, statsTable, newFakeAddrTable(), newFakeReturnStatsTable())
	key := edgemap.VIPKey{Proto: 6, VPort: 443, VIP: mustAddr(t, "2001:db8:1::10")}
	backend := edgemap.Backend{
		Addr: mustAddr(t, "fd00:10:1::20"),
		Port: 8443,
		USID: mustAddr(t, "2001:db8:2::1"),
	}
	if err := vt.Register(key, edgeprog.AffinityNone,
		[]edgemap.Backend{backend}, [edgemap.MaglevTableSize]byte{}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Simulate datapath-accumulated counters directly on the fake stats
	// table's backing map, the way edgedsr.c's __sync_fetch_and_add calls
	// into vip_stats_table would in the real kernel map. LastSeenNs is
	// set behind "now" (the fake table's own clock, read via
	// vt.Generation() below) by exactly 5s.
	now := vt.Generation()
	for k := range table.entries {
		statsTable.entries[k] = edgeprog.EdgedsrVipStatsValue{
			Packets:        10,
			Bytes:          2000,
			DroppedPackets: 1,
			LastSeenNs:     now - 5_000_000_000,
		}
	}

	c := NewCollector(vt, fakeDropReasons{}, nil)
	metrics := collect(t, c)

	packets := findMetric(t, metrics, rulePacketsDesc, "vip", "2001:db8:1::10")
	if got := metricValue(packets); got != 10 {
		t.Errorf("rule_packets_total = %v, want 10", got)
	}
	if got := labelValue(packets, "proto"); got != "tcp" {
		t.Errorf("proto label = %q, want tcp", got)
	}
	if got := labelValue(packets, "port"); got != "443" {
		t.Errorf("port label = %q, want 443", got)
	}

	bytes := findMetric(t, metrics, ruleBytesDesc, "vip", "2001:db8:1::10")
	if got := metricValue(bytes); got != 2000 {
		t.Errorf("rule_bytes_total = %v, want 2000", got)
	}

	dropped := findMetric(t, metrics, ruleDroppedDesc, "vip", "2001:db8:1::10")
	if got := metricValue(dropped); got != 1 {
		t.Errorf("rule_dropped_packets_total = %v, want 1", got)
	}

	backends := findMetric(t, metrics, ruleBackendsDesc, "vip", "2001:db8:1::10")
	if got := metricValue(backends); got != 1 {
		t.Errorf("rule_backends = %v, want 1", got)
	}

	staleness := findMetric(t, metrics, ruleSecondsSinceLastPacketDesc, "vip", "2001:db8:1::10")
	if got := metricValue(staleness); got < 4.9 || got > 5.1 {
		t.Errorf("rule_seconds_since_last_packet = %v, want ~5", got)
	}
}

func TestCollector_OmitsSecondsSinceLastPacketWhenNeverSeen(t *testing.T) {
	table := newFakeVIPTable()
	vt := edgemap.NewVIPTable(table, newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	key := edgemap.VIPKey{Proto: 6, VPort: 443, VIP: mustAddr(t, "2001:db8:1::10")}
	if err := vt.Register(key, edgeprog.AffinityNone, []edgemap.Backend{{
		Addr: mustAddr(t, "fd00:10:1::20"), Port: 8443, USID: mustAddr(t, "2001:db8:2::1"),
	}}, [edgemap.MaglevTableSize]byte{}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	c := NewCollector(vt, fakeDropReasons{}, nil)
	metrics := collect(t, c)

	// 4 metrics per rule (packets/bytes/dropped/backends) when
	// LastSeenNs == 0, not 5 -- the staleness gauge must be absent. Counted
	// by Desc rather than by the vip label alone, the return-path metrics
	// carrying that same label for the same address.
	ruleDescs := map[*prometheus.Desc]struct{}{
		rulePacketsDesc: {}, ruleBytesDesc: {}, ruleDroppedDesc: {},
		ruleBackendsDesc: {}, ruleSecondsSinceLastPacketDesc: {},
	}
	count := 0
	for _, m := range metrics {
		if _, ok := ruleDescs[m.desc]; !ok {
			continue
		}
		if labelValue(m.pb, "vip") == "2001:db8:1::10" {
			count++
		}
	}
	if count != 4 {
		t.Errorf("metrics with vip label = %d, want 4 (staleness gauge must be omitted when never seen)", count)
	}
}

func TestCollector_CollectsDropsByReason(t *testing.T) {
	drops := fakeDropReasons{
		edgeprog.DropReasonEmptyBackendList: 3,
		edgeprog.DropReasonFibLookupFailed:  7,
	}
	vt := edgemap.NewVIPTable(
		newFakeVIPTable(), newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	c := NewCollector(vt, drops, nil)
	metrics := collect(t, c)

	emptyBackends := findMetric(t, metrics, dropsDesc, "reason", "empty_backend_list")
	if got := metricValue(emptyBackends); got != 3 {
		t.Errorf("drops_total{reason=empty_backend_list} = %v, want 3", got)
	}
	fibFailed := findMetric(t, metrics, dropsDesc, "reason", "fib_lookup_failed")
	if got := metricValue(fibFailed); got != 7 {
		t.Errorf("drops_total{reason=fib_lookup_failed} = %v, want 7", got)
	}
}

// TestCollector_CollectsNeighFallbacks covers the packets edge_lb handed to the
// kernel for neighbor resolution, which are counted apart from every drop.
func TestCollector_CollectsNeighFallbacks(t *testing.T) {
	vt := edgemap.NewVIPTable(
		newFakeVIPTable(), newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	c := NewCollector(vt, fakeDropReasons{}, nil).WithNeighFallbacks(fakeDropReasons{0: 5})
	metrics := collect(t, c)

	if got := metricValue(findMetric(t, metrics, neighFallbacksDesc, "", "")); got != 5 {
		t.Errorf("neigh_fallbacks_total = %v, want 5", got)
	}
	if got := metricValue(findMetric(t, metrics, dropsDesc, "reason", "fib_no_neigh")); got != 0 {
		t.Errorf("drops_total{reason=fib_no_neigh} = %v, want 0", got)
	}
}

// TestCollector_CollectsLocalDeliveries covers the packets edge_lb handed to
// the kernel for a backend on its own node: they report as their own counter,
// apart from neighbor fallbacks and drops.
func TestCollector_CollectsLocalDeliveries(t *testing.T) {
	vt := edgemap.NewVIPTable(
		newFakeVIPTable(), newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	c := NewCollector(vt, fakeDropReasons{}, nil).
		WithNeighFallbacks(fakeDropReasons{0: 2}).
		WithLocalDeliveries(fakeDropReasons{0: 7})
	metrics := collect(t, c)

	if got := metricValue(findMetric(t, metrics, localDeliveriesDesc, "", "")); got != 7 {
		t.Errorf("local_deliveries_total = %v, want 7", got)
	}
	if got := metricValue(findMetric(t, metrics, neighFallbacksDesc, "", "")); got != 2 {
		t.Errorf("neigh_fallbacks_total = %v, want 2", got)
	}
}

// TestCollector_CollectsLocalHandoffs covers the packets edge_lb handed to
// Worker's Local module, counted apart from every drop, and the Local drop
// reasons' labels.
func TestCollector_CollectsLocalHandoffs(t *testing.T) {
	vt := edgemap.NewVIPTable(
		newFakeVIPTable(), newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	drops := fakeDropReasons{edgeprog.DropReasonLocalUnavailable: 2, edgeprog.DropReasonAdjustMetaFailed: 1}
	c := NewCollector(vt, drops, nil).WithLocalHandoffs(fakeDropReasons{0: 9})
	metrics := collect(t, c)

	if got := metricValue(findMetric(t, metrics, localHandoffsDesc, "", "")); got != 9 {
		t.Errorf("local_handoffs_total = %v, want 9", got)
	}
	if got := metricValue(findMetric(t, metrics, dropsDesc, "reason", "local_unavailable")); got != 2 {
		t.Errorf("drops_total{reason=local_unavailable} = %v, want 2", got)
	}
	if got := metricValue(findMetric(t, metrics, dropsDesc, "reason", "adjust_meta_failed")); got != 1 {
		t.Errorf("drops_total{reason=adjust_meta_failed} = %v, want 1", got)
	}
}

// TestCollector_CollectsReturnCounters covers #1377: the return counters are
// keyed per listener, as the forward counters are, so two listeners sharing
// one address report separate series. A listener that has not sourced a reply
// reads zero, and replies that matched no listener report under port 0.
func TestCollector_CollectsReturnCounters(t *testing.T) {
	table := newFakeVIPTable()
	addrs := newFakeAddrTable()
	returnStats := newFakeReturnStatsTable()
	vt := edgemap.NewVIPTable(table, newFakeStatsTable(), addrs, returnStats)

	vip := mustAddr(t, "2001:db8:6060::1")
	backend := edgemap.Backend{
		Addr: mustAddr(t, "fd20:60:ff01::100:0"),
		Port: 80,
		USID: mustAddr(t, "2001:db8:ff01:1:e003::"),
	}
	keys := []edgemap.VIPKey{
		{Proto: 6, VPort: 80, VIP: vip},
		{Proto: 6, VPort: 443, VIP: vip},
		{Proto: 17, VPort: 53, VIP: vip},
	}
	for _, key := range keys {
		if err := vt.Register(key, edgeprog.AffinityNone,
			[]edgemap.Backend{backend}, [edgemap.MaglevTableSize]byte{}); err != nil {
			t.Fatalf("Register(%+v): %v", key, err)
		}
	}

	// Seeded on the fake's backing map the way edge_return's own increments
	// would arrive. UDP 53 has sourced nothing yet.
	wireKey := func(proto uint8, port uint16) edgeprog.EdgedsrVipKey {
		return edgeprog.EdgedsrVipKey{Proto: proto, Port: port<<8 | port>>8, Vip: vip.As16()}
	}
	returnStats.entries[wireKey(6, 80)] = edgeprog.EdgedsrVipStatsValue{Packets: 12, Bytes: 9000, DroppedPackets: 2}
	returnStats.entries[wireKey(6, 443)] = edgeprog.EdgedsrVipStatsValue{Packets: 5, Bytes: 4000}
	returnStats.entries[wireKey(58, 0)] = edgeprog.EdgedsrVipStatsValue{Packets: 1, Bytes: 90}

	metrics := collect(t, NewCollector(vt, fakeDropReasons{}, nil))

	type series struct{ proto, port string }
	want := map[series][3]float64{
		{protoLabel(6), "80"}:  {12, 9000, 2},
		{protoLabel(6), "443"}: {5, 4000, 0},
		{protoLabel(17), "53"}: {0, 0, 0},
		{protoLabel(58), "0"}:  {1, 90, 0},
	}
	for i, desc := range []*prometheus.Desc{returnPacketsDesc, returnBytesDesc, returnDroppedDesc} {
		got := make(map[series]float64)
		for _, m := range metrics {
			if m.desc != desc {
				continue
			}
			if v := labelValue(m.pb, "vip"); v != vip.String() {
				t.Errorf("%v: vip = %q, want %s", desc, v, vip)
			}
			got[series{labelValue(m.pb, "proto"), labelValue(m.pb, "port")}] = metricValue(m.pb)
		}
		if len(got) != len(want) {
			t.Errorf("%v: %d series, want %d: %v", desc, len(got), len(want), got)
		}
		for s, w := range want {
			if v, ok := got[s]; !ok || v != w[i] {
				t.Errorf("%v{proto=%s,port=%s} = %v (present %v), want %v", desc, s.proto, s.port, v, ok, w[i])
			}
		}
	}
}

// fakeAttribution is a fixed VPCAttribution.
type fakeAttribution struct {
	rules map[edgemap.VIPKey]string
	addrs map[netip.Addr]string
}

func (f fakeAttribution) VPCAttribution() (map[edgemap.VIPKey]string, map[netip.Addr]string) {
	return f.rules, f.addrs
}

// testVPC is the VPC identifier the attribution tests assign.
const testVPC = "vpcA"

// TestCollector_LabelsSeriesWithOwningVPC covers #709: every per-VIP series
// carries the owning VPC, and an entry nothing attributes reads an empty vpc
// label rather than going absent.
func TestCollector_LabelsSeriesWithOwningVPC(t *testing.T) {
	table := newFakeVIPTable()
	statsTable := newFakeStatsTable()
	addrs := newFakeAddrTable()
	returnStats := newFakeReturnStatsTable()
	vt := edgemap.NewVIPTable(table, statsTable, addrs, returnStats)

	owned := edgemap.VIPKey{Proto: 6, VPort: 443, VIP: mustAddr(t, "2001:db8:1::10")}
	unowned := edgemap.VIPKey{Proto: 17, VPort: 53, VIP: mustAddr(t, "2001:db8:1::20")}
	backend := edgemap.Backend{
		Addr: mustAddr(t, "fd00:10:1::20"), Port: 8443, USID: mustAddr(t, "2001:db8:2::1"),
	}
	for _, key := range []edgemap.VIPKey{owned, unowned} {
		if err := vt.Register(key, edgeprog.AffinityNone,
			[]edgemap.Backend{backend}, [edgemap.MaglevTableSize]byte{}); err != nil {
			t.Fatalf("Register(%+v): %v", key, err)
		}
	}
	now := vt.Generation()
	for k := range table.entries {
		statsTable.entries[k] = edgeprog.EdgedsrVipStatsValue{Packets: 1, Bytes: 100, LastSeenNs: now}
	}

	c := NewCollector(vt, fakeDropReasons{}, fakeAttribution{
		rules: map[edgemap.VIPKey]string{owned: testVPC},
		addrs: map[netip.Addr]string{owned.VIP: testVPC},
	})
	metrics := collect(t, c)

	for _, desc := range []*prometheus.Desc{
		rulePacketsDesc, ruleBytesDesc, ruleDroppedDesc, ruleBackendsDesc, ruleSecondsSinceLastPacketDesc,
	} {
		if got := labelValue(findMetric(t, metrics, desc, "vip", owned.VIP.String()), "vpc"); got != testVPC {
			t.Errorf("%v{vip=%s} vpc = %q, want %s", desc, owned.VIP, got, testVPC)
		}
		if got := labelValue(findMetric(t, metrics, desc, "vip", unowned.VIP.String()), "vpc"); got != "" {
			t.Errorf("%v{vip=%s} vpc = %q, want empty", desc, unowned.VIP, got)
		}
	}
	for _, desc := range []*prometheus.Desc{returnPacketsDesc, returnBytesDesc, returnDroppedDesc} {
		if got := labelValue(findMetric(t, metrics, desc, "vip", owned.VIP.String()), "vpc"); got != testVPC {
			t.Errorf("%v{vip=%s} vpc = %q, want %s", desc, owned.VIP, got, testVPC)
		}
		if got := labelValue(findMetric(t, metrics, desc, "vip", unowned.VIP.String()), "vpc"); got != "" {
			t.Errorf("%v{vip=%s} vpc = %q, want empty", desc, unowned.VIP, got)
		}
	}
}

// TestCollector_SharedAddressKeepsRuleVPCs covers a VIP address two VPCs' rules
// share: each rule series keeps its own VPC, while the address's return series,
// which the attribution leaves out, reads an empty vpc label.
func TestCollector_SharedAddressKeepsRuleVPCs(t *testing.T) {
	table := newFakeVIPTable()
	vt := edgemap.NewVIPTable(table, newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	vip := mustAddr(t, "2001:db8:1::10")
	https := edgemap.VIPKey{Proto: 6, VPort: 443, VIP: vip}
	dns := edgemap.VIPKey{Proto: 17, VPort: 53, VIP: vip}
	backend := edgemap.Backend{
		Addr: mustAddr(t, "fd00:10:1::20"), Port: 8443, USID: mustAddr(t, "2001:db8:2::1"),
	}
	for _, key := range []edgemap.VIPKey{https, dns} {
		if err := vt.Register(key, edgeprog.AffinityNone,
			[]edgemap.Backend{backend}, [edgemap.MaglevTableSize]byte{}); err != nil {
			t.Fatalf("Register(%+v): %v", key, err)
		}
	}

	c := NewCollector(vt, fakeDropReasons{}, fakeAttribution{
		rules: map[edgemap.VIPKey]string{https: testVPC, dns: "vpcB"},
	})
	metrics := collect(t, c)

	for _, tc := range []struct{ proto, want string }{{protoLabel(6), testVPC}, {protoLabel(17), "vpcB"}} {
		m := findMetric(t, metrics, rulePacketsDesc, "proto", tc.proto)
		if got := labelValue(m, "vpc"); got != tc.want {
			t.Errorf("rule_packets_total{proto=%s} vpc = %q, want %q", tc.proto, got, tc.want)
		}
	}
	// Both listeners' return series come from the shared address, which no
	// single VPC owns.
	for _, port := range []string{"443", "53"} {
		if got := labelValue(findMetric(t, metrics, returnPacketsDesc, "port", port), "vpc"); got != "" {
			t.Errorf("return_packets_total{vip=%s,port=%s} vpc = %q, want empty", vip, port, got)
		}
	}
}

// TestCollector_LabelsIPv4VIPsPlainly covers an IPv4 VIP: the datapath keys it
// in its IPv4-mapped form, but its rule and return series carry the plain
// address, and the IPv4 fragment drop reason is exported by name.
func TestCollector_LabelsIPv4VIPsPlainly(t *testing.T) {
	table := newFakeVIPTable()
	vt := edgemap.NewVIPTable(table, newFakeStatsTable(), newFakeAddrTable(), newFakeReturnStatsTable())
	key := edgemap.VIPKey{Proto: 17, VPort: 53, VIP: mustAddr(t, "192.0.2.10")}
	backend := edgemap.Backend{Addr: mustAddr(t, "10.60.0.5"), Port: 5353, USID: mustAddr(t, "2001:db8:2::1")}
	if err := vt.Register(key, edgeprog.AffinityNone,
		[]edgemap.Backend{backend}, [edgemap.MaglevTableSize]byte{}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	c := NewCollector(vt, fakeDropReasons{edgeprog.DropReasonIPv4Fragment: 4}, nil)
	metrics := collect(t, c)

	if m := findMetric(t, metrics, ruleBackendsDesc, "vip", "192.0.2.10"); m == nil || metricValue(m) != 1 {
		t.Errorf("rule_backends{vip=192.0.2.10} = %v, want 1", m)
	}
	if m := findMetric(t, metrics, returnPacketsDesc, "vip", "192.0.2.10"); m == nil {
		t.Error("no return series labelled with the plain IPv4 VIP")
	}
	if m := findMetric(t, metrics, dropsDesc, "reason", "ipv4_fragment"); m == nil || metricValue(m) != 4 {
		t.Errorf("drops_total{reason=ipv4_fragment} = %v, want 4", m)
	}
}
