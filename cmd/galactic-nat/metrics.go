// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/natsrcfiltermap"
)

const metricsNamespace = "galactic_nat"

// labelFamily is the label carrying an address family, familyNAT66 or
// familyNAT64, and labelProto the one carrying a session protocol.
const (
	labelFamily = "family"
	labelProto  = "proto"
	labelRule   = "rule"
)

// masqueradeLabels label the masquerade port series.
var masqueradeLabels = []string{labelFamily, "address", labelProto}

// trafficLabels label the translated-traffic series.
var trafficLabels = []string{labelFamily, "direction", "action"}

// natCollector reads this shard's live map state at every scrape: drops by
// reason, connection-table rows by address family, and live sessions by family
// and protocol. It is a pull-based collector like the other datapaths',
// scoped to what the map layer exposes read access to, the connection table
// being entirely datapath-owned and so observability-only.
type natCollector struct {
	srcFilter      *natsrcfiltermap.Filter
	connTable      *natmap.ConnTable
	connMaxEntries uint32
	dropReasons    natmap.DropReasonsReader
	traffic        natmap.TrafficReader
	claims         natmap.CounterReader
	neighFallbacks natmap.CounterReader

	// exitRules reads the dedicated egress rules' session accounting and
	// exitStats the shard-wide nat_exit_stats counters. Nil reports neither.
	exitRules exitRuleSource
	exitStats natmap.CounterReader

	// shardConfig names the masquerade addresses whose port usage is always
	// reported, zero included. Nil reports only the addresses rows hold.
	shardConfig *natmap.ShardConfigTable

	// now reads the clock the datapath stamps last_seen with. Nil means
	// datapathNow.
	now func() (uint32, error)
}

// exitRuleSource lists the installed dedicated egress rules with their
// session accounting; natmap.ExitTables is the production one.
type exitRuleSource interface {
	RuleStats() ([]natmap.ExitRuleStat, error)
}

// datapathNow reads the datapath's session clock: bpf_ktime_get_ns is
// CLOCK_MONOTONIC, which the datapath keeps in whole seconds truncated to 32
// bits (now_sec in nat.c).
func datapathNow() (uint32, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	return uint32(ts.Sec), nil //nolint:gosec // truncated to 32 bits, as the datapath's now_sec does
}

// newNatCollector builds a collector reading directly from a loaded object
// set's maps.
func newNatCollector(objs *natprog.NatObjects) *natCollector {
	return &natCollector{
		connTable:      natmap.NewConnTable(natmap.KernelTable{Map: objs.NatConnTable}),
		connMaxEntries: mapMaxEntries(objs.NatConnTable),
		dropReasons:    objs.DropReasons,
		traffic:        objs.NatTraffic,
		claims:         objs.NatClaims,
		neighFallbacks: objs.NeighFallbacks,
		exitRules: &natmap.ExitTables{
			Rules:       natmap.KernelTable{Map: objs.NatExitRule},
			Sessions:    natmap.KernelTable{Map: objs.NatExitSessions},
			Refused:     natmap.KernelTable{Map: objs.NatExitRefused},
			RefusedFull: natmap.KernelTable{Map: objs.NatExitRefusedFull},
		},
		exitStats:   objs.NatExitStats,
		shardConfig: natmap.NewShardConfigTable(natmap.KernelTable{Map: objs.ShardConfigTable}),
		srcFilter:   natsrcfiltermap.NewKernelFilter(objs),
	}
}

func mapMaxEntries(m *ebpf.Map) uint32 {
	info, err := m.Info()
	if err != nil {
		return m.MaxEntries()
	}
	return info.MaxEntries
}

var (
	connsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "conns"),
		"Rows in this shard's nat_conn_table, by address family, expired sessions included: "+
			"a session holds two rows, and an expired one keeps them until the LRU evicts them or a "+
			"new claim reuses its port. See galactic_nat_sessions for live sessions.",
		[]string{labelFamily}, nil,
	)
	sessionsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "sessions"),
		"Live sessions in this shard's nat_conn_table, by address family and protocol: sessions "+
			"within their idle timeout, one per session. Expired sessions are not counted.",
		[]string{labelFamily, labelProto}, nil,
	)
	oldestRowAgeDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "conn_table_oldest_row_age_seconds"),
		"Seconds since the least recently seen session in nat_conn_table last translated a packet, "+
			"expired sessions included. Meaningful only while the table is near full: then it "+
			"approximates how long an idle session survives before the LRU evicts it, and a value "+
			"below the longest session timeout means idle live sessions are being evicted. On a "+
			"table with room it only grows.",
		nil, nil,
	)
	connTableMaxEntriesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "conn_table_max_entries"),
		"Capacity of nat_conn_table in rows.",
		nil, nil,
	)
	packetsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "packets_total"),
		"Packets this shard translated and queued for transmit, by address family, direction (outbound: tenant "+
			"to internet, return: internet to tenant) and action (redirect: out another interface, tx: out the "+
			"interface it arrived on). Packets the shard generates itself, such as Packet Too Big, and packets it "+
			"passes on unclaimed are not counted.",
		trafficLabels, nil,
	)
	bytesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "bytes_total"),
		"Bytes of the packets in galactic_nat_packets_total: the translated packet's IP header and payload, "+
			"without the Ethernet header or the SRv6 outer header a return packet carries.",
		trafficLabels, nil,
	)
	portsInUseDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "masquerade", "ports_in_use"),
		"Distinct masquerade ports live sessions hold on this masquerade address and protocol, toward any "+
			"destination. A port is claimed per destination address and port, so this can sit near "+
			"galactic_nat_masquerade_port_range on a healthy shard; see "+
			"galactic_nat_masquerade_destination_ports_max for exhaustion.",
		masqueradeLabels, nil,
	)
	destinationPortsMaxDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "masquerade", "destination_ports_max"),
		"The most masquerade ports live sessions hold toward any single destination address and port, on this "+
			"masquerade address and protocol. New flows to that destination start failing as it approaches "+
			"galactic_nat_masquerade_port_range.",
		masqueradeLabels, nil,
	)
	portRangeDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "masquerade", "port_range"),
		"Masquerade ports (or ICMP Echo Identifiers) available toward each destination address and port.",
		nil, nil,
	)
	sessionCreatesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "session_creates_total"),
		"New sessions this shard opened, each one a masquerade port (or ICMP Echo Identifier) it claimed, by "+
			"address family and protocol. A claim that found no free port is a *_pat_exhausted drop instead.",
		[]string{labelFamily, labelProto}, nil,
	)
	claimProbesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "masquerade", "claim_probes_total"),
		"New sessions' masquerade port claims by how many probes each took, 1 to 8. With a share u of a "+
			"destination's ports held, a claim needs more than k probes with probability of roughly u^k, so the share of "+
			"claims needing more than one probe estimates how full the busiest destinations are.",
		[]string{labelFamily, labelProto, "probes"}, nil,
	)
	neighFallbacksDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "neigh_fallbacks_total"),
		"Return packets this shard handed to the kernel, encapsulated, because the next hop toward the tenant "+
			"node had no neighbor entry. The kernel delivers them and resolves the neighbor, so they are not "+
			"drops. Normal in small bursts after a neighbor entry ages out; steady growth means the next hop "+
			"does not answer.",
		nil, nil,
	)
	dropsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "", "drops_total"),
		"Packets dropped by this shard's datapath, by reason (drop_reasons map).",
		[]string{"reason"}, nil,
	)
	exitRuleSessionsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "exit_rule", "sessions"),
		"Dedicated egress sessions the rule holds open on this shard. rule is the datapath's rule "+
			"slot, below 16384.",
		[]string{labelRule}, nil,
	)
	exitRuleBudgetDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "exit_rule", "session_budget"),
		"Most dedicated egress sessions the rule may hold open on this shard.",
		[]string{labelRule}, nil,
	)
	exitRuleActiveDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "exit_rule", "active"),
		"1 while the rule admits new dedicated sessions, 0 while it is installed but not in effect.",
		[]string{labelRule}, nil,
	)
	exitRuleRefusedDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "exit_rule", "refused_total"),
		"New dedicated sessions the rule refused, by reason: budget (the rule was at its budget) or "+
			"table_full (the dedicated session table had no room).",
		[]string{labelRule, "reason"}, nil,
	)
	exitEventsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "exit", "events_total"),
		"Shard-wide dedicated egress events by name (nat_exit_stats map): block and address lookups, "+
			"admitted and refused sessions, and fallback_shared, the flows of ruled workloads that "+
			"left from the shared address. Not split by rule.",
		[]string{"event"}, nil,
	)
	srcFilterDecisionsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "srv6_source_filter", "decisions_total"),
		"SRv6 source filter decisions on encapsulated tenant packets, by decision. Denials are counted "+
			"in audit mode too, where the packet is still forwarded.",
		[]string{"decision"}, nil,
	)
	srcFilterStateDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "srv6_source_filter", "populated"),
		"1 once the SRv6 source filter's allow-list has completed a full sync, else 0, labelled with "+
			"the filter's mode.",
		[]string{"mode"}, nil,
	)
	srcFilterAllowEntriesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(metricsNamespace, "srv6_source_filter", "allow_entries"),
		"Current number of prefixes in the SRv6 source filter's allow-list.",
		nil, nil,
	)
)

// Describe implements prometheus.Collector.
func (c *natCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- connsDesc
	ch <- sessionsDesc
	ch <- oldestRowAgeDesc
	ch <- connTableMaxEntriesDesc
	ch <- dropsDesc
	ch <- packetsDesc
	ch <- bytesDesc
	ch <- portsInUseDesc
	ch <- destinationPortsMaxDesc
	ch <- portRangeDesc
	ch <- sessionCreatesDesc
	ch <- claimProbesDesc
	ch <- neighFallbacksDesc
	ch <- exitRuleSessionsDesc
	ch <- exitRuleBudgetDesc
	ch <- exitRuleActiveDesc
	ch <- exitRuleRefusedDesc
	ch <- exitEventsDesc
	ch <- srcFilterDecisionsDesc
	ch <- srcFilterStateDesc
	ch <- srcFilterAllowEntriesDesc
}

// Collect implements prometheus.Collector.
func (c *natCollector) Collect(ch chan<- prometheus.Metric) {
	c.collectConns(ch)
	c.collectConnTableMaxEntries(ch)
	c.collectDrops(ch)
	c.collectExit(ch)
	c.collectTraffic(ch)
	c.collectClaims(ch)
	c.collectNeighFallbacks(ch)
	c.collectSrcFilter(ch)
}

// collectNeighFallbacks reports the return packets passed to the kernel for
// neighbor resolution, summed across CPUs.
func (c *natCollector) collectNeighFallbacks(ch chan<- prometheus.Metric) {
	if c.neighFallbacks == nil {
		return
	}
	var perCPU []uint64
	if err := c.neighFallbacks.Lookup(uint32(0), &perCPU); err != nil {
		slog.Warn("cannot read neigh_fallbacks; skipping neighbor fallback metric", "err", err)
		return
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	ch <- prometheus.MustNewConstMetric(neighFallbacksDesc, prometheus.CounterValue, float64(total))
}

// Family label values, one per address family a shard translates.
const (
	familyNAT66 = "nat66"
	familyNAT64 = "nat64"
)

func familyLabel(family uint8) string {
	switch family {
	case natprog.FamilyIPv4:
		return familyNAT64
	case natprog.FamilyIPv6:
		return familyNAT66
	default:
		return "unknown"
	}
}

// collectConns reports the session table's rows, live sessions and oldest row.
// A collector with no table, like one with no capacity, reports none of them;
// newNatCollector always sets one, so that happens only in tests.
func (c *natCollector) collectConns(ch chan<- prometheus.Metric) {
	if c.connTable == nil {
		return
	}
	clock := c.now
	if clock == nil {
		clock = datapathNow
	}
	// Without the datapath's clock every row's age is meaningless, so the
	// scrape skips these series rather than report wrong ones; the drop
	// counters are still reported.
	now, err := clock()
	if err != nil {
		slog.Warn("cannot read the session clock; skipping session table metrics", "err", err)
		ch <- prometheus.MustNewConstMetric(portRangeDesc, prometheus.GaugeValue, float64(natprog.PATPortRange))
		return
	}
	// A walk the datapath's own inserts and evictions disturbed still reports
	// what it counted: an error metric here fails the whole scrape, drops
	// included.
	counts, err := c.connTable.CountSessions(now)
	if err != nil {
		slog.Debug("nat_conn_table walk incomplete; reporting an approximate count", "err", err)
	}
	// Every family and protocol is always reported, zero included: a series
	// that disappears from the output entirely reads as "not scraped" rather
	// than "no flows", which is the difference that matters at 3am.
	rows := map[string]int{familyNAT66: 0, familyNAT64: 0}
	for family, count := range counts.Rows {
		rows[familyLabel(family)] += count
	}
	for family, count := range rows {
		ch <- prometheus.MustNewConstMetric(connsDesc, prometheus.GaugeValue, float64(count), family)
	}

	live := map[[2]string]int{}
	for _, family := range []string{familyNAT66, familyNAT64} {
		for _, proto := range []string{natmap.SessionProtoTCP, natmap.SessionProtoUDP, natmap.SessionProtoICMP} {
			live[[2]string{family, proto}] = 0
		}
	}
	for key, count := range counts.Live {
		live[[2]string{familyLabel(key.Family), key.Proto}] += count
	}
	for key, count := range live {
		ch <- prometheus.MustNewConstMetric(sessionsDesc, prometheus.GaugeValue, float64(count), key[0], key[1])
	}

	if counts.HasReverse {
		ch <- prometheus.MustNewConstMetric(oldestRowAgeDesc, prometheus.GaugeValue, float64(counts.OldestAge))
	}

	c.collectPorts(ch, counts.Ports)
}

// collectPorts reports port usage for every masquerade address and protocol
// the programmed identity serves, zero included, and for any other address
// live rows still hold, such as one a re-programmed identity replaced.
func (c *natCollector) collectPorts(ch chan<- prometheus.Metric, usage map[natmap.MasqueradeKey]natmap.PortUsage) {
	ch <- prometheus.MustNewConstMetric(portRangeDesc, prometheus.GaugeValue, float64(natprog.PATPortRange))

	all := map[natmap.MasqueradeKey]natmap.PortUsage{}
	if c.shardConfig != nil {
		if cfg, ok, err := c.shardConfig.Get(); err != nil {
			slog.Debug("cannot read shard_config_table; reporting port usage only for held addresses", "err", err)
		} else if ok {
			for _, served := range []struct {
				family uint8
				addr   netip.Addr
			}{{natprog.FamilyIPv6, cfg.ShardPubAddr6}, {natprog.FamilyIPv4, cfg.ShardPubAddr4}} {
				if !served.addr.IsValid() {
					continue
				}
				for _, proto := range []string{natmap.SessionProtoTCP, natmap.SessionProtoUDP, natmap.SessionProtoICMP} {
					all[natmap.MasqueradeKey{Family: served.family, Address: served.addr, Proto: proto}] = natmap.PortUsage{}
				}
			}
		}
	}
	maps.Copy(all, usage)
	for key, u := range all {
		labels := []string{familyLabel(key.Family), key.Address.String(), key.Proto}
		ch <- prometheus.MustNewConstMetric(portsInUseDesc, prometheus.GaugeValue, float64(u.InUse), labels...)
		ch <- prometheus.MustNewConstMetric(destinationPortsMaxDesc, prometheus.GaugeValue,
			float64(u.MaxPerDestination), labels...)
	}
}

func (c *natCollector) collectConnTableMaxEntries(ch chan<- prometheus.Metric) {
	if c.connMaxEntries == 0 {
		return
	}
	ch <- prometheus.MustNewConstMetric(connTableMaxEntriesDesc, prometheus.GaugeValue, float64(c.connMaxEntries))
}

func (c *natCollector) collectDrops(ch chan<- prometheus.Metric) {
	if c.dropReasons == nil {
		return
	}
	totals, err := natmap.DropReasonTotals(c.dropReasons)
	if err != nil {
		slog.Warn("cannot read drop_reasons; skipping drop metrics", "err", err)
		return
	}
	for i, total := range totals {
		name := natprog.DropReasonNames[i]
		if name == "" {
			name = fmt.Sprintf("unknown_%d", i)
		}
		ch <- prometheus.MustNewConstMetric(dropsDesc, prometheus.CounterValue, float64(total), name)
	}
}

// collectExit reports the dedicated egress rules' session accounting, one series
// per installed rule, and the shard-wide exit events. A removed rule is not
// listed, so its series end at the next scrape. The rule label is bounded by
// natprog.ExitMaxRules.
func (c *natCollector) collectExit(ch chan<- prometheus.Metric) {
	if c.exitRules != nil {
		rules, err := c.exitRules.RuleStats()
		if err != nil {
			slog.Warn("cannot read dedicated egress rules; skipping per-rule metrics", "err", err)
		}
		for _, r := range rules {
			id := strconv.FormatUint(uint64(r.ID), 10)
			active := 0.0
			if r.Active {
				active = 1
			}
			ch <- prometheus.MustNewConstMetric(exitRuleSessionsDesc, prometheus.GaugeValue, float64(r.Sessions), id)
			ch <- prometheus.MustNewConstMetric(exitRuleBudgetDesc, prometheus.GaugeValue, float64(r.Budget), id)
			ch <- prometheus.MustNewConstMetric(exitRuleActiveDesc, prometheus.GaugeValue, active, id)
			ch <- prometheus.MustNewConstMetric(exitRuleRefusedDesc, prometheus.CounterValue, float64(r.Refused), id, "budget")
			ch <- prometheus.MustNewConstMetric(exitRuleRefusedDesc, prometheus.CounterValue, float64(r.RefusedFull), id, "table_full")
		}
	}
	if c.exitStats == nil {
		return
	}
	totals, err := natmap.ExitStatTotals(c.exitStats)
	if err != nil {
		slog.Warn("cannot read nat_exit_stats; skipping dedicated egress event metrics", "err", err)
		return
	}
	for stat, total := range totals {
		name := natprog.ExitStatNames[uint32(stat)] //nolint:gosec // below ExitStatCount
		if name == "" {
			name = fmt.Sprintf("unknown_%d", stat)
		}
		ch <- prometheus.MustNewConstMetric(exitEventsDesc, prometheus.CounterValue, float64(total), name)
	}
}

// collectTraffic reports every family, direction and action, zero included.
func (c *natCollector) collectTraffic(ch chan<- prometheus.Metric) {
	if c.traffic == nil {
		return
	}
	// Skipped rather than reported as an invalid metric, which the metrics
	// server turns into a failed scrape of every other series.
	totals, err := natmap.TrafficTotals(c.traffic)
	if err != nil {
		slog.Warn("cannot read nat_traffic; skipping translated traffic metrics", "err", err)
		return
	}
	families := []struct {
		id    uint32
		label string
	}{{natprog.TrafficFamilyNAT66, familyNAT66}, {natprog.TrafficFamilyNAT64, familyNAT64}}
	directions := []struct {
		id    uint32
		label string
	}{{natprog.TrafficDirectionOutbound, "outbound"}, {natprog.TrafficDirectionReturn, "return"}}
	actions := []struct {
		id    uint32
		label string
	}{{natprog.TrafficActionRedirect, "redirect"}, {natprog.TrafficActionTX, "tx"}}
	for _, f := range families {
		for _, d := range directions {
			for _, a := range actions {
				t := totals[natprog.TrafficSlot(f.id, d.id, a.id)]
				ch <- prometheus.MustNewConstMetric(packetsDesc, prometheus.CounterValue, float64(t.Packets),
					f.label, d.label, a.label)
				ch <- prometheus.MustNewConstMetric(bytesDesc, prometheus.CounterValue, float64(t.Bytes),
					f.label, d.label, a.label)
			}
		}
	}
}

// collectClaims reports new sessions by family and protocol, and their claims
// by probe count, every combination zero included.
func (c *natCollector) collectClaims(ch chan<- prometheus.Metric) {
	if c.claims == nil {
		return
	}
	totals, err := natmap.ClaimTotals(c.claims)
	if err != nil {
		slog.Warn("cannot read nat_claims; skipping session creation metrics", "err", err)
		return
	}
	families := []struct {
		id    uint32
		label string
	}{{natprog.TrafficFamilyNAT66, familyNAT66}, {natprog.TrafficFamilyNAT64, familyNAT64}}
	protos := []struct {
		id    uint32
		label string
	}{
		{natprog.ClaimProtoTCP, natmap.SessionProtoTCP},
		{natprog.ClaimProtoUDP, natmap.SessionProtoUDP},
		{natprog.ClaimProtoICMP, natmap.SessionProtoICMP},
	}
	for _, f := range families {
		for _, p := range protos {
			var creates uint64
			for probes := 1; probes <= natprog.PATProbeLimit; probes++ {
				n := totals[natprog.ClaimSlot(f.id, p.id, probes)]
				creates += n
				ch <- prometheus.MustNewConstMetric(claimProbesDesc, prometheus.CounterValue, float64(n),
					f.label, p.label, strconv.Itoa(probes))
			}
			ch <- prometheus.MustNewConstMetric(sessionCreatesDesc, prometheus.CounterValue, float64(creates),
				f.label, p.label)
		}
	}

}
func (c *natCollector) collectSrcFilter(ch chan<- prometheus.Metric) {
	if c.srcFilter == nil {
		return
	}

	if stats, err := c.srcFilter.Stats(); err != nil {
		ch <- prometheus.NewInvalidMetric(srcFilterDecisionsDesc, fmt.Errorf("read source filter stats: %w", err))
	} else {
		for decision, value := range map[string]uint64{
			natprog.SrcStatNames[natprog.SrcStatChecked]:           stats.Checked,
			natprog.SrcStatNames[natprog.SrcStatAllowed]:           stats.Allowed,
			natprog.SrcStatNames[natprog.SrcStatDenyPrefix]:        stats.DenyPrefix,
			natprog.SrcStatNames[natprog.SrcStatDenyInterface]:     stats.DenyInterface,
			natprog.SrcStatNames[natprog.SrcStatDenyStructure]:     stats.DenyStructure,
			natprog.SrcStatNames[natprog.SrcStatBypassUnpopulated]: stats.BypassUnpopulated,
		} {
			ch <- prometheus.MustNewConstMetric(srcFilterDecisionsDesc, prometheus.CounterValue, float64(value), decision)
		}
	}

	if cfg, err := c.srcFilter.Config(); err != nil {
		ch <- prometheus.NewInvalidMetric(srcFilterStateDesc, fmt.Errorf("read source filter config: %w", err))
	} else {
		populated := 0.0
		if cfg.Populated {
			populated = 1
		}
		ch <- prometheus.MustNewConstMetric(srcFilterStateDesc, prometheus.GaugeValue, populated, cfg.Mode.String())
	}

	if entries, err := c.srcFilter.ListAllow(); err != nil {
		ch <- prometheus.NewInvalidMetric(srcFilterAllowEntriesDesc, fmt.Errorf("list source filter allow-list: %w", err))
	} else {
		ch <- prometheus.MustNewConstMetric(srcFilterAllowEntriesDesc, prometheus.GaugeValue, float64(len(entries)))
	}
}
