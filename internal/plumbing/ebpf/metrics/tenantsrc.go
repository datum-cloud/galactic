// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/tenantsrc"
)

// labelReason is the Prometheus label name for why an attachment is not
// eligible for the tenant source-block check.
const labelReason = "reason"

// TenantSrcReader is the read side of the tenant source-block check's maps
// that Collector needs. *tenantsrcmap.Filter satisfies it.
type TenantSrcReader interface {
	Stats() (tenantsrcmap.Stats, error)
	Config() (tenantsrcmap.Config, error)
	ListBlocks() (map[uint32]tenantsrcmap.Block, error)
	DeniedSources() ([]tenantsrcmap.DeniedSource, error)
}

// WithTenantSrc makes c also report the tenant source-block check read
// through r, and returns c.
func (c *Collector) WithTenantSrc(r TenantSrcReader) *Collector {
	c.tenantSrc = r
	return c
}

var (
	tenantSrcPacketsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "packets_total"),
		"Tenant source-block check decisions on IPv6 packets from workloads, by result: checked, allowed, "+
			"deny_block, dropped, bypass_unpopulated (the attachment has no row) or exempt_local (neighbor "+
			"discovery and link-local traffic). Denials are also counted in audit mode, where the packet is "+
			"still delivered; dropped counts only the packets enforce mode dropped.",
		[]string{labelResult}, nil,
	)
	tenantSrcModeDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "mode"),
		"Global tenant source-block check mode in the datapath: 0 off, 1 audit, 2 enforce. An attachment "+
			"that holds an exit rule is checked in enforce mode whatever this is.",
		nil, nil,
	)
	tenantSrcEntriesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "entries"),
		"Attachments with a block row in the tenant source-block check.",
		nil, nil,
	)
	tenantSrcDeniedSourcesDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "denied_sources"),
		"Distinct (interface, source address) pairs the tenant source-block check has recorded as denied, "+
			"bounded by the record's capacity.",
		nil, nil,
	)
	tenantSrcEnforcedRowsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "enforced_entries"),
		"Rows of the tenant source-block check that carry the enforce flag, the attachments that hold an "+
			"exit rule.",
		nil, nil,
	)
	tenantSrcConfiguredModeDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "configured_mode"),
		"Tenant source-block check mode galactic-cni is configured with: 0 off, 1 audit, 2 enforce. "+
			"It differs from galactic_usid_tenant_src_mode while a write is failing.",
		nil, nil,
	)
	tenantSrcAttachmentModeDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "attachment_mode"),
		"Mode the tenant source-block check applies to the attachment: 0 off, 1 audit, 2 enforce. An "+
			"attachment that holds an exit rule reads 2 whatever the global mode is. An attachment the check "+
			"cannot cover reads 0, unless it holds a rule and keeps its earlier row, which reads 2.",
		[]string{labelVPC, labelVPCAttachment}, nil,
	)
	tenantSrcRuleHoldersIneligibleDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "rule_holders_ineligible"),
		"Attachments that hold an exit rule and are not eligible for the check now. Each keeps the row it "+
			"had, if any; one with no row is not checked at all.",
		nil, nil,
	)
	tenantSrcLateRowsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "late_rows_total"),
		"Rows with the enforce flag that galactic-cni run wrote for a new attachment of an already enforced "+
			"VPC. galactic-bgp writes them before it attaches the egress program, so a count that grows means "+
			"it could not (an older plugin, a map it could not open or a failed write; it logs a warning) "+
			"and a dedicated-egress rule is refused until the pass has run.",
		nil, nil,
	)
	tenantSrcRunningDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "running"),
		"1 while galactic-cni runs the tenant source-block check's control plane, 0 when it is configured "+
			"but not running, which only happens with the mode off.",
		nil, nil,
	)
	tenantSrcIneligibleDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tenant_src", "ineligible_attachments"),
		"Attachments the tenant source-block check cannot cover, by reason: self_managed_addresses, "+
			"no_ipv6_block or multiple_ipv6_blocks. An exit rule is refused for each of them.",
		[]string{labelReason}, nil,
	)
)

func describeTenantSrc(ch chan<- *prometheus.Desc) {
	ch <- tenantSrcPacketsDesc
	ch <- tenantSrcModeDesc
	ch <- tenantSrcEntriesDesc
	ch <- tenantSrcDeniedSourcesDesc
	ch <- tenantSrcEnforcedRowsDesc
}

func (c *Collector) collectTenantSrc(ch chan<- prometheus.Metric) {
	if c.tenantSrc == nil {
		return
	}

	if st, err := c.tenantSrc.Stats(); err != nil {
		ch <- prometheus.NewInvalidMetric(tenantSrcPacketsDesc, fmt.Errorf("read tenant_src_stats: %w", err))
	} else {
		for _, v := range []struct {
			slot  uint32
			count uint64
		}{
			{prog.TenantSrcStatChecked, st.Checked},
			{prog.TenantSrcStatAllowed, st.Allowed},
			{prog.TenantSrcStatDenyBlock, st.DenyBlock},
			{prog.TenantSrcStatDropped, st.Dropped},
			{prog.TenantSrcStatBypassUnpopulated, st.BypassUnpopulated},
			{prog.TenantSrcStatExemptLocal, st.ExemptLocal},
		} {
			ch <- prometheus.MustNewConstMetric(tenantSrcPacketsDesc, prometheus.CounterValue,
				float64(v.count), prog.TenantSrcStatNames[v.slot])
		}
	}

	if cfg, err := c.tenantSrc.Config(); err != nil {
		ch <- prometheus.NewInvalidMetric(tenantSrcModeDesc, fmt.Errorf("read tenant_src_config_table: %w", err))
	} else {
		ch <- prometheus.MustNewConstMetric(tenantSrcModeDesc, prometheus.GaugeValue, float64(cfg.Mode))
	}

	if blocks, err := c.tenantSrc.ListBlocks(); err != nil {
		ch <- prometheus.NewInvalidMetric(tenantSrcEntriesDesc, fmt.Errorf("list tenant_block_table: %w", err))
	} else {
		enforced := 0
		for _, b := range blocks {
			if b.Enforce {
				enforced++
			}
		}
		ch <- prometheus.MustNewConstMetric(tenantSrcEntriesDesc, prometheus.GaugeValue, float64(len(blocks)))
		ch <- prometheus.MustNewConstMetric(tenantSrcEnforcedRowsDesc, prometheus.GaugeValue, float64(enforced))
	}

	if denied, err := c.tenantSrc.DeniedSources(); err != nil {
		ch <- prometheus.NewInvalidMetric(tenantSrcDeniedSourcesDesc, fmt.Errorf("list tenant_src_denied: %w", err))
	} else {
		ch <- prometheus.MustNewConstMetric(tenantSrcDeniedSourcesDesc, prometheus.GaugeValue, float64(len(denied)))
	}
}

// TenantSrcStatus is the control plane's view of the tenant source-block
// check. *tenantsrc.Reconciler satisfies it.
type TenantSrcStatus interface {
	Snapshot() tenantsrc.Snapshot
}

// TenantSrcStatusCollector reports, at every scrape, the mode galactic-cni is
// configured with, whether the control plane runs, the mode each attachment is
// checked in, and how many attachments the check cannot cover. It reads the control plane's snapshot
// rather than keeping gauges, so an attachment that detaches stops being
// reported on the next scrape.
type TenantSrcStatusCollector struct {
	status TenantSrcStatus
}

// NewTenantSrcStatusCollector returns a collector over status.
func NewTenantSrcStatusCollector(status TenantSrcStatus) *TenantSrcStatusCollector {
	return &TenantSrcStatusCollector{status: status}
}

// Describe implements prometheus.Collector.
func (c *TenantSrcStatusCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- tenantSrcConfiguredModeDesc
	ch <- tenantSrcAttachmentModeDesc
	ch <- tenantSrcIneligibleDesc
	ch <- tenantSrcRuleHoldersIneligibleDesc
	ch <- tenantSrcRunningDesc
	ch <- tenantSrcLateRowsDesc
}

// Collect implements prometheus.Collector.
func (c *TenantSrcStatusCollector) Collect(ch chan<- prometheus.Metric) {
	snap := c.status.Snapshot()
	ch <- prometheus.MustNewConstMetric(tenantSrcConfiguredModeDesc, prometheus.GaugeValue, float64(snap.Mode))

	running := 0.0
	if snap.Running {
		running = 1
	}
	ch <- prometheus.MustNewConstMetric(tenantSrcRunningDesc, prometheus.GaugeValue, running)
	ch <- prometheus.MustNewConstMetric(tenantSrcLateRowsDesc, prometheus.CounterValue, float64(snap.LateRows))

	ineligible := make(map[tenantsrc.Reason]int, len(tenantsrc.Reasons))
	ruleHoldersIneligible := 0
	for _, a := range snap.Attachments {
		if !a.Eligible {
			ineligible[a.Reason]++
			if a.HoldsRule {
				ruleHoldersIneligible++
			}
		}
		ch <- prometheus.MustNewConstMetric(tenantSrcAttachmentModeDesc, prometheus.GaugeValue,
			float64(a.Mode), a.VPC, a.VPCAttachment)
	}
	ch <- prometheus.MustNewConstMetric(tenantSrcRuleHoldersIneligibleDesc, prometheus.GaugeValue,
		float64(ruleHoldersIneligible))
	for _, r := range tenantsrc.Reasons {
		if r == tenantsrc.ReasonNotAttached {
			continue
		}
		ch <- prometheus.MustNewConstMetric(tenantSrcIneligibleDesc, prometheus.GaugeValue,
			float64(ineligible[r]), string(r))
	}
}
