// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	instmetrics "go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/nldump"
)

// Metrics bundles this datapath's Prometheus instrumentation, created on the
// instrumentation library's registry, which the caller serves with that
// library's metrics.Handler.
type Metrics struct {
	Events *EventCounters
	// Egress is galactic-cni's egress shard group control-loop state.
	Egress *EgressControl
	// EndpointSliceRepair counts the per-pod EndpointSlices galactic-cni's
	// repair pass recreated and the passes that failed.
	EndpointSliceRepair *EndpointSliceRepair
	// HostLinks reports the host links galactic-cni found without a VRF
	// master and re-enslaved.
	HostLinks *HostLinks
	// SourceFilter reports galactic-cni's control of the SRv6 source filter's
	// mode.
	SourceFilter *SourceFilterControl
}

// New creates every series that does not read loaded eBPF objects. Call
// RegisterDatapathCollector once the datapath is loaded to also expose live map
// state. A process calls New once.
func New() *Metrics {
	return &Metrics{
		Events: NewEventCounters(), Egress: NewEgressControl(),
		EndpointSliceRepair: NewEndpointSliceRepair(), HostLinks: NewHostLinks(),
		SourceFilter: NewSourceFilterControl(),
	}
}

// RegisterDatapathCollector registers a collector reading live map state from
// objs at every scrape. Call it once, after the datapath is loaded.
func (m *Metrics) RegisterDatapathCollector(objs *prog.UsidObjects) {
	instmetrics.MustRegister(NewCollectorFromObjects(objs))
}

// RegisterTenantSrcStatus registers the series that report the tenant
// source-block check's control plane: its configured mode, the mode each
// attachment is checked in and the attachments it cannot cover. Call it once,
// after the reconciler exists.
func (m *Metrics) RegisterTenantSrcStatus(status TenantSrcStatus) {
	instmetrics.MustRegister(NewTenantSrcStatusCollector(status))
}

// RegisterAttachmentCollector registers a collector reading each attachment's
// host-link byte counters at every scrape. Call it once.
func (m *Metrics) RegisterAttachmentCollector() {
	instmetrics.MustRegister(NewAttachmentCollector(nldump.LinkList))
}

// galacticNamespace is the metric namespace of galactic-cni's series that
// are not named for an eBPF program.
const galacticNamespace = "galactic"
