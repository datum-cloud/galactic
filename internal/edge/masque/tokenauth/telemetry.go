// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/labels"
	"go.miloapis.com/instrumentation/metrics"
)

// The reasons a network's configuration is refused.
const (
	// refusedInvalid is a configuration that fails to load, or whose name
	// doesn't match its network.
	refusedInvalid = "invalid"
	// refusedNetwork is one the Authorizer refuses for its pool's network.
	refusedNetwork = "network"
)

// The reasons a workload is refused for want of a place.
const (
	// refusedTenantFull is a tenant at Options.MaxSessionsPerTenant.
	refusedTenantFull = "tenant_full"
	// refusedFull is a provider at Options.MaxSessions.
	refusedFull = "full"
	// refusedConnectorBusy is a connector at maxSessionsPerConnector.
	refusedConnectorBusy = "connector_busy"
)

// Every label is an enum, never a network, issuer or ConfigMap name, so the
// series count does not grow with the networks served.
var (
	syncedGauge = metrics.NewGauge(prometheus.GaugeOpts{
		Name: "galactic_masque_workload_identity_synced",
		Help: "1 once workload identity admission has listed the networks' pools and configurations, else 0.",
	})
	configuredNetworks = metrics.NewGauge(prometheus.GaugeOpts{
		Name: "galactic_masque_workload_identity_configured_networks",
		Help: "Networks that admit workloads by identity with a configuration in force.",
	})
	listErrors = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_masque_workload_identity_list_errors_total",
		Help: "Failed lists and watches of the networks' configurations and pools, by resource kind.",
	}, []string{labels.ResourceKind})
	configurationsRefused = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_masque_workload_identity_configurations_refused_total",
		Help: "Network configurations refused, by reason: invalid, or network when its pool's network refuses it.",
	}, []string{labels.Reason})
	sessionsRefused = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_masque_workload_identity_sessions_refused_total",
		Help: "Workloads refused with a valid token for want of a place, by reason: tenant_full, full or connector_busy.",
	}, []string{labels.Reason})
)
