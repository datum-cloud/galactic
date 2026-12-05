// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/labels"
	"go.miloapis.com/instrumentation/metrics"
)

// labelDirection is the direction label of droppedPackets: to_vpc for a
// packet a device sent, to_devices for one from the VPC.
const labelDirection = "direction"

var droppedPackets = metrics.NewCounterVec(prometheus.CounterOpts{
	Name: "galactic_tailnet_provider_dropped_packets_total",
	Help: "Packets the tailnet provider dropped between a device and the VPC, by direction and reason.",
}, []string{labelDirection, labels.Reason})

func init() {
	for _, dir := range []string{directionToVPC, directionToDevices} {
		for _, r := range []string{dropNotForwarding, dropMalformed, dropUnknownDevice, dropLeaseExpired} {
			droppedPackets.WithLabelValues(dir, r)
		}
	}
	droppedPackets.WithLabelValues(directionToVPC, dropNotAllowed)
}
