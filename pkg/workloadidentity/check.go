// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package workloadidentity checks a network's workload identity configuration
// as a cell loads it, so its writer never delivers one the cell refuses. It
// runs the cell's own checks and returns their errors.
package workloadidentity

import (
	"strings"

	"go.datum.net/galactic/internal/edge/workloadidentity"
)

// Summary is what a configuration CheckConfiguration accepts says about itself.
type Summary struct {
	// Revision is the configuration's revision.
	Revision int64
	// Audiences are the values a token may carry in "aud", one for each
	// endpoint the network is served on.
	Audiences []string
}

// placeholder stands in for the network a cell adds: a namespace and name as
// long as Kubernetes allows, and a UID as long as the 36-character UUIDs
// Kubernetes assigns, so a configuration that fits under the size limit here
// fits in every cell.
var placeholder = workloadidentity.NetworkRef{
	Namespace: strings.Repeat("n", 63),
	Name:      strings.Repeat("v", 253),
	UID:       strings.Repeat("u", 36),
}

// CheckConfiguration checks configuration, a network's configuration as its
// writer renders it, without network, exactly as a cell loads it once it adds
// the network. It returns the configuration's revision and audiences, or the
// error the cell would report.
func CheckConfiguration(configuration []byte) (Summary, error) {
	_, cfg, err := workloadidentity.LoadWithNetwork(configuration, placeholder)
	if err != nil {
		return Summary{}, err
	}
	return Summary{Revision: cfg.Revision, Audiences: cfg.Audiences}, nil
}

// CheckIssuer checks entry, one member of a configuration's issuers, as a
// cell loads it: its URL, lifetimes, required claims and key set. One unusable
// issuer refuses the whole configuration, so a writer leaves out an issuer
// CheckIssuer refuses. Two entries for one issuer also refuse a
// configuration, which only CheckConfiguration sees.
func CheckIssuer(entry []byte) error {
	return workloadidentity.CheckIssuer(entry)
}
