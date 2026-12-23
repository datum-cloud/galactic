// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrc

import (
	"fmt"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
)

// Settings is the check's operator configuration.
type Settings struct {
	// Mode applies to every attachment that holds no rule. The default is off.
	Mode tenantsrcmap.Mode
}

// LoadSettings reads the settings through getenv. An unset or empty mode is off.
// An unknown mode is an error, so a typo cannot leave the check silently off.
func LoadSettings(getenv func(string) string) (Settings, error) {
	mode, err := tenantsrcmap.ParseMode(getenv(config.EnvCNITenantSourceCheck))
	if err != nil {
		return Settings{}, fmt.Errorf("%s: %w", config.EnvCNITenantSourceCheck, err)
	}
	return Settings{Mode: mode}, nil
}
