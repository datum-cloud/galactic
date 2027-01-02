// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"testing"

	"go.datum.net/galactic/internal/edge/connectip/connectiptest"
)

// TestMain enables HTTP/2 Extended CONNECT, so a device's request reaches
// the CONNECT-IP server over HTTP/2 as well as HTTP/3.
func TestMain(m *testing.M) { connectiptest.Main(m) }
