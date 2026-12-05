// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"testing"

	"go.datum.net/galactic/internal/edge/connectip/connectiptest"
)

// TestMain enables HTTP/2 Extended CONNECT, so the HTTP/2 listener tests run
// instead of skipping.
func TestMain(m *testing.M) { connectiptest.Main(m) }
