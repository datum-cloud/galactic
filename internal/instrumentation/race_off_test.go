// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !race

package instrumentation

// raceEnabled reports whether the test binary is built with the race detector.
const raceEnabled = false
