// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"testing"
	"time"
)

// TestDefaultAdmissionWait: a listener whose EdgeService admission stays behind
// keeps serving for 5 minutes unless the configuration says otherwise.
func TestDefaultAdmissionWait(t *testing.T) {
	if got, want := (&Reconciler{}).admissionWait(), 5*time.Minute; got != want {
		t.Errorf("default admission wait = %s, want %s", got, want)
	}
	if got, want := (&Reconciler{AdmissionWait: 7 * time.Second}).admissionWait(), 7*time.Second; got != want {
		t.Errorf("configured admission wait = %s, want %s", got, want)
	}
}
