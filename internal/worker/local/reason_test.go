// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"errors"
	"fmt"
	"testing"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
)

// TestLoadReason checks that a layout mismatch is reported as one, and that
// any other load failure stays DatapathNotLoaded.
func TestLoadReason(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"mismatch", fmt.Errorf("%w: assign values: ValueSize: 8 changed to 24", localprog.ErrDatapathMismatch),
			workerv1alpha1.ReasonDatapathMismatch},
		{"not loaded", fmt.Errorf("%w: no pin", localprog.ErrDatapathNotLoaded), workerv1alpha1.ReasonDatapathNotLoaded},
		{"other", errors.New("verifier rejected"), workerv1alpha1.ReasonDatapathNotLoaded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := loadReason(tt.err); got != tt.want {
				t.Fatalf("loadReason = %q, want %q", got, tt.want)
			}
		})
	}
}
