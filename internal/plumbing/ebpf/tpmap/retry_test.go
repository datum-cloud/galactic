// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tpmap

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRetryNoMem covers an insert into tp_fallback_counters that the kernel
// refuses with ENOMEM while its allocator cache refills. A refusal that clears
// is retried until it succeeds, one that does not is returned after the last
// retry, and any other error is returned at once.
func TestRetryNoMem(t *testing.T) {
	enomem := fmt.Errorf("update: %w", unix.ENOMEM)
	other := fmt.Errorf("update: %w", unix.E2BIG)

	cases := []struct {
		name      string
		results   []error
		wantErr   error
		wantCalls int
	}{
		{name: "succeeds at once", results: []error{nil}, wantCalls: 1},
		{name: "ENOMEM clears", results: []error{enomem, enomem, nil}, wantCalls: 3},
		{name: "other error", results: []error{other}, wantErr: unix.E2BIG, wantCalls: 1},
		{
			name:      "ENOMEM persists",
			results:   []error{enomem, enomem, enomem, enomem, enomem, enomem, nil},
			wantErr:   unix.ENOMEM,
			wantCalls: noMemRetries + 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := retryNoMem(func() error {
				err := tc.results[calls]
				calls++
				return err
			})
			if tc.wantErr == nil && err != nil {
				t.Errorf("err = %v, want nil", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Errorf("update ran %d times, want %d", calls, tc.wantCalls)
			}
		})
	}
}
