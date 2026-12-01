// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"slices"
	"testing"
)

// rtVLAN is a synthetic tagged public side.
const rtVLAN = "bond0.101"

// recordingSet is a targetSet that records each retire.
type recordingSet struct{ retired [][]string }

func (*recordingSet) reconcile(context.Context, []string) []string { return nil }

func (s *recordingSet) retire(_ context.Context, targets []string) []string {
	s.retired = append(s.retired, targets)
	return nil
}

// TestRetireCovered_OnlyOnceEveryTargetIsCovered is issue #1552's ordering:
// an old hook stays until the new selection is fully covered.
func TestRetireCovered_OnlyOnceEveryTargetIsCovered(t *testing.T) {
	s := &recordingSet{}
	retireCovered(context.Background(), s, []string{rtVLAN}, []string{rtVLAN})
	if len(s.retired) != 0 {
		t.Fatalf("retired %v while a target was uncovered", s.retired)
	}
	retireCovered(context.Background(), s, []string{rtVLAN}, nil)
	if len(s.retired) != 1 || !slices.Equal(s.retired[0], []string{rtVLAN}) {
		t.Errorf("retired %v, want one call keeping [%s]", s.retired, rtVLAN)
	}
	retireCovered(context.Background(), nil, []string{rtVLAN}, nil)
}
