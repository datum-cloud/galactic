// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
)

// TestTCXIngressAheadSkipsPassThrough covers #1859: galactic-cni attaches
// usid_ingress at the head of every bond member's tcx ingress, where Local's
// local_rx also runs, and Worker read it as a program that hides local_rx.
// usid_ingress hands on every packet it does not claim, so only a program
// other than Galactic's pass-through ones is reported.
func TestTCXIngressAheadSkipsPassThrough(t *testing.T) {
	origTCXQuery := tcxQueryFn
	origProgramName := programNameFn
	t.Cleanup(func() {
		tcxQueryFn = origTCXQuery
		programNameFn = origProgramName
	})

	names := map[ebpf.ProgramID]string{
		11: "usid_ingress",
		12: "edge_return_neigh"[:bpfObjNameLen-1],
		13: "edge_return_neigh",
		21: testForeignProgram,
	}
	programNameFn = func(id ebpf.ProgramID) (string, error) {
		if n, ok := names[id]; ok {
			return n, nil
		}
		return "", errors.New("simulated: EPERM")
	}

	tests := []struct {
		name     string
		chain    []ebpf.ProgramID
		wantID   ebpf.ProgramID
		wantName string
	}{
		{"Empty", nil, 0, ""},
		{"UsidIngressAlone", []ebpf.ProgramID{11}, 0, ""},
		{"TruncatedEdgeReturnNeigh", []ebpf.ProgramID{12}, 0, ""},
		{"BothPassThrough", []ebpf.ProgramID{11, 13}, 0, ""},
		{"ForeignAlone", []ebpf.ProgramID{21}, 21, testForeignProgram},
		{"UsidIngressThenForeign", []ebpf.ProgramID{11, 21}, 21, testForeignProgram},
		{"ForeignThenUsidIngress", []ebpf.ProgramID{21, 11}, 21, testForeignProgram},
		{"UnreadableAfterUsidIngress", []ebpf.ProgramID{11, 31}, 31, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tcxQueryFn = func(int) ([]ebpf.ProgramID, error) { return tt.chain, nil }
			id, name, err := TCXIngressAhead(7)
			if err != nil {
				t.Fatalf("TCXIngressAhead() error = %v", err)
			}
			if id != tt.wantID || name != tt.wantName {
				t.Errorf("TCXIngressAhead() = (%d, %q), want (%d, %q)", id, name, tt.wantID, tt.wantName)
			}
		})
	}

	t.Run("NoTCX", func(t *testing.T) {
		tcxQueryFn = func(int) ([]ebpf.ProgramID, error) { return nil, ebpf.ErrNotSupported }
		if id, _, err := TCXIngressAhead(7); err != nil || id != 0 {
			t.Errorf("TCXIngressAhead() = (%d, %v), want (0, nil) on a kernel without tcx", id, err)
		}
	})
}
