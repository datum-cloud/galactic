// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package localprog

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
)

// TestLoadRoot_RecreatesAStaleLocalPin pins lt_guest_block as an earlier build
// did, with an 8-byte value, and loads the programs. Load unlinks the pin and
// creates the map again with this build's layout, so the Worker's next
// reconcile can repopulate the rows.
func TestLoadRoot_RecreatesAStaleLocalPin(t *testing.T) {
	requireRoot(t)
	base := fmt.Sprintf("/sys/fs/bpf/galactic-localprog-stale-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	usid, err := attach.Load(base + "/usid")
	if err != nil {
		t.Fatalf("load uSID datapath: %v", err)
	}
	t.Cleanup(func() { _ = usid.Close() })

	if err := os.MkdirAll(base+"/local", 0o755); err != nil {
		t.Fatal(err)
	}
	stale, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    uint32(binary.Size(LocalLtGuestPrefixKey{})), //nolint:gosec // small
		ValueSize:  8,
		MaxEntries: 4096,
		Flags:      1, // BPF_F_NO_PREALLOC
	})
	if err != nil {
		t.Fatalf("create the stale map: %v", err)
	}
	t.Cleanup(func() { _ = stale.Close() })
	if err := stale.Pin(filepath.Join(base, "local", "lt_guest_block")); err != nil {
		t.Fatalf("pin the stale map: %v", err)
	}

	objs, err := Load(base+"/usid", base+"/local")
	if err != nil {
		t.Fatalf("load with a stale lt_guest_block pin: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	want := uint32(binary.Size(LocalLtGuestBlockValue{})) //nolint:gosec // small
	if got := objs.Maps.GuestBlock.ValueSize(); got != want {
		t.Fatalf("lt_guest_block value size = %d, want %d", got, want)
	}
}

// TestLoadRoot_RefusesAMismatchedUSIDPin replaces a uSID pin galactic-cni owns
// with a map of another layout. Load refuses it and leaves the pin as found.
func TestLoadRoot_RefusesAMismatchedUSIDPin(t *testing.T) {
	requireRoot(t)
	base := fmt.Sprintf("/sys/fs/bpf/galactic-localprog-usid-%d", os.Getpid())
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	usid, err := attach.Load(base + "/usid")
	if err != nil {
		t.Fatalf("load uSID datapath: %v", err)
	}
	t.Cleanup(func() { _ = usid.Close() })

	pin := filepath.Join(base, "usid", "egress_route_table")
	if err := os.Remove(pin); err != nil {
		t.Fatal(err)
	}
	other, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatalf("create the mismatched map: %v", err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if err := other.Pin(pin); err != nil {
		t.Fatalf("pin the mismatched map: %v", err)
	}

	_, err = Load(base+"/usid", base+"/local")
	if !errors.Is(err, ErrDatapathMismatch) {
		t.Fatalf("load with a mismatched uSID pin: %v, want ErrDatapathMismatch", err)
	}
	pinned, err := ebpf.LoadPinnedMap(pin, nil)
	if err != nil {
		t.Fatalf("the uSID pin is gone after Load: %v", err)
	}
	t.Cleanup(func() { _ = pinned.Close() })
	if pinned.Type() != ebpf.Array || pinned.ValueSize() != 4 {
		t.Fatalf("Load changed the uSID pin: type %s, value size %d", pinned.Type(), pinned.ValueSize())
	}
}
