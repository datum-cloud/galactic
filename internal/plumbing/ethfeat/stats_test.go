// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ethfeat

import (
	"fmt"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fakeKernel stands in for the kernel's ethtool ioctl. Like the kernel, it
// ignores the count a request carries and answers with the count the driver
// reports at that call, so each call can report a different count.
type fakeKernel struct {
	t *testing.T
	// info, names and values are the counts reported by the driver info, the
	// string set and the statistics calls.
	info, names, values int
}

func (k *fakeKernel) ioctl(_ int, _ string, req unsafe.Pointer) error {
	k.t.Helper()
	switch cmd := *(*uint32)(req); cmd {
	case unix.ETHTOOL_GDRVINFO:
		(*drvInfo)(req).nStats = uint32(k.info)
	case unix.ETHTOOL_GSTRINGS:
		// The request's buffer holds statsRoom names. A write past that would
		// corrupt the heap in a real run, so the fake refuses it.
		if k.names > statsRoom {
			k.t.Fatalf("the kernel would write %d names into room for %d", k.names, statsRoom)
		}
		hdr := (*[3]uint32)(req)
		hdr[2] = uint32(k.names)
		raw := unsafe.Slice((*byte)(unsafe.Add(req, 12)), k.names*gstringLen)
		for i := range k.names {
			copy(raw[i*gstringLen:(i+1)*gstringLen], fmt.Sprintf("stat%d\x00", i))
		}
	case unix.ETHTOOL_GSTATS:
		if k.values > statsRoom {
			k.t.Fatalf("the kernel would write %d values into room for %d", k.values, statsRoom)
		}
		(*[2]uint32)(req)[1] = uint32(k.values)
		vals := unsafe.Slice((*uint64)(unsafe.Add(req, 8)), k.values)
		for i := range vals {
			vals[i] = uint64(100 + i)
		}
	default:
		k.t.Fatalf("unexpected ethtool command %d", cmd)
	}
	return nil
}

// useFakeKernel makes the package's ioctl answer from k until the test ends.
func useFakeKernel(t *testing.T, k *fakeKernel) {
	t.Helper()
	k.t = t
	orig := ioctl
	ioctl = k.ioctl
	t.Cleanup(func() { ioctl = orig })
}

func TestStatsCountEqual(t *testing.T) {
	useFakeKernel(t, &fakeKernel{info: 3, names: 3, values: 3})
	got, err := Stats("fake0")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{"stat0": 100, "stat1": 101, "stat2": 102}
	if len(got) != len(want) {
		t.Fatalf("Stats = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("Stats = %v, want %v", got, want)
		}
	}
}

// TestStatsCountChanges covers a driver whose count differs between the calls,
// as bnxt's does when its queue count changes during a scrape. A larger count
// must land inside the buffers, which the fake kernel checks, and no read with
// a count that differs may return names and values that do not line up.
func TestStatsCountChanges(t *testing.T) {
	tests := []struct {
		name                string
		info, names, values int
	}{
		{"names grow", 3, 5, 3},
		{"values grow", 3, 3, 5},
		{"both grow", 3, 40, 40},
		{"grow to the buffer room", 3, statsRoom, statsRoom},
		{"names shrink", 3, 2, 3},
		{"values shrink", 3, 3, 2},
		{"both shrink", 3, 2, 2},
		{"shrink to none", 3, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useFakeKernel(t, &fakeKernel{info: tt.info, names: tt.names, values: tt.values})
			got, err := Stats("fake0")
			if err == nil {
				t.Fatalf("Stats returned %v, want the read dropped", got)
			}
			if got != nil {
				t.Fatalf("Stats returned %v with an error", got)
			}
		})
	}
}

// TestStatsCountPastRoom checks that a count the driver reports beyond the
// buffer room is refused rather than trusted.
func TestStatsCountPastRoom(t *testing.T) {
	useFakeKernel(t, &fakeKernel{info: maxStats + 1})
	if got, err := Stats("fake0"); err == nil {
		t.Fatalf("Stats returned %v for a count past the bound", got)
	}
}
