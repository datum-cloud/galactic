// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ethfeat

import (
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// featGRO is the feature the tests turn on and read.
const featGRO = "rx-gro"

// requireRoot skips the test when not running as root.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("skipping: requires root (CAP_NET_ADMIN)")
	}
}

// TestRequestLayout checks the Go request structures against the kernel's.
func TestRequestLayout(t *testing.T) {
	if got := unsafe.Sizeof(ifreq{}); got != 40 && unsafe.Sizeof(uintptr(0)) == 8 {
		t.Errorf("ifreq is %d bytes, the kernel's struct ifreq is 40", got)
	}
	if got := unsafe.Offsetof(ifreq{}.data); got != 16 {
		t.Errorf("ifreq data at offset %d, want %d", got, 16)
	}
	if got := unsafe.Offsetof(ssetInfo{}.data); got != 16 {
		t.Errorf("ssetInfo data at offset %d, want 16", got)
	}
}

// vethInOwnNetns creates a veth pair in a new network namespace, enters it on
// the calling thread, and returns the tenant end's name. It restores the
// thread's namespace when the test ends.
func vethInOwnNetns(t *testing.T) string {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = ns.Close()
		_ = orig.Close()
		runtime.UnlockOSThread()
	})
	v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "ft0"}, PeerName: "ft1"}
	if err := netlink.LinkAdd(v); err != nil {
		t.Fatal(err)
	}
	l, err := netlink.LinkByName("ft0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	return "ft0"
}

func TestChangeAndActiveRoot(t *testing.T) {
	requireRoot(t)
	name := vethInOwnNetns(t)
	if err := Change(name, map[string]bool{"tx-checksum-ip-generic": false, featGRO: true}); err != nil {
		t.Fatal(err)
	}
	got, err := Active(name)
	if err != nil {
		t.Fatal(err)
	}
	if !got[featGRO] || got["tx-checksum-ip-generic"] {
		t.Fatalf("features after Change: rx-gro=%v tx-checksum-ip-generic=%v", got[featGRO], got["tx-checksum-ip-generic"])
	}
	if err := Change(name, map[string]bool{featGRO: false}); err != nil {
		t.Fatal(err)
	}
	if got, _ = Active(name); got[featGRO] {
		t.Fatal("rx-gro still on after Change turned it off")
	}
	if err := Change(name, map[string]bool{"no-such-feature": true}); err == nil {
		t.Fatal("Change accepted a feature the link does not have")
	}
}

// churn allocates until stop, so that GC cycles run, and scans, and shrinks,
// the stack of the goroutine under test.
func churn(stop *atomic.Bool, sink *atomic.Pointer[[]byte]) {
	for !stop.Load() {
		b := make([]byte, 64<<10)
		sink.Store(&b)
	}
}

// TestActiveStableUnderGCRoot reads a feature that never changes, under GC
// churn. Reading it through github.com/safchain/ethtool returned off about
// once in a thousand reads under the race detector.
func TestActiveStableUnderGCRoot(t *testing.T) {
	requireRoot(t)
	name := vethInOwnNetns(t)
	if err := Change(name, map[string]bool{featGRO: true}); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var sink atomic.Pointer[[]byte]
	for range 3 {
		go churn(&stop, &sink)
	}
	defer stop.Store(true)
	const reads = 20000
	for i := range reads {
		got, err := Active(name)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !got[featGRO] {
			t.Fatalf("read %d: rx-gro read off while the link has it on", i)
		}
	}
}

// loopbackFeature is a feature the loopback link always has on, so it can be
// read without privilege.
const loopbackFeature = "tx-checksum-ip-generic"

// TestLayoutDrvInfo checks the driver info request against the kernel's
// struct ethtool_drvinfo, which is 196 bytes.
func TestLayoutDrvInfo(t *testing.T) {
	if got := unsafe.Sizeof(drvInfo{}); got != 196 {
		t.Errorf("drvInfo is %d bytes, the kernel's struct ethtool_drvinfo is 196", got)
	}
	if got := unsafe.Offsetof(drvInfo{}.nStats); got != 180 {
		t.Errorf("drvInfo n_stats at offset %d, want 180", got)
	}
}

// TestDriverInfoAndStatsRoot reads driver info and statistics of a veth, whose
// driver reports both.
func TestDriverInfoAndStatsRoot(t *testing.T) {
	requireRoot(t)
	name := vethInOwnNetns(t)
	got, err := DriverInfo(name)
	if err != nil {
		t.Fatal(err)
	}
	if got.Driver != "veth" || got.NStats == 0 {
		t.Fatalf("driver info of a veth = %+v, want driver veth with statistics", got)
	}
	stats, err := Stats(name)
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) == 0 {
		t.Fatal("no statistics read from a veth")
	}
	if _, ok := stats["peer_ifindex"]; !ok {
		t.Fatalf("veth statistics lack peer_ifindex: %v", stats)
	}
	if _, err := DriverInfo("no-such-link"); err == nil {
		t.Fatal("DriverInfo accepted a link that does not exist")
	}
}

// TestReadsStableUnderGC reads an enabled feature of the loopback link under
// GC churn and from goroutines whose stacks keep growing and shrinking. The
// library this package replaces read an enabled feature as
// off about once in 400 such reads under the race detector; here no read may
// come back wrong. It needs no privilege.
func TestReadsStableUnderGC(t *testing.T) {
	first, err := Active("lo")
	if err != nil {
		t.Skipf("skipping: no ethtool ioctl on lo here: %v", err)
	}
	if !first[loopbackFeature] {
		t.Skipf("skipping: lo does not have %s on", loopbackFeature)
	}
	var stop atomic.Bool
	var sink atomic.Pointer[[]byte]
	for range 3 {
		go churn(&stop, &sink)
	}
	defer stop.Store(true)
	const workers, reads = 4, 5000
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range reads {
				growStack(i % 8)
				got, err := Active("lo")
				if err != nil {
					t.Errorf("read %d: %v", i, err)
					return
				}
				if !got[loopbackFeature] {
					t.Errorf("read %d: %s read off while lo has it on", i, loopbackFeature)
					return
				}
			}
		})
	}
	wg.Wait()
}

// growStack deepens the calling goroutine's stack so that the runtime has a
// stack to copy or shrink around the next read.
//
//go:noinline
func growStack(depth int) byte {
	var pad [8 << 10]byte
	if depth > 0 {
		pad[0] = growStack(depth - 1)
	}
	return pad[0]
}
