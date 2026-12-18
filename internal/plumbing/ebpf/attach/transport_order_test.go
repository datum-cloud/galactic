// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/config"
)

// TestWatch_WritesTransportRowsBeforeReattaching checks that every Watch
// re-evaluation rewrites transport_vlan_table before it (re)attaches
// usid_ingress, so a hook placed by that pass never runs without its side's
// VLAN context.
func TestWatch_WritesTransportRowsBeforeReattaching(t *testing.T) {
	withWatchTestDefaults(t)
	origSync := syncTransportFn
	t.Cleanup(func() { syncTransportFn = origSync })

	var (
		mu    sync.Mutex
		calls []string
	)
	record := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, s)
	}
	syncTransportFn = func(_ *ebpf.Map, attached []string) (map[string]string, error) {
		record(fmt.Sprintf("sync %v", attached))
		return nil, nil
	}
	reconcileFn = func(_ *ebpf.Program, _, next map[string]struct{}) map[string]struct{} {
		record("reconcile")
		return next
	}
	resolveInterfacesFn = func() ([]string, error) { return []string{"bond0.101"}, nil }

	trigger := make(chan struct{}, 1)
	linkSubscribeFn = stubLinkSubscribe(trigger)
	done := make(chan struct{}, 1)
	onReconcileDone = func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}

	w := newWatcher()
	w.transport = new(ebpf.Map) // never dereferenced: syncTransportFn is faked
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- Watch(ctx, new(ebpf.Program), []string{"bond0.101"}, w) }()

	trigger <- struct{}{}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch never re-evaluated")
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("Watch: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"sync [bond0.101]", "reconcile"}; !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}

// TestStart_WritesTransportRowsBeforeAttaching checks on a real kernel that
// Start writes transport_vlan_table while the selected interface still has no
// usid_ingress program, and attaches it afterwards.
func TestStart_WritesTransportRowsBeforeAttaching(t *testing.T) {
	requireRoot(t)
	const uplink = "order-uplink"
	pin := filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-transport-order-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(pin) })
	t.Setenv(config.EnvCNIEBPFInterfaces, uplink)
	t.Setenv(config.EnvCNIEBPFInterfacesByNode, "")

	origSync := syncTransportFn
	t.Cleanup(func() { syncTransportFn = origSync })

	network, err := ns.TempNetNS()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = network.Close() }()

	err = network.Do(func(_ ns.NetNS) error {
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: uplink}}
		if err := netlink.LinkAdd(link); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return err
		}

		// usid_ingress attaches through tcx where the kernel supports it
		// and as a tc filter otherwise, so both chains are counted.
		ingressPrograms := func() (int, error) {
			filters, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
			if err != nil {
				return 0, err
			}
			ids, err := tcxIngressIDs(uplink)
			if err != nil {
				return 0, err
			}
			return len(filters) + len(ids), nil
		}

		var programsAtSync = -1
		syncTransportFn = func(table *ebpf.Map, attached []string) (map[string]string, error) {
			n, err := ingressPrograms()
			if err != nil {
				return nil, err
			}
			programsAtSync = n
			return SyncTransport(table, attached)
		}

		objs, _, err := Start(pin)
		if err != nil {
			return fmt.Errorf("start: %w", err)
		}
		defer func() { _ = objs.Close() }()

		if programsAtSync != 0 {
			return fmt.Errorf("transport_vlan_table written with %d ingress programs already on %s, want 0",
				programsAtSync, uplink)
		}
		n, err := ingressPrograms()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("no usid_ingress program on %s after Start", uplink)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
