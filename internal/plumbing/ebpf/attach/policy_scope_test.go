// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attach

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
)

func TestPolicyMapsSelectsOnlyServicePolicyMaps(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"DropCountersOnly", []string{prog.UsidMapDropReasons}, nil},
		{"ForwardingTables", []string{prog.UsidMapVipXlatTable, prog.UsidMapVrfTable}, nil},
		{"PolicyMap", []string{prog.UsidMapDropReasons, prog.UsidMapServiceDenyTable},
			[]string{prog.UsidMapServiceDenyTable}},
		{"IdentityMap", []string{prog.UsidMapAttachmentIdentityTable}, []string{prog.UsidMapAttachmentIdentityTable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := policyMaps(tc.in); !slices.Equal(got, tc.want) {
				t.Fatalf("policyMaps(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestServicePolicyKernelNamesAreTruncated(t *testing.T) {
	for name, want := range map[string]bool{
		"service_remote_":            true, // service_remote_grant_table and service_remote_target_table
		"service_deny_ta":            true,
		"attachment_iden":            true,
		"service_flow_ta":            false,
		"drop_reasons":               false,
		prog.UsidMapServiceDenyTable: false, // the kernel never reports a name this long
	} {
		if got := isServicePolicyKernelName(name); got != want {
			t.Errorf("isServicePolicyKernelName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A token survives a reload only when every policy map keeps its kernel ID and
// role. Maps outside the policy set may change ID.
func TestAuthorizationMapKey(t *testing.T) {
	const grantID, targetID = ebpf.MapID(10), ebpf.MapID(11)
	key := func(name string, valueSize uint32, id ebpf.MapID) string {
		return authorizationMapKey(name, ebpf.Hash, 40, valueSize, id)
	}
	// service_remote_grant_table and service_remote_target_table share a
	// truncated kernel name; their value sizes tell them apart.
	grant, target := key("service_remote_", 56, grantID), key("service_remote_", 4, targetID)
	swappedGrant, swappedTarget := key("service_remote_", 56, targetID), key("service_remote_", 4, grantID)
	old := []string{grant, target}
	swapped := []string{swappedGrant, swappedTarget}
	slices.Sort(old)
	slices.Sort(swapped)
	if slices.Equal(old, swapped) {
		t.Error("swapping the remote grant and target maps between roles kept the same keys")
	}
	if key("service_deny_ta", 8, 1) == key("service_deny_ta", 8, 2) {
		t.Error("a recreated policy map kept its key")
	}
	if key("drop_reasons", 8, 1) != key("drop_reasons", 8, 2) {
		t.Error("a recreated map outside the policy set changed its key")
	}
	if key("drop_reasons", 8, 1) == key("drop_reasons", 16, 1) {
		t.Error("a map that changed shape kept its key")
	}
}

// A recreated map that holds no service authorization, here a drop_reasons
// that grew, must leave the policy gate open, the access rows in place and
// every attachment's identity token unchanged. Before, galactic-cni drained
// authorization and rotated every token, and private services on the node
// stayed down until galactic-router rebuilt its generation.
func TestStartRecreatingNonPolicyMapKeepsServiceAuthorization(t *testing.T) {
	requireRoot(t)
	runPolicyMapReplacement(t, prog.UsidMapDropReasons, func(t *testing.T, current *prog.UsidObjects, ci uint32,
		before, after map[uint32]uint64,
	) {
		var gate prog.UsidServicePolicyStateValue
		if err := current.ServicePolicyStateTable.Lookup(uint32(0), &gate); err != nil {
			t.Fatal(err)
		}
		if gate.Enabled != 1 {
			t.Fatal("recreating drop_reasons closed the service policy gate")
		}
		if !maps.Equal(before, after) {
			t.Fatalf("recreating drop_reasons rotated identity tokens: %v, then %v", before, after)
		}
		assertDNSVerdict(t, current.UsidServiceEgress, ci, 7)
	})
}

// A recreated service policy map still drains authorization and fails closed.
func TestStartRecreatingPolicyMapDrainsServiceAuthorization(t *testing.T) {
	requireRoot(t)
	runPolicyMapReplacement(t, prog.UsidMapServiceDenyTable, func(t *testing.T, current *prog.UsidObjects, ci uint32,
		before, after map[uint32]uint64,
	) {
		var gate prog.UsidServicePolicyStateValue
		if err := current.ServicePolicyStateTable.Lookup(uint32(0), &gate); err != nil {
			t.Fatal(err)
		}
		if gate.Enabled != 0 {
			t.Fatal("recreating service_deny_table left the service policy gate open")
		}
		var access prog.UsidServiceAccessValue
		if err := current.ServiceAccessTable.Lookup(dnsAccessKey(ci, dnsPrimary), &access); err == nil {
			t.Fatal("recreating service_deny_table kept a real access row")
		}
		if maps.Equal(before, after) {
			t.Fatal("recreating service_deny_table kept identity tokens")
		}
		assertDNSVerdict(t, current.UsidServiceEgress, ci, 2)
	})
}

// runPolicyMapReplacement starts the datapath, attaches a consumer and a
// producer with live DNS authorization, swaps the pin of mapName for one with
// another layout, starts the datapath again and hands both token sets to
// check.
func runPolicyMapReplacement(t *testing.T, mapName string,
	check func(t *testing.T, current *prog.UsidObjects, ci uint32, before, after map[uint32]uint64),
) {
	t.Helper()
	pin := filepath.Join("/sys/fs/bpf", fmt.Sprintf("galactic-policy-scope-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(pin) })
	t.Setenv(config.EnvCNIEBPFInterfaces, rolloutUplink)
	network, err := ns.TempNetNS()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = network.Close() }()
	if err := network.Do(func(_ ns.NetNS) error {
		for _, link := range []netlink.Link{
			&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: rolloutUplink}},
			&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "consumer0"}, PeerName: "consumer0p"},
			&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "producer0"}, PeerName: "producer0p"},
		} {
			if err := netlink.LinkAdd(link); err != nil {
				return err
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return err
			}
		}
		old, _, err := Start(pin)
		if err != nil {
			return err
		}
		defer func() { _ = old.Close() }()
		consumer, err := netlink.LinkByName("consumer0")
		if err != nil {
			return err
		}
		producer, err := netlink.LinkByName("producer0")
		if err != nil {
			return err
		}
		ci, pi := uint32(consumer.Attrs().Index), uint32(producer.Attrs().Index)
		for _, link := range []netlink.Link{consumer, producer} {
			if err := AttachEgressWithIdentity(old.UsidServiceEgress, old.UsidEgress, old.AttachmentIdentityTable,
				uint32(link.Attrs().Index), link.Attrs().Name); err != nil {
				return err
			}
		}
		before := identityTokens(t, old.AttachmentIdentityTable, ci, pi)
		seedDNSAuthorization(t, old, ci, pi, before[ci], before[pi])
		assertDNSVerdict(t, old.UsidServiceEgress, ci, 7)

		standIn := replacePinWithOtherLayout(t, pin, mapName)

		current, _, err := Start(pin)
		if err != nil {
			return err
		}
		defer func() { _ = current.Close() }()
		// The reload must have recreated the map and moved the chain onto the
		// new programs, or the checks below would pass by doing nothing.
		if id := pinnedMapID(t, pin, mapName); id == standIn {
			t.Fatalf("%s still has the stand-in map %d; Load did not recreate it", mapName, id)
		}
		if got, want := serviceFilterProgramID(t, consumer), progID(t, current.UsidServiceEgress); got != want {
			t.Fatalf("consumer0 runs service program %d, want the new one %d", got, want)
		}
		check(t, current, ci, before, identityTokens(t, current.AttachmentIdentityTable, ci, pi))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func identityTokens(t *testing.T, table *ebpf.Map, indexes ...uint32) map[uint32]uint64 {
	t.Helper()
	tokens := make(map[uint32]uint64, len(indexes))
	for _, index := range indexes {
		var token uint64
		if err := table.Lookup(index, &token); err != nil {
			t.Fatalf("lookup identity of ifindex %d: %v", index, err)
		}
		tokens[index] = token
	}
	return tokens
}

func pinnedMapID(t *testing.T, pinDir, name string) ebpf.MapID {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, name), nil)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	defer func() { _ = m.Close() }()
	info, err := m.Info()
	if err != nil {
		t.Fatalf("inspect %s: %v", name, err)
	}
	id, ok := info.ID()
	if !ok {
		t.Fatalf("kernel did not report %s's map id", name)
	}
	return id
}

// serviceFilterProgramID returns the program ID of link's service classifier.
func serviceFilterProgramID(t *testing.T, link netlink.Link) uint32 {
	t.Helper()
	filters, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		t.Fatalf("list filters on %s: %v", link.Attrs().Name, err)
	}
	for _, f := range filters {
		if bpf, ok := f.(*netlink.BpfFilter); ok && bpf.Name == serviceEgressFilterName {
			return uint32(bpf.Id)
		}
	}
	t.Fatalf("%s has no service classifier", link.Attrs().Name)
	return 0
}

// replacePinWithOtherLayout swaps the pin of name for a map with half its
// entries, which the next Load finds incompatible and recreates, and returns
// the stand-in's map ID.
func replacePinWithOtherLayout(t *testing.T, pinDir, name string) ebpf.MapID {
	t.Helper()
	path := filepath.Join(pinDir, name)
	current, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	info, err := current.Info()
	_ = current.Close()
	if err != nil {
		t.Fatalf("inspect %s: %v", name, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove %s pin: %v", name, err)
	}
	previous, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: name, Type: info.Type, KeySize: info.KeySize, ValueSize: info.ValueSize,
		MaxEntries: info.MaxEntries / 2, Flags: info.Flags,
	})
	if err != nil {
		t.Fatalf("create previous %s: %v", name, err)
	}
	defer func() { _ = previous.Close() }()
	if err := previous.Pin(path); err != nil {
		t.Fatalf("pin previous %s: %v", name, err)
	}
	return pinnedMapID(t, pinDir, name)
}
