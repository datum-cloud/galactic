package main

import (
	"net/netip"
	"slices"
	"testing"

	"go.datum.net/galactic/internal/controller"
)

func TestReservedAddrsHoldTheNodeAndTheShardAddresses(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	identity := controller.EgressShardIdentity{
		ShardAddressIPv4: netip.MustParseAddr("198.51.100.7"),
		ShardAddressIPv6: netip.MustParseAddr("2001:db8:ff::7"),
	}

	got := reservedAddrs(identity, true, local)
	for _, want := range append(slices.Clone(local), identity.ShardAddressIPv4, identity.ShardAddressIPv6) {
		if !slices.Contains(got, want) {
			t.Errorf("reserved %v lacks %s", got, want)
		}
	}

	// Before the shard is programmed its identity is empty; the node's own
	// addresses are still reserved.
	if got := reservedAddrs(identity, false, local); !slices.Equal(got, local) {
		t.Errorf("unprogrammed reserved = %v, want %v", got, local)
	}
	// The caller's list is not modified.
	if len(local) != 2 {
		t.Errorf("local addresses were modified: %v", local)
	}
}
