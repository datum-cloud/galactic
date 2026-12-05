// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// holder registers p's node in tn, makes it the accepted holder of tn's
// shards in idx, and starts its poll.
func (f *fixture) holder(tn *galacticv1alpha1.Tailnet, p pod, idx ...int) *tsClient {
	f.t.Helper()
	for _, i := range idx {
		f.setHolder(tn, shard(f.t, tn, i), p)
	}
	c := f.newClient(p.instance, p.providerKey(tn))
	c.mustLogin()
	c.poll()
	c.waitMap("the holder's first netmap", func(*netmap.NetworkMap) bool { return true })
	return c
}

// device registers a device with authKey and starts its poll.
func (f *fixture) device(name, authKey string) *tsClient {
	f.t.Helper()
	c := f.newClient(name, authKey)
	c.mustLogin()
	c.poll()
	return c
}

func TestRegisterDevice(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	h := f.holder(tn, f.newPod(providerSA), 0)
	d := f.device("laptop", f.newAuthKey(tn, false, f.clock.Now().Add(time.Hour)))

	devs := f.devices(tn)
	if len(devs) != 1 {
		t.Fatalf("got %d TailnetDevices, want 1", len(devs))
	}
	dev := devs[0]
	want := shard(t, tn, 0)
	addr := netip.MustParseAddr(dev.Spec.Address)
	switch {
	case dev.Spec.NodeKey != d.nk.String():
		t.Errorf("device node key %s, want %s", dev.Spec.NodeKey, d.nk)
	case dev.Spec.Shard != want.String() || !want.Contains(addr) || addr == want.Addr():
		t.Errorf("device %s in shard %s, want a non-first address of %s", addr, dev.Spec.Shard, want)
	case !metav1.IsControlledBy(&dev, f.tailnet(tn)):
		t.Error("device is not controlled by its tailnet")
	case tailnet.CheckReference(f.tailnet(tn), dev.Spec.TailnetRef) != nil:
		t.Error("device's tailnet reference is stale")
	case !slices.Equal(dev.Spec.AllowedDestinations, testDestinations):
		t.Errorf("allowed destinations %v, want %v", dev.Spec.AllowedDestinations, testDestinations)
	case !dev.Spec.Enabled || !dev.Spec.ExpiresAt.Time.Equal(f.clock.Now().Add(DefaultDeviceKeyExpiry)):
		t.Errorf("device enabled %v expiring %v, want enabled expiring after %v", dev.Spec.Enabled,
			dev.Spec.ExpiresAt.Time, DefaultDeviceKeyExpiry)
	}

	nm := d.waitMap("the device's netmap with its holder", func(nm *netmap.NetworkMap) bool {
		return onlyPeer(nm, h.nk)
	})
	self := netip.PrefixFrom(addr, 128).String()
	if got := prefixes(nm.SelfNode.Addresses()); !slices.Equal(got, []string{self}) {
		t.Errorf("device addresses %v, want only %s", got, self)
	}
	if got := prefixes(nm.Peers[0].AllowedIPs()); !slices.Equal(got, testDestinations) {
		t.Errorf("holder AllowedIPs %v, want the tailnet's destinations %v", got, testDestinations)
	}
	hm := h.waitMap("the holder's netmap with the device", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, d.nk) })
	if got := prefixes(hm.Peers[0].AllowedIPs()); !slices.Equal(got, []string{self}) {
		t.Errorf("device AllowedIPs on the holder %v, want only %s", got, self)
	}
}

// TestRenewRegistration checks that a device registering again keeps its
// address and gets a new expiry.
func TestRenewRegistration(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	c := f.newClient("laptop", f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour)))
	c.mustLogin()
	before := f.devices(tn)[0]
	f.clock.Step(10 * time.Minute)
	f.eventually("the device in the cache", func() bool {
		d, err := f.srv.deviceByNodeKey(f.ctx, c.nk)
		return err == nil && d != nil
	})
	c.mustLogin()
	after := f.devices(tn)
	if len(after) != 1 || after[0].Spec.Address != before.Spec.Address {
		t.Fatalf("after renewal: %d devices, address %v; want the one device at %s", len(after),
			after[0].Spec.Address, before.Spec.Address)
	}
	if !after[0].Spec.ExpiresAt.After(before.Spec.ExpiresAt.Time) {
		t.Errorf("renewal kept expiry %v", after[0].Spec.ExpiresAt.Time)
	}
	if next := f.tailnet(tn).Status.NextDeviceIndex; next != 1 {
		t.Errorf("renewal allocated an address: next index %d, want 1", next)
	}
}

func TestRefusedKeys(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	used := f.newAuthKey(tn, false, f.clock.Now().Add(time.Hour))
	f.newClient("first", used).mustLogin()
	expired := f.newAuthKey(tn, true, f.clock.Now().Add(time.Minute))
	f.clock.Step(2 * time.Minute)
	before := f.tailnet(tn).Status.NextDeviceIndex

	for name, k := range map[string]string{
		"unknown key":           "tskey-unknown",
		"expired key":           expired,
		"reused single-use key": used,
	} {
		err := f.newClient(name, k).login()
		if err == nil {
			t.Errorf("%s: registered", name)
		}
	}
	if n := len(f.devices(tn)); n != 1 {
		t.Errorf("got %d devices, want only the first registration's", n)
	}
	if next := f.tailnet(tn).Status.NextDeviceIndex; next != before {
		t.Errorf("refusals allocated addresses: next index %d, want %d", next, before)
	}
}

// TestExhaustedTailnetKeepsKey checks that a registration refused because
// the tailnet has no addresses left does not spend a single-use key.
func TestExhaustedTailnetKeepsKey(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	shards, err := tailnet.ShardPrefixes(f.tailnet(tn))
	if err != nil {
		t.Fatal(err)
	}
	k := f.newAuthKey(tn, false, f.clock.Now().Add(time.Hour))
	f.setNextIndex(tn, int64(len(shards))*tailnet.SlotsPerShard)
	if err := f.newClient("refused", k).login(); err == nil {
		t.Fatal("registered with an exhausted tailnet")
	}
	var keys galacticv1alpha1.TailnetAuthKeyList
	if err := f.admin.List(f.ctx, &keys, client.InNamespace(tn.Namespace)); err != nil {
		t.Fatal(err)
	}
	if len(keys.Items) != 1 || keys.Items[0].Status.UsedAt != nil {
		t.Fatalf("the refused registration spent the key: %+v", keys.Items)
	}
}

// TestSingleUseKeyReplay checks that a client retrying a registration whose
// response it lost is answered, while the spent key still refuses another
// node and a late replay.
func TestSingleUseKeyReplay(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	k := f.newAuthKey(tn, false, f.clock.Now().Add(time.Hour))
	mk, nk := key.NewMachine().Public(), key.NewNode().Public()
	register := func(mk key.MachinePublic, nk key.NodePublic) error {
		_, err := f.srv.register(f.ctx, mk, &tailcfg.RegisterRequest{
			Version: tailcfg.CurrentCapabilityVersion, NodeKey: nk,
			Auth: &tailcfg.RegisterResponseAuth{AuthKey: k},
		})
		return err
	}
	if err := register(mk, nk); err != nil {
		t.Fatal(err)
	}
	if err := register(mk, nk); err != nil {
		t.Errorf("replay refused: %v", err)
	}
	if err := register(mk, key.NewNode().Public()); err == nil {
		t.Error("the spent key registered another node")
	}
	if err := register(key.NewMachine().Public(), nk); err == nil {
		t.Error("the spent key registered the node for another machine")
	}
	f.clock.Step(2 * recentWindow)
	if err := register(mk, nk); err == nil {
		t.Error("a late replay of the spent key was answered")
	}
	if n := len(f.devices(tn)); n != 1 {
		t.Errorf("got %d devices, want 1", n)
	}
}

// TestConcurrentSingleUseKey checks that two clients racing with one
// single-use key register one device.
func TestConcurrentSingleUseKey(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	k := f.newAuthKey(tn, false, f.clock.Now().Add(time.Hour))
	a, b := f.newClient("a", k), f.newClient("b", k)
	errs := make(chan error, 2)
	go func() { errs <- a.login() }()
	go func() { errs <- b.login() }()
	ok := 0
	for range 2 {
		if <-errs == nil {
			ok++
		}
	}
	if ok != 1 || len(f.devices(tn)) != 1 {
		t.Fatalf("%d registrations succeeded with %d devices; want 1 and 1", ok, len(f.devices(tn)))
	}
}

func TestMinimumCapabilityVersion(t *testing.T) {
	f := newFixture(t, withMinCapabilityVersion(tailcfg.CurrentCapabilityVersion+1))
	tn := f.newTailnet("tn")
	err := f.newClient("old", f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour))).login()
	if err == nil || !strings.Contains(err.Error(), "minimum") {
		t.Fatalf("login = %v, want a refusal naming the minimum version", err)
	}
	if n := len(f.devices(tn)); n != 0 {
		t.Errorf("got %d devices, want none", n)
	}
	if next := f.tailnet(tn).Status.NextDeviceIndex; next != 0 {
		t.Errorf("refusal allocated an address: next index %d", next)
	}
}

func TestDeviceDeleted(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	h := f.holder(tn, f.newPod(providerSA), 0)
	k := f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour))
	a, b := f.device("a", k), f.device("b", k)
	h.waitMap("both devices", func(nm *netmap.NetworkMap) bool { return hasPeer(nm, a.nk) && hasPeer(nm, b.nk) })

	dev, err := f.srv.deviceByNodeKey(f.ctx, a.nk)
	if err != nil || dev == nil {
		t.Fatalf("device a: %v", err)
	}
	if err := f.admin.Delete(f.ctx, dev); err != nil {
		t.Fatal(err)
	}
	h.waitMap("the holder's netmap without device a", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, b.nk) })
	if err := a.waitEnded("device a's session to end"); err == nil {
		t.Error("device a's poll ended without an error")
	}
}

func TestDeviceExpiry(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn", func(tn *galacticv1alpha1.Tailnet) {
		tn.Spec.DeviceKeyExpiry = &metav1.Duration{Duration: time.Hour}
	})
	h := f.holder(tn, f.newPod(providerSA), 0)
	d := f.device("laptop", f.newAuthKey(tn, true, f.clock.Now().Add(24*time.Hour)))
	h.waitMap("the device", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, d.nk) })

	f.clock.Step(time.Hour + time.Second)
	if err := d.waitEnded("the expired device's session to end"); err == nil {
		t.Error("the expired device's poll ended without an error")
	}
	h.waitMap("the holder's netmap without the expired device", func(nm *netmap.NetworkMap) bool {
		return len(nm.Peers) == 0
	})
	if err := f.newClient("laptop-again", "").login(); err == nil {
		t.Error("a new client without an auth key registered")
	}
}

// TestHolderChange checks that moving one shard to another holder changes
// the netmaps of that shard's devices only.
func TestHolderChange(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	podA, podB := f.newPod(providerSA), f.newPod(providerSA)
	a := f.holder(tn, podA, 0, 1)
	b := f.holder(tn, podB)
	k := f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour))
	d0 := f.device("in-shard-0", k)
	f.setNextIndex(tn, tailnet.SlotsPerShard)
	d1 := f.device("in-shard-1", k)
	d0.waitMap("shard 0's holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, a.nk) })
	d1.waitMap("shard 1's holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, a.nk) })
	if s := f.devices(tn); len(s) != 2 || s[0].Spec.Shard == s[1].Spec.Shard {
		t.Fatalf("devices not in two shards: %+v", s)
	}
	seen := d1.received()

	f.setHolder(tn, shard(t, tn, 0), podB)
	d0.waitMap("shard 0's new holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, b.nk) })
	b.waitMap("the new holder's device", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, d0.nk) })
	a.waitMap("the old holder without shard 0's device", func(nm *netmap.NetworkMap) bool {
		return onlyPeer(nm, d1.nk)
	})
	// d1's netmap is unchanged, so the server sends it nothing.
	time.Sleep(time.Second)
	if got := d1.received(); got != seen {
		t.Errorf("shard 1's device got %d netmaps after shard 0 moved", got-seen)
	}
	if !onlyPeer(d1.latest(), a.nk) {
		t.Error("shard 1's device lost its holder")
	}
}

// TestHolderRevoked checks that a device whose shard holder is revoked, its
// route Accepted False, is left with no peer.
func TestHolderRevoked(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	h := f.holder(tn, f.newPod(providerSA), 0)
	d := f.device("laptop", f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour)))
	d.waitMap("the holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, h.nk) })

	var r galacticv1alpha1.EdgeRoute
	name := provider.RouteName(tn.Spec.VPCRef.UID, shard(t, tn, 0))
	if err := f.admin.Get(f.ctx, client.ObjectKey{Namespace: f.provNS, Name: name}, &r); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&r.Status.Conditions, metav1.Condition{
		Type: galacticv1alpha1.EdgeRouteAccepted, Status: metav1.ConditionFalse, Reason: "Revoked",
	})
	if err := f.admin.Status().Update(f.ctx, &r); err != nil {
		t.Fatal(err)
	}
	d.waitMap("no peer once the holder is revoked", func(nm *netmap.NetworkMap) bool { return len(nm.Peers) == 0 })
	h.waitMap("the revoked holder without the device", func(nm *netmap.NetworkMap) bool { return len(nm.Peers) == 0 })
}

// TestTailnetIsolation checks that one provider instance holding a shard in
// two tailnets gives each tailnet's devices only their own peers.
func TestTailnetIsolation(t *testing.T) {
	f := newFixture(t)
	t1, t2 := f.newTailnet("one"), f.newTailnet("two")
	p := f.newPod(providerSA)
	h1, h2 := f.holder(t1, p, 0), f.holder(t2, p, 0)
	if h1.nk == h2.nk {
		t.Fatal("the instance's two tailnet nodes share a node key")
	}
	d1 := f.device("one", f.newAuthKey(t1, true, f.clock.Now().Add(time.Hour)))
	d2 := f.device("two", f.newAuthKey(t2, true, f.clock.Now().Add(time.Hour)))

	d1.waitMap("tailnet one's holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, h1.nk) })
	d2.waitMap("tailnet two's holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, h2.nk) })
	h1.waitMap("tailnet one's device", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, d1.nk) })
	h2.waitMap("tailnet two's device", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, d2.nk) })
	// No netmap either tailnet's nodes ever received lists the other's.
	for _, side := range []struct {
		nodes []*tsClient
		other []key.NodePublic
	}{
		{[]*tsClient{d1, h1}, []key.NodePublic{d2.nk, h2.nk}},
		{[]*tsClient{d2, h2}, []key.NodePublic{d1.nk, h1.nk}},
	} {
		for _, c := range side.nodes {
			c.mu.Lock()
			for _, nm := range c.maps {
				for _, k := range side.other {
					if hasPeer(nm, k) {
						t.Errorf("a netmap of %s lists %s from the other tailnet", c.nk.ShortString(), k.ShortString())
					}
				}
			}
			c.mu.Unlock()
		}
	}
}

func TestProviderRegistration(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	missing := &galacticv1alpha1.Tailnet{ObjectMeta: metav1.ObjectMeta{Namespace: tn.Namespace, Name: "missing"}}
	for name, k := range map[string]string{
		"another ServiceAccount's token": f.newPod("someone-else").providerKey(tn),
		"an unknown token":               ProviderKeyPrefix + tn.Namespace + "/" + tn.Name + ":nope",
		"no tailnet":                     f.newPod(providerSA).providerKey(missing),
		"a malformed key":                ProviderKeyPrefix + "token",
	} {
		if err := f.newClient(name, k).login(); err == nil {
			t.Errorf("%s: registered", name)
		}
	}
	var svc galacticv1alpha1.EdgeService
	if err := f.admin.Get(f.ctx, client.ObjectKeyFromObject(tn), &svc); err != nil {
		t.Fatal(err)
	}
	if n := len(providerNodes(&svc)); n != 0 {
		t.Errorf("refused registrations recorded %d provider nodes", n)
	}

	// A pod whose EdgeInstance is gone loses its node.
	p := f.newPod(providerSA)
	c := f.newClient("gone", p.providerKey(tn))
	c.mustLogin()
	c.poll()
	c.waitMap("the provider's netmap", func(*netmap.NetworkMap) bool { return true })
	var inst galacticv1alpha1.EdgeInstance
	if err := f.admin.Get(f.ctx, client.ObjectKey{Namespace: f.provNS, Name: p.instance}, &inst); err != nil {
		t.Fatal(err)
	}
	if err := f.admin.Delete(f.ctx, &inst); err != nil {
		t.Fatal(err)
	}
	if err := c.waitEnded("the provider's session to end"); err == nil {
		t.Error("the provider's poll ended without an error")
	}
}

// TestNodeKeyReuse checks that a device cannot register with its holder's
// node key, which it sees in its netmap. A stock client never sends a node
// key it lacks the private key for, so the request is made directly, as a
// modified client would.
func TestNodeKeyReuse(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	h := f.holder(tn, f.newPod(providerSA), 0)
	k := f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour))
	d := f.device("laptop", k)
	d.waitMap("the holder", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, h.nk) })

	_, err := f.srv.register(f.ctx, key.NewMachine().Public(), &tailcfg.RegisterRequest{
		Version: tailcfg.CurrentCapabilityVersion, NodeKey: h.nk,
		Auth: &tailcfg.RegisterResponseAuth{AuthKey: k},
	})
	if err == nil || !strings.Contains(err.Error(), "provider node") {
		t.Fatalf("registering a device with the holder's node key = %v, want a refusal", err)
	}
	if n := len(f.devices(tn)); n != 1 {
		t.Errorf("got %d devices, want only the laptop", n)
	}
	// The holder keeps its node and its device.
	f.srv.Kick()
	h.waitMap("the holder's device", func(nm *netmap.NetworkMap) bool { return onlyPeer(nm, d.nk) })
}

// TestLogout checks that a device logging out deletes its TailnetDevice.
func TestLogout(t *testing.T) {
	f := newFixture(t)
	tn := f.newTailnet("tn")
	c := f.newClient("laptop", f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour)))
	c.mustLogin()
	f.eventually("the device in the cache", func() bool {
		d, err := f.srv.deviceByNodeKey(f.ctx, c.nk)
		return err == nil && d != nil
	})
	if err := c.direct.TryLogout(f.ctx); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if n := len(f.devices(tn)); n != 0 {
		t.Errorf("got %d devices after logout, want none", n)
	}
}
