// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package hostattach

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func recoveryAttachment() Attachment {
	return Attachment{ID: "recovery", HostVRF: vrfA, HostLink: "recover-h", PodVRF: "recover-vrf",
		MTU: 1500, PodTable: 100, PodLink: "recover-p", PodIndex: 42, Address: netip.MustParseAddr("fd00:aa::9")}
}

func TestRejectPrefixContainingAttachmentAddress(t *testing.T) {
	for _, prefix := range []string{"fd00:aa::9/128", "fd00:aa::/64", "::ffff:192.0.2.0/120"} {
		a := recoveryAttachment()
		a.Prefixes = []netip.Prefix{netip.MustParsePrefix(prefix)}
		if err := a.validate(); err == nil {
			t.Errorf("accepted prefix %s", prefix)
		}
	}
}

func TestPeerNamespaceOwnership(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA, vpcB)
	hostH := host.open(t)
	victim, impostor := newTestNS(t), newTestNS(t)
	victimH, impostorH := victim.open(t), impostor.open(t)
	a := recoveryAttachment()
	for _, pair := range []struct {
		pod  testNS
		name string
	}{{victim, a.HostLink}, {impostor, "other-h"}} {
		pair.pod.do(t, func() error {
			return netlink.LinkAdd(&netlink.Veth{
				LinkAttrs: netlink.LinkAttrs{Name: a.PodLink, Index: a.PodIndex},
				PeerName:  pair.name, PeerNamespace: netlink.NsFd(int(host.Fd())),
			})
		})
	}
	// Both candidate pod links have index 42, but only one is the real peer.
	if _, err := Provision(hostH, impostorH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("foreign adoption = %v", err)
	}
	if err := Release(hostH, impostorH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("foreign release = %v", err)
	}
	host.do(t, func() error {
		link, err := netlink.LinkByName(a.HostLink)
		if err != nil {
			return err
		}
		if link.Attrs().Alias != "" || link.Attrs().MasterIndex != 0 {
			t.Fatal("foreign host link mutated")
		}
		return nil
	})
	// A crash before stamping leaves a real, namespace-verified pair releasable.
	if err := Release(hostH, victimH, a); err != nil {
		t.Fatalf("release verified unstamped pair: %v", err)
	}
}

// TestPeerNamespaceOnlyImpostor offers the host link's peer from another
// namespace: a pod link with the same name and index as the real peer, whose
// own peer has the host link's ifindex in a third namespace. Every index
// matches, so only the peer namespace tells it apart.
func TestPeerNamespaceOnlyImpostor(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	victim, impostor, decoy := newTestNS(t), newTestNS(t), newTestNS(t)
	victimH, impostorH := victim.open(t), impostor.open(t)
	a := recoveryAttachment()
	const hostIndex = 4000
	for _, pair := range []struct {
		from testNS
		name string
		peer testNS
	}{{host, a.HostLink, victim}, {decoy, "decoy-h", impostor}} {
		pair.from.do(t, func() error {
			return netlink.LinkAdd(&netlink.Veth{
				LinkAttrs: netlink.LinkAttrs{Name: pair.name, Index: hostIndex},
				PeerName:  a.PodLink, PeerNamespace: netlink.NsFd(int(pair.peer.Fd())),
			})
		})
	}
	podLink := func(n testNS) netlink.LinkAttrs {
		var attrs netlink.LinkAttrs
		n.do(t, func() error {
			l, err := netlink.LinkByName(a.PodLink)
			if err == nil {
				attrs = *l.Attrs()
			}
			return err
		})
		return attrs
	}
	realLink, fake := podLink(victim), podLink(impostor)
	if realLink.Index != fake.Index || realLink.ParentIndex != hostIndex || fake.ParentIndex != hostIndex {
		t.Fatalf("precondition: real pod link %d->%d, impostor %d->%d, want equal indexes peering with %d",
			realLink.Index, realLink.ParentIndex, fake.Index, fake.ParentIndex, hostIndex)
	}
	a.PodIndex = realLink.Index

	if _, err := Provision(hostH, impostorH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("adoption through the impostor = %v", err)
	}
	if err := Release(hostH, impostorH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("release through the impostor = %v", err)
	}
	host.do(t, func() error {
		link, err := netlink.LinkByName(a.HostLink)
		if err != nil {
			return err
		}
		if link.Attrs().Alias != "" || link.Attrs().MasterIndex != 0 {
			t.Error("the impostor's offer changed the host link")
		}
		return nil
	})
	if got := podLink(impostor); got.MasterIndex != 0 || got.Alias != "" || got.Flags&net.FlagUp != 0 {
		t.Errorf("the impostor's pod link was changed: master %d, alias %q, flags %v", got.MasterIndex, got.Alias,
			got.Flags)
	}
	if _, err := Provision(hostH, victimH, a); err != nil {
		t.Fatalf("adoption through the real peer = %v", err)
	}
}

// TestPodLinkRouteDrift adds routes through the pod link to the pod VRF
// beside the default route toward the host: a stray prefix, a second default
// at a better metric, and a stray prefix written as a kernel route. Readback
// reports each, Provision removes it, and the node's own default stays.
func TestPodLinkRouteDrift(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := recoveryAttachment()
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		route func(index int) *netlink.Route
	}{
		{"stray prefix", func(index int) *netlink.Route {
			return &netlink.Route{LinkIndex: index, Table: int(a.PodTable), Dst: ip6Net("fd00:dead::/64")}
		}},
		{"second default at a better metric", func(index int) *netlink.Route {
			return &netlink.Route{LinkIndex: index, Table: int(a.PodTable), Dst: ip6Net("::/0"), Priority: 1}
		}},
		{"stray prefix written as a kernel route", func(index int) *netlink.Route {
			return &netlink.Route{LinkIndex: index, Table: int(a.PodTable), Dst: ip6Net("fd00:dead::/64"),
				Protocol: unix.RTPROT_KERNEL}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod.do(t, func() error {
				link, err := netlink.LinkByName(a.PodLink)
				if err != nil {
					return err
				}
				return netlink.RouteAdd(tc.route(link.Attrs().Index))
			})
			if err := Readback(hostH, podH, a); !errors.Is(err, ErrDrift) ||
				!strings.Contains(err.Error(), "unexpected route") {
				t.Fatalf("readback = %v, want drift reporting the route", err)
			}
			if _, err := Provision(hostH, podH, a); err != nil {
				t.Fatal(err)
			}
			if err := Readback(hostH, podH, a); err != nil {
				t.Fatalf("readback after repair = %v", err)
			}
		})
	}
}

// TestAddressDrift adds a global address to the pod link and to the packet
// device. The kernel's connected route for each would steer pod VRF traffic
// past the attachment's routes, and is "proto kernel", so the node must not
// treat it as its own: Readback reports the addresses, and Provision removes
// them and their routes.
func TestAddressDrift(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := recoveryAttachment()
	a.TUN = &TUN{Name: "rtun", Owner: uint32(os.Getuid()), Group: uint32(os.Getgid())}
	a.Prefixes = []netip.Prefix{netip.MustParsePrefix("fd00:5::/96")}
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ link, addr string }{
		{a.PodLink, "fd00:dead::1/64"},
		{a.TUN.Name, "fd00:5::1:0/112"},
	} {
		t.Run(tc.link, func(t *testing.T) {
			pod.do(t, func() error {
				link, err := netlink.LinkByName(tc.link)
				if err != nil {
					return err
				}
				return netlink.AddrAdd(link, &netlink.Addr{IPNet: ip6Net(tc.addr), Flags: unix.IFA_F_NODAD})
			})
			if err := Readback(hostH, podH, a); !errors.Is(err, ErrDrift) ||
				!strings.Contains(err.Error(), "unexpected address") {
				t.Fatalf("readback = %v, want drift reporting the address", err)
			}
			if _, err := Provision(hostH, podH, a); err != nil {
				t.Fatal(err)
			}
			if err := Readback(hostH, podH, a); err != nil {
				t.Fatalf("readback after repair = %v", err)
			}
		})
	}
}

func TestPrefixRemovalAndPartialRecovery(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := recoveryAttachment()
	a.TUN = &TUN{Name: "rtun", Owner: uint32(os.Getuid()), Group: uint32(os.Getgid())}
	a.Prefixes = []netip.Prefix{netip.MustParsePrefix("fd00:5::/96"), netip.MustParsePrefix("fd00:6::/96")}
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	a.Prefixes = a.Prefixes[:1]
	if err := Readback(hostH, podH, a); !errors.Is(err, ErrDrift) {
		t.Fatalf("extra route readback = %v", err)
	}
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	if err := Readback(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	if err := Release(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	// Force failure after the host path has been configured. The attachment
	// was released, so this provisions a new one, whose link must stay down.
	pod.do(t, func() error { return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: a.TUN.Name}}) })
	if _, err := Provision(hostH, podH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("partial setup = %v", err)
	}
	entries, err := List(hostH)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].ID != a.ID {
		t.Fatalf("partial inventory = %+v", entries)
	}
	host.do(t, func() error {
		link, err := netlink.LinkByName(a.HostLink)
		if err != nil {
			return err
		}
		if link.Attrs().Flags&net.FlagUp != 0 {
			t.Fatal("partial attachment left forwarding enabled")
		}
		return nil
	})
	if err := Release(hostH, podH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("release with foreign TUN = %v", err)
	}
	entries, err = List(hostH)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("released host link still inventoried: %+v", entries)
	}
}

// errInjected is the failure a test injects into a provisioning step.
var errInjected = errors.New("injected failure")

// hostLinkUp reports whether the host link name is administratively up.
func hostLinkUp(t *testing.T, host testNS, name string) bool {
	t.Helper()
	var up bool
	host.do(t, func() error {
		link, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		up = link.Attrs().Flags&net.FlagUp != 0
		return nil
	})
	return up
}

// repairAttachment is a packet-access attachment with documentation-prefix
// addresses, for the failed-repair tests.
func repairAttachment() Attachment {
	return Attachment{ID: "repair", HostVRF: vrfA, HostLink: "repair-h", PodVRF: "repair-vrf",
		MTU: 1500, PodTable: 100, PodLink: "repair-p", PodIndex: 42,
		Address:  netip.MustParseAddr("2001:db8:aa::9"),
		Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:5::/96")},
		TUN:      &TUN{Name: "repair-tun", Owner: uint32(os.Getuid()), Group: uint32(os.Getgid())}}
}

// TestFailedRepairKeepsLiveLinkUp provisions an attachment that carries a
// workload's connections, then fails a repair of it. The repair returns the
// error. A failed host-state step after register, which has then already
// made the link's enforcement current, leaves the link up and carrying
// traffic. A failed register, which may leave enforcement missing, a failed
// re-enslave of a host link or TUN that drifted out of its VRF, a failed prune, which
// leaves a stray route forwarding past the datapath, and a failure that
// leaves a stray readback finds, take it down. A later repair succeeds, the
// attachment reads back clean and traffic passes.
func TestFailedRepairKeepsLiveLinkUp(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	wl := newWorkload(t, host, vrfA, "repair-wl", "2001:db8:10::10")
	pod := newPod(t, host, "mgmt-repair", 1)
	podH := pod.open(t)
	a := repairAttachment()
	res, err := Provision(hostH, podH, a)
	if err != nil {
		t.Fatal(err)
	}
	realDelete, realEnslave := deleteRoute, enslave
	t.Cleanup(func() { deleteRoute, enslave = realDelete, realEnslave })
	foreignAtTUN := func() error {
		tun, err := netlink.LinkByName(a.TUN.Name)
		if err != nil {
			return err
		}
		if err := netlink.LinkDel(tun); err != nil {
			return err
		}
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: a.TUN.Name}})
	}
	removeForeign := func() {
		pod.do(t, func() error {
			dummy, err := netlink.LinkByName(a.TUN.Name)
			if err != nil {
				return err
			}
			return netlink.LinkDel(dummy)
		})
	}
	registered := false
	recordRegister := func(Result) error { registered = true; return nil } //nolint:unparam // register's signature
	serveIdentity(t, pod, a.PodVRF, podPort, "repair-pod")
	dst := netip.AddrPortFrom(a.Address, podPort)
	expectIdentity(t, wl, "", dst, "repair-pod")

	for _, tc := range []struct {
		name    string
		inject  func()
		repair  func() error
		want    error
		wantUp  bool
		recover func()
	}{
		{
			name:   "RegisterFails",
			inject: func() {},
			repair: func() error {
				_, err := ProvisionRegistered(hostH, podH, a, func(Result) error { return errInjected })
				return err
			},
			want:    errInjected,
			wantUp:  false,
			recover: func() {},
		},
		{
			// A link that drifted out of its VRF, whose re-enslave fails
			// before register: it would stay up in the wrong VRF, with
			// enforcement the repair never made current.
			name: "ReenslaveFails",
			inject: func() {
				host.do(t, func() error {
					link, err := netlink.LinkByName(a.HostLink)
					if err != nil {
						return err
					}
					return netlink.LinkSetNoMaster(link)
				})
				enslave = func(*netlink.Handle, netlink.Link, int) error { return errInjected }
			},
			repair: func() error {
				registered = false
				_, err := ProvisionRegistered(hostH, podH, a, recordRegister)
				if registered {
					t.Error("register ran although the re-enslave failed")
				}
				return err
			},
			want:    errInjected,
			wantUp:  false,
			recover: func() { enslave = realEnslave },
		},
		{
			// A TUN that drifted out of the pod VRF, whose re-enslave fails
			// after register: packets the pod writes to it would route
			// through the pod's main table, so the link goes down.
			name: "TUNReenslaveFails",
			inject: func() {
				pod.do(t, func() error {
					tun, err := netlink.LinkByName(a.TUN.Name)
					if err != nil {
						return err
					}
					return netlink.LinkSetNoMaster(tun)
				})
				enslave = func(h *netlink.Handle, link netlink.Link, index int) error {
					if link.Attrs().Name == a.TUN.Name {
						return errInjected
					}
					return realEnslave(h, link, index)
				}
			},
			repair: func() error {
				registered = false
				_, err := ProvisionRegistered(hostH, podH, a, recordRegister)
				if !registered {
					t.Error("the TUN enslave failed before register")
				}
				return err
			},
			want:    errInjected,
			wantUp:  false,
			recover: func() { enslave = realEnslave },
		},
		{
			// A prefix whose host route another link took over, which the
			// repair refuses after register. Traffic for the prefix keeps
			// going to its existing owner, so access does not widen: plain
			// drift, and the link stays up.
			name: "PrefixRouteOwnedElsewhere",
			inject: func() {
				host.do(t, func() error {
					other, err := netlink.LinkByName("repair-wl")
					if err != nil {
						return err
					}
					return netlink.RouteReplace(&netlink.Route{LinkIndex: other.Attrs().Index,
						Table: int(res.HostTable), Dst: ip6Net(a.Prefixes[0].String())})
				})
			},
			repair: func() error {
				_, err := Provision(hostH, podH, a)
				if isFailClosed(err) {
					t.Errorf("refused prefix route = %v, want it not fail-closed", err)
				}
				return err
			},
			want:   ErrNotOwned,
			wantUp: true,
			recover: func() {
				host.do(t, func() error {
					other, err := netlink.LinkByName("repair-wl")
					if err != nil {
						return err
					}
					return netlink.RouteDel(&netlink.Route{LinkIndex: other.Attrs().Index,
						Table: int(res.HostTable), Dst: ip6Net(a.Prefixes[0].String())})
				})
			},
		},
		{
			// An MTU the kernel rejects fails after register, which has made
			// the link's enforcement, such as a listener mark its service
			// just gained, current: the link stays up.
			name:   "MTURejectedAfterRegister",
			inject: func() {},
			repair: func() error {
				registered = false
				bad := a
				bad.MTU = 70000
				_, err := ProvisionRegistered(hostH, podH, bad, recordRegister)
				if !registered {
					t.Error("the MTU failed before register made the link's enforcement current")
				}
				return err
			},
			want:    unix.EINVAL,
			wantUp:  true,
			recover: func() {},
		},
		{
			// A stray route through the host link that the repair fails to
			// remove.
			name: "PruneFails",
			inject: func() {
				host.do(t, func() error {
					return netlink.RouteAdd(&netlink.Route{LinkIndex: res.HostIndex, Table: int(res.HostTable),
						Dst: ip6Net("2001:db8:dead::/64")})
				})
				deleteRoute = func(*netlink.Handle, *netlink.Route) error { return errInjected }
			},
			repair: func() error {
				_, err := Provision(hostH, podH, a)
				return err
			},
			want:    errInjected,
			wantUp:  false,
			recover: func() { deleteRoute = realDelete },
		},
		{
			// The fault TestPrefixRemovalAndPartialRecovery injects into a new
			// attachment, here under a live one.
			name:   "ForeignLinkAtTUNName",
			inject: func() { pod.do(t, foreignAtTUN) },
			repair: func() error {
				_, err := Provision(hostH, podH, a)
				return err
			},
			want:    ErrNotOwned,
			wantUp:  true,
			recover: removeForeign,
		},
		{
			// The same refusal, which is not fail-closed, with a stray route
			// in the pod VRF through the device at the TUN's name. The repair
			// fails before it prunes that device, and the readback after the
			// failure finds the stray.
			name: "StrayAfterFailure",
			inject: func() {
				pod.do(t, func() error {
					if err := foreignAtTUN(); err != nil {
						return err
					}
					dummy, err := netlink.LinkByName(a.TUN.Name)
					if err != nil {
						return err
					}
					if err := netlink.LinkSetUp(dummy); err != nil {
						return err
					}
					return netlink.RouteAdd(&netlink.Route{LinkIndex: dummy.Attrs().Index, Table: int(a.PodTable),
						Dst: ip6Net("2001:db8:beef::/64")})
				})
			},
			repair: func() error {
				_, err := Provision(hostH, podH, a)
				if !isFailClosed(err) {
					t.Errorf("failed repair with a stray = %v, want it fail-closed", err)
				}
				return err
			},
			want:    ErrNotOwned,
			wantUp:  false,
			recover: removeForeign,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.inject()
			err := tc.repair()
			if !errors.Is(err, tc.want) {
				t.Fatalf("failed repair = %v, want %v", err, tc.want)
			}
			if up := hostLinkUp(t, host, a.HostLink); up != tc.wantUp {
				t.Fatalf("host link up after the failed repair = %t, want %t", up, tc.wantUp)
			}
			if tc.wantUp {
				expectIdentity(t, wl, "", dst, "repair-pod")
			} else if _, err := dialIdentity(wl, "", dst); err == nil {
				t.Fatal("traffic reached the attachment after its registration failed")
			}

			tc.recover()
			if _, err := Provision(hostH, podH, a); err != nil {
				t.Fatalf("repair after the fault cleared: %v", err)
			}
			if err := Readback(hostH, podH, a); err != nil {
				t.Fatalf("readback after repair = %v", err)
			}
			expectIdentity(t, wl, "", dst, "repair-pod")
		})
	}
}

// TestFailedProvisionLeavesNewLinkDown fails provisioning a new attachment,
// and then a retry of the partial one it left: each leaves the stamped host
// link down and inventoried. A retry without the fault brings it up.
func TestFailedProvisionLeavesNewLinkDown(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := repairAttachment()
	for _, attempt := range []string{"new", "retry of the partial attachment"} {
		_, err := ProvisionRegistered(hostH, podH, a, func(Result) error { return errInjected })
		if !errors.Is(err, errInjected) {
			t.Fatalf("%s: provision = %v, want the injected failure", attempt, err)
		}
		if hostLinkUp(t, host, a.HostLink) {
			t.Fatalf("%s: a failed provision left the host link up", attempt)
		}
		if entries, err := List(hostH); err != nil || len(entries) != 1 || entries[0].ID != a.ID {
			t.Fatalf("%s: inventory = %+v, %v", attempt, entries, err)
		}
	}
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatalf("provision without the fault: %v", err)
	}
	if !hostLinkUp(t, host, a.HostLink) {
		t.Fatal("provisioned host link is down")
	}
}

// TestUnstampedUpLinkGoesDownOnFailure fails provisioning over a verified
// pair whose host link is up but carries no owner stamp, as after a crash
// before stamping. Up alone does not make the link live, so the failure takes
// it down.
func TestUnstampedUpLinkGoesDownOnFailure(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := repairAttachment()
	pod.do(t, func() error {
		if err := netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: a.PodLink, Index: a.PodIndex},
			PeerName:  a.HostLink, PeerNamespace: netlink.NsFd(int(host.Fd())),
		}); err != nil {
			return err
		}
		// A foreign device at the TUN's name fails the provision after the
		// host link is configured, with a refusal that is not fail-closed.
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: a.TUN.Name}})
	})
	host.do(t, func() error {
		link, err := netlink.LinkByName(a.HostLink)
		if err != nil {
			return err
		}
		return netlink.LinkSetUp(link)
	})
	if !hostLinkUp(t, host, a.HostLink) {
		t.Fatal("precondition: unstamped host link is down")
	}
	if _, err := Provision(hostH, podH, a); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("provision with a foreign device at the TUN's name = %v, want ErrNotOwned", err)
	}
	if hostLinkUp(t, host, a.HostLink) {
		t.Fatal("a failed provision left an up but unstamped host link up")
	}
}

// TestReplacedSandboxTakesLiveLinkDown replaces the pod's sandbox while a
// repair of its live attachment runs. The final check reports
// ErrNamespaceReplaced, and the host link, whose peer is no longer in the
// attachment's pod, goes down.
func TestReplacedSandboxTakesLiveLinkDown(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := repairAttachment()
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	if !hostLinkUp(t, host, a.HostLink) {
		t.Fatal("precondition: provisioned host link is down")
	}
	replacement := newTestNS(t)
	replace := func(Result) error {
		path := pod.Path()
		if err := unix.Unmount(path, unix.MNT_DETACH); err != nil {
			return err
		}
		return unix.Mount(replacement.Path(), path, "none", unix.MS_BIND, "")
	}
	if _, err := ProvisionRegistered(hostH, podH, a, replace); !errors.Is(err, ErrNamespaceReplaced) {
		t.Fatalf("repair across a sandbox replacement = %v, want ErrNamespaceReplaced", err)
	}
	if hostLinkUp(t, host, a.HostLink) {
		t.Fatal("a repair that found the sandbox replaced left the live host link up")
	}
}

func TestRestoreFailureDoesNotPoisonCaller(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	caller := unix.Gettid()
	restoreErr := errors.New("injected restore failure")
	calls := 0
	worker := 0
	err := runInNamespaceWith(netns.NsHandle(-1), func() error { worker = unix.Gettid(); return nil },
		func(netns.NsHandle) error {
			calls++
			if calls == 2 {
				return restoreErr
			}
			return nil
		})
	if !errors.Is(err, restoreErr) {
		t.Fatalf("restore = %v", err)
	}
	if worker == caller || unix.Gettid() != caller {
		t.Fatal("namespace work ran on or changed the caller thread")
	}
}

// TestReleaseWithoutPod releases a stamped attachment whose pod namespace
// can no longer be found, and refuses an unstamped link it cannot prove.
func TestReleaseWithoutPod(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	pod := newTestNS(t)
	podH := pod.open(t)
	a := recoveryAttachment()
	if _, err := Provision(hostH, podH, a); err != nil {
		t.Fatal(err)
	}
	other := a
	other.ID = "other"
	if err := Release(hostH, nil, other); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("release of another ID without pod = %v", err)
	}
	if err := Release(hostH, nil, a); err != nil {
		t.Fatalf("release without pod: %v", err)
	}
	if entries, err := List(hostH); err != nil || len(entries) != 0 {
		t.Fatalf("after release: %+v, %v", entries, err)
	}
	unstamped := recoveryAttachment()
	pod.do(t, func() error {
		return netlink.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: unstamped.PodLink},
			PeerName:  unstamped.HostLink, PeerNamespace: netlink.NsFd(int(host.Fd())),
		})
	})
	if err := Release(hostH, nil, unstamped); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("release of unstamped link without pod = %v", err)
	}
}

// TestStalePeerIsReported provisions an attachment into a second namespace
// while its link still pairs with the first, as after a sandbox replacement.
func TestStalePeerIsReported(t *testing.T) {
	requireRoot(t)
	host := newHost(t, vpcA)
	hostH := host.open(t)
	first, second := newTestNS(t), newTestNS(t)
	firstH, secondH := first.open(t), second.open(t)
	a := recoveryAttachment()
	if _, err := Provision(hostH, firstH, a); err != nil {
		t.Fatal(err)
	}
	_, err := Provision(hostH, secondH, a)
	if !errors.Is(err, ErrStalePeer) || !errors.Is(err, ErrNotOwned) {
		t.Fatalf("provision into a new namespace = %v", err)
	}
	other := a
	other.ID = "other"
	if _, err := Provision(hostH, secondH, other); errors.Is(err, ErrStalePeer) || !errors.Is(err, ErrNotOwned) {
		t.Fatalf("another ID's provision = %v", err)
	}
	if err := Release(hostH, nil, a); err != nil {
		t.Fatal(err)
	}
	if _, err := Provision(hostH, secondH, a); err != nil {
		t.Fatalf("provision after releasing the stale link: %v", err)
	}
}
