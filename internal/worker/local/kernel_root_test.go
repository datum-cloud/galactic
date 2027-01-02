// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/worker/module"
)

// wantReady fails unless every destination of claims is Ready in st.
func wantReady(t *testing.T, st module.State, claims []module.Claim) {
	t.Helper()
	for _, c := range claims {
		for _, d := range c.Destinations {
			got, ok := st[c.Key][d.ID]
			if !ok || !got.Programmed || !got.Ready || !got.ForwardReady || !got.ReturnReady {
				t.Fatalf("%s %s = %+v (present %t), want ready", c.Key, d.ID, got, ok)
			}
		}
	}
}

// wantState fails unless claim c's only destination reports reason with
// the given programmed, forward and return readiness.
func wantState(t *testing.T, st module.State, c module.Claim, programmed, fwd, ret bool, reason string) {
	t.Helper()
	got := st[c.Key][c.Destinations[0].ID]
	if got.Programmed != programmed || got.ForwardReady != fwd || got.ReturnReady != ret || got.Reason != reason {
		t.Fatalf("%s = %+v, want programmed %t forward %t return %t reason %q", c.Key, got, programmed, fwd, ret,
			reason)
	}
}

// cells are the receiving devices and XDP modes local.tap and
// local.veth_pair are qualified on (docs/worker/qualification.md), with the
// netlink kind of the device the node addresses. The NAT end of a pair always
// runs native.
var cells = []struct {
	name string
	mode xdpmode.Mode
	kind string
}{
	{"plain", xdpmode.Native, "veth"},
	{"plain", xdpmode.Generic, "veth"},
	{cellVLAN, xdpmode.Native, "vlan"},
	{cellVLAN, xdpmode.Generic, "vlan"},
	{cellBond, xdpmode.Native, "bond"},
	{cellBond, xdpmode.Generic, "bond"},
}

// TestEntryPathsRoot injects frames on every supported entry path and checks
// guest delivery, or a policy denial, at both VPCs' TAPs, whose guests use the
// same address: a public client through the dispatcher into local.tap and
// the guest's reply back, a guest's flow through local.veth_pair and the NAT
// stand-in to the client, and the client's reply back through the pair.
func TestEntryPathsRoot(t *testing.T) {
	for _, cell := range cells {
		t.Run(fmt.Sprintf("%s-%s", cell.name, cell.mode), func(t *testing.T) {
			r := newRig(t, cell.name, cell.mode)
			r.in(r.node, func() error {
				l, err := netlink.LinkByName(r.rx)
				if err != nil {
					return err
				}
				if l.Type() != cell.kind {
					return fmt.Errorf("the receiving device %s is a %s, want a %s", r.rx, l.Type(), cell.kind)
				}
				return nil
			})
			for _, v := range r.vpcs {
				claims := r.claims(v)
				st := r.reconcile(v.vpc, claims)
				wantReady(t, st, claims[:1])
				// The gateway keys its datapath on the TAP the claim
				// reports.
				want := module.HandoffInterface{Role: workerv1alpha1.HandoffRoleTap, Name: v.tap,
					Ifindex: int32(v.tapIdx)} //nolint:gosec // a test ifindex
				if got := r.mod.HandoffInterfaces(module.Scope{VPC: v.vpc})[claims[0].Key]; len(got) != 1 ||
					got[0] != want {
					t.Fatalf("VPC %s: tap handoff interfaces = %+v, want [%+v]", v.vpc, got, want)
				}
				// The pair is programmed, but its return needs the NAT
				// program on the NAT end.
				wantState(t, st, claims[1], true, true, false, workerv1alpha1.ReasonHandoffHookMissing)
				r.natStandIn(v)
				wantReady(t, r.reconcile(v.vpc, claims), claims)
				if !r.planEmpty(v.vpc, claims) {
					t.Fatalf("VPC %s: a second plan would write again", v.vpc)
				}
			}
			sock := r.clientSocket(40000)
			for _, v := range r.vpcs {
				other := r.vpcs[0]
				if other == v {
					other = r.vpcs[1]
				}
				// local.tap: the VIP's request reaches only this VPC's
				// guest, and the guest's reply from the VIP reaches the
				// client.
				req := "tap-request-" + v.vpc
				sock.send(t, v.vip, 7, req)
				got := v.guest.expect(t, req)
				if got.dst != v.vip || got.src != client {
					t.Fatalf("the guest received %s -> %s, want %s -> %s", got.src, got.dst, client, v.vip)
				}
				other.guest.absent(t, req)
				reply := "tap-reply-" + v.vpc
				v.guest.send(t, v.vip, client, 7, 40000, reply, false)
				sock.expect(t, v.vip, reply)

				// Policy on the PublicService path: port 9 is denied toward
				// the guest; port 8 is delivered, and the guest's reply from
				// it denied.
				sock.send(t, v.vip, 9, "tap-denied-in-"+v.vpc)
				v.guest.absent(t, "tap-denied-in-"+v.vpc)
				sock.send(t, v.vip, 8, "tap-open-"+v.vpc)
				v.guest.expect(t, "tap-open-"+v.vpc)
				v.guest.send(t, v.vip, client, 8, 40000, "tap-denied-out-"+v.vpc, false)
				sock.absent(t, "tap-denied-out-"+v.vpc)

				// local.veth_pair: the guest's flow leaves as the shard
				// address, and the client's reply returns to this guest
				// only.
				flow := "nat-flow-" + v.vpc
				v.guest.send(t, guestAddr, client, 5555, 40000, flow, false)
				sock.expect(t, v.shard, flow)
				back := "nat-return-" + v.vpc
				sock.send(t, v.shard, 5555, back)
				got = v.guest.expect(t, back)
				if got.dst != guestAddr || got.dport != 5555 {
					t.Fatalf("the NAT return reached the guest as %s:%d", got.dst, got.dport)
				}
				other.guest.absent(t, back)

				// Policy on the PublicNAT path: port 9 is denied both ways.
				v.guest.send(t, guestAddr, client, 5555, 9, "nat-denied-out-"+v.vpc, false)
				sock.absent(t, "nat-denied-out-"+v.vpc)
				nine := r.clientSocket(9)
				nine.send(t, v.shard, 5555, "nat-denied-in-"+v.vpc)
				v.guest.absent(t, "nat-denied-in-"+v.vpc)
				_ = nine.conn.Close()
			}
			s := r.stats()
			if s["rx_deliver"] == 0 || s["rx_deny"] == 0 || s["pair_deliver"] == 0 || s["pair_deny"] == 0 ||
				s["link_reply"] == 0 || s["link_reply_deny"] == 0 || s["link_nat"] == 0 || s["link_nat_deny"] == 0 {
				t.Fatalf("counters %v: a path was never taken", s)
			}
		})
	}
}

// TestTAPBelowUplinkMTURoot covers a guest at MTU 1440 behind a 1500-byte
// receiving device: the destination is Ready, a 1440-byte packet and its reply
// cross, and a packet one byte longer is dropped and counted without taking
// the destination out.
func TestTAPBelowUplinkMTURoot(t *testing.T) {
	const tapMTU, headers = 1440, 40 + 8
	for _, cell := range cells {
		t.Run(fmt.Sprintf("%s-%s", cell.name, cell.mode), func(t *testing.T) {
			r := newRig(t, cell.name, cell.mode)
			v := r.vpcs[0]
			claims := r.claims(v)[:1]
			r.in(r.node, func() error {
				rx, err := netlink.LinkByName(r.rx)
				if err != nil {
					return err
				}
				if rx.Attrs().MTU != 1500 {
					return fmt.Errorf("the receiving device's MTU is %d, want 1500", rx.Attrs().MTU)
				}
				tap, err := netlink.LinkByName(v.tap)
				if err != nil {
					return err
				}
				return netlink.LinkSetMTU(tap, tapMTU)
			})
			wantReady(t, r.reconcile(v.vpc, claims), claims)

			sock := r.clientSocket(40000)
			before := r.stats()
			fits := strings.Repeat("f", tapMTU-headers)
			sock.send(t, v.vip, 7, fits)
			v.guest.expect(t, fits)
			v.guest.send(t, v.vip, client, 7, 40000, fits, false)
			sock.expect(t, v.vip, fits)

			oversize := strings.Repeat("o", tapMTU-headers+1)
			sock.send(t, v.vip, 7, oversize)
			v.guest.absent(t, oversize)
			after := r.stats()
			if after["rx_too_big"] != before["rx_too_big"]+1 || after["rx_deliver"] != before["rx_deliver"]+1 {
				t.Fatalf("counters before %v after %v: want one packet delivered and one too big", before, after)
			}
			wantReady(t, r.reconcile(v.vpc, claims), claims)
		})
	}
}

// TestVethAboveNativeXDPMTURoot covers a plain receiving veth above the MTU
// native XDP attaches at (MaxNativeXDPVethMTU), in both XDP modes. Native
// mode cannot attach the dispatcher, so the local.tap destination reports
// HookUnsupported naming the device and its MTU. Generic mode takes the
// interface, so the destination is Ready and a packet above the limit
// crosses both ways. A veth at 1500 bytes still attaches native XDP.
func TestVethAboveNativeXDPMTURoot(t *testing.T) {
	const big, headers = 9000, 40 + 8
	t.Run("native-unsupported", func(t *testing.T) {
		r := newRigMTU(t, "plain", xdpmode.Native, big)
		if !r.refused {
			t.Fatalf("the dispatcher attached native XDP to a veth at MTU %d", big)
		}
		v := r.vpcs[0]
		claims := r.claims(v)[:1]
		st := r.reconcile(v.vpc, claims)
		wantState(t, st, claims[0], true, false, true, workerv1alpha1.ReasonHookUnsupported)
		got := st[claims[0].Key][claims[0].Destinations[0].ID].Message
		for _, want := range []string{r.rx, strconv.Itoa(big), strconv.Itoa(MaxNativeXDPVethMTU)} {
			if !strings.Contains(got, want) {
				t.Fatalf("message %q does not name %q", got, want)
			}
		}
	})
	t.Run("generic-ready", func(t *testing.T) {
		r := newRigMTU(t, "plain", xdpmode.Generic, big)
		if r.refused {
			t.Fatal("the dispatcher refused a veth in generic mode")
		}
		v := r.vpcs[0]
		claims := r.claims(v)[:1]
		r.in(r.node, func() error {
			tap, err := netlink.LinkByName(v.tap)
			if err != nil {
				return err
			}
			return netlink.LinkSetMTU(tap, big)
		})
		wantReady(t, r.reconcile(v.vpc, claims), claims)

		sock := r.clientSocket(40000)
		payload := strings.Repeat("b", MaxNativeXDPVethMTU+500-headers)
		sock.send(t, v.vip, 7, payload)
		v.guest.expect(t, payload)
		v.guest.send(t, v.vip, client, 7, 40000, payload, false)
		sock.expect(t, v.vip, payload)
	})
	t.Run("native-1500-attaches", func(t *testing.T) {
		r := newRigMTU(t, "plain", xdpmode.Native, 1500)
		if r.refused {
			t.Fatal("the dispatcher refused native XDP on a veth at MTU 1500")
		}
		r.in(r.node, func() error {
			l, err := netlink.LinkByName(r.rx)
			if err != nil {
				return err
			}
			if xdp := l.Attrs().Xdp; xdp == nil || !xdp.Attached {
				return fmt.Errorf("%s carries no XDP program", r.rx)
			}
			mode, ok := xdpmode.FromAttachMode(l.Attrs().Xdp.AttachMode)
			if !ok || mode != xdpmode.Native {
				return fmt.Errorf("%s runs XDP in attach mode %d, want native", r.rx, l.Attrs().Xdp.AttachMode)
			}
			return nil
		})
		claims := r.claims(r.vpcs[0])[:1]
		wantReady(t, r.reconcile(r.vpcs[0].vpc, claims), claims)
	})
}
