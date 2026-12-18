// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package vlanprobe

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/safchain/ethtool"
	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/plumbing/ebpf/edgepreflight"
)

// Synthetic VLAN IDs, matching the contract's examples: 101 stands for the
// public side and 202 for the fabric side. Both ride one parent in every
// topology here, which is the contract's cell C5 shape (question Q3).
const (
	vidPublic = 101
	vidFabric = 202
)

const (
	hookXDP     = 1
	hookTC      = 2
	hookXDPMeta = 3
	hookXDPFib  = 4
	hookTCFib   = 5

	// BPF_F_XDP_DEV_BOUND_ONLY: the program may call XDP metadata kfuncs and
	// attaches only to the device it was loaded for.
	bpfFXDPDevBoundOnly = 1 << 6

	modeNative   = "native"
	modeGeneric  = "generic"
	hookXDPName  = "xdp"
	tagNone      = "none"
	kindNIC      = "nic"
	kindBond     = "bond"
	targetFIB    = "fib"
	targetParent = "parent"

	featTxVLAN = "tx-vlan-hw-insert"
	featRxVLAN = "rx-vlan-hw-parse"
	featGRO    = "rx-gro"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("test requires root (CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN) to load/attach BPF programs " +
			"and create test network namespaces; re-run via task test:unit-root")
	}
}

// obsKey mirrors struct obs_key in testdata/probe.c.
type obsKey struct {
	Hook       uint32
	Ifindex    uint32
	DataProto  uint16
	DataVID    uint16
	InnerProto uint16
	MetaVID    uint16
	MetaProto  uint16
	MetaState  uint8
	Pad        uint8
	FibRC      int32
	FibIfindex uint32
}

// Observation is one recorded row: what one hook saw, how often.
type Observation struct {
	Experiment string `json:"experiment"`
	Case       string `json:"case"`
	Hook       string `json:"hook"`
	Iface      string `json:"iface"`
	Wire       string `json:"wire"` // tag as seen in packet data
	Meta       string `json:"meta"` // tag as seen in metadata
	Fib        string `json:"fib,omitempty"`
	Count      uint64 `json:"count"`
}

// Outcome is a non-packet result: an attach, a delivery count, a gate answer.
type Outcome struct {
	Experiment string `json:"experiment"`
	Case       string `json:"case"`
	Item       string `json:"item"`
	Result     string `json:"result"`
}

type report struct {
	Kernel       string        `json:"kernel"`
	Observations []Observation `json:"observations"`
	Outcomes     []Outcome     `json:"outcomes"`
}

func (r *report) outcome(t *testing.T, exp, c, item, result string) {
	t.Helper()
	t.Logf("%-10s %-40s %-44s %s", exp, c, item, result)
	r.Outcomes = append(r.Outcomes, Outcome{exp, c, item, result})
}

func (r *report) write(t *testing.T) {
	path := os.Getenv("VLANPROBE_REPORT")
	if path == "" {
		return
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Errorf("marshal report: %v", err)
		return
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Errorf("write report: %v", err)
	}
}

// probeSpec returns the probe's collection spec, compiling testdata/probe.c
// unless VLANPROBE_OBJ names a prebuilt object.
func probeSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	obj := os.Getenv("VLANPROBE_OBJ")
	if obj == "" {
		cc := os.Getenv("BPF2GO_CC")
		if cc == "" {
			cc = "clang"
		}
		if _, err := exec.LookPath(cc); err != nil {
			t.Skipf("no %s to compile testdata/probe.c and VLANPROBE_OBJ unset", cc)
		}
		obj = filepath.Join(t.TempDir(), "probe.o")
		out, err := exec.CommandContext(t.Context(), cc, "-O2", "-g", "-Wall", "-target", "bpf",
			"-idirafter", "/usr/include/x86_64-linux-gnu", "-idirafter", "/usr/include/aarch64-linux-gnu",
			"-c", "testdata/probe.c", "-o", obj).CombinedOutput()
		if err != nil {
			t.Fatalf("compile probe.c: %v\n%s", err, out)
		}
	}
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load probe spec: %v", err)
	}
	return spec
}

// probe is one loaded copy of the probe collection, owned by one namespace so
// that recorded ifindexes are unambiguous.
type probe struct {
	spec  *ebpf.CollectionSpec
	coll  *ebpf.Collection
	links []link.Link
}

func loadProbe(t *testing.T, spec *ebpf.CollectionSpec) *probe {
	t.Helper()
	s := spec.Copy()
	delete(s.Programs, "xdp_observe_meta") // device-bound; loaded per device
	coll, err := ebpf.NewCollection(s)
	if err != nil {
		t.Fatalf("load probe collection: %v", err)
	}
	p := &probe{spec: spec, coll: coll}
	t.Cleanup(func() { p.detach(); coll.Close() })
	return p
}

func (p *probe) detach() {
	for _, l := range p.links {
		_ = l.Close()
	}
	p.links = nil
}

func (p *probe) reset(t *testing.T) {
	t.Helper()
	p.detach()
	m := p.coll.Maps["observations"]
	var k obsKey
	var keys []obsKey
	it := m.Iterate()
	var v uint64
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, k := range keys {
		_ = m.Delete(k)
	}
	if err := p.coll.Maps["redirect_cfg"].Put(uint32(0), uint32(0)); err != nil {
		t.Fatalf("reset redirect_cfg: %v", err)
	}
}

func xdpFlags(mode string) link.XDPAttachFlags {
	if mode == modeNative {
		return link.XDPDriverMode
	}
	return link.XDPGenericMode
}

// attachXDP must run inside the namespace that owns ifindex.
func (p *probe) attachXDP(prog string, ifindex int, mode string) error {
	l, err := link.AttachXDP(link.XDPOptions{Program: p.coll.Programs[prog], Interface: ifindex, Flags: xdpFlags(mode)})
	if err != nil {
		return err
	}
	p.links = append(p.links, l)
	return nil
}

// attachMeta loads xdp_observe_meta bound to ifindex, sharing the
// observations map, and attaches it.
func (p *probe) attachMeta(ifindex int, mode string) error {
	s := p.spec.Copy()
	for name := range s.Programs {
		if name != "xdp_observe_meta" {
			delete(s.Programs, name)
		}
	}
	ps := s.Programs["xdp_observe_meta"]
	ps.Ifindex = uint32(ifindex)
	ps.Flags |= bpfFXDPDevBoundOnly
	coll, err := ebpf.NewCollectionWithOptions(s, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{"observations": p.coll.Maps["observations"]},
	})
	if err != nil {
		return fmt.Errorf("load device-bound program: %w", err)
	}
	defer coll.Close()
	l, err := link.AttachXDP(link.XDPOptions{
		Program: coll.Programs["xdp_observe_meta"], Interface: ifindex, Flags: xdpFlags(mode),
	})
	if err != nil {
		return err
	}
	p.links = append(p.links, l)
	return nil
}

func (p *probe) attachTC(t *testing.T, prog string, ifindex int) {
	t.Helper()
	l, err := link.AttachTCX(link.TCXOptions{
		Program: p.coll.Programs[prog], Interface: ifindex, Attach: ebpf.AttachTCXIngress,
	})
	if err != nil {
		t.Fatalf("attach %s to ifindex %d: %v", prog, ifindex, err)
	}
	p.links = append(p.links, l)
}

var hookNames = map[uint32]string{
	hookXDP: hookXDPName, hookTC: "tc-ingress", hookXDPMeta: "xdp+kfunc", hookXDPFib: "xdp-fib", hookTCFib: "tc-fib",
}

func tagString(proto, vid uint16) string {
	switch proto {
	case 0x8100:
		return fmt.Sprintf("802.1Q vid %d", vid)
	case 0x88a8:
		return fmt.Sprintf("802.1ad vid %d", vid)
	}
	return tagNone
}

// collect reads every observation, naming interfaces from names (ifindex to
// name within the probe's namespace).
func (p *probe) collect(t *testing.T, r *report, exp, c string, names map[uint32]string) {
	t.Helper()
	var k obsKey
	var v uint64
	var rows []Observation
	it := p.coll.Maps["observations"].Iterate()
	for it.Next(&k, &v) {
		o := Observation{Experiment: exp, Case: c, Hook: hookNames[k.Hook], Iface: names[k.Ifindex], Count: v}
		if o.Iface == "" {
			o.Iface = fmt.Sprintf("ifindex %d", k.Ifindex)
		}
		o.Wire = tagString(k.DataProto, k.DataVID)
		if o.Wire == tagNone {
			o.Wire = fmt.Sprintf("none (ethertype 0x%04x)", k.DataProto)
		} else {
			o.Wire += fmt.Sprintf(" (inner 0x%04x)", k.InnerProto)
		}
		switch k.MetaState {
		case 1:
			o.Meta = tagString(k.MetaProto, k.MetaVID)
		case 2:
			o.Meta = "kfunc error"
		default:
			o.Meta = tagNone
		}
		if k.FibRC >= 0 {
			o.Fib = fmt.Sprintf("rc %d ifindex %s", k.FibRC, names[k.FibIfindex])
		}
		rows = append(rows, o)
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate observations: %v", err)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Hook != b.Hook {
			return a.Hook < b.Hook
		}
		if a.Iface != b.Iface {
			return a.Iface < b.Iface
		}
		return a.Wire+a.Meta < b.Wire+b.Meta
	})
	for _, o := range rows {
		t.Logf("%-10s %-40s %-10s %-10s wire=%-36s meta=%-16s %s n=%d",
			exp, c, o.Hook, o.Iface, o.Wire, o.Meta, o.Fib, o.Count)
	}
	r.Observations = append(r.Observations, rows...)
}

// node is one network namespace with a lookup of its interfaces.
type node struct {
	ns ns.NetNS
}

func newNode(t *testing.T) *node {
	t.Helper()
	n, err := testutils.NewNS()
	if err != nil {
		t.Fatalf("new netns: %v", err)
	}
	t.Cleanup(func() { _ = n.Close(); _ = testutils.UnmountNS(n) })
	return &node{ns: n}
}

func (n *node) do(t *testing.T, f func() error) {
	t.Helper()
	if err := n.ns.Do(func(ns.NetNS) error { return f() }); err != nil {
		t.Fatal(err)
	}
}

func (n *node) ifindex(t *testing.T, name string) int {
	t.Helper()
	var idx int
	n.do(t, func() error {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		idx = l.Attrs().Index
		return nil
	})
	return idx
}

func (n *node) names(t *testing.T) map[uint32]string {
	t.Helper()
	m := map[uint32]string{}
	n.do(t, func() error {
		links, err := netlink.LinkList()
		if err != nil {
			return err
		}
		for _, l := range links {
			m[uint32(l.Attrs().Index)] = l.Attrs().Name
		}
		return nil
	})
	return m
}

func (n *node) sysctl(t *testing.T, key, val string) {
	t.Helper()
	n.do(t, func() error {
		return os.WriteFile("/proc/sys/"+strings.ReplaceAll(key, ".", "/"), []byte(val), 0o644)
	})
}

func (n *node) features(t *testing.T, iface string, cfg map[string]bool) {
	t.Helper()
	n.do(t, func() error {
		e, err := ethtool.NewEthtool()
		if err != nil {
			return err
		}
		defer e.Close()
		if err := e.Change(iface, cfg); err != nil {
			return fmt.Errorf("ethtool %s %v: %w", iface, cfg, err)
		}
		return nil
	})
}

func addAddr(l netlink.Link, cidr string) error {
	a, err := netlink.ParseAddr(cidr)
	if err != nil {
		return err
	}
	return netlink.AddrAdd(l, a)
}

// vethPair creates a veth with one end in each namespace.
func vethPair(t *testing.T, a *node, aName string, b *node, bName string) {
	t.Helper()
	a.do(t, func() error {
		v := &netlink.Veth{
			LinkAttrs:     netlink.LinkAttrs{Name: aName, MTU: 1500},
			PeerName:      bName,
			PeerNamespace: netlink.NsFd(int(b.ns.Fd())),
		}
		return netlink.LinkAdd(v)
	})
}

func up(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(l)
}

func mkBond(name string, members ...string) error {
	b := netlink.NewLinkBond(netlink.LinkAttrs{Name: name, MTU: 1500})
	b.Mode = netlink.BOND_MODE_802_3AD
	b.Miimon = 100
	b.LacpRate = netlink.BOND_LACP_RATE_FAST
	b.XmitHashPolicy = netlink.BOND_XMIT_HASH_POLICY_LAYER3_4
	if err := netlink.LinkAdd(b); err != nil {
		return fmt.Errorf("add bond %s: %w", name, err)
	}
	bl, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	for _, m := range members {
		ml, err := netlink.LinkByName(m)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetDown(ml); err != nil {
			return err
		}
		if err := netlink.LinkSetMasterByIndex(ml, bl.Attrs().Index); err != nil {
			return fmt.Errorf("enslave %s: %w", m, err)
		}
		if err := netlink.LinkSetUp(ml); err != nil {
			return err
		}
	}
	return netlink.LinkSetUp(bl)
}

func mkVLAN(parent string, vid int, proto netlink.VlanProtocol, cidr string) error {
	pl, err := netlink.LinkByName(parent)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s.%d", parent, vid)
	v := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: pl.Attrs().Index}, VlanId: vid, VlanProtocol: proto,
	}
	if err := netlink.LinkAdd(v); err != nil {
		return fmt.Errorf("add vlan %s: %w", name, err)
	}
	if cidr != "" {
		if err := addAddr(v, cidr); err != nil {
			return err
		}
	}
	return up(name)
}

// pairTopo is the two-node transport segment: A plays the external router or
// the far fabric node, B the Galactic node. Each side's parent carries an
// untagged address and VLANs 101 and 202 on top.
type pairTopo struct {
	kind             string // kindNIC or kindBond
	a, b             *node
	aParent, bParent string
	aPhys, bPhys     []string // the veths: the parent itself, or the bond's members
}

func newPair(t *testing.T, kind string) *pairTopo {
	t.Helper()
	p := &pairTopo{kind: kind, a: newNode(t), b: newNode(t)}
	switch kind {
	case kindNIC:
		vethPair(t, p.a, "a0", p.b, "b0")
		p.aParent, p.bParent = "a0", "b0"
		p.aPhys, p.bPhys = []string{"a0"}, []string{"b0"}
	case kindBond:
		vethPair(t, p.a, "a0", p.b, "b0")
		vethPair(t, p.a, "a1", p.b, "b1")
		p.aParent, p.bParent = "abond", "bbond"
		p.aPhys, p.bPhys = []string{"a0", "a1"}, []string{"b0", "b1"}
	default:
		t.Fatalf("unknown parent kind %q", kind)
	}
	for _, side := range []struct {
		n      *node
		parent string
		phys   []string
		host   int
	}{{p.a, p.aParent, p.aPhys, 1}, {p.b, p.bParent, p.bPhys, 2}} {
		side.n.do(t, func() error {
			_ = up("lo")
			if kind == kindBond {
				if err := mkBond(side.parent, side.phys...); err != nil {
					return err
				}
			} else if err := up(side.parent); err != nil {
				return err
			}
			pl, err := netlink.LinkByName(side.parent)
			if err != nil {
				return err
			}
			if err := addAddr(pl, fmt.Sprintf("10.0.0.%d/24", side.host)); err != nil {
				return err
			}
			pubAddr := fmt.Sprintf("10.101.0.%d/24", side.host)
			if err := mkVLAN(side.parent, vidPublic, netlink.VLAN_PROTOCOL_8021Q, pubAddr); err != nil {
				return err
			}
			return mkVLAN(side.parent, vidFabric, netlink.VLAN_PROTOCOL_8021Q, fmt.Sprintf("10.202.0.%d/24", side.host))
		})
		side.n.sysctl(t, "net.ipv4.conf.all.rp_filter", "0")
		side.n.sysctl(t, "net.ipv4.conf.default.rp_filter", "0")
		for _, ph := range side.phys {
			// GRO lets a veth receive frames a peer's native XDP program
			// redirected to it without an XDP program of its own.
			side.n.features(t, ph, map[string]bool{featGRO: true})
		}
	}
	p.waitReady(t)
	return p
}

// waitReady waits until untagged traffic crosses the segment, which for a
// bond means LACP has converged.
func (p *pairTopo) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if n := sendUDP(t, p.a, p.b, "10.0.0.1", "10.0.0.2", 3); n > 0 {
			return
		}
	}
	t.Fatalf("%s segment never passed untagged traffic", p.kind)
}

var nextPort = 20000

// sendUDP sends n datagrams from src (in node from) to dst (in node to) and
// returns how many the listener on dst received.
func sendUDP(t *testing.T, from, to *node, src, dst string, n int) int {
	const wait = 300 * time.Millisecond
	t.Helper()
	nextPort++
	port := nextPort
	var conn *net.UDPConn
	to.do(t, func() error {
		var err error
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(dst), Port: port})
		return err
	})
	defer func() { _ = conn.Close() }()
	got := make(chan int, 1)
	go func() {
		buf := make([]byte, 2048)
		c := 0
		_ = conn.SetReadDeadline(time.Now().Add(wait + time.Duration(n)*20*time.Millisecond + time.Second))
		for {
			if _, _, err := conn.ReadFromUDP(buf); err != nil {
				break
			}
			c++
		}
		got <- c
	}()
	from.do(t, func() error {
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(src)}, &net.UDPAddr{IP: net.ParseIP(dst), Port: port})
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		// The first datagram triggers ARP; give it time to resolve so the
		// counted ones are not queued behind it.
		_, _ = c.Write([]byte("warmup"))
		time.Sleep(wait)
		for i := range n {
			_, _ = fmt.Fprintf(c, "probe-%d", i)
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	})
	c := <-got
	if c > 0 {
		c-- // the warmup
	}
	return c
}

func kernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func errString(err error) string {
	if err == nil {
		return "ok"
	}
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return "verifier: " + strings.SplitN(ve.Error(), "\n", 2)[0]
	}
	return "error: " + err.Error()
}

// TestVLANTransportProbe runs every experiment and writes one report. The
// assertions are positive controls only: the characterization itself records
// whatever the kernel does.
func TestVLANTransportProbe(t *testing.T) {
	requireRoot(t)
	spec := probeSpec(t)
	r := &report{Kernel: kernelRelease()}
	t.Cleanup(func() { r.write(t) })
	t.Logf("kernel %s", r.Kernel)

	for _, kind := range []string{kindNIC, kindBond} {
		t.Run(kind, func(t *testing.T) {
			p := newPair(t, kind)
			attachMatrix(t, r, p, spec)
			tagLocation(t, r, p, spec)
		})
	}
	t.Run("redirect", func(t *testing.T) {
		for _, kind := range []string{kindNIC, kindBond} {
			redirects(t, r, kind, spec)
		}
	})
	t.Run("invalid", func(t *testing.T) { invalidVLANs(t, r) })
}

// attachMatrix answers Q1: which XDP attach modes each kind of interface
// accepts, and what the native-support gate Galactic uses reports for it.
func attachMatrix(t *testing.T, r *report, p *pairTopo, spec *ebpf.CollectionSpec) {
	pr := loadProbe(t, spec)
	targets := []string{p.bParent, fmt.Sprintf("%s.%d", p.bParent, vidPublic)}
	if p.kind == kindBond {
		targets = append(targets, p.bPhys[0])
	}
	for _, iface := range targets {
		var gate string
		p.b.do(t, func() error {
			ok, err := edgepreflight.InterfaceXDPFn(iface)
			switch {
			case err != nil:
				gate = "unknown: " + err.Error()
			case ok:
				gate = "supported"
			default:
				gate = "not supported (Galactic refuses native attach)"
			}
			return nil
		})
		r.outcome(t, "Q1", p.kind, iface+" native XDP feature", gate)
		idx := p.b.ifindex(t, iface)
		for _, mode := range []string{modeNative, modeGeneric} {
			var err error
			p.b.do(t, func() error { err = pr.attachXDP("xdp_observe", idx, mode); return nil })
			r.outcome(t, "Q1", p.kind, iface+" attach "+mode, errString(err))
			p.b.do(t, func() error { pr.detach(); return nil })
		}
		for _, mode := range []string{modeNative, modeGeneric} {
			var err error
			p.b.do(t, func() error { err = pr.attachMeta(idx, mode); return nil })
			r.outcome(t, "Q1", p.kind, iface+" attach device-bound "+mode, errString(err))
			p.b.do(t, func() error { pr.detach(); return nil })
		}
	}
}

type offload struct {
	name string
	aTx  bool // sender's transmit VLAN offload
	bRx  bool // receiver's receive VLAN offload
}

var offloads = []offload{
	{"tx-on/rx-on", true, true},
	{"tx-off/rx-on", false, true},
	{"tx-on/rx-off", true, false},
	{"tx-off/rx-off", false, false},
}

// tagLocation answers Q2 and Q3: for each XDP mode and offload setting, where
// the tag is at XDP on the physical interface, at tc on the physical
// interface, the bond and each VLAN, and whether XDP_PASS still delivers to
// the right VLAN netdevice. VLANs 101 and 202 share the parent throughout.
func tagLocation(t *testing.T, r *report, p *pairTopo, spec *ebpf.CollectionSpec) {
	pr := loadProbe(t, spec)
	names := p.b.names(t)
	for _, mode := range []string{modeNative, modeGeneric} {
		for _, off := range offloads {
			c := fmt.Sprintf("%s %s %s", p.kind, mode, off.name)
			for _, ph := range p.aPhys {
				p.a.features(t, ph, map[string]bool{featTxVLAN: off.aTx})
			}
			for _, ph := range p.bPhys {
				p.b.features(t, ph, map[string]bool{featRxVLAN: off.bRx})
			}
			pr.reset(t)
			ok := true
			p.b.do(t, func() error {
				for _, ph := range p.bPhys {
					idx := p.b.ifindexInside(ph)
					if err := pr.attachXDP("xdp_observe", idx, mode); err != nil {
						r.outcome(t, "Q2", c, ph+" attach xdp", errString(err))
						ok = false
					}
				}
				return nil
			})
			tcTargets := append([]string{}, p.bPhys...)
			if p.kind == kindBond {
				tcTargets = append(tcTargets, p.bParent)
			}
			tcTargets = append(tcTargets, fmt.Sprintf("%s.%d", p.bParent, vidPublic), fmt.Sprintf("%s.%d", p.bParent, vidFabric))
			for _, iface := range tcTargets {
				idx := p.b.ifindex(t, iface)
				p.b.do(t, func() error { pr.attachTC(t, "tc_observe", idx); return nil })
			}
			if !ok {
				continue
			}
			got101 := sendUDP(t, p.a, p.b, "10.101.0.1", "10.101.0.2", 10)
			got202 := sendUDP(t, p.a, p.b, "10.202.0.1", "10.202.0.2", 10)
			gotUn := sendUDP(t, p.a, p.b, "10.0.0.1", "10.0.0.2", 10)
			r.outcome(t, "Q2", c, "delivered to VLAN 101 / 202 / untagged",
				fmt.Sprintf("%d/10, %d/10, %d/10", got101, got202, gotUn))
			if gotUn == 0 {
				t.Errorf("%s: untagged positive control delivered nothing", c)
			}
			pr.collect(t, r, "Q2/Q3", c, names)
			p.b.do(t, func() error { pr.detach(); return nil })
		}
	}
	// Device-bound kfunc read of the tag, native mode only, on the physical
	// interfaces with default offloads.
	for _, ph := range p.aPhys {
		p.a.features(t, ph, map[string]bool{featTxVLAN: true})
	}
	for _, ph := range p.bPhys {
		p.b.features(t, ph, map[string]bool{featRxVLAN: true})
	}
	pr.reset(t)
	c := p.kind + " native kfunc tx-on/rx-on"
	attached := true
	for _, ph := range p.bPhys {
		idx := p.b.ifindex(t, ph)
		var err error
		p.b.do(t, func() error { err = pr.attachMeta(idx, modeNative); return nil })
		if err != nil {
			r.outcome(t, "Q3", c, ph+" attach device-bound", errString(err))
			attached = false
		}
	}
	if attached {
		got101 := sendUDP(t, p.a, p.b, "10.101.0.1", "10.101.0.2", 10)
		got202 := sendUDP(t, p.a, p.b, "10.202.0.1", "10.202.0.2", 10)
		r.outcome(t, "Q3", c, "delivered to VLAN 101 / 202", fmt.Sprintf("%d/10, %d/10", got101, got202))
		pr.collect(t, r, "Q3", c, names)
	}
	p.b.do(t, func() error { pr.detach(); return nil })
}

// snmp reads the namespace's IP, ICMP and UDP counters. /proc/net follows
// the process's namespace, so it reads through thread-self instead.
func (n *node) snmp(t *testing.T) map[string]int64 {
	t.Helper()
	m := map[string]int64{}
	n.do(t, func() error {
		for _, f := range []string{"snmp", "netstat"} {
			b, err := os.ReadFile("/proc/thread-self/net/" + f)
			if err != nil {
				return err
			}
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			for i := 0; i+1 < len(lines); i += 2 {
				h, v := strings.Fields(lines[i]), strings.Fields(lines[i+1])
				for j := 1; j < len(h) && j < len(v); j++ {
					var x int64
					_, _ = fmt.Sscan(v[j], &x)
					m[strings.TrimSuffix(h[0], ":")+"."+h[j]] = x
				}
			}
		}
		return nil
	})
	return m
}

// snmpDelta lists the drop and error counters that rose.
func snmpDelta(before, after map[string]int64) string {
	var out []string
	for k, v := range after {
		lk := strings.ToLower(k)
		if !strings.Contains(lk, "err") && !strings.Contains(lk, "discard") && !strings.Contains(lk, "drop") &&
			!strings.Contains(lk, "noroutes") && !strings.Contains(lk, "martian") && !strings.Contains(lk, "rpfilter") {
			continue
		}
		if d := v - before[k]; d > 0 {
			out = append(out, fmt.Sprintf("%s+%d", k, d))
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func (n *node) ifindexInside(name string) int {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return 0
	}
	return l.Attrs().Index
}

// redirects answers Q4 and Q5. A third namespace S sends untagged IPv4 into
// B on bs0. B routes the destination through its fabric VLAN (parent.202)
// toward A. A probe on bs0 looks the destination up with bpf_fib_lookup and
// redirects to the FIB result, or to the parent instead, from XDP (native or
// generic) or tc. A's tc probe on its physical interfaces shows what reached
// the wire, and a listener on A shows whether it was delivered.
func redirects(t *testing.T, r *report, kind string, spec *ebpf.CollectionSpec) {
	p := newPair(t, kind)
	s := newNode(t)
	vethPair(t, s, "s0", p.b, "bs0")
	s.do(t, func() error {
		_ = up("lo")
		l, err := netlink.LinkByName("s0")
		if err != nil {
			return err
		}
		if err := addAddr(l, "10.50.0.1/24"); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(l); err != nil {
			return err
		}
		_, dst, _ := net.ParseCIDR("10.99.0.0/24")
		return netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Gw: net.ParseIP("10.50.0.2")})
	})
	fabricVLAN := fmt.Sprintf("%s.%d", p.bParent, vidFabric)
	var aMAC net.HardwareAddr
	p.a.do(t, func() error {
		d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dst0"}}
		if err := netlink.LinkAdd(d); err != nil {
			return err
		}
		if err := addAddr(d, "10.99.0.1/32"); err != nil {
			return err
		}
		pl, err := netlink.LinkByName(fmt.Sprintf("%s.%d", p.aParent, vidFabric))
		if err != nil {
			return err
		}
		aMAC = pl.Attrs().HardwareAddr
		return up("dst0")
	})
	p.b.sysctl(t, "net.ipv4.ip_forward", "1")
	p.b.do(t, func() error {
		l, err := netlink.LinkByName("bs0")
		if err != nil {
			return err
		}
		if err := addAddr(l, "10.50.0.2/24"); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(l); err != nil {
			return err
		}
		vl, err := netlink.LinkByName(fabricVLAN)
		if err != nil {
			return err
		}
		_, dst, _ := net.ParseCIDR("10.99.0.0/24")
		route := &netlink.Route{LinkIndex: vl.Attrs().Index, Dst: dst, Gw: net.ParseIP("10.202.0.1")}
		if err := netlink.RouteAdd(route); err != nil {
			return err
		}
		// A warm neighbour, so the lookup returns success rather than NO_NEIGH.
		return netlink.NeighAdd(&netlink.Neigh{LinkIndex: vl.Attrs().Index, IP: net.ParseIP("10.202.0.1"),
			HardwareAddr: aMAC, State: netlink.NUD_PERMANENT, Family: netlink.FAMILY_V4})
	})
	// S fills in its UDP checksums itself. With transmit checksum offload a
	// veth hands B a frame whose checksum is still partial, which a native
	// XDP redirect forwards as is and the receiver then rejects.
	s.features(t, "s0", map[string]bool{featGRO: true, "tx-checksum-ip-generic": false})
	p.b.features(t, "bs0", map[string]bool{featGRO: true})

	bp := loadProbe(t, spec)
	ap := loadProbe(t, spec)
	bNames, aNames := p.b.names(t), p.a.names(t)
	bs0 := p.b.ifindex(t, "bs0")
	parentIdx := p.b.ifindex(t, p.bParent)

	type rc struct {
		hook, mode, target string
	}
	cases := []rc{
		{hookXDPName, modeNative, targetFIB}, {hookXDPName, modeGeneric, targetFIB},
		{hookXDPName, modeNative, targetParent}, {hookXDPName, modeGeneric, targetParent},
		{"tc", "", targetFIB}, {"tc", "", targetParent},
	}
	for _, txOn := range []bool{true, false} {
		for _, ph := range p.bPhys {
			p.b.features(t, ph, map[string]bool{featTxVLAN: txOn})
		}
		for _, ph := range p.aPhys {
			p.a.features(t, ph, map[string]bool{featRxVLAN: false})
		}
		for _, cs := range cases {
			c := fmt.Sprintf("%s %s %s->%s B tx-vlan %v", kind, cs.hook, cs.mode, cs.target, txOn)
			bp.reset(t)
			ap.reset(t)
			if cs.target == targetParent {
				if err := bp.coll.Maps["redirect_cfg"].Put(uint32(0), uint32(parentIdx)); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			p.b.do(t, func() error {
				if cs.hook == hookXDPName {
					err = bp.attachXDP("xdp_fib_redirect", bs0, cs.mode)
				} else {
					bp.attachTC(t, "tc_fib_redirect", bs0)
				}
				return nil
			})
			if err != nil {
				r.outcome(t, "Q4/Q5", c, "attach", errString(err))
				continue
			}
			for _, ph := range p.aPhys {
				idx := p.a.ifindex(t, ph)
				p.a.do(t, func() error { ap.attachTC(t, "tc_observe", idx); return nil })
			}
			before := p.a.snmp(t)
			got := sendUDP(t, s, p.a, "10.50.0.1", "10.99.0.1", 10)
			r.outcome(t, "Q4/Q5", c, "delivered at A", fmt.Sprintf("%d/10", got))
			if d := snmpDelta(before, p.a.snmp(t)); d != "" {
				r.outcome(t, "Q4/Q5", c, "A stack counters", d)
			}
			bp.collect(t, r, "Q4/Q5 B", c, bNames)
			ap.collect(t, r, "Q4/Q5 A", c, aNames)
			p.b.do(t, func() error { bp.detach(); return nil })
			p.a.do(t, func() error { ap.detach(); return nil })
		}
	}
}

// invalidVLANs records what the kernel lets infrastructure create for the
// contract's rejected cases (section 5): VLAN ID 0 and 4095, an 802.1ad VLAN,
// and a VLAN stacked on a VLAN. Each exists only so later validation work
// (#1404) knows which cases reach Galactic at all.
func invalidVLANs(t *testing.T, r *report) {
	n := newNode(t)
	n.do(t, func() error {
		d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "p0"}}
		if err := netlink.LinkAdd(d); err != nil {
			return err
		}
		if err := up("p0"); err != nil {
			return err
		}
		for _, c := range []struct {
			name  string
			vid   int
			proto netlink.VlanProtocol
			on    string
		}{
			{"vid 0", 0, netlink.VLAN_PROTOCOL_8021Q, "p0"},
			{"vid 4095", 4095, netlink.VLAN_PROTOCOL_8021Q, "p0"},
			{"802.1ad", 300, netlink.VLAN_PROTOCOL_8021AD, "p0"},
			{"802.1Q on 802.1ad (stacked)", 301, netlink.VLAN_PROTOCOL_8021Q, "p0.300"},
		} {
			err := mkVLAN(c.on, c.vid, c.proto, "")
			r.outcome(t, "V18", "kernel", "create "+c.name, errString(err))
		}
		return nil
	})
}
