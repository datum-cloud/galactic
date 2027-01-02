// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package local

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/ebpf/localprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/ethfeat"
	"go.datum.net/galactic/internal/plumbing/intf"
)

// Filter names, one per Local program.
const (
	filterRx        = attach.LocalFilterPrefix + "rx"
	filterLinkRx    = attach.LocalFilterPrefix + "link_rx"
	filterPairRx    = attach.LocalFilterPrefix + "pair_rx"
	filterLinkGuard = attach.LocalFilterPrefix + "link_guard"
	// xdpPairNAPI names local_pair_napi, which is attached as XDP rather
	// than as a filter.
	xdpPairNAPI = "xdp_pair_napi"
)

// DefaultLinkMTU is the MTU of the links Local creates. A veth with a larger
// MTU than MaxNativeXDPVethMTU takes no native XDP program, which the NAT end
// of a pair needs (docs/worker/qualification.md).
const DefaultLinkMTU = 1500

// MaxNativeXDPVethMTU is the largest MTU, in bytes, at which a veth takes a
// native XDP program. The dispatcher's programs are not multi-buffer, so the
// kernel refuses one above this (about 3500; the lab measured it with 9000).
const MaxNativeXDPVethMTU = 3500

// The ethtool features of a pair's tenant end. Checksum offload off makes the
// kernel finish a partial checksum, and segment a GSO packet, before the
// packet crosses to the NAT end, whose XDP program rewrites addresses as if
// the checksum were complete. GRO on lets the tenant end receive what the NAT
// end's native XDP_REDIRECT sends it.
var tenantFeatures = map[string]bool{featureTxChecksum: false, featureGRO: true}

// ethtool feature names.
const (
	featureTxChecksum = "tx-checksum-ip-generic"
	featureGRO        = "rx-gro"
)

// Link types, as netlink reports them.
const (
	linkVeth   = "veth"
	linkBond   = "bond"
	linkVLAN   = "vlan"
	linkTunTap = "tuntap"
	linkVRF    = "vrf"
)

// errDirty stops a dry run at the first change it would make.
var errDirty = errors.New("local: the host differs from desired")

// dirtyError is errDirty naming the change a dry run stopped at. planned
// marks a change that follows from desired state, such as a device that
// became a receiver, rather than from host state changing under Worker.
type dirtyError struct {
	detail  string
	planned bool
}

func (e *dirtyError) Error() string { return errDirty.Error() + ": " + e.detail }

func (e *dirtyError) Is(target error) bool { return target == errDirty }

// dirty returns errDirty naming the change a dry run stopped at.
func dirty(format string, args ...any) error {
	return &dirtyError{detail: fmt.Sprintf(format, args...)}
}

// dirtyDetail returns the change err names, or "" for a bare errDirty, and
// whether the change was planned rather than drift.
func dirtyDetail(err error) (string, bool) {
	if d, ok := errors.AsType[*dirtyError](err); ok {
		return d.detail, d.planned
	}
	return "", false
}

// Kernel is the Local module's host access, in the calling thread's network
// namespace, which must be the host's.
type Kernel struct {
	// PinDir is the bpffs directory of the pinned uSID maps.
	PinDir string
	// LocalPinDir is the bpffs directory of the Local maps.
	LocalPinDir string
	// DispatchDir is the XDP dispatcher's pin directory.
	DispatchDir string
	// TCXAhead reports the first tcx ingress program on an interface, which
	// runs before local_rx; nil means attach.TCXIngressAhead.
	TCXAhead func(ifindex int) (ebpf.ProgramID, string, error)
	// Pods opens a routed link owner's pod network namespace.
	Pods PodNetns
	// LinkMTU is the MTU of the links Local creates; DefaultLinkMTU when 0.
	LinkMTU int
	// Shards is egress_local_shard, or nil when the uSID datapath has none.
	Shards LocalShards
	// NodeLocator returns this node's SRv6 locator, its Block and Node-ID,
	// or the invalid prefix while it has none. The source SID a routed
	// link's egress datapath encapsulates from is derived from it; when it
	// is nil, Local uses the one node_src_addr_table already holds.
	NodeLocator func() (netip.Prefix, error)
	// edge is the edge-link host access; the pinned maps under PinDir when
	// nil.
	edge edgeHost

	mu      sync.Mutex
	objs    *localprog.Objects
	loadErr error
	routes  *egressroutemap.EgressRouteTable
	rclose  interface{ Close() error }
	progIDs map[string]ebpf.ProgramID
	// blockers are, by routed link host end ifindex, the program that
	// stayed ahead of the guard when Local last moved it to the head.
	blockers map[int]ebpf.ProgramID
	// receivers are the devices local_rx was last attached to.
	receivers map[string]struct{}
	// swept is set once a stale local_rx left by an earlier Worker on a
	// device that is no longer a receiver has been looked for.
	swept bool
	// refill is set when, as the Kernel loaded, a Local filter on the host
	// ran a program that reads a Local map this build replaced. Until the
	// Worker settles, or holdUntil passes, Local leaves running programs in
	// place (holding).
	refill, settled bool
	holdUntil       time.Time
	// Log reports the hold; slog.Default() when nil.
	Log *slog.Logger
	// now is the clock; time.Now when nil.
	now func() time.Time
	// ifindexVRF and nodeSrc are galactic-cni's pinned
	// ifindex_vrf_table and node_src_addr_table, for a pair's tenant SID.
	ifindexVRF, nodeSrc *ebpf.Map
}

// Close releases the Kernel's descriptors. Pinned maps and filters stay.
func (k *Kernel) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var errs []error
	if k.objs != nil {
		errs = append(errs, k.objs.Close())
		k.objs = nil
	}
	if k.rclose != nil {
		errs = append(errs, k.rclose.Close())
		k.rclose, k.routes = nil, nil
	}
	for _, m := range []*ebpf.Map{k.ifindexVRF, k.nodeSrc} {
		if m != nil {
			errs = append(errs, m.Close())
		}
	}
	k.ifindexVRF, k.nodeSrc = nil, nil
	return errors.Join(errs...)
}

// edgeHost returns the edge-link host access.
func (k *Kernel) edgeHost() edgeHost {
	if k.edge != nil {
		return k.edge
	}
	return pinnedEdgeHost{pinDir: k.PinDir}
}

func (k *Kernel) mtu() int {
	if k.LinkMTU > 0 {
		return k.LinkMTU
	}
	return DefaultLinkMTU
}

// open loads the Local programs and opens egress_route_table on first use,
// and again after a failure.
func (k *Kernel) open() (*localprog.Objects, *egressroutemap.EgressRouteTable, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.objs == nil {
		objs, err := localprog.Load(k.PinDir, k.LocalPinDir)
		if err != nil {
			k.loadErr = err
			return nil, nil, err
		}
		ids := map[string]ebpf.ProgramID{}
		for name, p := range map[string]*ebpf.Program{filterRx: objs.Programs.Rx, filterLinkRx: objs.Programs.LinkRx,
			filterPairRx: objs.Programs.PairRx, filterLinkGuard: objs.Programs.LinkGuard,
			xdpPairNAPI: objs.Programs.PairNAPI} {
			info, err := p.Info()
			if err != nil {
				_ = objs.Close()
				return nil, nil, fmt.Errorf("local: read program %s: %w", name, err)
			}
			id, _ := info.ID()
			ids[name] = id
		}
		k.objs, k.progIDs, k.loadErr = objs, ids, nil
		k.noteRefill(ids)
	}
	if k.routes == nil {
		t, c, err := egressroutemap.OpenPinnedEgressRouteTable(k.PinDir)
		if err != nil {
			return nil, nil, err
		}
		k.routes, k.rclose = t, c
	}
	return k.objs, k.routes, nil
}

// loadReason is the status reason for a Local load failure: a pinned map
// whose layout this build changed is a mismatch, and anything else leaves
// the datapath not loaded.
func loadReason(err error) string {
	if errors.Is(err, localprog.ErrDatapathMismatch) {
		return workerv1alpha1.ReasonDatapathMismatch
	}
	return workerv1alpha1.ReasonDatapathNotLoaded
}

// Loaded returns nil when the Local programs are loaded.
func (k *Kernel) Loaded() error {
	_, _, err := k.open()
	return err
}

func (k *Kernel) program(name string) *ebpf.Program {
	switch name {
	case filterRx:
		return k.objs.Programs.Rx
	case filterLinkRx:
		return k.objs.Programs.LinkRx
	case filterPairRx:
		return k.objs.Programs.PairRx
	default:
		return k.objs.Programs.LinkGuard
	}
}

// tcxAhead is TCXAhead, or attach.TCXIngressAhead when it is nil.
func (k *Kernel) tcxAhead(ifindex int) (ebpf.ProgramID, string, error) {
	if k.TCXAhead != nil {
		return k.TCXAhead(ifindex)
	}
	return attach.TCXIngressAhead(ifindex)
}

// filterCurrent reports whether ifindex carries the Local filter name with
// the program this Kernel loaded.
func (k *Kernel) filterCurrent(ifindex int, name string) (bool, error) {
	got, id, ok, err := attach.LocalFilter(ifindex)
	if err != nil || !ok {
		return false, err
	}
	k.mu.Lock()
	want := k.progIDs[name]
	k.mu.Unlock()
	return got == name && id == want, nil
}

// localFilterFn is attach.LocalFilter; tests replace it.
var localFilterFn = attach.LocalFilter

// filterServing reports whether the Local filter name on ifindex forwards: it
// is current, or Local holds the running program back and it has that name. A
// held program still forwards, so serving checks must not read it as missing.
func (k *Kernel) filterServing(ifindex int, name string) (bool, error) {
	got, id, ok, err := localFilterFn(ifindex)
	if err != nil || !ok || got != name {
		return false, err
	}
	k.mu.Lock()
	want := k.progIDs[name]
	k.mu.Unlock()
	return id == want || k.holding(), nil
}

// ensureFilter attaches the Local filter name to link unless it is current.
func (k *Kernel) ensureFilter(link netlink.Link, name string, dry bool) error {
	ok, err := k.filterCurrent(link.Attrs().Index, name)
	if err != nil || ok {
		return err
	}
	// While a replaced Local map refills, the program already running keeps
	// the rows it was loaded with. Swapping it for this build's would send
	// every scope that has not reconciled yet through an empty map.
	if held, err := k.holdsFilter(link.Attrs().Index); err != nil || held {
		return err
	}
	if dry {
		err := dirty("filter %s is not current on %s", name, link.Attrs().Name)
		if d, ok := errors.AsType[*dirtyError](err); ok && k.refilled() {
			// Swapping in a program that was held back follows from the
			// refill, not from drift. A filter that is gone is drift.
			if _, _, running, lerr := attach.LocalFilter(link.Attrs().Index); lerr == nil && running {
				d.planned = true
			}
		}
		return err
	}
	if err := attach.AttachLocal(k.program(name), link.Attrs().Name, name); err != nil {
		return fmt.Errorf("local: attach %s to %s: %w", name, link.Attrs().Name, err)
	}
	return nil
}

// TableID returns vpc's host VRF table and ifindex, and false when the VRF
// does not exist.
func TableID(vpc string) (uint32, int, bool, error) {
	l, err := netlink.LinkByName(intf.GenerateInterfaceNameVRF(vpc))
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return 0, 0, false, nil
		}
		return 0, 0, false, fmt.Errorf("local: look up VRF of %s: %w", vpc, err)
	}
	v, ok := l.(*netlink.Vrf)
	if !ok {
		return 0, 0, false, fmt.Errorf("local: %s is not a VRF", l.Attrs().Name)
	}
	return v.Table, v.Attrs().Index, true, nil
}

// vpcForms returns vpc and every other spelling of the same VPC scope that
// a Local link's alias on the host uses, sorted.
func (k *Kernel) vpcForms(vpc string) ([]string, error) {
	h, err := readHost()
	if err != nil {
		return nil, err
	}
	forms := map[string]struct{}{vpc: {}}
	want := ownership.VPCScope(vpc)
	for _, l := range h.all {
		if v, _, ok := parseAlias(l.Attrs().Alias); ok && ownership.VPCScope(v) == want {
			forms[v] = struct{}{}
		}
	}
	return sortedKeys(forms), nil
}

// host is what one pass read of the links on the host.
type host struct {
	all    []netlink.Link
	byName map[string]netlink.Link
	byIdx  map[int]netlink.Link
}

func readHost() (*host, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("local: list links: %w", err)
	}
	h := &host{all: links, byName: map[string]netlink.Link{}, byIdx: map[int]netlink.Link{}}
	for _, l := range links {
		h.byName[l.Attrs().Name] = l
		h.byIdx[l.Attrs().Index] = l
	}
	return h, nil
}

// localLinks returns the Local links of vpc, by name: those marked for one
// of its claims, and unmarked ones named for it, which an interrupted
// creation left.
func (h *host) localLinks(vpc string) map[string]netlink.Link {
	out := map[string]netlink.Link{}
	prefix := intf.GenerateInterfaceNameLocal(vpc, "000", intf.LocalRolePairNAT)[:10]
	for _, l := range h.all {
		a, name := l.Attrs().Alias, l.Attrs().Name
		if !intf.IsLocalLinkName(name) {
			continue
		}
		if v, _, ok := parseAlias(a); (ok && v == vpc) || (a == "" && strings.HasPrefix(name, prefix)) {
			out[name] = l
		}
	}
	return out
}

// enslaved returns the links whose master is vrfIdx.
func (h *host) enslaved(vrfIdx int) []netlink.Link {
	var out []netlink.Link
	for _, l := range h.all {
		if vrfIdx != 0 && l.Attrs().MasterIndex == vrfIdx {
			out = append(out, l)
		}
	}
	return out
}

// pair is a pair as the host holds it.
type pair struct {
	tenant, nat netlink.Link
}

// readPair returns p's links when both exist, belong to p's claim and are
// each other's peer.
func (h *host) readPair(p pairWant) (pair, bool) {
	t, nat := h.byName[p.tenant], h.byName[p.nat]
	if t == nil || nat == nil || t.Type() != linkVeth || nat.Type() != linkVeth ||
		t.Attrs().Alias != alias(p.key) || nat.Attrs().Alias != alias(p.key) || !vethPeers(t, nat) {
		return pair{}, false
	}
	return pair{tenant: t, nat: nat}, true
}

// vethPeers reports whether veths a and b, both in this namespace, are each
// other's peer. A veth's IFLA_LINK is its peer's ifindex, and it carries
// IFLA_LINK_NETNSID only when the peer is in another namespace. Reading
// both from the link dump, rather than asking ethtool for the peer, keeps
// the answer to the one snapshot and needs no ioctl, which under load
// failed intermittently and made an existing pair look missing.
func vethPeers(a, b netlink.Link) bool {
	aa, ba := a.Attrs(), b.Attrs()
	return aa.NetNsID < 0 && ba.NetNsID < 0 && aa.ParentIndex == ba.Index && ba.ParentIndex == aa.Index
}

// collision returns an error when a link named name belongs to another claim
// than the one alias a names. A Local link with no alias is what an
// interrupted creation left, and is Local's to replace.
func (h *host) collision(name, a string) error {
	if l := h.byName[name]; l != nil && l.Attrs().Alias != a &&
		(l.Attrs().Alias != "" || !intf.IsLocalLinkName(name)) {
		return fmt.Errorf("local: link %s belongs to %q, not %q", name, l.Attrs().Alias, a)
	}
	return nil
}

// ensurePair makes p exist in the VPC's VRF vrfIdx, up, with the tenant end's
// features set.
func (k *Kernel) ensurePair(h *host, p pairWant, vrfIdx int, dry bool) (pair, error) {
	got, ok := h.readPair(p)
	if !ok {
		if dry {
			return pair{}, dirty("pair %s is missing", p.nat)
		}
		var err error
		if got, err = k.createPair(h, p); err != nil {
			return pair{}, err
		}
	}
	if err := enslave(got.tenant, vrfIdx, dry); err != nil {
		return got, err
	}
	if err := setUp(got.tenant, dry); err != nil {
		return got, err
	}
	if err := fix(dry, got.nat.Attrs().Flags&net.FlagUp == 0, func() error {
		if err := netlink.LinkSetUp(got.nat); err != nil {
			return fmt.Errorf("local: set %s up: %w", p.nat, err)
		}
		return nil
	}); err != nil {
		return got, err
	}
	if err := ensureFeatures(p.tenant, dry); err != nil {
		return got, err
	}
	if err := ensureForwarding(p.nat, dry); err != nil {
		return got, err
	}
	return got, k.ensurePairNAPI(got.tenant, dry)
}

// pairNAPICurrent reports whether l, a pair's tenant end, runs
// local_pair_napi in native mode.
func (k *Kernel) pairNAPICurrent(l netlink.Link) bool {
	xdp := l.Attrs().Xdp
	if xdp == nil || !xdp.Attached {
		return false
	}
	k.mu.Lock()
	want := k.progIDs[xdpPairNAPI]
	k.mu.Unlock()
	mode, ok := xdpmode.FromAttachMode(xdp.AttachMode)
	return ok && mode == xdpmode.Native && ebpf.ProgramID(xdp.ProgId) == want
}

// ensurePairNAPI attaches local_pair_napi to l, a pair's tenant end, in
// native mode: a veth receives what a native XDP_REDIRECT sends into its
// peer only while it runs NAPI, which GRO alone does not turn on on every
// kernel.
func (k *Kernel) ensurePairNAPI(l netlink.Link, dry bool) error {
	return fix(dry, !k.pairNAPICurrent(l), func() error {
		if err := netlink.LinkSetXdpFdWithFlags(l, k.objs.Programs.PairNAPI.FD(), nl.XDP_FLAGS_DRV_MODE); err != nil {
			return fmt.Errorf("local: attach XDP to %s: %w", l.Attrs().Name, err)
		}
		return nil
	})
}

// createPair creates p, replacing whatever is left of it.
func (k *Kernel) createPair(h *host, p pairWant) (pair, error) {
	for _, n := range []string{p.tenant, p.nat} {
		if err := h.collision(n, alias(p.key)); err != nil {
			return pair{}, err
		}
		if l := h.byName[n]; l != nil {
			if err := netlink.LinkDel(l); err != nil && !errors.Is(err, unix.ENODEV) {
				return pair{}, fmt.Errorf("local: delete incomplete pair link %s: %w", n, err)
			}
		}
	}
	// The kernel takes no alias when it creates a link, so both ends are
	// marked after; a failure before then removes the pair, and an unmarked
	// pair a crash left in between is Local's to replace (collision).
	v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: p.tenant, MTU: k.mtu()}, PeerName: p.nat}
	if err := netlink.LinkAdd(v); err != nil {
		return pair{}, fmt.Errorf("local: create pair %s/%s: %w", p.tenant, p.nat, err)
	}
	got, err := markPair(p)
	if err != nil {
		if l, lerr := netlink.LinkByName(p.tenant); lerr == nil {
			_ = netlink.LinkDel(l)
		}
		return pair{}, err
	}
	return got, nil
}

// markPair marks both ends of a new pair and returns them.
func markPair(p pairWant) (pair, error) {
	var got pair
	for _, n := range []string{p.tenant, p.nat} {
		l, err := netlink.LinkByName(n)
		if err != nil {
			return pair{}, fmt.Errorf("local: look up new pair link %s: %w", n, err)
		}
		if err := netlink.LinkSetAlias(l, alias(p.key)); err != nil {
			return pair{}, fmt.Errorf("local: mark pair link %s: %w", n, err)
		}
		if l, err = netlink.LinkByName(n); err != nil {
			return pair{}, err
		}
		if n == p.tenant {
			got.tenant = l
		} else {
			got.nat = l
		}
	}
	return got, nil
}

// ensureFeatures sets tenantFeatures on name.
func ensureFeatures(name string, dry bool) error {
	cur, err := ethfeat.Active(name)
	if err != nil {
		return fmt.Errorf("local: read features of %s: %w", name, err)
	}
	change := map[string]bool{}
	for f, want := range tenantFeatures {
		if have, ok := cur[f]; ok && have != want {
			change[f] = want
		}
	}
	if len(change) == 0 {
		return nil
	}
	if dry {
		have := map[string]bool{}
		for f := range change {
			have[f] = cur[f]
		}
		return dirty("offload features of %s differ: want %v, have %v", name, change, have)
	}
	if err := ethfeat.Change(name, change); err != nil {
		return fmt.Errorf("local: set features %v on %s: %w", change, name, err)
	}
	return nil
}

// routedLink is a routed link as the host holds it.
type routedLink struct {
	host netlink.Link
	// podIndex is the pod end's ifindex in the pod's namespace.
	podIndex int
}

// readRouted returns r's host end when it belongs to r's claim and its peer
// is in podNS.
func (h *host) readRouted(r routedWant, podNS netns.NsHandle) (routedLink, bool) {
	l := h.byName[r.host]
	if l == nil || l.Type() != linkVeth || l.Attrs().Alias != alias(r.key) {
		return routedLink{}, false
	}
	want, err := netlink.GetNetNsIdByFd(int(podNS))
	if err != nil || want < 0 || l.Attrs().NetNsID != want || l.Attrs().ParentIndex <= 0 {
		return routedLink{}, false
	}
	// IFLA_LINK is the pod end's ifindex in the pod's namespace.
	return routedLink{host: l, podIndex: l.Attrs().ParentIndex}, true
}

// setUpInPod marks the pod end name in podNS with a and sets it up. The pod
// configures everything else on it.
func setUpInPod(podNS netns.NsHandle, name, a string) error {
	nh, err := netlink.NewHandleAt(podNS)
	if err != nil {
		return fmt.Errorf("local: open the pod's netlink: %w", err)
	}
	defer nh.Close() //nolint:errcheck // our own descriptor
	l, err := nh.LinkByName(name)
	if err != nil {
		return fmt.Errorf("local: look up pod end %s: %w", name, err)
	}
	if err := nh.LinkSetAlias(l, a); err != nil {
		return fmt.Errorf("local: mark pod end %s: %w", name, err)
	}
	if err := nh.LinkSetUp(l); err != nil {
		return fmt.Errorf("local: set pod end %s up: %w", name, err)
	}
	return nil
}

func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// pairTenantOf returns the tenant end's name for a pair's NAT end name.
func pairTenantOf(nat string) string {
	if !strings.HasSuffix(nat, intf.LocalRolePairNAT) {
		return ""
	}
	return strings.TrimSuffix(nat, intf.LocalRolePairNAT) + intf.LocalRolePairTenant
}

func deleteRow(mp *ebpf.Map, idx uint32, dry bool) error {
	v, err := mp.LookupBytes(idx)
	if err != nil {
		return fmt.Errorf("local: read %s: %w", mp.String(), err)
	}
	if v == nil {
		return nil
	}
	if dry {
		return dirty("stale row %d in %s", idx, mp.String())
	}
	return ignoreMissing(mp.Delete(idx))
}

func ignoreMissing(err error) error {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func u32Keys(mp *ebpf.Map) ([]uint32, error) {
	var (
		key  uint32
		keys []uint32
	)
	val := make([]byte, mp.ValueSize())
	it := mp.Iterate()
	for it.Next(&key, val) {
		keys = append(keys, key)
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("local: read %s: %w", mp.String(), err)
	}
	return keys, nil
}

// purgeFlows deletes the local.tap flows of every interface with no lt_link
// row.
func (k *Kernel) purgeFlows() error {
	objs, _, err := k.open()
	if err != nil {
		return err
	}
	if k.holding() {
		// A recreated lt_link holds only the scopes reconciled so far; the
		// other scopes' flows are still live.
		return nil
	}
	links, err := u32Keys(objs.Maps.Link)
	if err != nil {
		return err
	}
	var (
		key  localprog.LocalLtFlowKey
		val  localprog.LocalLtFlowValue
		dead []localprog.LocalLtFlowKey
	)
	it := objs.Maps.Flow.Iterate()
	for it.Next(&key, &val) {
		if !slices.Contains(links, key.LinkIfindex) {
			dead = append(dead, key)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("local: read flows: %w", err)
	}
	for _, d := range dead {
		if err := ignoreMissing(objs.Maps.Flow.Delete(d)); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// receiver is one device local_rx runs on.
type receiver struct {
	name string
	idx  int
	// reply is the ifindex a recorded flow's replies leave through: the
	// bond for a bond member, which owns the node's address and routes,
	// and the device itself otherwise (lt_rx).
	reply int
	// slotErr is nil when a live public slot covers the device, or the
	// device it receives through.
	slotErr error
}

// receiverDevices returns the devices local_rx belongs on: each interface
// whose XDP dispatcher has the public role, a bond member included, so
// local_rx runs at that interface's tc ingress, before the bond hands the
// packet to its master. A cluster CNI attaches to a bond master through tcx,
// which the kernel runs before every clsact filter, and would keep local_rx
// from ever seeing the packet there (#1438). Where VLAN devices sit above the
// interface, or above its bond, they are the receivers instead, since native
// XDP takes no VLAN device and the dispatcher runs on the lower one
// (contract amendment).
func (k *Kernel) receiverDevices(h *host) ([]receiver, error) {
	in, err := xdpdispatch.Inspect(k.DispatchDir)
	if errors.Is(err, xdpdispatch.ErrNoDispatcher) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer in.Close() //nolint:errcheck // our own descriptors
	public, err := in.Interfaces(xdpdispatch.RolePublicLB)
	if err != nil {
		return nil, err
	}
	byIdx := map[int]*receiver{}
	for _, ifx := range public {
		l := h.byIdx[ifx]
		if l == nil {
			continue
		}
		slotErr := in.Claimed(ifx, xdpdispatch.SlotGatewayLB)
		lower := l
		if m := h.byIdx[l.Attrs().MasterIndex]; m != nil && m.Type() == linkBond {
			lower = m
		}
		var vlans []netlink.Link
		for _, c := range h.all {
			if c.Type() == linkVLAN && c.Attrs().ParentIndex == lower.Attrs().Index {
				vlans = append(vlans, c)
			}
		}
		if len(vlans) == 0 {
			vlans = []netlink.Link{l}
		}
		for _, d := range vlans {
			reply := d.Attrs().Index
			if d == l {
				reply = lower.Attrs().Index
			}
			r := byIdx[d.Attrs().Index]
			if r == nil {
				r = &receiver{name: d.Attrs().Name, idx: d.Attrs().Index, reply: reply, slotErr: slotErr}
				byIdx[d.Attrs().Index] = r
			} else if slotErr == nil {
				r.slotErr = nil
			}
		}
	}
	out := make([]receiver, 0, len(byIdx))
	for _, r := range byIdx {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b receiver) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// oversizedVeths returns the names of the veths a receiving device could be
// that take no native XDP program for their MTU: veths outside a VRF, not an
// end of a Local pair or another Galactic link, above MaxNativeXDPVethMTU.
func oversizedVeths(h *host) []string {
	var names []string
	for _, l := range h.all {
		a := l.Attrs()
		if l.Type() != linkVeth || a.MTU <= MaxNativeXDPVethMTU || attach.IsInternalLink(l) {
			continue
		}
		if m := h.byIdx[a.MasterIndex]; m != nil && m.Type() == linkVRF {
			continue
		}
		names = append(names, a.Name)
	}
	slices.Sort(names)
	return names
}

// mtuUnsupported returns why no receiving device has a dispatcher: the host
// attaches XDP natively and a veth that could receive is above
// MaxNativeXDPVethMTU. It returns "" when the host attaches in another mode,
// no dispatcher exists, or no such veth does.
func (k *Kernel) mtuUnsupported(h *host) string {
	names := oversizedVeths(h)
	if len(names) == 0 {
		return ""
	}
	in, err := xdpdispatch.Inspect(k.DispatchDir)
	if err != nil {
		return ""
	}
	defer in.Close() //nolint:errcheck // our own descriptors
	if mode, ok, err := in.HostMode(); err != nil || !ok || mode != xdpmode.Native {
		return ""
	}
	devs := make([]string, len(names))
	for i, n := range names {
		devs[i] = fmt.Sprintf("%s (MTU %d)", n, h.byName[n].Attrs().MTU)
	}
	return fmt.Sprintf("native XDP does not attach to a veth above %d bytes of MTU: %s",
		MaxNativeXDPVethMTU, strings.Join(devs, ", "))
}

// leftReceivers returns every device an earlier Worker may have left
// local_rx on: any outside a VRF, a bond member included, since one can be a
// receiving device.
func leftReceivers(h *host) map[string]struct{} {
	prev := map[string]struct{}{}
	for _, l := range h.all {
		if m := h.byIdx[l.Attrs().MasterIndex]; (m != nil && m.Type() == linkVRF) ||
			l.Type() == linkTunTap || l.Type() == linkVRF {
			continue
		}
		if name, _, ok, err := attach.LocalFilter(l.Attrs().Index); err == nil && ok && name == filterRx {
			prev[l.Attrs().Name] = struct{}{}
		}
	}
	return prev
}

// ensureReplyRow writes r's lt_rx row unless it is current.
func (k *Kernel) ensureReplyRow(m *ebpf.Map, r receiver, dry bool) error {
	key := uint32(r.idx) //nolint:gosec // an ifindex
	var cur localprog.LocalLtRxValue
	if err := m.Lookup(key, &cur); err == nil && int(cur.ReplyIfindex) == r.reply {
		return nil
	}
	if dry {
		return &dirtyError{detail: fmt.Sprintf("lt_rx row of %s is not current", r.name), planned: true}
	}
	v := localprog.LocalLtRxValue{ReplyIfindex: uint32(r.reply)} //nolint:gosec // an ifindex
	if err := m.Put(key, v); err != nil {
		return fmt.Errorf("write lt_rx row of %s: %w", r.name, err)
	}
	return nil
}

// pruneReplyRows deletes every lt_rx row but those of rs while want, and
// every row otherwise.
func (k *Kernel) pruneReplyRows(m *ebpf.Map, rs []receiver, want, dry bool) error {
	keep := map[uint32]bool{}
	if want {
		for _, r := range rs {
			keep[uint32(r.idx)] = true //nolint:gosec // an ifindex
		}
	}
	keys, err := u32Keys(m)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if keep[key] {
			continue
		}
		if dry {
			return &dirtyError{detail: fmt.Sprintf("lt_rx row of ifindex %d is stale", key), planned: true}
		}
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete lt_rx row of ifindex %d: %w", key, err)
		}
	}
	return nil
}

// ensureReceivers attaches local_rx to every receiving device when want, and
// removes it from every device it is on otherwise or that is no longer one.
// A TAP Local still authorizes keeps local_rx attached whatever want says:
// after a restart, a scope with no local.tap claim can be planned before the
// scopes that have one, and must not take local_rx away from them.
func (k *Kernel) ensureReceivers(want, dry bool) error {
	objs, _, err := k.open()
	if err != nil {
		return err
	}
	h, err := readHost()
	if err != nil {
		return err
	}
	if !want {
		taps, err := u32Keys(objs.Maps.Tap)
		if err != nil {
			return err
		}
		for _, idx := range taps {
			if h.byIdx[int(idx)] != nil {
				want = true
				break
			}
		}
	}
	// While a replaced map refills, lt_tap and lt_rx are incomplete: a
	// local_rx already running stays, and nothing is detached or pruned. A
	// receiver with no Local filter still gets one.
	hold := k.holding()
	if hold && !want {
		return nil
	}
	rs, err := k.receiverDevices(h)
	if err != nil {
		return err
	}
	k.mu.Lock()
	prev := k.receivers
	swept := k.swept
	k.mu.Unlock()
	if !swept {
		prev = leftReceivers(h)
	}
	now := map[string]struct{}{}
	for _, r := range rs {
		if !want {
			continue
		}
		now[r.name] = struct{}{}
		if !dry {
			// The reply row goes first: a local_rx swapped in with no row
			// for its device drops what it receives.
			if err := k.ensureReplyRow(objs.Maps.Rx, r, false); err != nil {
				return err
			}
		}
		if err := k.ensureFilter(h.byIdx[r.idx], filterRx, dry); err != nil {
			// A device Local has not served yet is new, not drift.
			if d, ok := errors.AsType[*dirtyError](err); ok {
				if _, served := prev[r.name]; !served {
					d.planned = true
				}
			}
			return err
		}
		if err := k.ensureReplyRow(objs.Maps.Rx, r, dry); err != nil {
			return err
		}
	}
	if hold {
		return nil
	}
	if err := k.pruneReplyRows(objs.Maps.Rx, rs, want, dry); err != nil {
		return err
	}
	for name := range prev {
		if _, ok := now[name]; ok {
			continue
		}
		if l := h.byName[name]; l != nil {
			if fname, _, ok, err := attach.LocalFilter(l.Attrs().Index); err != nil {
				return err
			} else if !ok || fname != filterRx {
				continue
			}
		}
		if dry {
			return &dirtyError{detail: fmt.Sprintf("filter %s is left on %s, no longer a receiving device",
				filterRx, name), planned: true}
		}
		if err := attach.DetachLocal(name); err != nil {
			return err
		}
	}
	if !dry {
		k.mu.Lock()
		k.receivers, k.swept = now, true
		k.mu.Unlock()
	}
	return nil
}
