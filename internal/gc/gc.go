// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/edge/hostattach"
	"go.datum.net/galactic/internal/edge/maintenance"
	"go.datum.net/galactic/internal/ownership"
	"go.datum.net/galactic/internal/plumbing/ebpf/ifindexvrfmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/nptv6map"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/plumbing/nldump"
	"go.datum.net/galactic/internal/plumbing/nptv6"
	"go.datum.net/galactic/internal/plumbing/vrf"
	"go.datum.net/galactic/internal/sidecarreturn"
)

// annotationNetNS is the annotation key prefix the CNI plugin uses to record
// the netns path it was invoked with, keyed by container ID. It is the
// liveness signal GC reads.
const annotationNetNS = "galactic.datum.net/netns"

// kindBGPVRFInstance is OrphanedCRD.Kind for a BGPVRFInstance.
const kindBGPVRFInstance = "BGPVRFInstance"

// kindBGPAdvertisement is OrphanedCRD.Kind for a BGPAdvertisement.
const kindBGPAdvertisement = "BGPAdvertisement"

// OrphanedCRD represents a BGP CRD that appears to be orphaned because its
// associated container is no longer present on the node.
type OrphanedCRD struct {
	Name        string
	Namespace   string
	Kind        string // "BGPAdvertisement" or "BGPVRFInstance"
	ContainerID string // truncated container ID prefix from annotation
	// VPC is the VPC of the kernel VRF a BGPVRFInstance serves on this node,
	// as the VRF's name gives it. Empty for a BGPAdvertisement, and for a
	// BGPVRFInstance whose VRF is gone, which no edge attachment can use.
	VPC string
	// Node is the node the CRD was collected for. RemoveOrphanedCRDs uses it
	// to find a BGPVRFInstance's kernel VRF again under the VRF lock, and a
	// BGPAdvertisement's unstamped host link by name.
	Node string
	// DeadContainers holds, for a BGPAdvertisement, the key of every container
	// its netns annotations recorded, all of them found gone. Only a host link
	// one of them still owns is reclaimed with it.
	DeadContainers map[string]struct{}
}

// EdgeUsers keeps garbage collection off the VPCs Galactic Edge attachments
// use on this node (internal/edge/maintenance), and off the VPCs whose scope a
// galactic-worker incarnation owns, which that Worker reclaims itself. An edge attachment joins its
// VPC's canonical host VRF, so that VRF, its BGPVRFInstance and its uSID rows
// must outlive the VPC's last workload while an edge attachment remains.
//
// Every function here that takes one requires it; there is no nil default.
type EdgeUsers interface {
	// VPCs returns every VPC an edge attachment uses on this node. An error
	// means the answer is unknown.
	VPCs(ctx context.Context) (map[string]struct{}, error)
	// Reclaim runs reclaim under vpc's write fence, after confirming under
	// the fence that no edge attachment uses vpc and no galactic-worker owns
	// its scope; otherwise it returns an error wrapping maintenance.ErrInUse
	// or ownership.ErrWorkerOwned and runs nothing.
	Reclaim(ctx context.Context, vpc string, reclaim func() error) error
}

// passEdgeUsers answers VPCs once for a whole GC pass, so both collection
// phases share one cluster-wide read of edge attachments. Reclaim is not
// cached: it reads again under the fence for every delete.
type passEdgeUsers struct {
	EdgeUsers
	read bool
	vpcs map[string]struct{}
	err  error
}

// VPCs returns the first answer of the pass.
func (p *passEdgeUsers) VPCs(ctx context.Context) (map[string]struct{}, error) {
	if !p.read {
		p.vpcs, p.err = p.EdgeUsers.VPCs(ctx)
		p.read = true
	}
	return p.vpcs, p.err
}

// CleanupResult tracks the outcome of a GC pass.
type CleanupResult struct {
	OrphanedCRDsRemoved int
	OrphanedVRFsRemoved int
	// HostLinksRemoved counts host links RemoveOrphanedCRDs removed with
	// their dead attachment's BGPAdvertisement.
	HostLinksRemoved int
	// EBPFVRFEntriesRemoved counts stale eBPF vrf_table map entries removed by
	// SweepEBPFVRFTable, a different resource from the kernel VRF interfaces
	// OrphanedVRFsRemoved counts.
	EBPFVRFEntriesRemoved int
	// EBPFVRFEntriesRegistered counts vrf_table entries SweepEBPFVRFTable
	// re-registered for a live BGPVRFInstance CRD that had no matching row.
	EBPFVRFEntriesRegistered int
	// EBPFVRFEntriesRewritten counts vrf_table entries SweepEBPFVRFTable
	// rewrote because their table ID was not their kernel VRF's.
	EBPFVRFEntriesRewritten int
	// VRFTableReservationsReleased counts VRF table ID reservations
	// SweepEBPFVRFTable released once nothing on the node referenced them.
	VRFTableReservationsReleased int
	// EgressRouteTablesRemoved counts table IDs whose egress_route_table
	// entries SweepEBPFVRFTable removed, for a released reservation or a
	// table no VRF and no reservation holds.
	EgressRouteTablesRemoved int
	// EBPFNPTv6EntriesRemoved counts stale eBPF uSID datapath nptv6_table
	// map entries removed by SweepEBPFNPTv6Table.
	EBPFNPTv6EntriesRemoved int
	// EBPFVPCAttributionEntriesRemoved counts stale eBPF
	// vpc_attribution_table entries removed by SweepEBPFVRFTable,
	// reconciled against the same live set as EBPFVRFEntriesRemoved since
	// the two tables share the same (Block, Argument) key and lifecycle.
	EBPFVPCAttributionEntriesRemoved int
	// EBPFVIPXlatEntriesRemoved counts stale eBPF vip_xlat_table entries
	// removed by galactic-router's controller.VIPXlatSweeper, rows no live
	// ServiceVIPBinding on this node claims.
	EBPFVIPXlatEntriesRemoved int
	Errors                    int
}

// vrfNameRegex matches the deterministic VRF interface name Galactic
// generates, "G%09sV", where the padded field is the base62 VPC. The kernel
// VRF is shared by every attachment on this VPC on this node, so unlike the
// host and guest veth templates it carries no VPCAttachment segment.
var vrfNameRegex = regexp.MustCompile(`^G([A-Za-z0-9]{9})V$`)

// legacyVRFNameRegex matches the VRF interface name generated before the VRF
// became per-VPC: "G%09s%03sV", carrying the VPCAttachment segment the veth
// names still do. A node upgraded in place keeps whatever VRFs it created
// under that template, and each holds a routing table ID and its routes for as
// long as it survives, so collection has to recognise them, map them to the
// same VPC the current name would yield, and reclaim them.
//
// Collection only. Nothing creates these names, and the removal path must not
// resolve one back through intf.GenerateInterfaceNameVRF; see vpcFromVRFName
// and RemoveOrphanedVRFs.
var legacyVRFNameRegex = regexp.MustCompile(`^G([A-Za-z0-9]{9})[A-Za-z0-9]{3}V$`)

// routerNamesForNode returns the names of every BGPRouter in namespace whose
// TargetRef points at nodeName.
//
// BGPAdvertisement and BGPVRFInstance CRDs are namespace-scoped, not
// node-scoped, so a namespace can hold CRDs created by routers on other nodes,
// while this node's kernel and filesystem state can only confirm liveness for
// containers that ran here. Callers must use this to skip other nodes' CRDs
// rather than delete live resources that merely look orphaned from here.
func routerNamesForNode(
	ctx context.Context, k8s client.Client, namespace, nodeName string,
) (map[string]struct{}, error) {
	routers, err := routersForNode(ctx, k8s, namespace, nodeName)
	if err != nil {
		return nil, err
	}
	names := make(map[string]struct{}, len(routers))
	for name := range routers {
		names[name] = struct{}{}
	}
	return names, nil
}

// routersForNode is routerNamesForNode's fuller sibling, keeping each
// BGPRouter object keyed by name rather than just its membership.
// SweepEBPFVRFTable needs each router's Spec.SRv6Locator to derive the uSID
// Block its BGPVRFInstances resolve into.
func routersForNode(
	ctx context.Context, k8s client.Client, namespace, nodeName string,
) (map[string]bgpv1alpha1.BGPRouter, error) {
	routerList := &bgpv1alpha1.BGPRouterList{}
	if err := k8s.List(ctx, routerList, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPRouters: %w", err)
	}

	// Only Galactic-owned routers: GC, the eBPF sweeps and datapath repair
	// must never treat a classed router's (the fabric underlay's) objects
	// as this node's tenant state.
	routers := make(map[string]bgpv1alpha1.BGPRouter)
	for _, r := range bgpv1alpha1.LegacyOwnedRouters(routerList.Items) {
		if r.Spec.TargetRef.Name == nodeName {
			routers[r.Name] = r
		}
	}
	return routers, nil
}

// vpcFromName extracts the VPC segment from a "vpc-suffix" CRD name, either a
// BGPAdvertisement's vpc-vpcAttachment or a BGPVRFInstance's vpc-node. The
// base62 VPC never contains '-', so the first segment is unambiguous whatever
// the suffix holds, including a node name that itself contains '-'.
func vpcFromName(name string) string {
	vpc, _, _ := strings.Cut(name, "-")
	return vpc
}

// instanceNameVPC returns the base62 VPC whose encoded segment leads the
// BGPVRFInstance name name, or "" when the segment is not hex, such as the
// hashed segment of an identifier that is not base62. A name written before
// the encoding carries the raw VPC, which may decode to another VPC, so the
// fence taken for it is not that VPC's. galactic-edge only ever reuses an
// instance under the encoded name nodevpc.Ensure writes, so its use is always
// fenced.
func instanceNameVPC(name string) string {
	vpc, err := intf.HexToBase62(vpcFromName(name))
	if err != nil {
		return ""
	}
	return vpc
}

// vpcKeys returns every form a VPC may appear as in a CRD name: the value
// itself, plus its encoded form. CRD names written before the encoding change
// carry the raw base62 VPC, which is also what a kernel VRF name yields, so
// both must match for as long as either exists.
func vpcKeys(vpc string) []string {
	encoded := crdnames.VPCSegment(vpc)
	if encoded == vpc {
		return []string{vpc}
	}
	return []string{vpc, encoded}
}

// addVPC records every key form of vpc in set.
func addVPC(set map[string]struct{}, vpc string) {
	for _, key := range vpcKeys(vpc) {
		set[key] = struct{}{}
	}
}

// vpcInSet reports whether any key form of vpc is present in set.
func vpcInSet(set map[string]struct{}, vpc string) bool {
	for _, key := range vpcKeys(vpc) {
		if _, ok := set[key]; ok {
			return true
		}
	}
	return false
}

// CollectOrphanedCRDs scans BGPAdvertisement and BGPVRFInstance CRDs owned by
// nodeName's BGPRouters in namespace and returns those whose containers or
// attachments no longer exist on this node.
//
// A CRD is orphaned when:
//   - It is a BGPAdvertisement with at least one netns annotation, and none of
//     the recorded paths exist under /var/run/netns. An attachment is shared
//     by every pod that has ever attached to it on this node, and pod churn
//     adds annotations without removing old ones, so the object is orphaned
//     only once every container that referenced it is gone.
//   - It is a BGPVRFInstance, shared by every attachment on this VPC on this
//     node, whose VPC has no surviving BGPAdvertisement, no edge attachment
//     on this node, and no link enslaved to its kernel VRF. A VPC's first
//     ADD enslaves its host link before it writes the BGPVRFInstance and the
//     BGPAdvertisement, so the kernel is what keeps the instance, and its SID
//     Argument, during that window. A BGPAdvertisement whose liveness this
//     pass cannot determine, having no netns annotations, counts as
//     surviving: GC must never guess that a shared VRF is safe to reclaim.
//
// If edge's answer is unknown, no BGPVRFInstance is reported, the error is
// returned, and the orphaned BGPAdvertisements are returned with it.
func CollectOrphanedCRDs(
	ctx context.Context, k8s client.Client, namespace, nodeName string, edge EdgeUsers,
) ([]OrphanedCRD, error) {
	routerNames, err := routerNamesForNode(ctx, k8s, namespace, nodeName)
	if err != nil {
		return nil, err
	}

	advList := &bgpv1alpha1.BGPAdvertisementList{}
	if err := k8s.List(ctx, advList, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPAdvertisements: %w", err)
	}

	var orphaned []OrphanedCRD
	// vpcSurvives records every VPC, among attachments owned by this node's
	// routers, with at least one BGPAdvertisement that is live or whose
	// liveness could not be determined. That VPC's shared BGPVRFInstance must
	// not be touched while any of these remain.
	vpcSurvives := make(map[string]struct{})

	for _, adv := range advList.Items {
		if _, ownedByThisNode := routerNames[adv.Spec.RouterRef.Name]; !ownedByThisNode {
			// Belongs to a router on another node — not ours to judge.
			continue
		}
		vpc := vpcFromName(adv.Name)

		netnsPaths := collectNetNSPaths(&adv)
		if len(netnsPaths) == 0 {
			// No netns annotations, so liveness is unknown. Its VPC counts as
			// surviving.
			addVPC(vpcSurvives, vpc)
			continue
		}

		liveContainerID := ""
		for containerID, netnsPathStr := range netnsPaths {
			if NetNSExists(netnsPathStr) {
				liveContainerID = containerID
				break
			}
		}
		if liveContainerID != "" {
			// At least one container that attached to this
			// vpc/vpcAttachment is still alive — not orphaned.
			addVPC(vpcSurvives, vpc)
			continue
		}

		// None of the recorded containers are alive. Report an arbitrary
		// one purely for logging context, and keep them all so only a host
		// link one of them still owns is reclaimed with the object.
		var anyContainerID string
		dead := make(map[string]struct{}, len(netnsPaths))
		for containerID := range netnsPaths {
			if anyContainerID == "" {
				anyContainerID = containerID
			}
			dead[containerID] = struct{}{}
		}
		orphaned = append(orphaned, OrphanedCRD{
			Name:           adv.Name,
			Namespace:      adv.Namespace,
			Kind:           kindBGPAdvertisement,
			ContainerID:    anyContainerID,
			Node:           nodeName,
			DeadContainers: dead,
		})
	}

	// A BGPVRFInstance is shared by every attachment on its VPC, so it is
	// orphaned only once all of them are gone. This counts across every
	// BGPAdvertisement for the VPC rather than aliasing off a single one's
	// name.
	edgeVPCs, err := edge.VPCs(ctx)
	if err != nil {
		return orphaned, fmt.Errorf("find VPCs edge attachments use: %w", err)
	}
	for vpc := range edgeVPCs {
		addVPC(vpcSurvives, vpc)
	}
	// Instances are listed before the kernel is read. A host link is
	// enslaved before its ADD writes the instance, so any instance this list
	// returns already had its link in place when the links are read below.
	vrfList := &bgpv1alpha1.BGPVRFInstanceList{}
	if err := k8s.List(ctx, vrfList, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPVRFInstances: %w", err)
	}
	vrfLinks, err := listVRFLinksFn()
	if err != nil {
		return orphaned, fmt.Errorf("list VRF links: %w", err)
	}
	occupied, err := occupiedVPCs(vrfLinks)
	if err != nil {
		return orphaned, err
	}
	for vpc := range occupied {
		addVPC(vpcSurvives, vpc)
	}
	for _, inst := range vrfList.Items {
		if inst.Spec.RouterRef == nil {
			continue
		}
		if _, ownedByThisNode := routerNames[inst.Spec.RouterRef.Name]; !ownedByThisNode {
			continue
		}
		if vpcInSet(vpcSurvives, vpcFromName(inst.Name)) {
			continue
		}
		orphaned = append(orphaned, OrphanedCRD{
			Name:      inst.Name,
			Namespace: namespace,
			Kind:      kindBGPVRFInstance,
			VPC:       instanceVPC(vrfLinks, nodeName, inst.Name),
			Node:      nodeName,
		})
	}

	return orphaned, nil
}

// RemoveOrphanedCRDs deletes the given orphaned CRDs from Kubernetes.
// Errors are logged but do not abort the cleanup — best-effort semantics.
// A BGPVRFInstance is deleted through edge.Reclaim, so one an edge attachment
// started using since it was collected is kept, and under the VRF lock only
// while no link is enslaved to its VRF, so one a CNI ADD has started using
// since is kept too.
func RemoveOrphanedCRDs(ctx context.Context, k8s client.Client, orphans []OrphanedCRD, edge EdgeUsers) CleanupResult {
	result := CleanupResult{}

	for _, o := range orphans {
		switch o.Kind {
		case kindBGPAdvertisement:
			// The attachment's host link goes first: once the object is
			// deleted, nothing on the node can prove the link dead, and a
			// leftover link's route blocks the next attachment given its
			// address (see reclaimHostLinks). A link that could not be
			// removed keeps the object, so the next pass retries.
			links, err := reclaimHostLinksFn(o)
			result.HostLinksRemoved += links
			if err != nil {
				slog.Error("GC: kept orphaned BGPAdvertisement whose host link could not be removed",
					"resource_name", o.Name, "resource_namespace", o.Namespace, "err", err)
				result.Errors++
				continue
			}
			adv := &bgpv1alpha1.BGPAdvertisement{
				ObjectMeta: metav1.ObjectMeta{
					Name:      o.Name,
					Namespace: o.Namespace,
				},
			}
			if err := k8s.Delete(ctx, adv); err != nil {
				slog.Error("GC: failed to delete orphaned BGPAdvertisement",
					"resource_name", o.Name, "resource_namespace", o.Namespace, "err", err)
				result.Errors++
				continue
			}
			slog.Info("GC: removed orphaned BGPAdvertisement",
				"resource_name", o.Name, "resource_namespace", o.Namespace, "containerID", o.ContainerID)
			result.OrphanedCRDsRemoved++

		case kindBGPVRFInstance:
			vrfInst := &bgpv1alpha1.BGPVRFInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      o.Name,
					Namespace: o.Namespace,
				},
			}
			// The fence is found through the VRF it serves or, when that VRF
			// was gone at collection, through the VPC its name encodes:
			// galactic-edge may since have created the VRF again for an
			// attachment and reused this instance, before enslaving its
			// link, and only the fence shows that use.
			deleteInst := func() error {
				return deleteInstanceIfUnoccupied(o, func() error {
					// Bounded: the delete runs under the VRF lock, which
					// every CNI ADD on the node waits for.
					delCtx, cancel := context.WithTimeout(ctx, lockedDeleteTimeout)
					defer cancel()
					return k8s.Delete(delCtx, vrfInst)
				})
			}
			vpc := o.VPC
			if vpc == "" {
				vpc = instanceNameVPC(o.Name)
			}
			var err error
			if vpc == "" {
				err = deleteInst()
			} else {
				err = edge.Reclaim(ctx, vpc, deleteInst)
			}
			if errors.Is(err, maintenance.ErrInUse) {
				slog.Info("GC: kept BGPVRFInstance an edge attachment uses",
					"resource_name", o.Name, "resource_namespace", o.Namespace, "vpc", o.VPC)
				continue
			}
			if errors.Is(err, ownership.ErrWorkerOwned) {
				slog.Info("GC: left BGPVRFInstance to the galactic-worker that owns its VPC",
					"resource_name", o.Name, "resource_namespace", o.Namespace, "vpc", o.VPC)
				continue
			}
			if errors.Is(err, vrf.ErrInUse) {
				slog.Info("GC: kept BGPVRFInstance whose VRF a link joined since it was collected",
					"resource_name", o.Name, "resource_namespace", o.Namespace, "reason", err.Error())
				continue
			}
			if err != nil {
				slog.Error("GC: failed to delete orphaned BGPVRFInstance",
					"resource_name", o.Name, "resource_namespace", o.Namespace, "err", err)
				result.Errors++
				continue
			}
			slog.Info("GC: removed orphaned BGPVRFInstance",
				"resource_name", o.Name, "resource_namespace", o.Namespace)
			result.OrphanedCRDsRemoved++
		}
	}

	return result
}

// deleteInstanceIfUnoccupied runs del, which deletes the BGPVRFInstance o,
// under the VRF lock, unless a link is now enslaved to the kernel VRF o
// serves; then it returns an error wrapping vrf.ErrInUse.
//
// The VRF is looked up again under the lock rather than taken from o.VPC: a
// VRF that was absent at collection may since have been created by an ADD
// that reuses this instance. An ADD that enslaves its link after this returns
// writes the instance again itself.
func deleteInstanceIfUnoccupied(o OrphanedCRD, del func() error) error {
	return vrfLockedFn(func() error {
		vrfLinks, err := listVRFLinksFn()
		if err != nil {
			return fmt.Errorf("list VRF links: %w", err)
		}
		vpc := o.VPC
		if o.Node != "" {
			if found := instanceVPC(vrfLinks, o.Node, o.Name); found != "" {
				vpc = found
			}
		}
		if vpc != "" {
			occupied, err := occupiedVPCs(vrfLinks)
			if err != nil {
				return err
			}
			if slaves, ok := occupied[vpc]; ok {
				return fmt.Errorf("VRF for VPC %q holds %v: %w", vpc, slaves, vrf.ErrInUse)
			}
		}
		return del()
	})
}

// activeVPCsFromEndpointSlices returns every VPC named by an EndpointSlice
// carrying crdnames.LabelTenantID, cluster-wide. It is the same label the
// ingress sidecar watches to decide it needs a local VRF for that VPC,
// independent of any BGPAdvertisement or BGPVRFInstance CRD.
//
// Without this, a VRF the sidecar created for its own outbound routing, which
// no CNI attachment ever advertises, is reaped as orphaned on the next sweep
// and every later reconcile fails to find a VRF interface. SweepEBPFVRFTable
// makes the equivalent exemption one layer down, at the eBPF map, by reserving
// a block; this is the kernel-interface layer, which needs its own because
// CollectOrphanedVRFs runs inside galactic-router, which has neither the
// /sys/fs/bpf mount nor CAP_BPF to read that map.
//
// Not scoped to this node, unlike the BGPAdvertisement check above: an
// EndpointSlice carries no node affinity to filter on, so the conservative
// direction is to err away from reaping. A cross-node BGPAdvertisement is
// excluded to avoid a false "still alive"; a cross-node EndpointSlice is
// included to avoid a false "orphaned".
func activeVPCsFromEndpointSlices(ctx context.Context, k8s client.Client) (map[string]struct{}, error) {
	sliceList := &discoveryv1.EndpointSliceList{}
	if err := k8s.List(ctx, sliceList, client.HasLabels{crdnames.LabelTenantID}); err != nil {
		return nil, fmt.Errorf("list tenant EndpointSlices: %w", err)
	}

	vpcs := make(map[string]struct{}, len(sliceList.Items))
	for _, slice := range sliceList.Items {
		vpc, _, ok := crdnames.ParseTenantIdentifier(slice.Labels[crdnames.LabelTenantID])
		if !ok {
			continue
		}
		addVPC(vpcs, vpc)
	}
	return vpcs, nil
}

// CollectOrphanedVRFs scans the VRF interfaces on this node and returns those
// whose VPC has no surviving BGPAdvertisement owned by nodeName's BGPRouters in
// namespace, no ingress-sidecar EndpointSlice claiming it, and no edge
// attachment using it.
//
// A VRF is orphaned when:
//   - Its name matches the current per-VPC pattern or the legacy pattern that
//     carried a VPCAttachment segment. Both resolve to the same VPC. A node
//     upgraded in place still carries legacy names, and leaving them behind
//     strands a routing table ID and its routes forever.
//   - No BGPAdvertisement owned by this node exists for its VPC. The VRF is
//     shared by every attachment on this VPC on this node, so any one
//     surviving BGPAdvertisement for the VPC keeps it alive, whichever
//     attachment it names. Only this node's own advertisements can vouch for
//     a local VRF, since another node may reuse the same VPC for an unrelated
//     attachment.
//   - No EndpointSlice claims the VPC, per activeVPCsFromEndpointSlices.
//   - No edge attachment uses the VPC on this node, per edge.VPCs. An edge
//     attachment's host link is enslaved to this same VRF.
//   - No link is enslaved to it. A VPC's first ADD enslaves its host link
//     before its BGPAdvertisement exists, and a link whose VRF is deleted
//     drops out of the VPC, so the kernel's answer overrides the objects'.
//     RemoveOrphanedVRFs checks again under the VRF lock before deleting.
func CollectOrphanedVRFs(
	ctx context.Context, k8s client.Client, namespace, nodeName string, edge EdgeUsers,
) ([]string, error) {
	vrfs, err := listVRFLinksFn()
	if err != nil {
		return nil, fmt.Errorf("list VRF links: %w", err)
	}

	routerNames, err := routerNamesForNode(ctx, k8s, namespace, nodeName)
	if err != nil {
		return nil, err
	}

	// Build the set of VPCs with at least one active BGPAdvertisement owned
	// by this node.
	advList := &bgpv1alpha1.BGPAdvertisementList{}
	if err := k8s.List(ctx, advList, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list BGPAdvertisements: %w", err)
	}

	activeVPCs := make(map[string]struct{}, len(advList.Items))
	for _, adv := range advList.Items {
		if _, ownedByThisNode := routerNames[adv.Spec.RouterRef.Name]; !ownedByThisNode {
			continue
		}
		addVPC(activeVPCs, vpcFromName(adv.Name))
	}

	sidecarVPCs, err := activeVPCsFromEndpointSlices(ctx, k8s)
	if err != nil {
		return nil, err
	}
	for vpc := range sidecarVPCs {
		addVPC(activeVPCs, vpc)
	}
	edgeVPCs, err := edge.VPCs(ctx)
	if err != nil {
		return nil, fmt.Errorf("find VPCs edge attachments use: %w", err)
	}
	for vpc := range edgeVPCs {
		addVPC(activeVPCs, vpc)
	}

	occupied, err := occupiedVPCs(vrfs)
	if err != nil {
		return nil, err
	}

	var orphaned []string
	for _, v := range vrfs {
		vpc, ok := vpcFromVRFName(v.Name)
		if !ok {
			// Not a Galactic VRF — skip.
			continue
		}
		if vpcInSet(activeVPCs, vpc) {
			continue
		}
		if slaves, ok := occupied[vpc]; ok {
			slog.Info("GC: kept VRF with no Kubernetes owner that still holds links",
				"name", v.Name, "vpc", vpc, "links", slaves)
			continue
		}
		orphaned = append(orphaned, v.Name)
	}

	return orphaned, nil
}

// occupiedVPCs returns, for every Galactic VRF in vrfs with at least one link
// enslaved to it, the VPC its name resolves to and the names of those links.
func occupiedVPCs(vrfs []*netlink.Vrf) (map[string][]string, error) {
	vpcByIndex := make(map[int]string, len(vrfs))
	for _, v := range vrfs {
		if vpc, ok := vpcFromVRFName(v.Name); ok {
			vpcByIndex[v.Attrs().Index] = vpc
		}
	}
	if len(vpcByIndex) == 0 {
		return nil, nil
	}
	links, err := listAllLinksFn()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	occupied := make(map[string][]string)
	for _, l := range links {
		if vpc, ok := vpcByIndex[l.Attrs().MasterIndex]; ok && l.Attrs().MasterIndex != 0 {
			occupied[vpc] = append(occupied[vpc], l.Attrs().Name)
		}
	}
	return occupied, nil
}

// RemoveOrphanedVRFs deletes the named orphaned VRF interfaces from the
// kernel. Errors are logged rather than returned; cleanup is best effort and
// continues past a failure. Each VRF is deleted through edge.Reclaim, so one
// an edge attachment started using since it was collected is kept, and only
// while no link is enslaved to it, so one a CNI ADD has populated since is
// kept too.
func RemoveOrphanedVRFs(ctx context.Context, vrfNames []string, edge EdgeUsers) CleanupResult {
	result := CleanupResult{}

	for _, name := range vrfNames {
		vpc, ok := vpcFromVRFName(name)
		if !ok {
			// Names are only ever collected by CollectOrphanedVRFs, which
			// resolves every one it returns.
			slog.Warn("GC: orphaned VRF name resolves to no VPC, skipping", "name", name)
			continue
		}
		var removed bool
		err := edge.Reclaim(ctx, vpc, func() error {
			var err error
			removed, err = removeVRFFn(name)
			return err
		})
		switch {
		case errors.Is(err, maintenance.ErrInUse):
			slog.Info("GC: kept VRF an edge attachment uses", "name", name, "vpc", vpc)
		case errors.Is(err, ownership.ErrWorkerOwned):
			slog.Info("GC: left VRF to the galactic-worker that owns its VPC", "name", name, "vpc", vpc)
		case errors.Is(err, vrf.ErrInUse):
			slog.Info("GC: kept VRF that a link joined since it was collected", "name", name, "vpc", vpc,
				"reason", err.Error())
		case err != nil:
			slog.Error("GC: failed to delete orphaned VRF", "name", name, "vpc", vpc, "err", err)
			result.Errors++
		case removed:
			slog.Info("GC: removed orphaned VRF", "name", name, "vpc", vpc)
			result.OrphanedVRFsRemoved++
		}
	}

	return result
}

// removeVRF deletes the VRF interface named name and flushes its routing
// table, unless a link is enslaved to it, in which case the error wraps
// vrf.ErrInUse. removed is false when the interface was already gone.
func removeVRF(name string) (removed bool, err error) {
	return vrf.DeleteIfUnused(name)
}

// removeVRFFn is removeVRF, a variable so unprivileged tests delete fake
// VRFs.
var removeVRFFn = removeVRF

// SweepEBPFVRFTable removes eBPF vrf_table entries whose (Block, Argument) key
// no longer matches a live BGPVRFInstance CRD owned by nodeName's BGPRouters,
// the ingress sidecar's Block, or a Galactic Edge host link on the node, and
// re-registers entries a live CRD expects but the map lacks. pinDir is the
// bpffs directory holding the pinned map.
//
// It runs from internal/installer.Run's ticker rather than galactic-router's GC
// controller because the pinned map exists only inside galactic-cni's run
// container, which has the /sys/fs/bpf hostPath mount and CAP_BPF that
// galactic-router does not need and should not have. The RBAC galactic-cni
// already holds covers everything this reads.
//
// A pin directory this process cannot confirm exists, whether genuinely absent
// because the datapath has not finished loading or merely inaccessible, means
// there is no reachable datapath this tick. That is treated as nothing to do,
// not an error.
//
// Each repair is shared state of the instance's VPC, and runs through write.
// A repair write refuses with ownership.ErrWorkerOwned is skipped: the
// galactic-worker incarnation that owns the VPC's scope keeps its rows.
func SweepEBPFVRFTable(
	ctx context.Context, k8s client.Client, namespace, nodeName, pinDir string, write VPCWriter,
) CleanupResult {
	result := CleanupResult{}

	if _, statErr := os.Stat(pinDir); statErr != nil {
		return result
	}

	reg, closer, err := usidmap.OpenPinnedRegistry(pinDir)
	if err != nil {
		slog.Error("GC: failed to open pinned eBPF vrf_table for sweep", "pinDir", pinDir, "err", err)
		result.Errors++
		return result
	}
	defer func() { _ = closer.Close() }()

	// Capture the cutoff before listing CRDs below, so a Register landing
	// between here and the List survives this sweep.
	cutoff := reg.VRF.Generation()

	routers, err := routersForNode(ctx, k8s, namespace, nodeName)
	if err != nil {
		slog.Error("GC: failed to list BGPRouters for eBPF vrf_table sweep", "err", err)
		result.Errors++
		return result
	}
	if len(routers) == 0 {
		// A node with any live eBPF-registered attachment necessarily has a
		// BGPRouter targeting it, since attachreg.RegisterDatapath requires one.
		// Finding none is indistinguishable from a transient listing hiccup or
		// a router just renamed, so it must not read as "genuinely nothing is
		// live": that would fold every entry into the stale case and wipe the
		// whole vrf_table, and every pod on this node with it, on one bad
		// tick. Skip and retry next tick instead.
		slog.Warn("GC: no BGPRouter found for node during eBPF vrf_table sweep, skipping reconcile this tick",
			"nodeName", nodeName)
		return result
	}

	vrfInstList := &bgpv1alpha1.BGPVRFInstanceList{}
	if err := k8s.List(ctx, vrfInstList, client.InNamespace(namespace)); err != nil {
		slog.Error("GC: failed to list BGPVRFInstances for eBPF vrf_table sweep", "err", err)
		result.Errors++
		return result
	}

	live := make(map[usidmap.VRFKey]struct{}, len(vrfInstList.Items))
	// liveInstances tracks the BGPVRFInstance each key came from. The
	// repair step below needs the name back to re-derive vrfTableID and
	// egressKind, while Reconcile needs only the key, so this stays separate
	// rather than widening live's value type.
	liveInstances := make(map[usidmap.VRFKey]vrfRowInstance, len(vrfInstList.Items))
	for _, inst := range vrfInstList.Items {
		if inst.Spec.RouterRef == nil {
			continue
		}
		router, ok := routers[inst.Spec.RouterRef.Name]
		if !ok {
			continue // not one of this node's routers
		}
		if router.Spec.SRv6Locator == "" {
			continue // this router has no eBPF-relevant locator configured
		}
		prefix, err := netip.ParsePrefix(router.Spec.SRv6Locator)
		if err != nil {
			slog.Warn("GC: skipping BGPVRFInstance with unparseable router locator during eBPF sweep",
				"vrfInstance", inst.Name, "router", router.Name, "locator", router.Spec.SRv6Locator, "err", err)
			continue
		}
		block, err := uformat.Block(prefix.Addr())
		if err != nil {
			slog.Warn("GC: skipping BGPVRFInstance with invalid router locator during eBPF sweep",
				"vrfInstance", inst.Name, "router", router.Name, "locator", router.Spec.SRv6Locator, "err", err)
			continue
		}
		// Spec.VRFID is the allocated Argument value directly. Guard the
		// int32 to uint16 narrowing explicitly rather than trust an external
		// CRD value this sweep does not otherwise validate.
		if inst.Spec.VRFID < int32(uformat.ArgumentMin) || inst.Spec.VRFID > int32(uformat.ArgumentMax) {
			slog.Warn("GC: skipping BGPVRFInstance with out-of-range VRFID during eBPF sweep",
				"vrfInstance", inst.Name, "vrfID", inst.Spec.VRFID)
			continue
		}
		key := usidmap.VRFKey{Block: block, Argument: uint16(inst.Spec.VRFID)}
		live[key] = struct{}{}
		liveInstances[key] = vrfRowInstance{name: inst.Name, router: router.Name}
	}

	// The ingress sidecar registers its own vrf_table entries under a reserved
	// block that can never collide with a real BGPRouter locator, and owns
	// their whole lifecycle independent of any BGPVRFInstance CRD. Without
	// this exemption they are invisible to the CRD-built live set and reaped
	// on the next tick, leaving vrf_table empty for those entries while
	// ifindex_vrf_table, which this sweep never touches, still holds them, and
	// silently blackholing the sidecar's outbound connections. Preserve every
	// entry in that block here. Removing a deleted sidecar pod's rows is the
	// next sidecar's job at its startup (PruneForeignDatapath), since only a
	// sidecar can tell a live sidecar from a gone one. The installer no longer
	// reaps them, so a deleted pod's rows stay, inert, until the next sidecar
	// on the node starts.
	existing, err := reg.VRF.List()
	if err != nil {
		slog.Error("GC: failed to list eBPF vrf_table for sweep", "err", err)
		result.Errors++
		return result
	}
	existingRows := make(map[usidmap.VRFKey]usidmap.VRFEntry, len(existing))
	for _, e := range existing {
		existingRows[e.VRFKey] = e
		if e.Block == uformat.BlockIngressSidecar {
			live[e.VRFKey] = struct{}{}
		}
	}

	// A Galactic Edge attachment's host link reuses its VRF's entry
	// (attachreg.RegisterHostLink) and has no BGPVRFInstance of its own, so
	// every entry a live edge link resolves to stays. Not knowing which those
	// are skips the sweep, as above. A link not yet registered resolves to
	// nothing here; its entry stays because galactic-router's GC keeps the
	// BGPVRFInstance of every VPC an edge attachment uses, and that instance
	// names the entry.
	edgeKeys, err := edgeLinkVRFKeys(pinDir)
	if err != nil {
		slog.Error("GC: failed to read edge attachment links for eBPF vrf_table sweep", "err", err)
		result.Errors++
		return result
	}
	for key := range edgeKeys {
		live[key] = struct{}{}
	}

	repairVRFRows(ctx, reg.VRF, k8s, namespace, nodeName, liveInstances, existingRows, write, &result)

	removed, err := reg.VRF.Reconcile(live, cutoff)
	for _, e := range removed {
		slog.Info("GC: removed stale eBPF vrf_table entry", "block", e.Block, "argument", e.Argument)
	}
	result.EBPFVRFEntriesRemoved = len(removed)
	if err != nil {
		slog.Error("GC: errors while reconciling eBPF vrf_table", "err", err)
		result.Errors++
	}

	// vpc_attribution_table shares vrf_table's exact (Block, Argument) key
	// and lifecycle (see its own doc comment in usid.c), so it reconciles
	// against the same live set and cutoff captured above. A missing row is
	// rebuilt by RepairAttachmentDatapath, not here; until then it reports as
	// unattributed (internal/plumbing/ebpf/metrics).
	attrRemoved, attrErr := reg.VPCAttribution.Reconcile(live, cutoff)
	for _, e := range attrRemoved {
		slog.Info("GC: removed stale eBPF vpc_attribution_table entry", "block", e.Block, "argument", e.Argument)
	}
	result.EBPFVPCAttributionEntriesRemoved = len(attrRemoved)
	if attrErr != nil {
		slog.Error("GC: errors while reconciling eBPF vpc_attribution_table", "err", attrErr)
		result.Errors++
	}

	// Last, once the entries of VPCs gone from the node are removed above, so
	// their table IDs can be released on this same pass.
	instNames := make(map[string]struct{}, len(liveInstances))
	for _, inst := range liveInstances {
		instNames[inst.name] = struct{}{}
	}
	sweepVRFTableState(reg.VRF, pinDir, nodeName, instNames, &result)

	return result
}

type vrfRowInstance struct {
	name, router string
}

// repairVRFRows registers the vrf_table entry each live BGPVRFInstance
// expects but vrf_table lacks. A reload that changes vrf_table's
// layout recreates it empty, and CNI ADD never re-registers an attachment that
// already succeeded. RepairAttachmentDatapath, started on the same tick,
// rebuilds them from each attachment's interface; this covers a VRF it
// skipped, such as one whose attachment interface is mid-replacement.
//
// It also rewrites an entry whose table ID is not its kernel VRF's: the VRF
// was recreated on another table with no CNI ADD to re-register it, and the
// datapath would otherwise route the VPC through a table another VPC can be
// given (#1270). The egress kind the CNI wrote is kept.
func repairVRFRows(ctx context.Context, table *usidmap.VRFTable, k8s client.Reader, namespace, nodeName string,
	liveInstances map[usidmap.VRFKey]vrfRowInstance, existingRows map[usidmap.VRFKey]usidmap.VRFEntry, write VPCWriter,
	result *CleanupResult) {
	if len(liveInstances) == 0 {
		return
	}
	kernel, err := listKernelVRFs()
	if err != nil {
		slog.Error("GC: failed to list kernel VRFs while repairing eBPF vrf_table entries", "err", err)
		result.Errors++
		return
	}
	for key, inst := range liveInstances {
		instName := inst.name
		vrfTableID, egressKind, ok := kernel.resolve(nodeName, instName)
		if !ok {
			// No matching kernel VRF interface right now, because teardown is
			// in flight or the CNI ADD that creates it has not run. Nothing
			// to repopulate from this tick.
			continue
		}
		if row, present := existingRows[key]; present && row.VRFTableID == vrfTableID {
			continue
		}
		vpc := instanceNameVPC(instName)
		var changed, present bool
		var old usidmap.VRFEntry
		err := writeVPC(ctx, write, vpc, func() error {
			var err error
			old, present, err = table.Get(key.Block, key.Argument)
			if err != nil || (present && old.VRFTableID == vrfTableID) {
				return err
			}
			if present {
				scope := sidecarreturn.Scope{K8s: k8s, Namespace: namespace, Node: nodeName, VPC: vpc, Router: inst.router}
				if err := scope.Preserve(ctx, old, vrfTableID); err != nil {
					return err
				}
				egressKind = old.EgressKind
			}
			changed = true
			return table.Register(key.Block, key.Argument, vrfTableID, egressKind)
		})
		switch {
		case errors.Is(err, ownership.ErrWorkerOwned):
			slog.Debug("GC: left eBPF vrf_table repair to the VPC's galactic-worker",
				"vrfInstance", instName, "block", key.Block, "argument", key.Argument)
		case err != nil:
			slog.Error("GC: failed to repair eBPF vrf_table entry",
				"vrfInstance", instName, "block", key.Block, "argument", key.Argument, "err", err)
			result.Errors++
		case !changed:
		case !present:
			slog.Info("GC: repaired missing eBPF vrf_table entry",
				"vrfInstance", instName, "block", key.Block, "argument", key.Argument,
				"vrfTableID", vrfTableID, "egressKind", egressKind)
			result.EBPFVRFEntriesRegistered++
		default:
			slog.Warn("GC: rewrote eBPF vrf_table entry with a stale table ID",
				"vrfInstance", instName, "block", key.Block, "argument", key.Argument,
				"from", old.VRFTableID, "to", vrfTableID)
			result.EBPFVRFEntriesRewritten++
		}
	}
}

// VPCWriter runs write as a write to vpc's shared state on the node, under
// whatever coordination the caller's process needs. An error wrapping
// ownership.ErrWorkerOwned means write did not run, because a galactic-worker
// incarnation owns the VPC's scope.
type VPCWriter func(ctx context.Context, vpc string, write func() error) error

// Unfenced is a VPCWriter that runs write directly, for a process that is
// the node's only writer, such as a test.
func Unfenced(_ context.Context, _ string, write func() error) error { return write() }

// writeVPC runs write through w for vpc, or directly when vpc is "", which
// names no fence.
func writeVPC(ctx context.Context, w VPCWriter, vpc string, write func() error) error {
	if vpc == "" {
		return write()
	}
	return w(ctx, vpc, write)
}

// instanceVPC returns the VPC of the kernel VRF among links that the
// BGPVRFInstance named instName serves on nodeName, in either CRD name form,
// or "" when none does.
func instanceVPC(links []*netlink.Vrf, nodeName, instName string) string {
	for _, link := range links {
		vpc, ok := vpcFromVRFName(link.Name)
		if !ok {
			continue
		}
		for _, key := range vpcKeys(vpc) {
			if key+"-"+nodeName == instName {
				return vpc
			}
		}
	}
	return ""
}

// lockedDeleteTimeout bounds a Kubernetes delete GC makes while holding the
// node's VRF lock, so a slow API server cannot hold up CNI ADDs for long.
const lockedDeleteTimeout = 10 * time.Second

// vrfLockedFn runs a function under the VRF lock; a variable so unprivileged
// tests, which cannot create the node-wide lock file, can run without it.
var vrfLockedFn = vrf.Locked

// listEdgeLinksFn lists the host links galactic-edge stamped for its
// attachments; a variable so tests can substitute fabricated links.
var listEdgeLinksFn = hostattach.ListHost

// edgeLinkVRFKeys returns the vrf_table key each Galactic Edge host link on
// the node resolves to through its ifindex_vrf_table row.
func edgeLinkVRFKeys(pinDir string) (map[usidmap.VRFKey]struct{}, error) {
	links, err := listEdgeLinksFn()
	if err != nil {
		return nil, err
	}
	keys := map[usidmap.VRFKey]struct{}{}
	if len(links) == 0 {
		return keys, nil
	}
	table, closer, err := ifindexvrfmap.OpenPinned(pinDir)
	if err != nil {
		return nil, fmt.Errorf("open pinned eBPF ifindex_vrf_table: %w", err)
	}
	defer func() { _ = closer.Close() }()
	for _, l := range links {
		entry, ok, err := table.Get(uint32(l.HostIndex))
		if err != nil {
			return nil, err
		}
		if ok {
			keys[usidmap.VRFKey{Block: entry.Block, Argument: entry.Argument}] = struct{}{}
		}
	}
	return keys, nil
}

// listVRFLinksFn and listAllLinksFn indirect the netlink calls
// resolveVRFKernelState makes, so tests can substitute fabricated links
// needing no real VRF interface or CAP_NET_ADMIN.
var (
	listVRFLinksFn = vrf.ListVRFLinks
	listAllLinksFn = nldump.LinkList
)

// resolveVRFKernelState recovers the Linux VRF routing table ID and egress
// kind that a live BGPVRFInstance named instName should register in vrf_table,
// by matching it against a kernel VRF interface that currently exists.
// SweepEBPFVRFTable uses it to repair a missing entry.
//
// instName carries neither value, and BGPVRFInstance's Spec has no field for
// either, so this works backwards: it lists every kernel VRF interface, an
// ordinary kernel object unaffected by an eBPF map wipe, and checks whether
// re-deriving its CRD name reproduces instName. Both the current and legacy
// CRD name shapes are accepted.
//
// ok is false, not an error, when no matching interface exists, the ordinary
// case for a BGPVRFInstance whose attachment is already torn down: there is
// nothing to repopulate an entry from, and Reconcile is what eventually
// removes the CRD.
//
// The egress kind is read off whichever interface is enslaved to the matched
// VRF. A tuntap link yields EgressKindTap and anything else EgressKindVeth,
// the same distinction the CNI ADD path makes from its config, read back from
// the kernel because this call site has no config. A VRF with nothing enslaved
// yet falls back to EgressKindVeth, the common case and vrf_table's zero
// value.
func resolveVRFKernelState(nodeName, instName string) (vrfTableID uint32, egressKind uint32, ok bool, err error) {
	kernel, err := listKernelVRFs()
	if err != nil {
		return 0, 0, false, err
	}
	vrfTableID, egressKind, ok = kernel.resolve(nodeName, instName)
	return vrfTableID, egressKind, ok, nil
}

// kernelVRFs is one listing of the node's kernel VRF interfaces and of every
// link, so that resolving many BGPVRFInstances costs two link dumps rather
// than two each.
type kernelVRFs struct {
	vrfs []*netlink.Vrf
	all  []netlink.Link
}

// listKernelVRFs lists the node's kernel VRF interfaces and every link.
func listKernelVRFs() (kernelVRFs, error) {
	vrfs, err := listVRFLinksFn()
	if err != nil {
		return kernelVRFs{}, fmt.Errorf("list kernel VRF interfaces: %w", err)
	}
	if len(vrfs) == 0 {
		return kernelVRFs{}, nil
	}
	all, err := listAllLinksFn()
	if err != nil {
		return kernelVRFs{}, fmt.Errorf("list kernel interfaces: %w", err)
	}
	return kernelVRFs{vrfs: vrfs, all: all}, nil
}

// resolve is resolveVRFKernelState against this listing.
func (k kernelVRFs) resolve(nodeName, instName string) (vrfTableID uint32, egressKind uint32, ok bool) {
	var match *netlink.Vrf
	for _, link := range k.vrfs {
		vpc, vpcOK := parseVRFName(link.Name)
		if !vpcOK {
			continue
		}
		for _, key := range vpcKeys(vpc) {
			if key+"-"+nodeName == instName {
				match = link
				break
			}
		}
		if match != nil {
			break
		}
	}
	if match == nil {
		return 0, 0, false
	}

	kind := usidmap.EgressKindVeth
	for _, l := range k.all {
		if l.Attrs().MasterIndex != match.Attrs().Index {
			continue
		}
		if l.Type() == "tuntap" {
			kind = usidmap.EgressKindTap
		}
		break
	}

	return match.Table, kind, true
}

// SweepEBPFNPTv6Table reconciles the eBPF nptv6_table map against the NPTv6
// field of every live BGPVRFInstance CRD owned by nodeName's BGPRouters in
// namespace. pinDir is the bpffs directory holding the pinned map.
//
// Unlike SweepEBPFVRFTable, which only reaps entries the CNI ADD path
// registered, this is nptv6_table's only writer: NPTv6 is a per-VRF field with
// no per-attachment counterpart, so nothing registers a mapping at ADD time.
// Every live mapping is therefore re-registered on the same tick that reaps
// stale ones. Being the sole writer is what makes that safe without the
// kernel-persisted generation field vrf_table relies on.
//
// It runs alongside SweepEBPFVRFTable, from the same ticker and for the same
// reason: the pinned map exists only in the container with the /sys/fs/bpf
// mount and CAP_BPF, so the BGPVRFInstance reconciler cannot open it whatever
// it does with the CRD field.
func SweepEBPFNPTv6Table(ctx context.Context, k8s client.Client, namespace, nodeName, pinDir string) CleanupResult {
	result := CleanupResult{}

	if _, statErr := os.Stat(pinDir); statErr != nil {
		return result
	}

	table, closer, err := nptv6map.OpenPinned(pinDir)
	if err != nil {
		slog.Error("GC: failed to open pinned eBPF nptv6_table for sweep", "pinDir", pinDir, "err", err)
		result.Errors++
		return result
	}
	defer func() { _ = closer.Close() }()

	// Capture the cutoff before listing CRDs and re-registering their mappings
	// below, so every entry this call registers stamps a generation at or
	// above it and Reconcile keeps it.
	cutoff := table.Generation()

	routers, err := routersForNode(ctx, k8s, namespace, nodeName)
	if err != nil {
		slog.Error("GC: failed to list BGPRouters for eBPF nptv6_table sweep", "err", err)
		result.Errors++
		return result
	}
	if len(routers) == 0 {
		// Zero routers found means skip this tick, not "nothing is live". See
		// SweepEBPFVRFTable's identical guard.
		slog.Warn("GC: no BGPRouter found for node during eBPF nptv6_table sweep, skipping reconcile this tick",
			"nodeName", nodeName)
		return result
	}

	vrfInstList := &bgpv1alpha1.BGPVRFInstanceList{}
	if err := k8s.List(ctx, vrfInstList, client.InNamespace(namespace)); err != nil {
		slog.Error("GC: failed to list BGPVRFInstances for eBPF nptv6_table sweep", "err", err)
		result.Errors++
		return result
	}

	live := make(map[nptv6map.NPTv6Key]struct{}, len(vrfInstList.Items))
	for _, inst := range vrfInstList.Items {
		if inst.Spec.RouterRef == nil || inst.Spec.NPTv6 == nil {
			continue
		}
		router, ok := routers[inst.Spec.RouterRef.Name]
		if !ok {
			continue // not one of this node's routers
		}
		if router.Spec.SRv6Locator == "" {
			continue // this router has no eBPF-relevant locator configured
		}
		prefix, err := netip.ParsePrefix(router.Spec.SRv6Locator)
		if err != nil {
			slog.Warn("GC: skipping BGPVRFInstance with unparseable router locator during eBPF nptv6_table sweep",
				"vrfInstance", inst.Name, "router", router.Name, "locator", router.Spec.SRv6Locator, "err", err)
			continue
		}
		block, err := uformat.Block(prefix.Addr())
		if err != nil {
			slog.Warn("GC: skipping BGPVRFInstance with invalid router locator during eBPF nptv6_table sweep",
				"vrfInstance", inst.Name, "router", router.Name, "locator", router.Spec.SRv6Locator, "err", err)
			continue
		}
		if inst.Spec.VRFID < int32(uformat.ArgumentMin) || inst.Spec.VRFID > int32(uformat.ArgumentMax) {
			slog.Warn("GC: skipping BGPVRFInstance with out-of-range VRFID during eBPF nptv6_table sweep",
				"vrfInstance", inst.Name, "vrfID", inst.Spec.VRFID)
			continue
		}
		argument := uint16(inst.Spec.VRFID)

		mapping, err := buildNPTv6Mapping(inst.Spec.NPTv6)
		if err != nil {
			slog.Warn("GC: skipping BGPVRFInstance with invalid NPTv6 mapping during eBPF nptv6_table sweep",
				"vrfInstance", inst.Name, "err", err)
			continue
		}
		if err := table.Register(block, argument, mapping); err != nil {
			slog.Error("GC: failed to register eBPF nptv6_table entry", "vrfInstance", inst.Name, "err", err)
			result.Errors++
			continue
		}
		live[nptv6map.NPTv6Key{Block: block, Argument: argument}] = struct{}{}
	}

	removed, err := table.Reconcile(live, cutoff)
	for _, e := range removed {
		slog.Info("GC: removed stale eBPF nptv6_table entry", "block", e.Block, "argument", e.Argument)
	}
	result.EBPFNPTv6EntriesRemoved = len(removed)
	if err != nil {
		slog.Error("GC: errors while reconciling eBPF nptv6_table", "err", err)
		result.Errors++
	}

	return result
}

// buildNPTv6Mapping converts a BGPVRFInstanceSpec's NPTv6 field into an
// nptv6.Mapping. It checks only that the CIDRs parse; nptv6.Mapping performs
// the fuller RFC 6296 range validation.
func buildNPTv6Mapping(spec *bgpv1alpha1.NPTv6Spec) (nptv6.Mapping, error) {
	_, ula, err := net.ParseCIDR(spec.ULAPrefix)
	if err != nil {
		return nptv6.Mapping{}, fmt.Errorf("parse ulaPrefix %q: %w", spec.ULAPrefix, err)
	}
	_, pub, err := net.ParseCIDR(spec.PublicPrefix)
	if err != nil {
		return nptv6.Mapping{}, fmt.Errorf("parse publicPrefix %q: %w", spec.PublicPrefix, err)
	}
	return nptv6.Mapping{ULAPrefix: ula, PublicPrefix: pub}, nil
}

// RunGC performs a full garbage collection pass, removing orphaned BGP CRDs
// and orphaned VRF interfaces, and returns a summary of what it cleaned up.
// nodeName scopes the pass to CRDs owned by this node's BGPRouters, and edge,
// which must not be nil, keeps it off every VPC a Galactic Edge attachment
// uses on this node.
func RunGC(ctx context.Context, k8s client.Client, namespace, nodeName string, edge EdgeUsers) CleanupResult {
	var result CleanupResult
	edge = &passEdgeUsers{EdgeUsers: edge}

	// Phase 1: Remove orphaned BGP CRDs.
	orphans, err := CollectOrphanedCRDs(ctx, k8s, namespace, nodeName, edge)
	if err != nil {
		slog.Error("GC: failed to collect orphaned CRDs", "err", err)
		result.Errors++
	}
	if len(orphans) > 0 {
		slog.Info("GC: found orphaned CRDs", "count", len(orphans))
		crResult := RemoveOrphanedCRDs(ctx, k8s, orphans, edge)
		result.OrphanedCRDsRemoved += crResult.OrphanedCRDsRemoved
		result.HostLinksRemoved += crResult.HostLinksRemoved
		result.Errors += crResult.Errors
	}

	// Phase 2: Remove orphaned VRF interfaces.
	orphanedVRFs, err := CollectOrphanedVRFs(ctx, k8s, namespace, nodeName, edge)
	if err != nil {
		slog.Error("GC: failed to collect orphaned VRFs", "err", err)
		result.Errors++
	} else if len(orphanedVRFs) > 0 {
		slog.Info("GC: found orphaned VRFs", "count", len(orphanedVRFs))
		vrfResult := RemoveOrphanedVRFs(ctx, orphanedVRFs, edge)
		result.OrphanedVRFsRemoved += vrfResult.OrphanedVRFsRemoved
		result.Errors += vrfResult.Errors
	}

	if result.OrphanedCRDsRemoved > 0 || result.OrphanedVRFsRemoved > 0 || result.HostLinksRemoved > 0 {
		slog.Info("GC: cleanup complete",
			"crdsRemoved", result.OrphanedCRDsRemoved,
			"vrfsRemoved", result.OrphanedVRFsRemoved,
			"hostLinksRemoved", result.HostLinksRemoved,
			"errors", result.Errors)
	}

	return result
}

// collectNetNSPaths extracts every (containerID, netnsPath) pair recorded on a
// BGPAdvertisement's netns annotations, one per container that has ever
// attached to this attachment on this node. Pod churn adds entries without
// removing old ones, so an object can carry several.
func collectNetNSPaths(adv *bgpv1alpha1.BGPAdvertisement) map[string]string {
	paths := make(map[string]string)
	if adv.Annotations == nil {
		return paths
	}
	prefix := annotationNetNS + "."
	for key, value := range adv.Annotations {
		if strings.HasPrefix(key, prefix) {
			// The key format is "galactic.datum.net/netns.<containerID-prefix>"
			paths[key[len(prefix):]] = value
		}
	}
	return paths
}

// parseVRFName extracts the base62 VPC from a Galactic VRF interface name,
// reporting whether the name matched the current pattern.
//
// The interface name template zero-pads its base62 components while BGP CRD
// names use the raw values, so leading zeros are stripped to match the CRD
// naming convention.
func parseVRFName(name string) (vpc string, ok bool) {
	// The template is "G%09sV" — 1 + 9 + 1 = 11 characters. But base62
	// encoding can produce mixed alphanumeric, so we need a regex approach.
	matches := vrfNameRegex.FindStringSubmatch(name)
	if matches == nil {
		return "", false
	}
	// Strip leading zeros to reverse the %09s padding. BGP CRD names use the
	// raw base62 value (e.g. "10-dfw-worker" not "000000010-dfw-worker").
	return strings.TrimLeft(matches[1], "0"), true
}

// vpcFromVRFName resolves the VPC a kernel VRF interface belongs to, accepting
// both the current per-VPC name and the legacy pre-rename name. Both carry the
// same base62 VPC in the same leading position, so a legacy VRF resolves to
// exactly the VPC its BGPAdvertisements are named after.
func vpcFromVRFName(name string) (vpc string, ok bool) {
	if vpc, ok := parseVRFName(name); ok {
		return vpc, true
	}
	matches := legacyVRFNameRegex.FindStringSubmatch(name)
	if matches == nil {
		return "", false
	}
	// Strip the %09s padding exactly as parseVRFName does, so the VPC matches
	// CRD naming.
	return strings.TrimLeft(matches[1], "0"), true
}
