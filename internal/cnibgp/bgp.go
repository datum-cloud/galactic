// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cnibgp implements galactic-bgp, the SRv6/BGP/eBPF publish plugin in
// the galactic CNI chain. It is chain-invoked after the master plugin
// (galactic-veth or galactic-tap), never called as a library. Every address it
// advertises comes from prevResult, so it never configures the interface it
// does not own; host-interface gateway configuration lives in internal/hostgw,
// called directly by the master plugins.
//
// The eBPF registration itself lives in internal/plumbing/ebpf/attachreg,
// which the galactic-cni daemon also uses to rebuild rows a map recreation has
// lost. Two narrow exceptions there touch kernel state on this plugin's
// behalf. It resolves the host-side interface's ifindex with a read-only
// netlink.LinkByName to key its ifindex_vrf_table row, because the interface
// name is deterministic. It writes the VRF's shard egress routes, because the
// optional routing plugin in this chain may be absent from a conflist and the
// route must exist wherever a NAT66 shard is configured. That route
// encapsulates toward the shard's SID with this attachment's VRFID written
// into the Argument, which is what a shard reads back to tell one tenant on
// this node from another.
package cnibgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/cni/vpcfence"
	"go.datum.net/galactic/internal/cniipam"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/gc"
	"go.datum.net/galactic/internal/nodevpc"
	"go.datum.net/galactic/internal/plumbing/ebpf/attachreg"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/srv6"
	"go.datum.net/galactic/internal/sidecarreturn"
)

// maxRetries is the number of retry attempts for transient Kubernetes API
// errors during the publish phase. Total attempts are maxRetries+1.
const maxRetries = 2

// ifaceTypeVeth and ifaceTypeTap are the values publishConfig.ifaceType
// accepts. Inferred from prevResult, not from a config field.
const (
	ifaceTypeVeth = attachreg.InterfaceTypeVeth
	ifaceTypeTap  = attachreg.InterfaceTypeTap
)

// publishConfig carries the subset of this plugin's own config that
// publishing needs.
type publishConfig struct {
	vpc, vpcAttachment string
	// ifaceType selects the attachment's egress kind, veth or tap. Inferred from
	// prevResult, never a config field.
	ifaceType string
	// guestHWAddr is the guest-side veth's MAC from prevResult, or nil for a
	// tap, which reports no sandboxed interface.
	guestHWAddr net.HardwareAddr
}

// publishResult records what publishBGPState created, so cmdAdd can fold it
// into its rollback tracker. It records nothing about the vrf_table
// registration: that entry is shared by every attachment on this VPC and node,
// so a failed ADD must never unregister it.
type publishResult struct {
	advertisementCreated bool
	// vrfInstanceCreated is true only when this ADD's CreateOrUpdate for the
	// shared BGPVRFInstance actually created it, meaning this is the first
	// attachment on this VPC and node rather than one reusing a live sibling's
	// CRD. Rollback may delete the CRD only in that case.
	vrfInstanceCreated bool
	// sid is the computed SRv6 uSID for this attachment. Valid only when this
	// node's BGPRouter has an SRv6 locator and node ID configured, the same
	// condition registerEBPFDatapath skips on. Consumed by the EndpointSlice
	// publish step, which runs after publishBGPState returns rather than
	// inside its retry closure.
	sid netip.Addr
}

// isTransientError reports whether err may resolve on retry: API server
// unavailable, a timeout, or a network blip. Validation errors, not-found, and
// other permanent failures return false.
func isTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	unwrapped := errors.Unwrap(err)
	if unwrapped != nil {
		if errors.Is(unwrapped, context.DeadlineExceeded) || errors.Is(unwrapped, context.Canceled) {
			return true
		}
	}
	if apierrors.IsServiceUnavailable(err) ||
		apierrors.IsInternalError(err) ||
		apierrors.IsServerTimeout(err) ||
		apierrors.IsTooManyRequests(err) {
		return true
	}
	if netErr, ok := unwrapped.(interface{ Temporary() bool }); ok && netErr.Temporary() {
		return true
	}
	return false
}

// retryK8sOps runs fn up to maxRetries+1 times, backing off between attempts
// that fail with a transient Kubernetes API error. Each call gets a context
// bounded by timeout. A non-transient error returns immediately.
func retryK8sOps(timeout time.Duration, fn func(ctx context.Context) error) error {
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 100 * time.Millisecond
			time.Sleep(backoff)
			slog.Warn("Retrying k8s operations", "attempt", attempt+1, "backoff", backoff)
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		lastErr = fn(ctx)
		cancel()
		if lastErr == nil {
			return nil
		}
		if !isTransientError(lastErr) {
			return lastErr
		}
	}
	return lastErr
}

// bgpConfig holds the BGP values a caller needs to populate BGP CRDs.
type bgpConfig struct {
	asNumber    uint32
	routerName  string
	srv6Locator string
	nodeID      int32
	// ownShard looks up this node's own egress shard; nil looks up none.
	ownShard attachreg.OwnShardFn
}

// routeTarget returns the route target in "ASN:NN" form; see
// nodevpc.RouteTarget.
var routeTarget = nodevpc.RouteTarget

// lookupBGPRouter finds the Galactic-owned BGPRouter targeting this node in
// the given namespace; see nodevpc.LookupRouter.
func lookupBGPRouter(ctx context.Context, k8s client.Client, nodeName, namespace string) (bgpConfig, error) {
	r, err := nodevpc.LookupRouter(ctx, k8s, nodeName, namespace)
	if err != nil {
		return bgpConfig{}, err
	}
	return bgpConfig{asNumber: r.ASN, routerName: r.Name, srv6Locator: r.SRv6Locator, nodeID: r.NodeID}, nil
}

// buildVRFInstanceSpec constructs the BGPVRFInstanceSpec for a VPC attachment.
var buildVRFInstanceSpec = nodevpc.InstanceSpec

// buildAdvertisementSpec constructs the BGPAdvertisementSpec for a VPC
// attachment's pod subnets: one IPv6 prefix, plus an IPv4 prefix when the
// attachment is dual-stack.
func buildAdvertisementSpec(
	routerName, rtValue string, prefixes []string, vrfID int32,
) bgpv1alpha1.BGPAdvertisementSpec {
	function := bgpv1alpha1.SRv6FunctionEndDT46
	bgpPrefixes := make([]bgpv1alpha1.Prefix, len(prefixes))
	for i, p := range prefixes {
		bgpPrefixes[i] = bgpv1alpha1.Prefix(p)
	}
	return bgpv1alpha1.BGPAdvertisementSpec{
		RouterRef:     bgpv1alpha1.RouterRef{Name: routerName},
		AddressFamily: bgpv1alpha1.AddressFamily{AFI: bgpv1alpha1.AFIL2VPN, SAFI: bgpv1alpha1.SAFIEVPN},
		Prefixes:      bgpPrefixes,
		Communities:   []bgpv1alpha1.Community{bgpv1alpha1.Community(rtValue)},
		VRFID:         &vrfID,
		Function:      &function,
	}
}

// ipamAdvertisementPrefixes derives the prefixes to originate, plus the
// per-family values recorded in annotations, from ipamResult. A nil ipamResult
// means the attachment has no IPAM allocation, such as a tap workload managing
// its own addressing, and yields no prefixes.
func ipamAdvertisementPrefixes(ipamResult *cniipam.IPAMResult) (prefixes []string, ipv6Subnet, ipv4Addr string) {
	if ipamResult == nil {
		return nil, "", ""
	}
	if ipamResult.IPv6Subnet != nil {
		ipv6Subnet = ipamResult.IPv6Subnet.String()
		prefixes = append(prefixes, ipv6Subnet)
	}
	if ipamResult.IPv4Address != nil {
		ipv4Addr = ipamResult.IPv4Address.String()
		prefixes = append(prefixes, ipv4Addr+"/32")
	}
	return prefixes, ipv6Subnet, ipv4Addr
}

// localEgressPrefixes returns the guest prefixes and gateway host addresses
// that must pass through eBPF routing to the local kernel.
func localEgressPrefixes(ipamResult *cniipam.IPAMResult) []string {
	prefixes, _, _ := ipamAdvertisementPrefixes(ipamResult)
	if ipamResult == nil {
		return prefixes
	}
	if ipamResult.IPv6Gateway != nil {
		prefixes = append(prefixes, attachreg.HostPrefix(ipamResult.IPv6Gateway))
	}
	if ipamResult.IPv4Gateway != nil {
		prefixes = append(prefixes, attachreg.HostPrefix(ipamResult.IPv4Gateway))
	}
	return prefixes
}

// allAdvertisedPrefixes derives the full prefix set for a BGPAdvertisement
// from every subnet annotation on it, not just from the container being
// processed, because one BGPAdvertisement can be shared by several containers.
//
// The result is deduplicated by CIDR value. spec.Prefixes is
// x-kubernetes-list-type=set, so the API server rejects a duplicate outright.
// A replacement pod usually gets the same subnet its predecessor held, whose
// per-container annotation can still be present, and without this dedup those
// two identical values would both land in Prefixes and fail every ADD retry
// for the attachment.
func allAdvertisedPrefixes(annotations map[string]string) []string {
	seen := make(map[string]struct{})
	var prefixes []string
	addUnique := func(p string) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		prefixes = append(prefixes, p)
	}
	for key, value := range annotations {
		switch {
		case strings.HasPrefix(key, crdnames.AnnotationAllocatedSubnetIPv6+"."):
			addUnique(value)
		case strings.HasPrefix(key, crdnames.AnnotationAllocatedSubnetIPv4+"."):
			addUnique(value + "/32")
		}
	}
	sort.Strings(prefixes)
	return prefixes
}

// netNSExistsFn is a variable so tests can override it without needing a
// real netns bind-mount under /var/run/netns.
var netNSExistsFn = gc.NetNSExists

// pruneDeadContainerAnnotations removes every per-container annotation, netns
// and allocated subnet alike, whose recorded netns path no longer exists on
// this node.
//
// Garbage collection deletes only the whole CRD, and only once every container
// that ever referenced it is gone, which never happens while the attachment
// still has a live pod. Without pruning, annotations on a frequently churned
// attachment grow without bound, and a replacement pod reusing a dead
// sibling's subnet leaves allAdvertisedPrefixes' dedup as the only thing
// preventing a rejected update. This runs on the write path that already holds
// the current annotation set, so it self-heals the moment a container
// attaches.
func pruneDeadContainerAnnotations(annotations map[string]string) {
	prefix := crdnames.AnnotationNetNS + "."
	for key, netnsPath := range annotations {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if netNSExistsFn(netnsPath) {
			continue
		}
		containerIDSuffix := strings.TrimPrefix(key, prefix)
		delete(annotations, key)
		delete(annotations, crdnames.AnnotationAllocatedSubnetIPv6+"."+containerIDSuffix)
		delete(annotations, crdnames.AnnotationAllocatedSubnetIPv4+"."+containerIDSuffix)
	}
}

// publishBGPState creates the BGPVRFInstance and BGPAdvertisement CRDs and
// registers the eBPF uSID datapath entry, retrying transient Kubernetes API
// errors. The host gateway must already be configured by the master plugin.
func publishBGPState(
	args *skel.CmdArgs, cfg publishConfig, nodeName, namespace string, ipamResult *cniipam.IPAMResult,
	vpcHex string, k8s client.Client,
) (publishResult, error) {
	var result publishResult
	// Every write publishFenced makes is shared state of the VPC on this
	// node, so each attempt runs under the VPC's write fence.
	err := retryK8sOps(cniTimeout, func(ctx context.Context) error {
		return vpcfence.Write(ctx, cfg.vpc, func() error {
			return publishFenced(ctx, args, cfg, nodeName, namespace, ipamResult, vpcHex, k8s, &result)
		})
	})
	return result, err
}

// publishFenced is one attempt of publishBGPState, run under the VPC's write
// fence. It records what it created in result.
func publishFenced(
	ctx context.Context, args *skel.CmdArgs, cfg publishConfig, nodeName, namespace string,
	ipamResult *cniipam.IPAMResult, vpcHex string, k8s client.Client, result *publishResult,
) error {
	bgp, err := lookupBGPRouter(ctx, k8s, nodeName, namespace)
	if err != nil {
		return err
	}

	// Keyed by (vpc, node) rather than (vpc, attachment): the kernel VRF
	// is shared by every attachment on this VPC on this node, so they all
	// converge on one CRD and one Argument.
	vrfName := crdnames.BGPVRFInstanceName(cfg.vpc, nodeName)
	rtValue, err := routeTarget(int64(bgp.asNumber), vpcHex)
	if err != nil {
		return fmt.Errorf("compute route target: %w", err)
	}

	// Allocated, written and checked for a collision under the node's
	// Argument lock; see claimArgument.
	siblings := func() ([]string, error) { return siblingHostLinks(cfg.vpc, cfg.vpcAttachment) }
	release := func(argument int32) error {
		return attachreg.ReleaseArgument(ebpfPinDir,
			attachreg.Node{Locator: bgp.srv6Locator, NodeID: bgp.nodeID}, cfg.vpc, uint16(argument))
	}
	vrfID, created, err := claimArgument(ctx, k8s, namespace, bgp.routerName, vrfName,
		result.vrfInstanceCreated, siblings, func(vrfID int32) bgpv1alpha1.BGPVRFInstanceSpec {
			return buildVRFInstanceSpec(bgp.routerName, rtValue, vrfID)
		}, release)
	if created {
		result.vrfInstanceCreated = true
	}
	if err != nil {
		return err
	}
	slog.Debug("BGP: BGPVRFInstance applied", "resource_name", vrfName, "resource_namespace", namespace,
		"vrfID", vrfID, "routeTarget", rtValue, "router", bgp.routerName, "created", created)

	// Advertise guest prefixes only. Gateway addresses stay host-local
	// and are included separately in the eBPF pass-through routes.
	prefixes, ipv6Subnet, ipv4Addr := ipamAdvertisementPrefixes(ipamResult)

	// Nothing to publish when this node's router has no SRv6 locator or
	// node ID, so leave result.sid invalid rather than compute a SID for
	// an attachment that has no SRv6 endpoint.
	if bgp.srv6Locator != "" && bgp.nodeID != 0 {
		sid, err := srv6.ComputeSID(bgp.srv6Locator, bgp.nodeID, vrfID, bgpv1alpha1.SRv6FunctionEndDT46)
		if err != nil {
			return fmt.Errorf("compute SRv6 uSID: %w", err)
		}
		result.sid = sid
	}

	// Not tracked for rollback: the vrf_table entry is shared by every
	// attachment on this VPC and node, like the BGPVRFInstance above.
	scope := sidecarreturn.Scope{K8s: k8s, Namespace: namespace, Node: nodeName, VPC: cfg.vpc, Router: bgp.routerName}
	bgp.ownShard = func() (netip.Addr, error) { return ownEgressShard(ctx, k8s, nodeName, namespace) }
	// The check's row, with the enforce flag, goes in before the egress
	// program is attached and before the advertisement is visible, so a new
	// neighbour of a dedicated-address workload is checked from its first
	// packet.
	checked := seedTenantSource(ebpfPinDir, cfg.vpc, cfg.vpcAttachment, ipamResult)
	registered, err := registerEBPFDatapath(
		bgp, cfg.vpc, cfg.vpcAttachment, cfg.ifaceType, uint16(vrfID), ebpfPinDir, localEgressPrefixes(ipamResult),
		func(row usidmap.VRFEntry, table uint32) error { return scope.Preserve(ctx, row, table) },
	)
	if err != nil {
		return fmt.Errorf("register eBPF uSID datapath: %w", err)
	}
	if registered {
		registerTenantGateway(ebpfPinDir, cfg.vpc, cfg.vpcAttachment, ipamResult)
	}
	err = activateTrafficPolicy(ebpfPinDir, cfg.vpc, cfg.vpcAttachment, registered, ipamResult, cfg.guestHWAddr)
	if err != nil {
		return fmt.Errorf("activate traffic policy: %w", err)
	}

	adv := &bgpv1alpha1.BGPAdvertisement{
		ObjectMeta: metav1.ObjectMeta{
			Name:      crdnames.BGPAdvertisementName(cfg.vpc, cfg.vpcAttachment, nodeName),
			Namespace: namespace,
		},
	}
	var mergedPrefixes []string
	var advOp controllerutil.OperationResult
	// A predecessor's DEL on this node can update or delete the same
	// advertisement between CreateOrUpdate's read and write; reread and
	// write again rather than fail the ADD.
	err = retry.OnError(retry.DefaultRetry, func(err error) bool {
		return apierrors.IsConflict(err) || apierrors.IsNotFound(err)
	}, func() error {
		*adv = bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{Name: adv.Name, Namespace: adv.Namespace}}
		var err error
		advOp, err = controllerutil.CreateOrUpdate(ctx, k8s, adv, func() error {
			if adv.Annotations == nil {
				adv.Annotations = make(map[string]string)
			}
			adv.Annotations[crdnames.NetNSKey(args.ContainerID)] = args.Netns
			if ipv6Subnet != "" {
				adv.Annotations[crdnames.SubnetKeyIPv6(args.ContainerID)] = ipv6Subnet
			}
			if ipv4Addr != "" {
				adv.Annotations[crdnames.SubnetKeyIPv4(args.ContainerID)] = ipv4Addr
			}
			// The attachment's config carries no "ipam" block, such as a tap
			// workload managing its own addressing. Mark the advertisement so
			// its empty spec.prefixes reads as intentional rather than as
			// addressing that failed to arrive. Cleared once any ADD for this
			// attachment does carry an allocation.
			if ipamResult == nil {
				adv.Annotations[crdnames.AnnotationNoAddressing] = crdnames.AnnotationNoAddressingValue
			} else {
				delete(adv.Annotations, crdnames.AnnotationNoAddressing)
			}
			// Prune dead siblings first, so a replaced pod's stale annotation
			// cannot collide with this ADD's usually identical prefix.
			// The row is in place and the program is attached, so say it
			// before the advertisement is visible. The daemon owns the value
			// afterwards, and an older one rewrites it to "true".
			if checked && registered {
				adv.Annotations[crdnames.AnnotationSourceCheckEligible] = crdnames.AnnotationSourceCheckEnforcedValue
				delete(adv.Annotations, crdnames.AnnotationSourceCheckReason)
			}
			pruneDeadContainerAnnotations(adv.Annotations)
			mergedPrefixes = allAdvertisedPrefixes(adv.Annotations)
			adv.Spec = buildAdvertisementSpec(bgp.routerName, rtValue, mergedPrefixes, vrfID)
			return nil
		})
		return err
	})
	if err != nil {
		return fmt.Errorf("apply BGPAdvertisement: %w", err)
	}
	// Gated on a genuine create, like vrfInstanceCreated above. A
	// BGPAdvertisement is reused across pod churn on the same attachment,
	// so marking it created on a mere update would let rollback delete one
	// still backing a live container's route.
	if advOp == controllerutil.OperationResultCreated {
		result.advertisementCreated = true
	}
	// The fallback for an instance that moved here from a node whose DEL
	// never ran: its advertisement would otherwise stay until that
	// node's GC, and the attachment's status would flip between the two.
	// Best effort, since failing the ADD over it would roll back this
	// node's own advertisement.
	if err := deleteOtherNodeAdvertisements(ctx, k8s, namespace, cfg.vpc, cfg.vpcAttachment, nodeName, adv); err != nil {
		slog.Warn("ADD: could not delete other nodes' advertisements for this attachment",
			"err", err, "vpc", cfg.vpc, "vpcAttachment", cfg.vpcAttachment)
	}
	slog.Debug("BGP: BGPAdvertisement applied", "resource_name", adv.Name, "resource_namespace", namespace,
		"prefixes", mergedPrefixes, "addedPrefixes", prefixes, "containerID", args.ContainerID, "operation", advOp)

	slog.Info("ADD: BGP state published", "containerID", args.ContainerID,
		"vpc", cfg.vpc, "vpcAttachment", cfg.vpcAttachment)
	return nil
}

// deleteOtherNodeAdvertisements deletes every other node's advertisement for
// this attachment created before own, this node's. An attachment identity runs
// on one node at a time, so an older one elsewhere is the leftover of a
// predecessor whose DEL never ran. That node's galactic-cni removes the tap
// such a predecessor leaves once no VMM holds it (internal/installer
// staletaps.go). A newer one is left alone, so two ADDs racing on two nodes
// never delete each other's; the newer node's ADD removes the older.
// Creation times are the API server's, so node clocks do not matter.
func deleteOtherNodeAdvertisements(
	ctx context.Context, k8s client.Client, namespace, vpc, vpcAttachment, nodeName string,
	own *bgpv1alpha1.BGPAdvertisement,
) error {
	// Only the current name form, which encodes both segments: a raw base62
	// legacy name can collide with another attachment's encoded one, and a
	// wrong guess here deletes a live advertisement. GC collects legacy ones.
	prefixes := []string{crdnames.BGPAdvertisementName(vpc, vpcAttachment, "")}
	var advertisements bgpv1alpha1.BGPAdvertisementList
	if err := k8s.List(ctx, &advertisements, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list BGPAdvertisements: %w", err)
	}
	var errs []error
	for i := range advertisements.Items {
		other := &advertisements.Items[i]
		if other.Name == own.Name || !otherNodeAdvertisement(other.Name, prefixes, nodeName) ||
			!other.CreationTimestamp.Before(&own.CreationTimestamp) {
			continue
		}
		if err := k8s.Delete(ctx, other, client.Preconditions{UID: &other.UID}); client.IgnoreNotFound(err) != nil {
			errs = append(errs, fmt.Errorf("delete BGPAdvertisement %s: %w", other.Name, err))
			continue
		}
		slog.Info("ADD: deleted another node's leftover advertisement for this attachment",
			"resource_name", other.Name, "vpc", vpc, "vpcAttachment", vpcAttachment)
	}
	return errors.Join(errs...)
}

// otherNodeAdvertisement reports whether name is, under one of prefixes, an
// advertisement for the attachment on a node other than nodeName.
func otherNodeAdvertisement(name string, prefixes []string, nodeName string) bool {
	for _, p := range prefixes {
		if rest, ok := strings.CutPrefix(name, p); ok && rest != "" && rest != nodeName {
			return true
		}
	}
	return false
}

// releaseAdvertisement removes containerID from this node's advertisement for
// the attachment, the record its ADD added it to, and deletes the
// advertisement once no container it records is still alive. A replacement
// container whose ADD ran first keeps it, with only its own entries left. In
// the kubelet's usual order, the old sandbox's DEL before the new one's ADD,
// the advertisement is deleted and the ADD creates it again.
// Writes carry the advertisement's resourceVersion, so a concurrent ADD is
// never overwritten or deleted out from under: the conflict rereads it.
func releaseAdvertisement(
	ctx context.Context, k8s client.Client, namespace, vpc, vpcAttachment, nodeName, containerID string,
) error {
	key := client.ObjectKey{Namespace: namespace, Name: crdnames.BGPAdvertisementName(vpc, vpcAttachment, nodeName)}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var adv bgpv1alpha1.BGPAdvertisement
		if err := k8s.Get(ctx, key, &adv); err != nil {
			return client.IgnoreNotFound(err)
		}
		if adv.Annotations == nil {
			adv.Annotations = map[string]string{}
		}
		// One that records no container at all has unknown liveness, as GC
		// treats it, so it is left to GC.
		if !recordsContainer(adv.Annotations) {
			return nil
		}
		delete(adv.Annotations, crdnames.NetNSKey(containerID))
		delete(adv.Annotations, crdnames.SubnetKeyIPv6(containerID))
		delete(adv.Annotations, crdnames.SubnetKeyIPv4(containerID))
		pruneDeadContainerAnnotations(adv.Annotations)
		if !recordsContainer(adv.Annotations) {
			err := k8s.Delete(ctx, &adv, client.Preconditions{UID: &adv.UID, ResourceVersion: &adv.ResourceVersion})
			return client.IgnoreNotFound(err)
		}
		prefixes := allAdvertisedPrefixes(adv.Annotations)
		adv.Spec.Prefixes = make([]bgpv1alpha1.Prefix, len(prefixes))
		for i, p := range prefixes {
			adv.Spec.Prefixes[i] = bgpv1alpha1.Prefix(p)
		}
		return client.IgnoreNotFound(k8s.Update(ctx, &adv))
	})
}

// recordsContainer reports whether annotations still record any container.
func recordsContainer(annotations map[string]string) bool {
	prefix := crdnames.AnnotationNetNS + "."
	for key := range annotations {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// egressConfig returns the egress shard configuration CNI ADD installs a
// VRF's shard routes from. cniConfig is nil until InitCNIConfig runs, which
// unit tests calling registerEBPFDatapath directly never do; that reads as
// no shard configured.
func egressConfig() attachreg.EgressConfig {
	if cniConfig == nil {
		return attachreg.EgressConfig{}
	}
	return attachreg.EgressConfig{ShardSIDs: cniConfig.EgressShardSIDs, NAT64Prefix: cniConfig.NAT64Prefix}
}

// registerEBPFDatapath registers this attachment against the eBPF uSID
// datapath's pinned maps under pinDir through attachreg.RegisterDatapath, with
// this ADD's egress configuration. registered is false with a nil error only
// when this router has no SRv6 locator or node ID configured.
//
// prefixes are this attachment's guest CIDRs and gateway host addresses, as
// localEgressPrefixes produces them.
func registerEBPFDatapath(
	bgp bgpConfig, vpc, vpcAttachment, ifaceType string, argument uint16, pinDir string, prefixes []string,
	preserveLegacyReturn func(usidmap.VRFEntry, uint32) error,
) (registered bool, err error) {
	return attachreg.RegisterDatapath(pinDir, attachreg.Registration{
		Node:                 attachreg.Node{Locator: bgp.srv6Locator, NodeID: bgp.nodeID},
		VPC:                  vpc,
		VPCAttachment:        vpcAttachment,
		InterfaceType:        ifaceType,
		Argument:             argument,
		LocalPrefixes:        prefixes,
		Egress:               egressConfig(),
		OwnShard:             bgp.ownShard,
		PreserveLegacyReturn: preserveLegacyReturn,
	})
}

// ownEgressShard returns the SID of the EgressShard running on node, or the
// zero Addr when this node's tenants could use none. It applies the rule
// galactic-nat does before it claims a VPC's pair: exactly one shard not being
// deleted targets the node, and it reports a SID and Programmed=True.
func ownEgressShard(ctx context.Context, k8s client.Client, node, namespace string) (netip.Addr, error) {
	var shards bgpv1alpha1.EgressShardList
	if err := k8s.List(ctx, &shards, client.InNamespace(namespace)); err != nil {
		return netip.Addr{}, fmt.Errorf("list EgressShards: %w", err)
	}
	var own *bgpv1alpha1.EgressShard
	for i := range shards.Items {
		s := &shards.Items[i]
		if s.Spec.TargetRef.Name != node || !s.DeletionTimestamp.IsZero() {
			continue
		}
		if own != nil {
			return netip.Addr{}, nil
		}
		own = s
	}
	if own == nil || own.Status.ShardSID == "" ||
		!meta.IsStatusConditionTrue(own.Status.Conditions, bgpv1alpha1.ConditionTypeProgrammed) {
		return netip.Addr{}, nil
	}
	sid, err := netip.ParseAddr(own.Status.ShardSID)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("EgressShard %s status.shardSID: %w", own.Name, err)
	}
	return sid, nil
}

// registerTenantGateway records this attachment's IPAM gateways in
// tenant_gw_table through attachreg.RegisterTenantGateway. A nil ipamResult
// removes the entry instead. Every failure is logged, not returned.
func registerTenantGateway(pinDir, vpc, vpcAttachment string, ipamResult *cniipam.IPAMResult) {
	var gw *attachreg.Gateways
	if ipamResult != nil {
		gw = &attachreg.Gateways{IPv6: ipamResult.IPv6Gateway, IPv4: ipamResult.IPv4Gateway}
	}
	attachreg.RegisterTenantGateway(pinDir, vpc, vpcAttachment, gw)
}
