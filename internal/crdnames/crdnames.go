// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package crdnames is the shared vocabulary for naming and annotating the
// BGPVRFInstance and BGPAdvertisement CRDs a VPC attachment's chain of plugins
// cooperate on: galactic-bgp writes them, galactic-ipam's deallocation path
// reads the subnet annotations back, and galactic-router's GC reads the netns
// annotation to decide liveness. It is a leaf package so none of those need to
// import each other just to agree on a name.
package crdnames

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"go.datum.net/galactic/internal/plumbing/intf"
)

// AnnotationAllocatedSubnetIPv6 is the BGPAdvertisement annotation key prefix
// holding a container's allocated IPv6 pod subnet CIDR. The full key appends a
// truncated container ID; see SubnetKeyIPv6.
const AnnotationAllocatedSubnetIPv6 = "galactic.datum.net/allocated-subnet-ipv6"

// AnnotationAllocatedSubnetIPv4 is the BGPAdvertisement annotation key prefix
// holding a container's allocated IPv4 pod address, when the attachment is
// dual-stack. The full key appends a truncated container ID; see
// SubnetKeyIPv4.
const AnnotationAllocatedSubnetIPv4 = "galactic.datum.net/allocated-subnet-ipv4"

// AnnotationNetNS is the BGPAdvertisement annotation key prefix holding a
// container's CNI-provided network namespace path. GC checks whether that exact
// path still exists to decide whether the container is live, and cannot
// reconstruct it from the container ID, since netns bind mounts are named by
// the runtime's own convention. The full key appends a truncated container ID;
// see NetNSKey.
const AnnotationNetNS = "galactic.datum.net/netns"

// AnnotationNoAddressing marks a BGPAdvertisement whose spec.prefixes is empty
// by design, because the attachment's config carries no "ipam" block and no
// address was ever requested. A VM managing its own addressing is a supported
// case.
//
// Without it, an empty spec.prefixes is indistinguishable from addressing that
// failed to arrive. Set to AnnotationNoAddressingValue whenever the publish
// path runs with no IPAM result, cleared otherwise.
//
// Not keyed per container ID, unlike the annotations above: every container
// under one VPCAttachment shares the master plugin's config, so they always
// agree on whether addressing was requested.
const AnnotationNoAddressing = "galactic.datum.net/no-addressing"

// AnnotationNoAddressingValue is the only value AnnotationNoAddressing is set
// to. Named so callers and tests share one spelling.
const AnnotationNoAddressingValue = "true"

// AnnotationSourceCheckEligible is the BGPAdvertisement annotation galactic-cni
// run sets to "true" when the tenant source-block check covers the attachment
// and to "false" when it cannot, in which case AnnotationSourceCheckReason
// names why. Whoever programs a dedicated-egress rule for the attachment
// refuses it unless this reads "true". Absent until galactic-cni has examined
// the attachment, which reads as not eligible.
const AnnotationSourceCheckEligible = "galactic.datum.net/source-check-eligible"

// AnnotationSourceCheckEnforcedValue is the third value of
// AnnotationSourceCheckEligible. galactic-cni run writes it only once the
// attachment's source-block row is written and set to enforce, and writes
// "true" again when it is not. Whoever programs a dedicated-egress rule for the
// attachment, or for any attachment of its VPC on the same node, requires it:
// "true" says the check could cover the attachment, not that it does.
//
// It shares the eligible annotation on purpose. An older galactic-cni, started
// by a rollback, writes "true" over any other value on its first pass, so the
// mark cannot outlive the version that keeps it true; a separate annotation
// would stay behind.
const AnnotationSourceCheckEnforcedValue = "enforced"

// AnnotationSourceCheckReason is the BGPAdvertisement annotation holding why
// AnnotationSourceCheckEligible is "false", one of self_managed_addresses,
// no_ipv6_block or multiple_ipv6_blocks. Absent when the attachment is
// eligible.
const AnnotationSourceCheckReason = "galactic.datum.net/source-check-ineligible-reason"

// AnnotationSourceCheckEligibleValue, AnnotationSourceCheckIneligibleValue and
// AnnotationSourceCheckEnforcedValue are the values
// AnnotationSourceCheckEligible takes. Eligible only: "true".
const (
	AnnotationSourceCheckEligibleValue   = "true"
	AnnotationSourceCheckIneligibleValue = "false"
)

// AnnotationSID is the per-pod EndpointSlice annotation holding the computed
// SRv6 uSID that routes traffic to this pod's VRF. Human-readable detail, and
// absent when this node's BGPRouter has no SRv6 locator or node ID
// configured.
const AnnotationSID = "galactic.datum.net/srv6-sid"

// AnnotationSandboxID is the per-pod EndpointSlice annotation holding the
// container ID of the pod sandbox whose CNI ADD last wrote the slice. CNI DEL
// deletes the slice only when this names the sandbox being torn down, so a
// late DEL for a pod's previous sandbox never removes the slice its
// replacement wrote. Absent on a slice the node-side repair recreated, which
// no DEL deletes; the owner reference to the pod reclaims it instead.
const AnnotationSandboxID = "galactic.datum.net/sandbox-id"

// LabelTenantID is the per-pod EndpointSlice label carrying the
// TenantIdentifier value, which is how the HTTP ingress extension server finds
// the EndpointSlices for a VPC attachment. A label rather than only an
// annotation, because annotations are not selectable in a List or Watch.
const LabelTenantID = "galactic.datum.net/tenant-id"

// AnnotationTenantID is the per-pod EndpointSlice annotation carrying the same
// TenantIdentifier value as LabelTenantID, as human-readable detail alongside
// the label that drives discovery.
const AnnotationTenantID = LabelTenantID

// Labels and annotations of the BGPAdvertisement galactic-controller
// publishes for one accepted Galactic Edge route (EdgeAdvertisementName).
// galactic-router advertises one only while the forwarding gate it names is
// open on its node: the host link AnnotationEdgeHostLink, while it is the
// edge link of address AnnotationEdgeAddress, holds an unexpired gate for the
// advertised prefix.
const (
	// LabelEdgeRoute is the route's metadata.uid. Its presence marks the
	// advertisement as an edge route's.
	LabelEdgeRoute = "galactic.datumapis.com/edge-route"
	// LabelEdgeEpoch is the accepted claim epoch the advertisement is for.
	LabelEdgeEpoch = "galactic.datumapis.com/edge-epoch"
	// AnnotationEdgeRoute is the route's namespace and name.
	AnnotationEdgeRoute = "galactic.datumapis.com/edge-route"
	// AnnotationEdgeHostLink is the accepted attachment's host link.
	AnnotationEdgeHostLink = "galactic.datumapis.com/edge-host-link"
	// AnnotationEdgeAddress is the accepted attachment's own address.
	AnnotationEdgeAddress = "galactic.datumapis.com/edge-address"
)

// EdgeAdvertisementName returns the name of the BGPAdvertisement for the
// Galactic Edge route with metadata.uid routeUID. One route has one
// advertisement, which follows its accepted holder; a route recreated under
// the same name has a new UID and so a new advertisement.
func EdgeAdvertisementName(routeUID string) string {
	return "edge-" + routeUID
}

// Labels and annotations of the BGPAdvertisement galactic-controller
// publishes for the /128 of one serving Galactic Edge listener attachment
// (EdgeListenerAdvertisementName). It carries no LabelEdgeRoute, so
// galactic-router advertises it as it does any other advertisement, with no
// forwarding gate, and router GC, finding no netns annotation on it, never
// reclaims it: galactic-controller withdraws it.
const (
	// LabelEdgeListener is the listener's metadata.uid. Its presence marks
	// the advertisement as a listener attachment's.
	LabelEdgeListener = "galactic.datumapis.com/edge-listener"
	// LabelEdgeListenerAttachment is the attachment's metadata.uid.
	LabelEdgeListenerAttachment = "galactic.datumapis.com/edge-listener-attachment"
	// LabelEdgeListenerKey is EdgeListenerKey of the listener's namespace
	// and name, which selects every advertisement of a listener by name,
	// whichever object of that name it was published for.
	LabelEdgeListenerKey = "galactic.datumapis.com/edge-listener-key"
	// LabelEdgeListenerVPC is the base62 identifier of the gVPC the
	// advertisement is published in.
	LabelEdgeListenerVPC = "galactic.datumapis.com/edge-listener-vpc"
	// AnnotationEdgeListener is the listener's namespace and name.
	AnnotationEdgeListener = "galactic.datumapis.com/edge-listener"
	// AnnotationEdgeListenerAttachment is the attachment's namespace and
	// name.
	AnnotationEdgeListenerAttachment = "galactic.datumapis.com/edge-listener-attachment"
)

// edgeListenerKeyLen is how many hex characters of a SHA-256 EdgeListenerKey
// keeps.
const edgeListenerKeyLen = 32

// EdgeListenerKey returns the value of LabelEdgeListenerKey for the listener
// namespace/name: a hash, since a listener's name may be longer than a label
// value. A reader checks AnnotationEdgeListener as well.
func EdgeListenerKey(namespace, name string) string {
	sum := sha256.Sum256([]byte(namespace + "/" + name))
	return hex.EncodeToString(sum[:])[:edgeListenerKeyLen]
}

// EdgeListenerAdvertisementName returns the name of the BGPAdvertisement of
// the /128 of the listener attachment with metadata.uid attachmentUID. An
// attachment serves at most one listener, so it has at most one.
func EdgeListenerAdvertisementName(attachmentUID string) string {
	return "edge-listener-" + attachmentUID
}

// containerIDLen is how many characters of a container ID appear in an
// annotation key. Kubernetes limits the name part of an annotation key to 63
// bytes, and the longest prefix here is 22 bytes, leaving 41 for the suffix.
const containerIDLen = 41

// truncate returns id, shortened to containerIDLen characters if longer.
func truncate(id string) string {
	if len(id) > containerIDLen {
		return id[:containerIDLen]
	}
	return id
}

// SubnetKeyIPv6 returns the annotation key for storing the allocated IPv6
// subnet for the given container ID.
func SubnetKeyIPv6(containerID string) string {
	return fmt.Sprintf("%s.%s", AnnotationAllocatedSubnetIPv6, truncate(containerID))
}

// SubnetKeyIPv4 returns the annotation key for storing the allocated IPv4
// address for the given container ID.
func SubnetKeyIPv4(containerID string) string {
	return fmt.Sprintf("%s.%s", AnnotationAllocatedSubnetIPv4, truncate(containerID))
}

// NetNSKey returns the annotation key for storing the network namespace path
// used by the given container ID.
func NetNSKey(containerID string) string {
	return fmt.Sprintf("%s.%s", AnnotationNetNS, truncate(containerID))
}

// LegacyIngressAttachment is the attachment segment of the BGPAdvertisement the
// legacy ingress sidecar publishes for a VPC on a node. No attachment link backs
// it, so galactic-cni never marks it for the source check.
const LegacyIngressAttachment = "ingress"

// HasCNIContainer reports whether the advertisement carries a CNI container's
// network namespace annotation. CNI can inherit Worker labels when it uses
// the same tenant advertisement name, so the container annotation takes precedence.
func HasCNIContainer(annotations map[string]string) bool {
	for key := range annotations {
		if strings.HasPrefix(key, AnnotationNetNS+".") {
			return true
		}
	}
	return false
}

// nameSegmentHashLen is the number of hex characters kept from the SHA-256 fallback.
const nameSegmentHashLen = 12

// nameSegment renders a base62 identifier as the lowercase hex it encodes,
// since metadata.name must be a lowercase RFC 1123 subdomain and base62 turns
// uppercase at 36. Input that is not valid base62 is hashed under an "x" prefix
// no hex encoding can produce.
func nameSegment(id string) string {
	if encoded, err := intf.Base62ToHex(id); err == nil && encoded != "" {
		return encoded
	}
	sum := sha256.Sum256([]byte(id))
	return "x" + hex.EncodeToString(sum[:])[:nameSegmentHashLen]
}

// VPCSegment returns the leading segment every BGP CRD name starts with for a base62 VPC.
func VPCSegment(vpc string) string {
	return nameSegment(vpc)
}

// BGPVRFInstanceName returns the deterministic name for a BGPVRFInstance,
// keyed by (vpc, node). The kernel VRF is shared by every attachment, pod or
// VM, on this VPC on this node, so they must all resolve to the same
// BGPVRFInstance rather than each creating one.
func BGPVRFInstanceName(vpc, nodeName string) string {
	return fmt.Sprintf("%s-%s", VPCSegment(vpc), nodeName)
}

// BGPAdvertisementName returns the deterministic name for a BGPAdvertisement,
// keyed by (vpc, vpcAttachment, node).
//
// The node segment is required. A VPCAttachment identifies one logical
// attachment but is not unique per node: a multi-replica Deployment spread
// across nodes is ordinary, and every replica's CNI ADD carries the same
// VPCAttachment identity. Without node in the key, every node with a live
// attachment races to write one shared object, each write replacing the
// previous node's router reference and prefixes, so only the last writer is
// advertised. Traffic for the first node's local pod is then redirected to the
// second node's SID instead of delivered locally, and the second node's egress
// route registration collides with itself for the same reason.
//
// This is also why VRF-level address overlap across nodes is tolerated rather
// than prevented: two nodes may each carry local traffic for the same VPC, and
// neither advertisement may displace the other.
//
// All three segments pass through nameSegment except node, which is included
// raw, matching BGPVRFInstanceName.
func BGPAdvertisementName(vpc, vpcAttachment, nodeName string) string {
	return fmt.Sprintf("%s-%s-%s", VPCSegment(vpc), nameSegment(vpcAttachment), nodeName)
}

// serviceVIPBindingHashLen is how many hex characters of the binding identity's
// SHA-256 ServiceVIPBindingName keeps.
const serviceVIPBindingHashLen = 16

// ServiceVIPBindingName returns the deterministic name of the ServiceVIPBinding
// galactic-router writes for one backend of one NetworkService VIP on nodeName:
// "<rule>-<node>-<hash>", where the hash covers every part of the identity, so
// two backends of one VIP on one node, the case a selector makes routine, get
// distinct names. The readable prefix is cut to keep the result within an
// object name's 253 characters and trimmed to end in an alphanumeric.
func ServiceVIPBindingName(rule, nodeName, vip, backend string, backendPort int32) string {
	return serviceVIPBindingName(rule, rule, nodeName, vip, backend, backendPort)
}

// TenantServiceVIPBindingName is ServiceVIPBindingName for a NetworkService in
// namespace whose bindings live in another namespace: the prefix is
// "<namespace>-<rule>-<node>" and the hash covers "<namespace>/<rule>", which
// no rule name can be, so it never matches a name ServiceVIPBindingName gives.
func TenantServiceVIPBindingName(namespace, rule, nodeName, vip, backend string, backendPort int32) string {
	return serviceVIPBindingName(namespace+"/"+rule, namespace+"-"+rule, nodeName, vip, backend, backendPort)
}

func serviceVIPBindingName(ruleKey, rulePrefix, nodeName, vip, backend string, backendPort int32) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%s/%s/%d", ruleKey, nodeName, vip, backend, backendPort)))
	suffix := "-" + hex.EncodeToString(sum[:])[:serviceVIPBindingHashLen]
	prefix := rulePrefix + "-" + nodeName
	if maxPrefix := 253 - len(suffix); len(prefix) > maxPrefix {
		prefix = prefix[:maxPrefix]
	}
	prefix = strings.TrimRightFunc(prefix, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9')
	})
	return prefix + suffix
}

// TenantIdentifier returns the value identifying a VPC attachment across the
// EndpointSlice discovery surface: a plain (vpc, vpcAttachment) join, not run
// through nameSegment.
//
// Those that are encoded build an object name, which must be a lowercase RFC
// 1123 subdomain; this builds a label and annotation value, which permits
// uppercase. Staying unencoded also keeps it reversible: a consumer recovers
// the original vpc by splitting on the first "-", which works because both
// halves are base62 and so never contain the separator. Hex encoding would make
// that split unrecoverable.
func TenantIdentifier(vpc, vpcAttachment string) string {
	return fmt.Sprintf("%s-%s", vpc, vpcAttachment)
}

// EndpointSliceName returns the deterministic name for the per-pod
// EndpointSlice galactic-bgp publishes, a passthrough of the pod's own name
// since slices are one per pod. Centralized here like every other name in this
// package, so callers never spell the convention out themselves.
func EndpointSliceName(podName string) string {
	return podName
}

// ParseTenantIdentifier splits a TenantIdentifier value back into its vpc and
// vpcAttachment components. It is the ingress sidecar's only way to recover
// vpc, the value the kernel-side VRF primitives are keyed by, since neither the
// label nor the annotation carries vpc on its own.
//
// The split is unambiguous: both components are non-empty base62 strings, and
// base62 never contains "-", so vpc can never contain the separator the two
// halves are joined with. Nothing is lossy here, unlike recovering vpc from a
// zero-padded kernel interface name.
//
// ok is false when id contains no "-" or either half is empty.
func ParseTenantIdentifier(id string) (vpc, vpcAttachment string, ok bool) {
	vpc, vpcAttachment, found := strings.Cut(id, "-")
	if !found || vpc == "" || vpcAttachment == "" {
		return "", "", false
	}
	return vpc, vpcAttachment, true
}

// Labels and annotation of the BGPAdvertisement Galactic Worker publishes for
// the addresses of a routed_link or socket claim (WorkerAdvertisementName).
// It carries no netns annotation, so galactic-router's GC never judges it;
// Worker withdraws it when the claim goes, its lease expires or its pod is
// gone.
const (
	// LabelWorkerVPC is the claim's base62 VPC.
	LabelWorkerVPC = "galactic.datumapis.com/worker-vpc"
	// LabelWorkerNode is the node of the Worker that published it.
	LabelWorkerNode = "galactic.datumapis.com/worker-node"
	// LabelWorkerAttachment is the UID of the claim's attachment.
	LabelWorkerAttachment = "galactic.datumapis.com/worker-attachment"
	// AnnotationWorkerPod is the UID of the pod the claim's routed link
	// serves.
	AnnotationWorkerPod = "galactic.datumapis.com/worker-pod"
)

// WorkerAdvertisementName returns the name of the BGPAdvertisement Worker on
// nodeName publishes for a claim on attachment attachmentUID in vpc, used
// when the tenant advertisement name is occupied by another writer or the
// attachment records no base62 identifier. It leads with the VPC segment,
// as every BGP CRD name does.
func WorkerAdvertisementName(vpc, attachmentUID, nodeName string) string {
	return BGPAdvertisementName(vpc, attachmentUID, nodeName)
}
