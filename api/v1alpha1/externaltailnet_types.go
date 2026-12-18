// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// ExternalTailnetControlURL is Tailscale's coordination service, the
	// only control server an ExternalTailnet accepts.
	ExternalTailnetControlURL = "https://controlplane.tailscale.com"

	// TailscaleTailnetPrefix is the IPv6 prefix Tailscale's service assigns
	// device addresses from. Every tailnet on the service uses it.
	TailscaleTailnetPrefix = "fd7a:115c:a1e0::/48"

	// ExternalTailnetMaxAdvertisedPrefixes is the most gVPC prefixes one
	// ExternalTailnet advertises into the tailnet.
	ExternalTailnetMaxAdvertisedPrefixes = 16
)

// ExternalTailnetAddressMode is how tailnet device addresses appear in the
// gVPC.
// +kubebuilder:validation:Enum=Routed;Translated
type ExternalTailnetAddressMode string

const (
	// ExternalTailnetRouted routes the tailnet's prefix into the gVPC
	// unchanged: both sides see each other's real addresses.
	ExternalTailnetRouted ExternalTailnetAddressMode = "Routed"
	// ExternalTailnetTranslated maps each tailnet peer to a stable /128 in a
	// /96 allocated from the gVPC, for tailnets whose prefix overlaps
	// another's. gVPC addresses are not rewritten.
	ExternalTailnetTranslated ExternalTailnetAddressMode = "Translated"
)

// Condition types of an ExternalTailnet. The external tailnet reconciler
// sets all of them.
const (
	// ExternalTailnetRegistered is True while at least one provider
	// instance is a node of the tailnet.
	ExternalTailnetRegistered = "Registered"
	// ExternalTailnetRoutesApproved is True while the tailnet has approved
	// every advertised prefix for at least one registered instance.
	ExternalTailnetRoutesApproved = "RoutesApproved"
	// ExternalTailnetRouteAccepted is True while Edge core has accepted an
	// instance's claim on the EdgeRoute for the tailnet prefix.
	ExternalTailnetRouteAccepted = "RouteAccepted"
	// ExternalTailnetReady is True while Registered, RoutesApproved and
	// RouteAccepted are all True.
	ExternalTailnetReady = "Ready"
)

// Reasons on ExternalTailnet conditions.
const (
	// ExternalTailnetReasonPending: no instance has reported yet.
	ExternalTailnetReasonPending = "Pending"
	// ExternalTailnetReasonRegistered: Registered is True.
	ExternalTailnetReasonRegistered = "Registered"
	// ExternalTailnetReasonCredentialsRejected: the tailnet refused the auth
	// key, because it expired, was revoked or lacks the requested tags.
	ExternalTailnetReasonCredentialsRejected = "CredentialsRejected"
	// ExternalTailnetReasonAuthKeyNotFound: the Secret or key that
	// authKeySecretRef names does not exist.
	ExternalTailnetReasonAuthKeyNotFound = "AuthKeyNotFound"
	// ExternalTailnetReasonApproved: RoutesApproved is True.
	ExternalTailnetReasonApproved = "Approved"
	// ExternalTailnetReasonNotApproved: the tailnet has not approved every
	// advertised prefix, so no device sends to the gVPC.
	ExternalTailnetReasonNotApproved = "NotApproved"
	// ExternalTailnetReasonAccepted: RouteAccepted is True.
	ExternalTailnetReasonAccepted = "Accepted"
	// ExternalTailnetReasonNoPrimary: instances have reported, and the
	// tailnet has made none of them the primary subnet router for every
	// advertised prefix, so none claims the tailnet prefix route.
	ExternalTailnetReasonNoPrimary = "NoPrimary"
	// ExternalTailnetReasonAddressOverlap: Edge core refused the route with
	// PrefixConflict, because another route in the gVPC overlaps the
	// tailnet prefix, and the message names the conflicting route. On a
	// Translated link it is also set on Ready when the gVPC has a network
	// or workload subnet inside the tailnet prefix.
	ExternalTailnetReasonAddressOverlap = "AddressOverlap"
	// ExternalTailnetReasonReady: Ready is True.
	ExternalTailnetReasonReady = "Ready"
	// ExternalTailnetReasonNotReady: at least one of the other conditions
	// is not True. The message names it.
	ExternalTailnetReasonNotReady = "NotReady"
	// ExternalTailnetReasonPrefixOutsideVPC: an advertised prefix is not
	// inside any IPv6 network of the gVPC, so the reconciler refuses the
	// link and issues no EdgeService. Set on Ready.
	ExternalTailnetReasonPrefixOutsideVPC = "PrefixOutsideVPC"
	// ExternalTailnetReasonVPCNotFound: the gVPC vpcRef names does not
	// exist, has another UID, or has no IPv6 network. Set on Ready.
	ExternalTailnetReasonVPCNotFound = "VPCNotFound"
	// ExternalTailnetReasonServiceNameTaken: an EdgeService the reconciler
	// does not control holds the link's derived EdgeService name. The
	// reconciler leaves it unchanged. Set on Ready.
	ExternalTailnetReasonServiceNameTaken = "ServiceNameTaken"
	// ExternalTailnetReasonNoClientPool: no /120 of the gVPC's first IPv6
	// network is free for the EdgeService's client pool. Set on Ready.
	ExternalTailnetReasonNoClientPool = "NoClientPool"
	// ExternalTailnetReasonNoTranslatedPrefix: no /96 of the gVPC's first
	// IPv6 network is free for a Translated link's peers. Set on Ready.
	ExternalTailnetReasonNoTranslatedPrefix = "NoTranslatedPrefix"
)

const (
	// ExternalTailnetTranslatedPrefixLength is the length of the gVPC prefix
	// a Translated link maps its peers into.
	ExternalTailnetTranslatedPrefixLength = 96

	// ExternalTailnetMaxListedPeers is the most peer mappings
	// ExternalTailnet.status lists.
	ExternalTailnetMaxListedPeers = 256
)

// ExternalTailnetSecretKeyReference names one key of a Secret in the
// referring object's namespace.
type ExternalTailnetSecretKeyReference struct {
	// Name is the Secret's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`

	// Key is the key in the Secret's data that holds the value.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	Key string `json:"key"`
}

// ExternalTailnetSpec links one gVPC to a tailnet the customer runs on
// Tailscale's service.
// +kubebuilder:validation:XValidation:rule="self.vpcRef == oldSelf.vpcRef",message="vpcRef is immutable"
// +kubebuilder:validation:XValidation:rule="(has(self.addressMode) ? self.addressMode : 'Routed') == (has(oldSelf.addressMode) ? oldSelf.addressMode : 'Routed')",message="addressMode is immutable"
type ExternalTailnetSpec struct {
	// VPCRef is the gVPC the tailnet is linked to. The VPC is in the
	// ExternalTailnet's namespace.
	// +required
	VPCRef EdgeVPCReference `json:"vpcRef"`

	// ControlURL is the tailnet's coordination server. Only Tailscale's
	// service, https://controlplane.tailscale.com, is accepted.
	// +optional
	// +kubebuilder:default="https://controlplane.tailscale.com"
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:XValidation:rule="self == 'https://controlplane.tailscale.com'",message="controlURL must be https://controlplane.tailscale.com"
	ControlURL string `json:"controlURL,omitempty"`

	// AuthKeySecretRef names the Secret key, in the ExternalTailnet's
	// namespace, holding a reusable, pre-authorized, tagged Tailscale auth
	// key. Provider instances register with it as ephemeral nodes.
	// +required
	AuthKeySecretRef ExternalTailnetSecretKeyReference `json:"authKeySecretRef"`

	// Tags are the ACL tags the provider's nodes request, such as
	// tag:datum-prod. The auth key must carry them.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=64
	// +kubebuilder:validation:items:Pattern=`^tag:[a-zA-Z][-a-zA-Z0-9]*$`
	Tags []string `json:"tags"`

	// AdvertisedPrefixes are the gVPC prefixes advertised into the tailnet
	// as subnet routes: masked IPv6 CIDRs in canonical form, outside the
	// tailnet prefix fd7a:115c:a1e0::/48.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="self.all(p, isCIDR(p) && cidr(p).ip().family() == 6 && cidr(p) == cidr(p).masked() && string(cidr(p)) == p)",message="each advertised prefix must be a masked IPv6 CIDR in canonical form"
	// +kubebuilder:validation:XValidation:rule="self.all(p, !isCIDR(p) || cidr(p).ip().family() != 6 || (!cidr('fd7a:115c:a1e0::/48').containsCIDR(cidr(p)) && !cidr(p).containsCIDR(cidr('fd7a:115c:a1e0::/48'))))",message="advertised prefixes must not overlap the tailnet prefix fd7a:115c:a1e0::/48"
	AdvertisedPrefixes []string `json:"advertisedPrefixes"`

	// AddressMode is how tailnet device addresses appear in the gVPC.
	// Routed routes the tailnet prefix into the gVPC unchanged. Translated
	// gives each tailnet peer a stable /128 in a /96 allocated from the
	// gVPC, so tailnets whose prefixes overlap can share one gVPC.
	// +optional
	// +kubebuilder:default=Routed
	AddressMode ExternalTailnetAddressMode `json:"addressMode,omitempty"`

	// TrafficPolicy names the TrafficPolicy, in the ExternalTailnet's
	// namespace, for each direction of its EdgeService. Ingress is traffic
	// from the gVPC to the tailnet; egress is traffic the tailnet sends
	// into the gVPC. An omitted reference denies everything in that
	// direction.
	// +optional
	TrafficPolicy *TrafficPolicyBindingSpec `json:"trafficPolicy,omitempty"`
}

// ExternalTailnetInstanceStatus is one provider instance's state in the
// tailnet, as the reconciler aggregated it.
type ExternalTailnetInstanceStatus struct {
	// Name is the instance's EdgeInstance name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Node is the Kubernetes node the instance runs on.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	Node string `json:"node,omitempty"`

	// TailnetAddresses are the addresses the tailnet gave the instance's
	// node. They change each time the instance registers.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="self.all(a, isIP(a))",message="each tailnet address must be an IP address"
	TailnetAddresses []string `json:"tailnetAddresses,omitempty"`

	// Registered is true while the instance is a node of the tailnet.
	// +optional
	Registered bool `json:"registered,omitempty"`

	// RoutesApproved is true while the tailnet has approved every
	// advertised prefix for the instance.
	// +optional
	RoutesApproved bool `json:"routesApproved,omitempty"`

	// Primary is true while the tailnet has made the instance the primary
	// subnet router for every advertised prefix.
	// +optional
	Primary bool `json:"primary,omitempty"`

	// RouteHolder is true while Edge core has accepted the instance's claim
	// on the EdgeRoute for the tailnet prefix.
	// +optional
	RouteHolder bool `json:"routeHolder,omitempty"`
}

// ExternalTailnetPeerMapping is one tailnet peer's address in a Translated
// link's gVPC prefix.
type ExternalTailnetPeerMapping struct {
	// NodeID is the peer's stable node ID in the tailnet.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	NodeID string `json:"nodeID"`

	// TailnetAddress is the IPv6 address the tailnet last gave the peer.
	// +optional
	// +kubebuilder:validation:MaxLength=39
	TailnetAddress string `json:"tailnetAddress,omitempty"`

	// Address is the peer's /128 in the gVPC: gVPC workloads see the peer
	// at it and reach the peer by it.
	// +required
	// +kubebuilder:validation:MaxLength=39
	Address string `json:"address"`
}

// ExternalTailnetStatus reports the link's state. The external tailnet
// reconciler writes it.
type ExternalTailnetStatus struct {
	// ObservedGeneration is the generation Conditions describe.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// TailnetPrefix is the tailnet's IPv6 prefix, routed into the gVPC:
	// fd7a:115c:a1e0::/48 on Tailscale's service.
	// +optional
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked()",message="tailnetPrefix must be a masked IPv6 CIDR"
	TailnetPrefix string `json:"tailnetPrefix,omitempty"`

	// TranslatedPrefix is the /96 of the gVPC a Translated link maps its
	// peers into, and its EdgeService grants. It is fixed once set.
	// +optional
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() == 96",message="translatedPrefix must be a masked IPv6 /96"
	// +kubebuilder:validation:XValidation:rule="oldSelf == '' || self == oldSelf",message="translatedPrefix is immutable once set"
	TranslatedPrefix string `json:"translatedPrefix,omitempty"`

	// NextPeerIndex is the index the last peer address was issued at in the
	// TranslatedPrefix. It never goes back, so an address is never issued
	// twice.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="nextPeerIndex never goes back"
	NextPeerIndex int64 `json:"nextPeerIndex,omitempty"`

	// PeerCount is how many tailnet peers a Translated link has mapped,
	// leaving out peers deleted for a day's absence from every netmap.
	// +optional
	// +kubebuilder:validation:Minimum=0
	PeerCount int32 `json:"peerCount,omitempty"`

	// Peers list the mapped peers, by gVPC address, up to 256 of them.
	// +optional
	// +listType=map
	// +listMapKey=nodeID
	// +kubebuilder:validation:MaxItems=256
	Peers []ExternalTailnetPeerMapping `json:"peers,omitempty"`

	// Conditions describe the link's state: Registered, RoutesApproved,
	// RouteAccepted and Ready.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Instances lists each provider instance serving the link.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=64
	Instances []ExternalTailnetInstanceStatus `json:"instances,omitempty"`
}

// ExternalTailnet links one gVPC to a tailnet the customer already runs on
// Tailscale's service. tailnet-provider instances in external mode join the
// tailnet as ephemeral tagged subnet routers, so tailnet devices and gVPC
// workloads reach each other: by their real addresses in Routed mode, or by
// a stable per-peer gVPC address in Translated mode. The platform writes
// the spec; galactic derives the link's EdgeService from it.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="VPC",type=string,JSONPath=`.spec.vpcRef.name`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.addressMode`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ExternalTailnet struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ExternalTailnetSpec `json:"spec"`

	// +optional
	Status ExternalTailnetStatus `json:"status,omitempty"`
}

// ExternalTailnetList is a list of ExternalTailnet.
// +kubebuilder:object:root=true
type ExternalTailnetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ExternalTailnet `json:"items"`
}
