package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NetworkGateway marks a single dedicated gateway-role node as running the
// Maglev/DSR consistent-hash L4 load-balancer engine. Exactly one
// NetworkGateway exists per gateway node (spec.targetRef.name is the
// Kubernetes node name), mirroring the BGPRouter node-scoped root object
// pattern. NetworkService resources are served by every NetworkGateway in the
// namespace equally (anycast — see NetworkServiceStatus's doc comment); this
// object's only job is to identify which nodes participate at all and
// surface each node's engine health via Conditions.
//
// This design does no address rewriting on the load-balancing path at all
// (DSR — Direct Server Return): the gateway's XDP program picks a backend
// via consistent hashing on the flow's 5-tuple and pushes an SRv6 uSID outer
// header addressed to the backend's worker node directly, untouched
// otherwise. The backend node answers the client directly (see
// ServiceVIPBinding) — reply traffic never re-enters this gateway node, so
// unlike the Full-NAT design this type originally described, a gateway node
// has no SNAT source address of its own to publish and nothing analogous to
// sRv6Address/egressAddress/egressSID belongs on this status anymore.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=netgw
// +kubebuilder:printcolumn:name="TARGET",type="string",JSONPath=".spec.targetRef.name"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
type NetworkGateway struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   NetworkGatewaySpec   `json:"spec,omitempty"`
	Status NetworkGatewayStatus `json:"status,omitempty"`
}

// NetworkGatewaySpec defines the desired state of a NetworkGateway.
type NetworkGatewaySpec struct {
	// TargetRef identifies the Node this gateway engine executes on.
	// +kubebuilder:validation:Required
	TargetRef TargetRef `json:"targetRef"`
}

// NetworkGatewayStatus defines the observed state of a NetworkGateway.
type NetworkGatewayStatus struct {
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	Capabilities []string `json:"capabilities,omitempty"`
	// ObservedGeneration is the .metadata.generation this status was computed from.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions contains the standard conditions for this resource.
	//
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// BackendHealthFiltering reports that this node's gateway can leave a
	// backend reported Unhealthy out of a NetworkService's Maglev table.
	// A gateway applies health to a NetworkService only while every
	// NetworkGateway serving that service reports it, so all of them build
	// the same table.
	// The gateway sets it on every status write; a gateway that cannot apply
	// health, an older one included, writes its status without it.
	// +optional
	BackendHealthFiltering bool `json:"backendHealthFiltering,omitempty"`

	// LocalDelivery reports that this node's gateway delivers a flow whose
	// backend is on this node through the node's own uplink, rather than
	// dropping it: GALACTIC_GATEWAY_LOCAL_DELIVERY is on, its encapsulation
	// source is the node's locator address and usid_ingress is attached to
	// its public interface. Core serves an
	// Edge listener backend on a gateway's node only while that gateway
	// reports it and is Ready. The gateway sets it on every status write;
	// one that cannot deliver locally, an older one included, writes its
	// status without it.
	// +optional
	LocalDelivery bool `json:"localDelivery,omitempty"`

	// LocalBackends lists the backends on this gateway's own node that it
	// hands to their TAPs through Galactic Worker's Local handoff, rather
	// than encapsulating toward them, and whether each handoff is ready. The
	// gateway writes it only while its Worker integration is on. A backend
	// listed not ready is reported Unhealthy, with reason
	// LocalHandoffNotReady, by galactic-router on this node, so every
	// gateway leaves it out of its Maglev table until the handoff is ready
	// again.
	// +optional
	// +listType=map
	// +listMapKey=attachmentUID
	// +kubebuilder:validation:MaxItems=1024
	LocalBackends []NetworkGatewayLocalBackend `json:"localBackends,omitempty"`

	// VIPPrefixes lists the prefixes this node's gateway allocates project
	// service VIP addresses from (GALACTIC_GATEWAY_PROJECT_VIP_PREFIXES),
	// written while it serves project services. Gateways at different sites
	// in one cluster can own different pools. A project NetworkService is
	// accepted when one gateway's pool holds every VIP address it has, and
	// only gateways whose pool holds them load it and report on it. A
	// gateway that lists none, an older one included, counts as holding
	// every VIP address. The gateway sets it on every status write.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=43
	VIPPrefixes []string `json:"vipPrefixes,omitempty"`
}

// NetworkGatewayLocalBackend is the Local handoff state of one backend
// attachment on the gateway's node.
type NetworkGatewayLocalBackend struct {
	// AttachmentUID is the UID of the backend's VPCAttachment.
	// +kubebuilder:validation:MinLength=1
	AttachmentUID string `json:"attachmentUID"`

	// Ready is true when Worker reports every backend slot of the attachment
	// ready for the Local handoff.
	Ready bool `json:"ready"`

	// Reason is Ready when Ready is true, and otherwise the Worker reason of
	// the first destination that is not, WorkerUnavailable while the
	// gateway has no Worker session, or PublicUplinkMissing while this
	// node's public_uplink_table has no next hop for the backend's replies.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Reason string `json:"reason,omitempty"`
}

// NetworkGatewayLocalBackend reasons the gateway sets besides Worker's own.
const (
	// LocalBackendReasonReady is a backend whose Local handoff is ready.
	LocalBackendReasonReady = "Ready"
	// LocalBackendReasonWorkerUnavailable is a backend whose gateway has no
	// Galactic Worker session.
	LocalBackendReasonWorkerUnavailable = "WorkerUnavailable"
)

// NetworkGatewayList is a list of NetworkGateway resources.
// +kubebuilder:object:root=true
type NetworkGatewayList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NetworkGateway `json:"items"`
}

func init() {
	SchemeBuilder.Register(&NetworkGateway{}, &NetworkGatewayList{})
}
