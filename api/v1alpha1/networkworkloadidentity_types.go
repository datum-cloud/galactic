// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NetworkWorkloadIdentityReadyCondition reports whether the grant authority
// has written a NetworkWorkloadIdentity's pool and settings in the cell for
// the observed generation. It says nothing of whether every provider has
// loaded them.
const NetworkWorkloadIdentityReadyCondition = "Ready"

// NetworkWorkloadIdentityVPCReference names a VPC.
type NetworkWorkloadIdentityVPCReference struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// NetworkWorkloadIdentityPool is the address pool of a network's workload
// identity sessions in the cell. Its ranges must be disjoint and inside the
// VPC's networks, and must not overlap the ranges of the VPC's authorized
// keys or allocation ledgers.
type NetworkWorkloadIdentityPool struct {
	// Prefix is the IPv6 range, inside the VPC, each session takes a /112
	// from: a masked CIDR from /64 to /96.
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() >= 64 && cidr(self).prefixLength() <= 96",message="prefix must be a masked IPv6 CIDR from /64 to /96"
	Prefix string `json:"prefix"`
	// ClientPool is the IPv6 range, inside the VPC, the provider's
	// attachments to the pool take their addresses from: a masked CIDR from
	// /64 to /120.
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() >= 64 && cidr(self).prefixLength() <= 120",message="clientPool must be a masked IPv6 CIDR from /64 to /120"
	ClientPool string `json:"clientPool"`
}

// NetworkWorkloadIdentityTrafficPolicy is the traffic policy of a network's
// workload identity sessions, one rule list for each direction.
type NetworkWorkloadIdentityTrafficPolicy struct {
	// Ingress decides traffic delivered to the sessions from the VPC.
	// +optional
	Ingress *TrafficPolicySpec `json:"ingress,omitempty"`
	// Egress decides traffic the sessions send into the VPC.
	// +optional
	Egress *TrafficPolicySpec `json:"egress,omitempty"`
}

// NetworkWorkloadIdentitySpec lets workloads join one network with the
// identity their platform gives them, in each cell it is delivered to.
//
// +kubebuilder:validation:XValidation:rule="self.providerRef == oldSelf.providerRef && self.vpcRef == oldSelf.vpcRef && self.networkUID == oldSelf.networkUID",message="providerRef, vpcRef and networkUID are immutable"
type NetworkWorkloadIdentitySpec struct {
	// ProviderRef is the EdgeProvider that admits the network's workloads, and
	// that the pool grants.
	ProviderRef EdgeProviderReference `json:"providerRef"`
	// VPCRef is the network's VPC in the cell.
	VPCRef NetworkWorkloadIdentityVPCReference `json:"vpcRef"`
	// NetworkUID is the UID of the network the VPC belongs to in the
	// control plane. The VPC is used only while the network context that
	// controls it carries this UID, so a network re-created under the same
	// name never inherits these settings.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	NetworkUID string `json:"networkUID"`
	// Pool is the network's address pool in the cell.
	Pool NetworkWorkloadIdentityPool `json:"pool"`
	// TrafficPolicy holds the rules for the sessions' traffic. An omitted
	// direction, or no TrafficPolicy at all, denies that direction.
	// +optional
	TrafficPolicy *NetworkWorkloadIdentityTrafficPolicy `json:"trafficPolicy,omitempty"`
	// Configuration is the network's workload identity configuration, as
	// JSON: its audiences, revision, renderedAt, issuers and rules, without
	// network, which the cell adds. It is a string so that it reaches the
	// cell byte for byte.
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=524288
	Configuration string `json:"configuration"`
	// Enabled false requests the removal of the network's settings and pool
	// from the cell, without deleting the resource.
	Enabled bool `json:"enabled"`
}

// NetworkWorkloadIdentityStatus reports what the grant authority wrote in
// the cell.
type NetworkWorkloadIdentityStatus struct {
	// ObservedGeneration is the generation the rest of the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// VPCUID is the UID of the VPC the settings and pool were written for.
	// +optional
	VPCUID string `json:"vpcUID,omitempty"`
	// Revision is the revision of the configuration written to the cell.
	// +optional
	Revision int64 `json:"revision,omitempty"`
	// RenderedAt is the configuration's renderedAt written to the cell.
	// +optional
	RenderedAt *metav1.Time `json:"renderedAt,omitempty"`
	// Conditions holds Ready. A writer counts Ready only while the Ready
	// condition's own observedGeneration equals metadata.generation.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// NetworkWorkloadIdentity lets workloads join one network with the identity
// their platform gives them: it carries the network's workload identity
// configuration and address pool to the cells that serve the network.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="VPC",type=string,JSONPath=`.spec.vpcRef.name`
// +kubebuilder:printcolumn:name="Revision",type=integer,JSONPath=`.status.revision`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
type NetworkWorkloadIdentity struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              NetworkWorkloadIdentitySpec   `json:"spec"`
	Status            NetworkWorkloadIdentityStatus `json:"status,omitempty"`
}

// NetworkWorkloadIdentityList contains network workload identities.
//
// +kubebuilder:object:root=true
type NetworkWorkloadIdentityList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NetworkWorkloadIdentity `json:"items"`
}
