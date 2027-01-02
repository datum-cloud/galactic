// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ExternalTailnetReference names an ExternalTailnet in another namespace.
type ExternalTailnetReference struct {
	// Namespace is the ExternalTailnet's namespace.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`

	// Name is the ExternalTailnet's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// UID is the ExternalTailnet's metadata.uid.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=36
	UID string `json:"uid"`
}

// ExternalTailnetPeerSpec is one peer of a Translated ExternalTailnet's
// tailnet, as a provider instance saw it in its netmap.
// +kubebuilder:validation:XValidation:rule="self.externalTailnetRef == oldSelf.externalTailnetRef",message="externalTailnetRef is immutable"
// +kubebuilder:validation:XValidation:rule="self.nodeID == oldSelf.nodeID",message="nodeID is immutable"
type ExternalTailnetPeerSpec struct {
	// ExternalTailnetRef is the Translated ExternalTailnet the peer is in.
	// +required
	ExternalTailnetRef ExternalTailnetReference `json:"externalTailnetRef"`

	// NodeID is the peer's stable node ID in the tailnet. Its gVPC address
	// is kept for as long as the node ID is.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	NodeID string `json:"nodeID"`

	// TailnetAddress is the IPv6 address the tailnet last gave the peer.
	// Forwarding uses the netmap's current address, not this one.
	// +optional
	// +kubebuilder:validation:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 6",message="tailnetAddress must be an IPv6 address"
	TailnetAddress string `json:"tailnetAddress,omitempty"`

	// LastSeen is when a provider instance last saw the peer in its
	// netmap. Instances refresh it about once an hour, not on every pass.
	// The external tailnet reconciler deletes a peer not seen for a day,
	// and its address is never issued again. Unset, the peer's creation
	// time stands in.
	// +optional
	LastSeen *metav1.Time `json:"lastSeen,omitempty"`
}

// ExternalTailnetPeerStatus is the peer's address in the gVPC.
type ExternalTailnetPeerStatus struct {
	// Address is the peer's /128 in the ExternalTailnet's translated
	// prefix. It is fixed once set and never issued to another peer.
	// +optional
	// +kubebuilder:validation:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 6",message="address must be an IPv6 address"
	// +kubebuilder:validation:XValidation:rule="oldSelf == '' || self == oldSelf",message="address is immutable once set"
	Address string `json:"address,omitempty"`
}

// ExternalTailnetPeer maps one tailnet peer of a Translated ExternalTailnet
// to a stable /128 in the gVPC. It lives in the provider's namespace and is
// named etp-<ExternalTailnet UID>-<digest of the node ID>. A provider
// instance writes the spec for each peer in its netmap; the external tailnet
// reconciler in tailnet-control issues the address in the status.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="Tailnet",type=string,JSONPath=`.spec.externalTailnetRef.name`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.spec.nodeID`
// +kubebuilder:printcolumn:name="Tailnet Address",type=string,JSONPath=`.spec.tailnetAddress`
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.status.address`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ExternalTailnetPeer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ExternalTailnetPeerSpec `json:"spec"`

	// +optional
	Status ExternalTailnetPeerStatus `json:"status,omitempty"`
}

// ExternalTailnetPeerList is a list of ExternalTailnetPeer.
// +kubebuilder:object:root=true
type ExternalTailnetPeerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ExternalTailnetPeer `json:"items"`
}
