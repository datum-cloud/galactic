// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// MASQUEAuthorizedKeyReadyCondition reports whether a MASQUEAuthorizedKey's
// key may authenticate now.
const MASQUEAuthorizedKeyReadyCondition = "Ready"

// MASQUEAuthorizedKeyEndpointReference names a MASQUEEndpoint in the
// authorized key's namespace.
type MASQUEAuthorizedKeyEndpointReference struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// MASQUEAuthorizedKeyVPCReference names a VPC.
type MASQUEAuthorizedKeyVPCReference struct {
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// MASQUEResolverRoute grants one additional IPv6 host until an absolute proof deadline.
type MASQUEResolverRoute struct {
	ConsumerVPCUID string `json:"consumerVPCUID,omitempty"`
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self).prefixLength() == 128",message="host must be an IPv6 /128"
	Host     string      `json:"host"`
	NotAfter metav1.Time `json:"notAfter"`
}

// MASQUEAuthorizedKeySpec authorizes one Ed25519 public key on one MASQUE
// gateway endpoint for one VPC.
//
// +kubebuilder:validation:XValidation:rule="self.publicKey == oldSelf.publicKey && self.endpointRef == oldSelf.endpointRef && self.vpcRef == oldSelf.vpcRef",message="publicKey, endpointRef and vpcRef are immutable"
// +kubebuilder:validation:XValidation:rule="has(self.prefix) == has(self.clientPool)",message="prefix and clientPool are set together"
type MASQUEAuthorizedKeySpec struct {
	// EndpointRef is the MASQUEEndpoint the key may authenticate to.
	EndpointRef MASQUEAuthorizedKeyEndpointReference `json:"endpointRef"`
	// PublicKey is the Ed25519 public key, 32 bytes as lowercase hex.
	// +kubebuilder:validation:Pattern="^[0-9a-f]{64}$"
	PublicKey string `json:"publicKey"`
	// VPCRef is the VPC the key may reach.
	VPCRef MASQUEAuthorizedKeyVPCReference `json:"vpcRef"`
	// Routes are the masked IPv6 destinations advertised to the client.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="self.all(r, isCIDR(r) && cidr(r).ip().family() == 6 && cidr(r) == cidr(r).masked())",message="each route must be a masked IPv6 CIDR"
	Routes []string `json:"routes,omitempty"`
	// ResolverRoute is never part of the baseline Routes or extended by grant renewal.
	ResolverRoute *MASQUEResolverRoute `json:"resolverRoute,omitempty"`
	// Prefix is the IPv6 /96, inside the VPC, the writer assigns to the key
	// on the endpoint. With it and ClientPool set, the authority uses them
	// and allocates nothing from the VPC's ledger. Without them it
	// allocates both from the ledger. The writer keeps assigned ranges
	// unique in the VPC; the authority refuses one that overlaps another
	// key's or a ledger's.
	// +optional
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() == 96",message="prefix must be a masked IPv6 /96"
	Prefix string `json:"prefix,omitempty"`
	// ClientPool is the IPv6 range, inside the VPC, the gateway's
	// attachments for the key take their addresses from: a masked CIDR from
	// /64 to /120 that does not overlap Prefix. It is set together with
	// Prefix.
	// +optional
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() >= 64 && cidr(self).prefixLength() <= 120",message="clientPool must be a masked IPv6 CIDR from /64 to /120"
	ClientPool string `json:"clientPool,omitempty"`
	// TrafficPolicy holds the rules for the key's traffic on the endpoint.
	// The authority writes them as TrafficPolicies in the VPC's namespace
	// and names those in every EdgeService it issues for the key. An
	// omitted direction, or no TrafficPolicy at all, denies that direction.
	// +optional
	TrafficPolicy *MASQUEAuthorizedKeyTrafficPolicy `json:"trafficPolicy,omitempty"`
	// Enabled is false to revoke the key without deleting the resource.
	Enabled bool `json:"enabled"`
}

// MASQUEAuthorizedKeyTrafficPolicy is the traffic policy of a key, one rule
// list for each direction.
type MASQUEAuthorizedKeyTrafficPolicy struct {
	// Ingress decides traffic delivered to the client from the VPC.
	// +optional
	Ingress *TrafficPolicySpec `json:"ingress,omitempty"`
	// Egress decides traffic the client sends into the VPC.
	// +optional
	Egress *TrafficPolicySpec `json:"egress,omitempty"`
}

// MASQUEAuthorizedKeyStatus reports the key's grant.
type MASQUEAuthorizedKeyStatus struct {
	// Prefix is the IPv6 /96 the key has on the endpoint in the VPC: the
	// spec's when one is assigned, otherwise the ledger's, which stays the
	// same for the same key, endpoint and VPC, also after disable or
	// deletion.
	// +optional
	Prefix string `json:"prefix,omitempty"`
	// ObservedGeneration is the generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Conditions holds Ready.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// MASQUEAuthorizedKey lets the holder of an Ed25519 private key
// authenticate to a MASQUE gateway endpoint for a VPC with tokens it signs.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.spec.endpointRef.name`
// +kubebuilder:printcolumn:name="Prefix",type=string,JSONPath=`.status.prefix`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
type MASQUEAuthorizedKey struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MASQUEAuthorizedKeySpec   `json:"spec"`
	Status            MASQUEAuthorizedKeyStatus `json:"status,omitempty"`
}

// MASQUEAuthorizedKeyList contains authorized keys.
//
// +kubebuilder:object:root=true
type MASQUEAuthorizedKeyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MASQUEAuthorizedKey `json:"items"`
}
