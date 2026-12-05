// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TailnetShardPrefixLength is the only shard size a Tailnet accepts.
const TailnetShardPrefixLength = 96

// TailnetReference names a Tailnet in the referring object's namespace. UID
// pins the reference to one Tailnet object, so a Tailnet deleted and
// recreated under the same name does not adopt the old one's devices and
// keys.
type TailnetReference struct {
	// Name is the Tailnet's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// UID is the Tailnet's metadata.uid.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=36
	UID string `json:"uid"`
}

// TailnetSpec makes one VPC reachable to Tailscale devices.
// +kubebuilder:validation:XValidation:rule="self.vpcRef == oldSelf.vpcRef",message="vpcRef is immutable"
// +kubebuilder:validation:XValidation:rule="self.devicePrefix == oldSelf.devicePrefix",message="devicePrefix is immutable"
// +kubebuilder:validation:XValidation:rule="self.shardPrefixLength == oldSelf.shardPrefixLength",message="shardPrefixLength is immutable"
type TailnetSpec struct {
	// VPCRef is the VPC the tailnet's devices join. The VPC is in the
	// tailnet's namespace.
	// +required
	VPCRef EdgeVPCReference `json:"vpcRef"`

	// DevicePrefix is the IPv6 /80, inside the VPC, that device addresses
	// come from: a masked CIDR in canonical form. It must not overlap a
	// workload subnet, client pool or route of the VPC.
	// +required
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() == 80 && string(cidr(self)) == self",message="devicePrefix must be a masked IPv6 /80 in canonical form"
	DevicePrefix string `json:"devicePrefix"`

	// ShardPrefixLength is the length of the shards DevicePrefix is split
	// into. Each shard is one EdgeRoute held by one provider instance. Only
	// 96 is accepted.
	// +optional
	// +kubebuilder:default=96
	// +kubebuilder:validation:Enum=96
	ShardPrefixLength int32 `json:"shardPrefixLength,omitempty"`

	// Destinations are the VPC prefixes devices may reach: masked IPv6
	// CIDRs. A device's allowed destinations are a subset of these.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="self.all(p, isCIDR(p) && cidr(p).ip().family() == 6 && cidr(p) == cidr(p).masked())",message="each destination must be a masked IPv6 CIDR"
	Destinations []string `json:"destinations,omitempty"`

	// TrafficPolicy names the TrafficPolicy, in the tailnet's namespace,
	// for each direction of the tailnet's EdgeService. Ingress is traffic
	// from the VPC to devices; egress is traffic devices send into the VPC.
	// An omitted reference denies everything in that direction.
	// +optional
	TrafficPolicy *TrafficPolicyBindingSpec `json:"trafficPolicy,omitempty"`

	// DeviceKeyExpiry is how long a device registration lasts before the
	// device has to register again, from 1h to 8760h. Unset means 4320h
	// (180 days).
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1h') && duration(self) <= duration('8760h')",message="deviceKeyExpiry must be from 1h to 8760h"
	DeviceKeyExpiry *metav1.Duration `json:"deviceKeyExpiry,omitempty"`
}

// TailnetStatus reports the tailnet's allocation state.
type TailnetStatus struct {
	// ObservedGeneration is the generation Conditions describe.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// NextDeviceIndex is the index the next device address is allocated
	// at. It only increases, so no address is issued twice within the
	// tailnet. The allocator writes it with a resourceVersion precondition.
	// +optional
	// +kubebuilder:validation:Minimum=0
	NextDeviceIndex int64 `json:"nextDeviceIndex,omitempty"`

	// Conditions describe the tailnet's state.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// Tailnet lets stock Tailscale clients join one VPC. Each device gets an IPv6
// /128 from the tailnet's device prefix, in one of its /96 shards. The
// platform writes it; galactic derives the tailnet's EdgeService from it.
// +kubebuilder:object:root=true
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.nextDeviceIndex) || (has(self.status) && has(self.status.nextDeviceIndex) && self.status.nextDeviceIndex >= oldSelf.status.nextDeviceIndex)",message="nextDeviceIndex cannot decrease"
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="VPC",type=string,JSONPath=`.spec.vpcRef.name`
// +kubebuilder:printcolumn:name="Device Prefix",type=string,JSONPath=`.spec.devicePrefix`
// +kubebuilder:printcolumn:name="Next Index",type=integer,JSONPath=`.status.nextDeviceIndex`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type Tailnet struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec TailnetSpec `json:"spec"`

	// +optional
	Status TailnetStatus `json:"status,omitempty"`
}

// TailnetList is a list of Tailnet.
// +kubebuilder:object:root=true
type TailnetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Tailnet `json:"items"`
}

// TailnetDeviceSpec is one registered device.
// +kubebuilder:validation:XValidation:rule="self.tailnetRef == oldSelf.tailnetRef",message="tailnetRef is immutable"
// +kubebuilder:validation:XValidation:rule="self.nodeKey == oldSelf.nodeKey",message="nodeKey is immutable"
// +kubebuilder:validation:XValidation:rule="self.shard == oldSelf.shard",message="shard is immutable"
// +kubebuilder:validation:XValidation:rule="self.address == oldSelf.address",message="address is immutable"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self.shard) || !isIP(self.address) || (cidr(self.shard).containsIP(self.address) && string(cidr(self.shard).ip()) != self.address)",message="address must be inside shard and not its first address"
type TailnetDeviceSpec struct {
	// TailnetRef is the tailnet the device belongs to.
	// +required
	TailnetRef TailnetReference `json:"tailnetRef"`

	// NodeKey is the device's Tailscale node public key in text form.
	// +required
	// +kubebuilder:validation:Pattern=`^nodekey:[0-9a-f]{64}$`
	NodeKey string `json:"nodeKey"`

	// Shard is the tailnet /96 the device's address is in: a masked IPv6
	// CIDR in canonical form.
	// +required
	// +kubebuilder:validation:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked() && cidr(self).prefixLength() == 96 && string(cidr(self)) == self",message="shard must be a masked IPv6 /96 in canonical form"
	Shard string `json:"shard"`

	// Address is the device's IPv6 /128, in canonical form, without a
	// prefix length. It is the device's only source address.
	// +required
	// +kubebuilder:validation:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 6 && string(ip(self)) == self",message="address must be an IPv6 address in canonical form"
	Address string `json:"address"`

	// AllowedDestinations are the VPC prefixes the device may send to: a
	// subset of its tailnet's destinations, as masked IPv6 CIDRs.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="self.all(p, isCIDR(p) && cidr(p).ip().family() == 6 && cidr(p) == cidr(p).masked())",message="each destination must be a masked IPv6 CIDR"
	AllowedDestinations []string `json:"allowedDestinations,omitempty"`

	// Enabled is false to stop forwarding for the device without deleting
	// it.
	// +required
	Enabled bool `json:"enabled"`

	// ExpiresAt is when the registration lapses. The device forwards
	// nothing from then until it registers again.
	// +required
	ExpiresAt metav1.Time `json:"expiresAt"`
}

// TailnetDevice is one Tailscale device registered with a tailnet, and the
// /128 it holds for life. The tailnet control server writes it.
// +kubebuilder:object:root=true
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="Tailnet",type=string,JSONPath=`.spec.tailnetRef.name`
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.spec.address`
// +kubebuilder:printcolumn:name="Enabled",type=boolean,JSONPath=`.spec.enabled`
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.spec.expiresAt`
type TailnetDevice struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec TailnetDeviceSpec `json:"spec"`
}

// TailnetDeviceList is a list of TailnetDevice.
// +kubebuilder:object:root=true
type TailnetDeviceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TailnetDevice `json:"items"`
}

// TailnetAuthKeySpec is one pre-authentication key. Only its digest is
// stored; the key itself is shown once, to whoever creates it.
// +kubebuilder:validation:XValidation:rule="self.tailnetRef == oldSelf.tailnetRef",message="tailnetRef is immutable"
// +kubebuilder:validation:XValidation:rule="self.digest == oldSelf.digest",message="digest is immutable"
// +kubebuilder:validation:XValidation:rule="(has(self.reusable) && self.reusable) == (has(oldSelf.reusable) && oldSelf.reusable)",message="reusable is immutable"
type TailnetAuthKeySpec struct {
	// TailnetRef is the tailnet the key registers devices with.
	// +required
	TailnetRef TailnetReference `json:"tailnetRef"`

	// Digest is the SHA-256 digest of the key, as lowercase hex.
	// +required
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	Digest string `json:"digest"`

	// Reusable is true when the key may register more than one device. A
	// single-use key registers one device and is spent.
	// +optional
	Reusable bool `json:"reusable,omitempty"`

	// ExpiresAt is when the key stops registering devices. Devices it
	// registered are unaffected.
	// +required
	ExpiresAt metav1.Time `json:"expiresAt"`
}

// TailnetAuthKeyStatus reports the key's use.
type TailnetAuthKeyStatus struct {
	// UsedAt is when the key first registered a device. A single-use key
	// with UsedAt set registers nothing more. Once set it cannot be
	// cleared or changed, so a used single-use key stays used.
	// +optional
	UsedAt *metav1.Time `json:"usedAt,omitempty"`
}

// TailnetAuthKey lets a device register with a tailnet by presenting the key
// whose digest it holds. The platform writes the spec; the tailnet control
// server writes the status.
// +kubebuilder:object:root=true
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.usedAt) || (has(self.status) && has(self.status.usedAt) && self.status.usedAt == oldSelf.status.usedAt)",message="usedAt cannot be cleared or changed once set"
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="Tailnet",type=string,JSONPath=`.spec.tailnetRef.name`
// +kubebuilder:printcolumn:name="Reusable",type=boolean,JSONPath=`.spec.reusable`
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.spec.expiresAt`
// +kubebuilder:printcolumn:name="Used",type=date,JSONPath=`.status.usedAt`
type TailnetAuthKey struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec TailnetAuthKeySpec `json:"spec"`

	// +optional
	Status TailnetAuthKeyStatus `json:"status,omitempty"`
}

// TailnetAuthKeyList is a list of TailnetAuthKey.
// +kubebuilder:object:root=true
type TailnetAuthKeyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TailnetAuthKey `json:"items"`
}
