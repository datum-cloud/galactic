// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// MaxEgressExitRulePrefixes bounds each of an EgressExitRule's IPv4 and
	// IPv6 allow-lists.
	MaxEgressExitRulePrefixes = 4096

	// MaxEgressExitRuleBases bounds an EgressExitRule's IPv6 bases.
	MaxEgressExitRuleBases = 16

	// MaxEgressExitRuleSuspended bounds an EgressExitRule's suspended
	// prefixes.
	MaxEgressExitRuleSuspended = 32
)

const (
	// EgressExitRuleConditionApplied reports that every shard the rule selects
	// has programmed it at the generation the rule status describes.
	EgressExitRuleConditionApplied = "Applied"

	// EgressExitRuleConditionConflicting reports that the rule's allow-lists
	// overlap those of another rule. Exit addresses are not scoped to a VPC,
	// so any two rules conflict when their IPv4 lists overlap or their IPv6
	// lists overlap, whatever their VPCs or tenants. The API cannot compare
	// objects; shard programming enforces this across every rule. The oldest
	// rule of a conflicting set keeps its entries and is the one the others
	// conflict with; the newer rules program nothing.
	EgressExitRuleConditionConflicting = "Conflicting"

	// EgressExitRuleConditionSourceCheckEnforced reports that the workload's
	// source address is checked in enforce mode on its node.
	EgressExitRuleConditionSourceCheckEnforced = "SourceCheckEnforced"

	// EgressExitRuleConditionPlacementPinned reports that the shards the rule
	// selects can serve the workload's egress. A shard runs on the workload's
	// node and serves its flows; with none there, the condition is False with
	// reason NoLocalShard.
	EgressExitRuleConditionPlacementPinned = "PlacementPinned"

	// EgressExitRuleConditionWorkloadResolved reports whether the workload
	// reference names an existing VPCAttachment in the named namespace. It is
	// False with EgressExitRuleReasonAttachmentNotFound when the attachment
	// does not exist, and with EgressExitRuleReasonVPCNotFound when the named
	// VPC does not. While it is False the rule is not programmed and the
	// workload keeps the shared exit address. Shard programming sets it.
	EgressExitRuleConditionWorkloadResolved = "WorkloadResolved"

	// EgressExitRuleConditionAttachmentInVPC reports whether the resolved
	// attachment belongs to the named VPC. It is False with
	// EgressExitRuleReasonOutsideVPC when the attachment's VPC differs from
	// the one the rule names. While it is False the rule is not programmed.
	// Shard programming sets it.
	EgressExitRuleConditionAttachmentInVPC = "AttachmentInVPC"
)

// Reasons for the WorkloadResolved and AttachmentInVPC conditions.
const (
	// EgressExitRuleReasonResolved means the reference names an existing
	// attachment that has a private block.
	EgressExitRuleReasonResolved = "Resolved"

	// EgressExitRuleReasonAttachmentNotFound means no VPCAttachment of the
	// named name exists in the named namespace.
	EgressExitRuleReasonAttachmentNotFound = "AttachmentNotFound"

	// EgressExitRuleReasonVPCNotFound means no VPC of the named name exists in
	// the named namespace.
	EgressExitRuleReasonVPCNotFound = "VPCNotFound"

	// EgressExitRuleReasonBlockPending means the attachment exists but has no
	// private block yet.
	EgressExitRuleReasonBlockPending = "BlockPending"

	// EgressExitRuleReasonInVPC means the attachment belongs to the named VPC.
	EgressExitRuleReasonInVPC = "InVPC"

	// EgressExitRuleReasonOutsideVPC means the attachment belongs to a VPC
	// other than the named one.
	EgressExitRuleReasonOutsideVPC = "OutsideVPC"
)

// EgressExitIPv4CIDR is a masked IPv4 CIDR: a whole subnet, or a single host
// written as /32. It must not be 0.0.0.0/0 or overlap the multicast range
// 224.0.0.0/4 or the link-local range 169.254.0.0/16.
//
// +kubebuilder:validation:MaxLength=18
// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 4 && cidr(self) == cidr(self).masked()",message="must be a masked IPv4 CIDR"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || cidr(self).prefixLength() > 0",message="must not be 0.0.0.0/0"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || !(cidr('224.0.0.0/4').containsCIDR(self) || cidr(self).containsCIDR('224.0.0.0/4'))",message="must not overlap the IPv4 multicast range 224.0.0.0/4"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || !(cidr('169.254.0.0/16').containsCIDR(self) || cidr(self).containsCIDR('169.254.0.0/16'))",message="must not overlap the IPv4 link-local range 169.254.0.0/16"
type EgressExitIPv4CIDR string

// EgressExitIPv6CIDR is a masked IPv6 CIDR: a whole subnet, or a single host
// written as /128. It must not be ::/0 or overlap the multicast range ff00::/8,
// the link-local range fe80::/10 or the NAT64 prefix 64:ff9b::/96.
//
// +kubebuilder:validation:MaxLength=43
// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self) == cidr(self).masked()",message="must be a masked IPv6 CIDR"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || cidr(self).prefixLength() > 0",message="must not be ::/0"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || !(cidr('ff00::/8').containsCIDR(self) || cidr(self).containsCIDR('ff00::/8'))",message="must not overlap the IPv6 multicast range ff00::/8"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || !(cidr('fe80::/10').containsCIDR(self) || cidr(self).containsCIDR('fe80::/10'))",message="must not overlap the IPv6 link-local range fe80::/10"
// +kubebuilder:validation:XValidation:rule="!isCIDR(self) || !(cidr('64:ff9b::/96').containsCIDR(self) || cidr(self).containsCIDR('64:ff9b::/96'))",message="must not overlap the NAT64 prefix 64:ff9b::/96"
type EgressExitIPv6CIDR string

// EgressExitIPv6Base is a masked IPv6 /96 whose low 32 bits are filled with an
// IPv4 address to form an exit address.
//
// +kubebuilder:validation:MaxLength=43
// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self).ip().family() == 6 && cidr(self).prefixLength() == 96 && cidr(self) == cidr(self).masked()",message="must be a masked IPv6 /96"
type EgressExitIPv6Base string

// EgressExitSuspendedCIDR is a masked CIDR of either family that an
// operator has cut off.
//
// +kubebuilder:validation:MaxLength=43
// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self) == cidr(self).masked()",message="must be a masked CIDR"
type EgressExitSuspendedCIDR string

// EgressExitWorkloadRef names the workload a rule applies to by its VPC and
// VPCAttachment, never by its private block, so a workload whose block changes
// keeps its exit addresses.
//
// A VPCAttachment is namespaced and is named after the NetworkInterface it
// realizes; its spec names its VPC, which lives in the same namespace. The
// namespace therefore scopes both names, so a reference cannot match another
// project's attachment. The reference follows the attachment: while the
// NetworkInterface, and so the attachment, outlives the pod that uses it, the
// rule keeps resolving. An attachment created for a new interface is a
// different workload and needs its own rule. A reference that resolves to
// nothing leaves the workload on the shared exit address and is reported by
// the WorkloadResolved condition.
type EgressExitWorkloadRef struct {
	// Namespace is the namespace of the workload's VPC and VPCAttachment,
	// which is the project namespace both live in.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`

	// VPCRef is the name of the workload's VPC in Namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	VPCRef string `json:"vpcRef"`

	// VPCAttachmentRef is the name of the workload's VPCAttachment in
	// Namespace. The attachment's own VPC must be the one VPCRef names;
	// otherwise the AttachmentInVPC condition is False and the rule is not
	// programmed.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	VPCAttachmentRef string `json:"vpcAttachmentRef"`
}

// EgressExitTenantRef names the tenant that holds a rule's exit addresses, so
// an operator can tell which tenant held an address at a given time.
type EgressExitTenantRef struct {
	// Name is the tenant's identifier.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// EgressExitRuleSpec is the desired set of dedicated exit addresses for one
// workload. An operator writes every field. The IPv4 and IPv6 prefixes are an
// allow-list: an exit address the workload chooses must fall inside one of
// them.
//
// +kubebuilder:validation:XValidation:rule="(has(self.ipv4Prefixes) && size(self.ipv4Prefixes) > 0) || (has(self.ipv6Prefixes) && size(self.ipv6Prefixes) > 0)",message="at least one of ipv4Prefixes and ipv6Prefixes must be set"
// +kubebuilder:validation:XValidation:rule="!(has(self.ipv6Prefixes) && size(self.ipv6Prefixes) > 0) || (has(self.ipv6Bases) && size(self.ipv6Bases) > 0)",message="ipv6Bases must be set when ipv6Prefixes is set"
// +kubebuilder:validation:XValidation:rule="!has(self.ipv6Bases) || self.ipv6Bases.all(b, has(self.ipv6Prefixes) && self.ipv6Prefixes.exists(p, cidr(p).containsCIDR(b) || cidr(b).containsCIDR(p)))",message="every ipv6Bases entry must overlap an ipv6Prefixes entry"
// +kubebuilder:validation:XValidation:rule="!has(self.suspendedPrefixes) || self.suspendedPrefixes.all(s, cidr(s).ip().family() == 4 ? (has(self.ipv4Prefixes) && self.ipv4Prefixes.exists(p, cidr(p).containsCIDR(s))) : (has(self.ipv6Prefixes) && self.ipv6Prefixes.exists(p, cidr(p).containsCIDR(s))))",message="every suspendedPrefixes entry must lie inside an ipv4Prefixes or ipv6Prefixes entry"
type EgressExitRuleSpec struct {
	// WorkloadRef is the workload the rule applies to. An operator writes it.
	// It cannot change after creation: a rule for another workload is a new
	// rule. The API does not check that the attachment exists or belongs to
	// the VPC; shard programming does, and reports the result in the
	// WorkloadResolved and AttachmentInVPC conditions. Write access to this kind stays with operators, because the
	// rule decides which tenant's traffic leaves from which address.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="workloadRef is immutable"
	WorkloadRef EgressExitWorkloadRef `json:"workloadRef"`

	// TenantRef is the tenant that holds the rule's exit addresses. An
	// operator writes it. It cannot change after creation, so the record of
	// which tenant held an address stays true; reassigning addresses is a new
	// rule.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="tenantRef is immutable"
	TenantRef EgressExitTenantRef `json:"tenantRef"`

	// IPv4Prefixes is the IPv4 allow-list, each entry a whole subnet or a
	// single /32 host. The workload exits from an address inside one of them.
	// An operator writes it. Each entry must be a masked IPv4 CIDR, entries
	// must be unique, and at most 4096 are allowed. At least one of
	// IPv4Prefixes and IPv6Prefixes must be set.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=4096
	IPv4Prefixes []EgressExitIPv4CIDR `json:"ipv4Prefixes,omitempty"`

	// IPv6Prefixes is the IPv6 allow-list, each entry a whole subnet or a
	// single /128 host. The workload exits from an address inside one of them.
	// An operator writes it. Each entry must be a masked IPv6 CIDR, entries
	// must be unique, and at most 4096 are allowed.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=4096
	IPv6Prefixes []EgressExitIPv6CIDR `json:"ipv6Prefixes,omitempty"`

	// IPv6Bases is an ordered list of /96 prefixes under which IPv6 exit
	// addresses are built. An operator writes it. For a flow, the exit address
	// under a base is the base with the workload's low 32 source bits in its
	// low 32 bits. The first base in list order whose exit address falls
	// inside an IPv6Prefixes entry is used, so when two bases both yield an
	// allowed address the earlier one wins. The list is atomic: its order is
	// kept and a write replaces it whole. It must be set whenever
	// IPv6Prefixes is. Each entry must be a masked /96, entries must be
	// unique, at most 16 are allowed, and each must overlap an IPv6Prefixes
	// entry.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(b, self.exists_one(c, c == b))",message="ipv6Bases entries must be unique"
	IPv6Bases []EgressExitIPv6Base `json:"ipv6Bases,omitempty"`

	// ShardSelector selects the EgressShards that apply the rule. It must
	// name at least one label or expression, so a rule never reaches every
	// shard by omission. An operator writes it.
	// +kubebuilder:validation:XValidation:rule="(has(self.matchLabels) && size(self.matchLabels) > 0) || (has(self.matchExpressions) && size(self.matchExpressions) > 0)",message="shardSelector must not be empty"
	ShardSelector metav1.LabelSelector `json:"shardSelector"`

	// SuspendedPrefixes are prefixes an operator has cut off in response to
	// abuse; the rest of the allow-list keeps working. An operator writes it.
	// Each entry must be a masked CIDR that lies inside an IPv4Prefixes or
	// IPv6Prefixes entry of its own family, entries must be unique, and at
	// most 32 are allowed.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=32
	SuspendedPrefixes []EgressExitSuspendedCIDR `json:"suspendedPrefixes,omitempty"`
}

// EgressExitRuleResolved is the workload's current VPC and private block, as
// the control plane resolved them from its attachment.
type EgressExitRuleResolved struct {
	// VPC is the VPC identifier the control plane reads from the resolved
	// attachment's status.
	// +optional
	VPC string `json:"vpc,omitempty"`

	// Block is the workload's private IPv6 block. It changes when the
	// workload is replaced; the rule's exit addresses do not.
	// +optional
	// +kubebuilder:validation:MaxLength=43
	Block string `json:"block,omitempty"`
}

// EgressExitRuleShardStatus is one shard's view of a rule.
type EgressExitRuleShardStatus struct {
	// Name is the EgressShard's name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Applied reports whether the shard has programmed the rule.
	Applied bool `json:"applied"`

	// ObservedGeneration is the rule generation the shard last programmed.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// IPv4Entries is the number of IPv4 prefixes the shard holds for the
	// rule.
	// +optional
	// +kubebuilder:validation:Minimum=0
	IPv4Entries int32 `json:"ipv4Entries,omitempty"`

	// IPv6Entries is the number of IPv6 prefixes the shard holds for the
	// rule.
	// +optional
	// +kubebuilder:validation:Minimum=0
	IPv6Entries int32 `json:"ipv6Entries,omitempty"`

	// SuspendedEntries is the number of suspended prefixes the shard holds
	// for the rule.
	// +optional
	// +kubebuilder:validation:Minimum=0
	SuspendedEntries int32 `json:"suspendedEntries,omitempty"`

	// Reason says why the shard has or has not applied the rule, as a
	// CamelCase word such as Applied, Conflicting, SourceCheckNotEnforced,
	// FamilyNotServed, BudgetExceeded, WriteFailed or RebindGrace.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	Reason string `json:"reason,omitempty"`

	// Message is a human-readable detail for Reason.
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Message string `json:"message,omitempty"`
}

// EgressExitRuleStatus reports what the control plane resolved and what each
// shard applied. The control plane and the shards write it; an operator does
// not.
type EgressExitRuleStatus struct {
	// ObservedGeneration is the generation the rest of the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Resolved is the workload's current VPC and block.
	// +optional
	Resolved *EgressExitRuleResolved `json:"resolved,omitempty"`

	// Shards reports each selected shard's state for the rule.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=256
	Shards []EgressExitRuleShardStatus `json:"shards,omitempty"`

	// Conditions holds Applied, Conflicting, SourceCheckEnforced and
	// PlacementPinned.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// EgressExitRule gives one workload dedicated IPv4 and IPv6 exit addresses on
// the NAT shards, so its internet traffic leaves from addresses reserved for
// its tenant instead of a shard's shared address. An operator writes it. It
// names the workload by VPC and attachment, so the addresses stay the same
// when the workload is replaced.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=exitrule,categories=galactic
// +kubebuilder:printcolumn:name="VPC",type="string",JSONPath=".spec.workloadRef.vpcRef"
// +kubebuilder:printcolumn:name="ATTACHMENT",type="string",JSONPath=".spec.workloadRef.vpcAttachmentRef"
// +kubebuilder:printcolumn:name="TENANT",type="string",JSONPath=".spec.tenantRef.name"
// +kubebuilder:printcolumn:name="APPLIED",type="string",JSONPath=`.status.conditions[?(@.type=="Applied")].status`
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
type EgressExitRule struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   EgressExitRuleSpec   `json:"spec"`
	Status EgressExitRuleStatus `json:"status,omitempty"`
}

// EgressExitRuleList is a list of EgressExitRule resources.
// +kubebuilder:object:root=true
type EgressExitRuleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EgressExitRule `json:"items"`
}

func init() {
	SchemeBuilder.Register(&EgressExitRule{}, &EgressExitRuleList{})
}
