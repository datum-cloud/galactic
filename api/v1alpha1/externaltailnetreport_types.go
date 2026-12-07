// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ExternalTailnetReportRejection is why the tailnet refused an instance's
// registration.
// +kubebuilder:validation:Enum=CredentialsRejected;AuthKeyNotFound
type ExternalTailnetReportRejection string

const (
	// ExternalTailnetReportCredentialsRejected: the tailnet refused the auth
	// key, because it expired, was revoked or lacks the requested tags.
	ExternalTailnetReportCredentialsRejected ExternalTailnetReportRejection = "CredentialsRejected"
	// ExternalTailnetReportAuthKeyNotFound: the instance found no auth key
	// copy to register with.
	ExternalTailnetReportAuthKeyNotFound ExternalTailnetReportRejection = "AuthKeyNotFound"
)

// ExternalTailnetReportSpec is one provider instance's state in the tailnet
// of one ExternalTailnet EdgeService, as the instance sees it in its own
// netmap.
// +kubebuilder:validation:XValidation:rule="self.podUID == oldSelf.podUID",message="podUID is immutable"
// +kubebuilder:validation:XValidation:rule="self.instanceRef == oldSelf.instanceRef",message="instanceRef is immutable"
// +kubebuilder:validation:XValidation:rule="self.serviceRef == oldSelf.serviceRef",message="serviceRef is immutable"
type ExternalTailnetReportSpec struct {
	// PodUID is the reporting provider pod's metadata.uid.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=36
	PodUID string `json:"podUID"`

	// InstanceRef is the reporting pod's EdgeInstance, in the report's
	// namespace.
	// +required
	InstanceRef EdgeInstanceReference `json:"instanceRef"`

	// ServiceRef is the ExternalTailnet EdgeService the instance serves.
	// +required
	ServiceRef EdgeServiceReference `json:"serviceRef"`

	// Registered is true while the instance is a node of the tailnet.
	// +optional
	Registered bool `json:"registered,omitempty"`

	// Rejection is why the tailnet last refused the instance's
	// registration, while it is not registered.
	// +optional
	Rejection ExternalTailnetReportRejection `json:"rejection,omitempty"`

	// NodeID is the instance's node ID in the tailnet.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	NodeID string `json:"nodeID,omitempty"`

	// TailnetAddresses are the addresses the tailnet gave the instance's
	// node.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="self.all(a, isIP(a))",message="each tailnet address must be an IP address"
	TailnetAddresses []string `json:"tailnetAddresses,omitempty"`

	// RoutesApproved is true while the tailnet has approved every
	// advertised prefix for the instance.
	// +optional
	RoutesApproved bool `json:"routesApproved,omitempty"`

	// Primary is true while the tailnet has made the instance the primary
	// subnet router for every advertised prefix.
	// +optional
	Primary bool `json:"primary,omitempty"`
}

// ExternalTailnetReport is one provider instance's report on one
// ExternalTailnet EdgeService it serves. It lives in the provider's
// namespace and is named etr-<podUID>-<serviceUID>. The instance writes it;
// the external tailnet reconciler in tailnet-control aggregates the reports
// into ExternalTailnet.status. It has no status.
// +kubebuilder:object:root=true
// +kubebuilder:resource:categories=galactic
// +kubebuilder:printcolumn:name="Instance",type=string,JSONPath=`.spec.instanceRef.name`
// +kubebuilder:printcolumn:name="Service",type=string,JSONPath=`.spec.serviceRef.name`
// +kubebuilder:printcolumn:name="Registered",type=boolean,JSONPath=`.spec.registered`
// +kubebuilder:printcolumn:name="Primary",type=boolean,JSONPath=`.spec.primary`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ExternalTailnetReport struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ExternalTailnetReportSpec `json:"spec"`
}

// ExternalTailnetReportList is a list of ExternalTailnetReport.
// +kubebuilder:object:root=true
type ExternalTailnetReportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ExternalTailnetReport `json:"items"`
}
