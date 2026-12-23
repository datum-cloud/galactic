// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package v1alpha1 contains Galactic's own API, galactic.datumapis.com/v1alpha1:
// TrafficPolicy and TrafficPolicyBinding, the per-interface ingress and
// egress policy the CNI datapath enforces (see
// docs/enhancements/networking/interface-traffic-policy), and EdgeProvider,
// EdgeProviderApproval and EdgeService, the Galactic Edge provider
// registration, its operator approval and a tenant grant,
// EdgeInstance and EdgeAttachment, a provider pod and its connection to a
// granted VPC, and EdgeRoute and EdgeRouteIndex, a prefix's forwarding claim
// and the record of every claim accepted in a VPC, and EdgeListener, a
// provider's public addresses and ports (see
// docs/enhancements/networking/galactic-edge).
// +kubebuilder:object:generate=true
// +groupName=galactic.datumapis.com
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the group version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: "galactic.datumapis.com", Version: "v1alpha1"}

	// SchemeBuilder adds this package's kinds to a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion,
		&MASQUEEndpoint{}, &MASQUEEndpointList{},
		&MASQUEAuthorizedKey{}, &MASQUEAuthorizedKeyList{},
		&NetworkWorkloadIdentity{}, &NetworkWorkloadIdentityList{},
		&TrafficPolicy{}, &TrafficPolicyList{},
		&TrafficPolicyBinding{}, &TrafficPolicyBindingList{},
		&EdgeProvider{}, &EdgeProviderList{},
		&EdgeProviderApproval{}, &EdgeProviderApprovalList{},
		&EdgeService{}, &EdgeServiceList{},
		&EdgeInstance{}, &EdgeInstanceList{},
		&EdgeAttachment{}, &EdgeAttachmentList{},
		&EdgeRoute{}, &EdgeRouteList{},
		&EdgeRouteIndex{}, &EdgeRouteIndexList{},
		&EdgeListener{}, &EdgeListenerList{},
		&Tailnet{}, &TailnetList{},
		&TailnetDevice{}, &TailnetDeviceList{},
		&TailnetAuthKey{}, &TailnetAuthKeyList{},
		&ExternalTailnet{}, &ExternalTailnetList{},
		&ExternalTailnetReport{}, &ExternalTailnetReportList{},
		&ExternalTailnetPeer{}, &ExternalTailnetPeerList{},
	)
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
