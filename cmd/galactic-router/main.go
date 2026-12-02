// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command galactic-router is the BGP control-plane reconciler for the Galactic
// data plane. It watches BGP CRDs and drives an embedded GoBGP server.
package main

import (
	"context"
	"os"
	"time"

	_ "golang.org/x/crypto/x509roots/fallback"
	authorizationv1 "k8s.io/api/authorization/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	bgpAPIGroup   = "galactic.datumapis.com"
	bgpAPIVersion = "v1alpha1"

	resourceBGPRouters         = "bgprouters"
	resourceBGPPeers           = "bgppeers"
	resourceBGPAdvertisements  = "bgpadvertisements"
	resourceBGPPolicies        = "bgppolicies"
	resourceBGPVRFInstances    = "bgpvrfinstances"
	resourceServiceVIPBindings = "servicevipbindings"
	resourceNetworkServices    = "networkservices"
	resourceServiceEndpoints   = "serviceendpoints"
	resourceProducerReports    = "serviceendpointproducerreports"
	resourceServiceRoutePolicy = "serviceroutepolicies"
	resourceVPCAttachments     = "vpcattachments"
	resourceSecrets            = "secrets"
	resourceNodes              = "nodes"
)

func main() {
	cmd := newRootCommand()
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// checkWatchPermissions issues an access review for the watch verb on each
// resource the manager watches. A denial means the informer cache never syncs
// and every reconciler is silently blocked, so this logs a clear, actionable
// message at startup instead.
func checkWatchPermissions(mgr ctrl.Manager, trafficPolicy bool) {
	c, err := client.New(mgr.GetConfig(), client.Options{Scheme: mgr.GetScheme()})
	if err != nil {
		ctrl.Log.Error(err, "RBAC pre-flight: cannot create client, skipping check")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	logger := ctrl.Log.WithName("rbac-preflight")

	resources := []struct {
		group     string
		version   string
		resource  string
		namespace string
	}{
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceBGPRouters},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceBGPPeers},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceBGPAdvertisements},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceBGPPolicies},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceBGPVRFInstances},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceServiceVIPBindings},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceNetworkServices},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceServiceEndpoints},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceProducerReports},
		{group: bgpAPIGroup, version: bgpAPIVersion, resource: resourceServiceRoutePolicy},
		{group: "galactic.datumapis.com", version: "v1alpha1", resource: resourceVPCAttachments},
		// Watched only where the API server serves EdgeListener, but checked
		// everywhere: this pre-flight only logs, and the ClusterRole grants it.
		{
			group: galacticv1alpha1.GroupVersion.Group, version: galacticv1alpha1.GroupVersion.Version,
			resource: "edgelisteners",
		},
		{version: "v1", resource: resourceSecrets},
		{version: "v1", resource: resourceNodes},
	}
	if trafficPolicy {
		resources = append(resources,
			struct{ group, version, resource, namespace string }{
				group: galacticv1alpha1.GroupVersion.Group, version: galacticv1alpha1.GroupVersion.Version,
				resource: "trafficpolicies",
			},
			struct{ group, version, resource, namespace string }{
				group: galacticv1alpha1.GroupVersion.Group, version: galacticv1alpha1.GroupVersion.Version,
				resource: "trafficpolicybindings",
			},
			struct{ group, version, resource, namespace string }{
				group: galacticv1alpha1.GroupVersion.Group, version: galacticv1alpha1.GroupVersion.Version,
				resource: "edgeattachments",
			},
			struct{ group, version, resource, namespace string }{
				group: galacticv1alpha1.GroupVersion.Group, version: galacticv1alpha1.GroupVersion.Version,
				resource: "edgeservices",
			})
	}

	for _, r := range resources {
		review := &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: r.namespace,
					Verb:      "watch",
					Group:     r.group,
					Version:   r.version,
					Resource:  r.resource,
				},
			},
		}
		if err := c.Create(ctx, review); err != nil {
			logger.Error(err, "RBAC pre-flight: failed to submit access review for "+r.resource, "verb", "watch")
			continue
		}
		if review.Status.Allowed {
			continue
		}
		logger.Error(nil, "missing watch RBAC for "+r.resource,
			"verb", "watch", "detail", "informer cache will not sync; add resource to ServiceAccount ClusterRole and restart")
	}
}
