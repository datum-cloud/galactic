// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	networkv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	edgeapi "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/serviceroute"
	"go.datum.net/galactic/pkg/serviceplan"
)

// conflictEntry is one policy's claims as the last conflict scan compiled
// them. A later scan reuses them while the policy's input digest is the same
// and expires has not passed.
type conflictEntry struct {
	digest     string
	expires    time.Time // zero: no clock-driven expiry
	claims     []serviceroute.ConflictClaim
	translated bool
}

// conflictingPolicies returns the policies whose claims overlap a translated
// policy's, compiling every policy for every node that has a VPC attachment
// or an edge consumer. It also returns the edge inputs it compiled with.
//
// A policy's claims are compiled again only when its input digest changes or
// its entry expires (conflictInputs). Every other policy reuses its cached
// claims. The caller holds r.mu.
func (r *ServiceRoutePolicyReconciler) conflictingPolicies(
	ctx context.Context, attachments []*cloudv1alpha1.VPCAttachment,
) (map[types.NamespacedName]bool, serviceplan.EdgeInputs, error) {
	var edge serviceplan.EdgeInputs
	// The scan only reads what it lists, and copies what it compiles, so it
	// skips the deep copy of each object read through the cache.
	policies := &networkv1alpha1.ServiceRoutePolicyList{}
	if err := r.List(ctx, policies, client.UnsafeDisableDeepCopy); err != nil {
		return nil, edge, fmt.Errorf("list service policy conflicts: %w", err)
	}
	edgeListed := false
	for index := range policies.Items {
		if len(policies.Items[index].Spec.EdgeServiceRefs) > 0 {
			// The caller compiles with these, so they keep their deep copy.
			var services edgeapi.EdgeServiceList
			var consumers edgeapi.EdgeAttachmentList
			if err := r.List(ctx, &services); err != nil {
				return nil, edge, err
			}
			if err := r.List(ctx, &consumers); err != nil {
				return nil, edge, err
			}
			edge = serviceplan.EdgeInputs{Services: services.Items, Attachments: consumers.Items}
			edgeListed = true
			break
		}
	}
	nodes := map[string]bool{}
	for _, consumer := range edge.Attachments {
		if consumer.Status.NodeName != "" {
			nodes[consumer.Status.NodeName] = true
		}
	}
	for _, a := range attachments {
		nodes[a.Status.Node] = true
	}
	inputs, err := r.newConflictInputs(ctx, attachments, edge, edgeListed)
	if err != nil {
		return nil, edge, err
	}

	claims := map[types.NamespacedName][]serviceroute.ConflictClaim{}
	translated := map[types.NamespacedName]bool{}
	seen := make(map[types.NamespacedName]bool, len(policies.Items))
	for i := range policies.Items {
		p := &policies.Items[i]
		if p.DeletionTimestamp != nil || r.validateAuthorization(p) != nil || (p.Spec.Frontend != nil && !r.FrontendEnabled) {
			continue
		}
		endpoint := inputs.endpoints[types.NamespacedName{Namespace: p.Namespace, Name: p.Spec.ServiceRef.Name}]
		if endpoint == nil {
			continue
		}
		identity, err := resolveConsumerVPCIdentity(p, inputs.vpc)
		if err != nil {
			continue
		}
		key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
		seen[key] = true
		digest, err := inputs.policyDigest(ctx, p, endpoint, identity)
		if err != nil {
			return nil, edge, err
		}
		entry, cached := r.conflictClaims[key]
		if !cached || entry.digest != digest || (!entry.expires.IsZero() && !inputs.now.Before(entry.expires)) {
			entry, err = r.compileConflictEntry(ctx, p, endpoint, identity, attachments, nodes, edge, inputs, digest)
			if err != nil {
				return nil, edge, err
			}
			if r.conflictClaims == nil {
				r.conflictClaims = make(map[types.NamespacedName]conflictEntry)
			}
			r.conflictClaims[key] = entry
		}
		claims[key] = entry.claims
		translated[key] = entry.translated
	}
	for key := range r.conflictClaims {
		if !seen[key] {
			delete(r.conflictClaims, key)
		}
	}
	return serviceroute.ConflictingClaims(claims, translated), edge, nil
}

// compileConflictEntry compiles policy for every node and returns its claims,
// with the time at which the clock alone can change them.
func (r *ServiceRoutePolicyReconciler) compileConflictEntry(ctx context.Context,
	policy *networkv1alpha1.ServiceRoutePolicy, endpoint *networkv1alpha1.ServiceEndpoint, identity string,
	attachments []*cloudv1alpha1.VPCAttachment, nodes map[string]bool, edge serviceplan.EdgeInputs,
	inputs *conflictInputs, digest string,
) (conflictEntry, error) {
	// Both came from a list without deep copies.
	policy = policy.DeepCopy()
	view, err := inputs.withProducerReports(ctx, endpoint)
	if err != nil {
		return conflictEntry{}, err
	}
	var intents []serviceroute.RouteIntent
	for node := range nodes {
		compiled, err := r.compile(policy, view, attachments, node,
			func(*cloudv1alpha1.VPCAttachment) (net.IP, error) { return net.ParseIP("fd00::1"), nil }, identity, edge)
		if err == nil {
			intents = append(intents, compiled...)
		}
	}
	entry := conflictEntry{
		digest:     digest,
		claims:     serviceroute.Claims(intents),
		translated: policy.Spec.Frontend != nil,
	}
	// Producer health only shapes a Spread endpoint's intents. inputs.now
	// comes from r.now, while the planner reads time.Now; they differ only
	// in tests that fake r.Now, and an entry that expires between the two
	// reads is compiled again on the next scan.
	if endpoint.Spec.Distribution == networkv1alpha1.ServiceEndpointDistributionSpread {
		if left, ok := serviceplan.NextProducerReportExpiry(view, inputs.now); ok {
			entry.expires = inputs.now.Add(left)
		}
	}
	if len(policy.Spec.EdgeServiceRefs) > 0 && !inputs.edgeExpiry.IsZero() &&
		(entry.expires.IsZero() || inputs.edgeExpiry.Before(entry.expires)) {
		entry.expires = inputs.edgeExpiry
	}
	return entry, nil
}

// conflictInputs holds what one conflict scan reads besides the policies:
// the ServiceEndpoints and consumer VPCs, read once without deep copies; the
// producer reports, read on first use; and the digest of the inputs every
// policy shares.
type conflictInputs struct {
	r          *ServiceRoutePolicyReconciler
	now        time.Time
	shared     string
	edgeExpiry time.Time
	endpoints  map[types.NamespacedName]*networkv1alpha1.ServiceEndpoint
	vpcs       map[types.NamespacedName]*cloudv1alpha1.VPC
	reports    map[string][]networkv1alpha1.ServiceEndpointProducerReport
	reportKeys map[string]string
}

func (r *ServiceRoutePolicyReconciler) newConflictInputs(ctx context.Context,
	attachments []*cloudv1alpha1.VPCAttachment, edge serviceplan.EdgeInputs, edgeListed bool,
) (*conflictInputs, error) {
	inputs := &conflictInputs{r: r, now: r.now()}
	endpoints := &networkv1alpha1.ServiceEndpointList{}
	if err := r.List(ctx, endpoints, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list ServiceEndpoints for conflicts: %w", err)
	}
	inputs.endpoints = make(map[types.NamespacedName]*networkv1alpha1.ServiceEndpoint, len(endpoints.Items))
	for i := range endpoints.Items {
		e := &endpoints.Items[i]
		inputs.endpoints[types.NamespacedName{Namespace: e.Namespace, Name: e.Name}] = e
	}
	vpcs := &cloudv1alpha1.VPCList{}
	if err := r.List(ctx, vpcs, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list VPCs for conflicts: %w", err)
	}
	inputs.vpcs = make(map[types.NamespacedName]*cloudv1alpha1.VPC, len(vpcs.Items))
	for i := range vpcs.Items {
		v := &vpcs.Items[i]
		inputs.vpcs[types.NamespacedName{Namespace: v.Namespace, Name: v.Name}] = v
	}

	// Every policy is compiled against every attachment, on every node an
	// attachment or edge consumer names, so any change to them can change any
	// policy's claims.
	versions := make([]string, 0, len(attachments)+len(edge.Services)+len(edge.Attachments)+1)
	for _, a := range attachments {
		versions = append(versions, "attachment/"+a.Namespace+"/"+a.Name+"="+string(a.UID)+"@"+a.ResourceVersion)
	}
	if edgeListed {
		versions = append(versions, "edge")
	}
	for i := range edge.Services {
		s := &edge.Services[i]
		versions = append(versions, "edgeservice/"+s.Namespace+"/"+s.Name+"="+string(s.UID)+"@"+s.ResourceVersion)
		if s.Spec.ValidUntil != nil && s.Spec.ValidUntil.After(inputs.now) &&
			(inputs.edgeExpiry.IsZero() || s.Spec.ValidUntil.Time.Before(inputs.edgeExpiry)) {
			inputs.edgeExpiry = s.Spec.ValidUntil.Time
		}
	}
	for i := range edge.Attachments {
		a := &edge.Attachments[i]
		versions = append(versions, "edgeattachment/"+a.Namespace+"/"+a.Name+"="+string(a.UID)+"@"+a.ResourceVersion)
	}
	inputs.shared = digestOf(versions)
	return inputs, nil
}

// vpc looks up a consumer VPC for resolveConsumerVPCIdentity.
func (in *conflictInputs) vpc(key types.NamespacedName) (*cloudv1alpha1.VPC, error) {
	if vpc := in.vpcs[key]; vpc != nil {
		return vpc, nil
	}
	return nil, apierrors.NewNotFound(cloudv1alpha1.GroupVersion.WithResource("vpcs").GroupResource(), key.Name)
}

// policyDigest identifies every input of policy's claims that the clock does
// not move: the policy, its endpoint, the producer reports its endpoint
// reads, its consumer VPC identity, and the shared inputs. The authorization
// check depends on the clock, but conflictingPolicies skips a policy that
// fails it, so the digest needs no entry for it.
func (in *conflictInputs) policyDigest(ctx context.Context, policy *networkv1alpha1.ServiceRoutePolicy,
	endpoint *networkv1alpha1.ServiceEndpoint, identity string,
) (string, error) {
	parts := []string{
		in.shared,
		"policy=" + string(policy.UID) + "@" + policy.ResourceVersion,
		"endpoint=" + string(endpoint.UID) + "@" + endpoint.ResourceVersion,
		"vpc=" + identity,
	}
	if endpoint.Spec.Distribution == networkv1alpha1.ServiceEndpointDistributionSpread {
		reports, err := in.reportKey(ctx, endpoint)
		if err != nil {
			return "", err
		}
		parts = append(parts, "reports="+reports)
	}
	return strings.Join(parts, "|"), nil
}

// reportKey digests the producer reports that serviceplan.WithProducerReports
// merges into endpoint: those in its namespace that name it by name and UID.
// A renewal for another endpoint leaves the key unchanged.
func (in *conflictInputs) reportKey(ctx context.Context, endpoint *networkv1alpha1.ServiceEndpoint) (string, error) {
	if err := in.listReports(ctx); err != nil {
		return "", err
	}
	id := endpoint.Namespace + "/" + endpoint.Name + "=" + string(endpoint.UID)
	if key, ok := in.reportKeys[id]; ok {
		return key, nil
	}
	var versions []string
	for _, report := range in.reports[endpoint.Namespace] {
		if report.Spec.EndpointName == endpoint.Name && report.Spec.EndpointUID == endpoint.UID {
			versions = append(versions, report.Name+"="+string(report.UID)+"@"+report.ResourceVersion)
		}
	}
	key := digestOf(versions)
	in.reportKeys[id] = key
	return key, nil
}

// listReports reads every producer report once per scan, grouped by
// namespace.
func (in *conflictInputs) listReports(ctx context.Context) error {
	if in.reports == nil {
		list := &networkv1alpha1.ServiceEndpointProducerReportList{}
		if err := in.r.List(ctx, list, client.UnsafeDisableDeepCopy); err != nil {
			return fmt.Errorf("list ServiceEndpointProducerReports for conflicts: %w", err)
		}
		in.reports = map[string][]networkv1alpha1.ServiceEndpointProducerReport{}
		for _, report := range list.Items {
			in.reports[report.Namespace] = append(in.reports[report.Namespace], report)
		}
		in.reportKeys = map[string]string{}
	}
	return nil
}

// withProducerReports returns a copy of endpoint with its namespace's
// producer reports merged, as serviceplan.WithProducerReports describes.
func (in *conflictInputs) withProducerReports(ctx context.Context,
	endpoint *networkv1alpha1.ServiceEndpoint,
) (*networkv1alpha1.ServiceEndpoint, error) {
	if endpoint.Spec.Distribution != networkv1alpha1.ServiceEndpointDistributionSpread {
		return endpoint.DeepCopy(), nil
	}
	if err := in.listReports(ctx); err != nil {
		return nil, err
	}
	return serviceplan.WithProducerReports(endpoint, in.reports[endpoint.Namespace]), nil
}

// digestOf returns a digest of versions that does not depend on their order.
func digestOf(versions []string) string {
	sort.Strings(versions)
	sum := sha256.New()
	for _, v := range versions {
		sum.Write([]byte(v))
		sum.Write([]byte{0})
	}
	return hex.EncodeToString(sum.Sum(nil))
}
