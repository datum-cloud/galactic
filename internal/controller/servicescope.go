// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// A NetworkService lives either in the gateway namespace, the one holding
// the cluster's NetworkGateways, or in a project namespace. A gateway serves
// every service in its own namespace and, with ServiceScope.ProjectServices
// on, every service in a project namespace. The objects generated for a
// service, its BGPAdvertisements and ServiceVIPBindings, always live in the
// gateway namespace, beside the BGPRouters they hang off, so galactic-router
// finds them where it already looks. A cluster runs one gateway namespace,
// the one galactic-router's BGP objects live in.
//
// A service in a project namespace is trusted for nothing the platform
// verified: it is accepted only when every VIP address falls in a prefix the
// platform allocates load balancer addresses from, a VPC in its own namespace
// carries its vpcRef, its backends come only from VPCAttachments in its own
// namespace, and it loses every VIP address, protocol and port another
// service already serves.

// ServiceScope is which NetworkServices a gateway serves and which it trusts.
// The zero value trusts a NetworkGateway in any namespace and serves only the
// services in its own namespace.
type ServiceScope struct {
	// ProjectServices turns on serving NetworkServices in project
	// namespaces. Off, a gateway serves only those in its own namespace.
	ProjectServices bool

	// GatewayNamespace is the one namespace whose NetworkGateways and
	// NetworkServices are trusted. A NetworkGateway anywhere else is
	// ignored, and, with ProjectServices on, a NetworkService anywhere else
	// is a project service. Empty trusts every namespace. Required with
	// ProjectServices.
	GatewayNamespace string

	// VIPPrefixes are the prefixes this gateway allocates project service
	// VIP addresses from: its own pool, which it publishes in its
	// NetworkGateway's status.vipPrefixes. Gateways at different sites in one
	// cluster can own different pools. A project service is refused
	// (reasonVIPOutsidePool) only when neither this pool nor any pool another
	// gateway publishes holds every VIP address it has, and this gateway
	// loads it only when this pool does (gatewayPools).
	VIPPrefixes []netip.Prefix
}

// trustsGateway reports whether a NetworkGateway in namespace counts: only
// one in GatewayNamespace does, once it is set.
func (s ServiceScope) trustsGateway(namespace string) bool {
	return s.GatewayNamespace == "" || namespace == s.GatewayNamespace
}

// isProjectService reports whether rule is in a project namespace, one this
// scope serves only with ProjectServices on.
func (s ServiceScope) isProjectService(rule *bgpv1alpha1.NetworkService) bool {
	return s.GatewayNamespace != "" && rule.Namespace != s.GatewayNamespace
}

// vipsInPool reports whether every VIP address of rule falls in one of
// s.VIPPrefixes, and names the first that does not.
func (s ServiceScope) vipsInPool(rule *bgpv1alpha1.NetworkService) (bool, string) {
	return poolHolds(s.VIPPrefixes, rule)
}

// poolHolds reports whether every VIP address of rule falls in one of
// prefixes, and names the first that does not.
func poolHolds(prefixes []netip.Prefix, rule *bgpv1alpha1.NetworkService) (bool, string) {
	for _, v := range rule.Spec.VIPAddresses {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return false, v
		}
		addr = addr.Unmap()
		in := false
		for _, p := range prefixes {
			if p.Contains(addr) {
				in = true
				break
			}
		}
		if !in {
			return false, v
		}
	}
	return true, ""
}

// publishedPool returns the VIP pool gw publishes in status.vipPrefixes, and
// false when it publishes none: an older gateway, one that has not written
// its status yet, or one not serving project services. An entry that does
// not parse is skipped.
func publishedPool(gw *bgpv1alpha1.NetworkGateway) ([]netip.Prefix, bool) {
	if len(gw.Status.VIPPrefixes) == 0 {
		return nil, false
	}
	pool := make([]netip.Prefix, 0, len(gw.Status.VIPPrefixes))
	for _, raw := range gw.Status.VIPPrefixes {
		if p, err := netip.ParsePrefix(raw); err == nil {
			pool = append(pool, p.Masked())
		}
	}
	return pool, true
}

// publishPool returns prefixes as status.vipPrefixes lists them.
func publishPool(prefixes []netip.Prefix) []string {
	if len(prefixes) == 0 {
		return nil
	}
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out
}

// gatewayHolds reports whether gw serves rule, a project service, by its
// pool: every VIP address of rule falls in the pool gw publishes. A gateway
// that publishes no pool holds every service, as every gateway did before
// gateways published their pools, so a cluster whose gateways share one pool
// counts every gateway, as it always has.
func gatewayHolds(gw *bgpv1alpha1.NetworkGateway, rule *bgpv1alpha1.NetworkService) bool {
	pool, ok := publishedPool(gw)
	if !ok {
		return true
	}
	in, _ := poolHolds(pool, rule)
	return in
}

// poolAccepts reports whether some gateway's pool holds every VIP address of
// rule, a project service, and names the first VIP address outside them all
// when none does. The pools are s.VIPPrefixes, this gateway's own, and the
// pool each of gws publishes. A gateway that publishes no pool adds none
// here: counting it as holding everything would accept a VIP its own process
// refuses, and gateways would again write conflicting Accepted values.
func (s ServiceScope) poolAccepts(gws []bgpv1alpha1.NetworkGateway, rule *bgpv1alpha1.NetworkService) (bool, string) {
	ok, vip := s.vipsInPool(rule)
	if ok {
		return true, ""
	}
	union := slices.Clone(s.VIPPrefixes)
	for i := range gws {
		pool, published := publishedPool(&gws[i])
		if !published {
			continue
		}
		if in, _ := poolHolds(pool, rule); in {
			return true, ""
		}
		union = append(union, pool...)
	}
	if in, outside := poolHolds(union, rule); !in {
		return false, outside
	}
	// Every VIP address falls in some pool, but no single gateway holds
	// them all, so none can load the service. Name the first this gateway
	// does not hold.
	return false, vip
}

// isPooledService reports whether rule is a project service whose gateways
// are chosen by pool (gatewayHolds): one in a project namespace while
// project services are on.
func (s ServiceScope) isPooledService(rule *bgpv1alpha1.NetworkService) bool {
	return s.ProjectServices && s.isProjectService(rule)
}

// ruleGatewayNodeNames returns the target node of every NetworkGateway that
// serves rule: for a project service, every one serving its namespace whose
// pool holds its VIP addresses (gatewayHolds); for any other, every one
// serving its namespace (servingGateways). Summary conditions count only
// these nodes, so a gateway at a site that cannot carry the VIP neither
// reports on it nor holds it back.
func (s ServiceScope) ruleGatewayNodeNames(
	ctx context.Context, c client.Reader, rule *bgpv1alpha1.NetworkService,
) ([]string, error) {
	gws, err := s.servingGateways(ctx, c, rule.Namespace)
	if err != nil {
		return nil, err
	}
	return s.ruleNodeNames(gws, rule), nil
}

// ruleNodeNames returns the target node of each of gws, the NetworkGateways
// serving rule's namespace, that serves rule (ruleGatewayNodeNames).
func (s ServiceScope) ruleNodeNames(gws []bgpv1alpha1.NetworkGateway, rule *bgpv1alpha1.NetworkService) []string {
	pooled := s.isPooledService(rule)
	names := make([]string, 0, len(gws))
	for i := range gws {
		if pooled && !gatewayHolds(&gws[i], rule) {
			continue
		}
		names = append(names, gws[i].Spec.TargetRef.Name)
	}
	return names
}

// networkRuleNamespaceLabel is set, beside networkRuleLabel, on every object
// generated for a service in a tenant namespace, to that namespace. An object
// generated for a service in its own namespace carries no such label.
const networkRuleNamespaceLabel = "galactic.datum.net/network-rule-namespace"

// reasonVIPClaimed is the Accepted reason, and each gateway node's Programmed
// reason, for a tenant rule that claims a VIP address, protocol and port
// another rule already serves.
const reasonVIPClaimed = "VIPClaimed"

// reasonVIPOutsidePool is the Accepted reason for a project rule with a VIP
// address outside every prefix the platform allocates load balancer
// addresses from (ServiceScope.VIPPrefixes).
const reasonVIPOutsidePool = "VIPOutsidePool"

// reasonProjectServicesOff is the Accepted reason for a project rule the
// gateways accepted while project services were on, and no longer serve.
const reasonProjectServicesOff = "ProjectServicesOff"

// errVIPOutsidePool is the build error of a project rule with a VIP address
// outside ServiceScope.VIPPrefixes.
var errVIPOutsidePool = errors.New("VIP outside the allocated load balancer prefixes")

// errVIPClaimed is the build error of a tenant rule that loses a VIP to
// another rule (tenantVIPConflicts).
var errVIPClaimed = errors.New("VIP already served")

// ruleIsTenant reports whether rule's generated objects live in objNS, a
// namespace other than its own. An empty objNS means its own namespace.
func ruleIsTenant(rule *bgpv1alpha1.NetworkService, objNS string) bool {
	return objNS != "" && rule.Namespace != objNS
}

// generatedNamespace returns the namespace objects generated for rule live
// in: objNS, or rule's own namespace when objNS is empty.
func generatedNamespace(rule *bgpv1alpha1.NetworkService, objNS string) string {
	if objNS == "" {
		return rule.Namespace
	}
	return objNS
}

// ruleLabels returns the labels naming rule on an object generated for it in
// objNS.
func ruleLabels(rule *bgpv1alpha1.NetworkService, objNS string) map[string]string {
	l := map[string]string{networkRuleLabel: rule.Name}
	if ruleIsTenant(rule, objNS) {
		l[networkRuleNamespaceLabel] = rule.Namespace
	}
	return l
}

// setRuleLabels sets the labels naming rule on obj, an object generated for
// it in objNS, and removes a namespace label it should not carry.
func setRuleLabels(obj metav1.Object, rule *bgpv1alpha1.NetworkService, objNS string) {
	l := obj.GetLabels()
	if l == nil {
		l = map[string]string{}
	}
	delete(l, networkRuleNamespaceLabel)
	for k, v := range ruleLabels(rule, objNS) {
		l[k] = v
	}
	obj.SetLabels(l)
}

// ruleSelector selects the objects generated for rule in objNS.
// A service's own namespace's objects are those without
// networkRuleNamespaceLabel, so a tenant service of the same name never
// matches.
func ruleSelector(rule *bgpv1alpha1.NetworkService, objNS string) client.ListOption {
	return ruleKeySelector(client.ObjectKeyFromObject(rule), generatedNamespace(rule, objNS), nil)
}

// ruleKeySelector is ruleSelector for a service known only by its key, such
// as one already deleted.
func ruleKeySelector(key types.NamespacedName, objNS string, extra map[string]string) client.ListOption {
	set := labels.Set{networkRuleLabel: key.Name}
	for k, v := range extra {
		set[k] = v
	}
	sel := labels.SelectorFromSet(set)
	var req *labels.Requirement
	var err error
	if objNS == "" || key.Namespace == objNS {
		req, err = labels.NewRequirement(networkRuleNamespaceLabel, selection.DoesNotExist, nil)
	} else {
		req, err = labels.NewRequirement(networkRuleNamespaceLabel, selection.Equals, []string{key.Namespace})
	}
	if err == nil {
		sel = sel.Add(*req)
	}
	return &client.ListOptions{Namespace: objNS, LabelSelector: sel}
}

// ruleKeyFromLabels returns the key of the service obj was generated for,
// from its labels, and false when it names none.
func ruleKeyFromLabels(obj client.Object) (types.NamespacedName, bool) {
	l := obj.GetLabels()
	name := l[networkRuleLabel]
	if name == "" {
		return types.NamespacedName{}, false
	}
	ns := obj.GetNamespace()
	if tenant := l[networkRuleNamespaceLabel]; tenant != "" {
		ns = tenant
	}
	return types.NamespacedName{Namespace: ns, Name: name}, true
}

// generatedFor reports whether obj's labels name rule.
func generatedFor(obj client.Object, rule *bgpv1alpha1.NetworkService) bool {
	key, ok := ruleKeyFromLabels(obj)
	return ok && key == client.ObjectKeyFromObject(rule)
}

// ruleNameKey returns the string generated object names are derived from for
// a service known by key whose objects live in objNS: its name in its own
// namespace, as before services could live elsewhere, and "namespace/name"
// for a tenant service, which no service name can be.
func ruleNameKey(key types.NamespacedName, objNS string) (hashKey, prefix string) {
	if objNS == "" || key.Namespace == objNS {
		return key.Name, key.Name
	}
	return key.Namespace + "/" + key.Name, key.Namespace + "-" + key.Name
}

// setRuleOwner sets an owner reference to rule on obj when both share a
// namespace. An owner reference cannot cross namespaces, so a tenant
// service's objects are deleted by its finalizer and the sweeps instead.
func setRuleOwner(rule *bgpv1alpha1.NetworkService, obj metav1.Object, scheme *runtime.Scheme) error {
	if rule.Namespace != obj.GetNamespace() {
		return nil
	}
	return controllerutil.SetOwnerReference(rule, obj, scheme)
}

// servingGateways returns the NetworkGateways that serve a service in
// namespace: those in namespace when it is trusted, or, with ProjectServices
// on, those in the gateway namespace, wherever the service is.
func (s ServiceScope) servingGateways(
	ctx context.Context, c client.Reader, namespace string,
) ([]bgpv1alpha1.NetworkGateway, error) {
	switch {
	case s.ProjectServices:
		namespace = s.GatewayNamespace
	case !s.trustsGateway(namespace):
		return nil, nil
	}
	list := &bgpv1alpha1.NetworkGatewayList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list NetworkGateways in %s: %w", namespace, err)
	}
	return list.Items, nil
}

// servingGatewayNodeNames returns the target node of every NetworkGateway
// that serves a service in namespace (servingGateways).
func (s ServiceScope) servingGatewayNodeNames(
	ctx context.Context, c client.Reader, namespace string,
) ([]string, error) {
	gws, err := s.servingGateways(ctx, c, namespace)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(gws))
	for _, gw := range gws {
		names = append(names, gw.Spec.TargetRef.Name)
	}
	return names, nil
}

// nodeServingGateway returns the NetworkGateway targeting nodeName among
// those serving a service in namespace, or nil when nodeName serves none.
func (s ServiceScope) nodeServingGateway(
	ctx context.Context, c client.Reader, namespace, nodeName string,
) (*bgpv1alpha1.NetworkGateway, error) {
	gws, err := s.servingGateways(ctx, c, namespace)
	if err != nil {
		return nil, err
	}
	for i := range gws {
		if gws[i].Spec.TargetRef.Name == nodeName {
			return &gws[i], nil
		}
	}
	return nil, nil
}

// listServedNetworkServices returns every NetworkService a gateway in
// gwNamespace serves, and every NetworkService in the cluster. A gateway in
// an untrusted namespace serves none. With ProjectServices off a gateway
// serves those in gwNamespace. With it on, it serves every service in the
// cluster.
func (s ServiceScope) listServedNetworkServices(
	ctx context.Context, c client.Reader, gwNamespace string,
) (served, all []bgpv1alpha1.NetworkService, err error) {
	rules := &bgpv1alpha1.NetworkServiceList{}
	if err := c.List(ctx, rules); err != nil {
		return nil, nil, fmt.Errorf("list NetworkServices: %w", err)
	}
	switch {
	case !s.trustsGateway(gwNamespace):
	case !s.ProjectServices:
		for i := range rules.Items {
			if rules.Items[i].Namespace == gwNamespace {
				served = append(served, rules.Items[i])
			}
		}
	default:
		served = rules.Items
	}
	return served, rules.Items, nil
}

// ruleOwnsVPC reports whether a VPC in rule's namespace carries rule's
// vpcRef as its identifier, and says why not when none does.
func ruleOwnsVPC(ctx context.Context, c client.Reader, rule *bgpv1alpha1.NetworkService) (bool, string, error) {
	vpcs := &cloudv1alpha1.VPCList{}
	if err := c.List(ctx, vpcs, client.InNamespace(rule.Namespace)); err != nil {
		return false, "", fmt.Errorf("list VPCs in %s: %w", rule.Namespace, err)
	}
	for i := range vpcs.Items {
		if vpcs.Items[i].Status.VPC == rule.Spec.VPCRef && vpcs.Items[i].DeletionTimestamp.IsZero() {
			return true, "", nil
		}
	}
	return false, fmt.Sprintf("no VPC in namespace %s has identifier %q", rule.Namespace, rule.Spec.VPCRef), nil
}

// vipListener is one address, protocol and port a service serves.
type vipListener struct {
	addr     netip.Addr
	protocol bgpv1alpha1.NetworkServiceProtocol
	port     int32
	end      int32
}

// tenantVIPConflicts returns, for each service in a tenant namespace (one
// other than objNS) that claims a VIP address, protocol and port another
// service already serves, the service it loses to. A service in objNS never
// loses: the platform allocated its VIPs. Among tenant services the oldest
// claim wins (ruleOlder). Services being deleted keep their claims until gone.
func tenantVIPConflicts(
	rules []bgpv1alpha1.NetworkService, objNS string,
) map[types.NamespacedName]types.NamespacedName {
	ordered := make([]*bgpv1alpha1.NetworkService, 0, len(rules))
	for i := range rules {
		ordered = append(ordered, &rules[i])
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		ti, tj := ruleIsTenant(ordered[i], objNS), ruleIsTenant(ordered[j], objNS)
		if ti != tj {
			return !ti
		}
		return ruleOlder(ordered[i], ordered[j])
	})
	owners := map[vipListener]types.NamespacedName{}
	lost := map[types.NamespacedName]types.NamespacedName{}
	for _, rule := range ordered {
		key := client.ObjectKeyFromObject(rule)
		tenant := ruleIsTenant(rule, objNS)
		var claims []vipListener
		for _, v := range rule.Spec.VIPAddresses {
			addr, err := netip.ParseAddr(v)
			if err != nil {
				continue
			}
			l := vipListener{
				addr:     addr.Unmap(),
				protocol: rule.Spec.Protocol,
				port:     rule.Spec.Port,
				end:      rule.Spec.Port,
			}
			if rule.Spec.PortRange != nil {
				l.port, l.end = rule.Spec.PortRange.Start, rule.Spec.PortRange.End
			}
			var conflict *types.NamespacedName
			for claimed, owner := range owners {
				if claimed.addr == l.addr && claimed.protocol == l.protocol && l.port <= claimed.end &&
					claimed.port <= l.end &&
					(tenant || rule.Spec.AddressGroup != nil) &&
					owner != key {
					if conflict == nil || owner.String() < conflict.String() {
						copy := owner
						conflict = &copy
					}
				}
			}
			if conflict != nil {
				lost[key] = *conflict
				claims = nil
				break
			}
			claims = append(claims, l)
		}
		for _, l := range claims {
			if _, taken := owners[l]; !taken {
				owners[l] = key
			}
		}
	}
	return lost
}
