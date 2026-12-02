// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	ctrlreconcile "sigs.k8s.io/controller-runtime/pkg/reconcile"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/listener"
)

// listenerBackends maps each EdgeListener, by namespace and name, to the
// backends its status reports. Core decides which of them serve: an
// attachment that is programmed, ready, holding its instance lease, not past
// its drain deadline and not on a gateway node (see
// docs/edge/provider-contract.md). Gateways and routers take that decision as
// it is and never re-check the attachments.
//
// A nil map is a cluster that does not serve EdgeListener: every listener
// service is then pending.
type listenerBackends map[types.NamespacedName][]galacticv1alpha1.EdgeListenerBackend

// edgeListenerServed reports whether mapper serves the EdgeListener kind. A
// controller registers its EdgeListener watch, and reads listeners, only
// when it does, so a gateway or router rolled out before the CRD keeps
// serving every other service.
func edgeListenerServed(mapper apimeta.RESTMapper) (bool, error) {
	return listener.ListenerAPIServed(mapper)
}

// listListenerBackends lists the EdgeListeners in namespace, the gateway
// namespace, the only one whose NetworkServices may name a listener. It
// returns nil without listing when served is false.
func listListenerBackends(
	ctx context.Context, c client.Reader, namespace string, served bool,
) (listenerBackends, error) {
	if !served {
		return nil, nil
	}
	var list galacticv1alpha1.EdgeListenerList
	if err := c.List(ctx, &list, client.InNamespace(namespace), client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("list EdgeListeners in %s: %w", namespace, err)
	}
	out := make(listenerBackends, len(list.Items))
	for i := range list.Items {
		l := &list.Items[i]
		out[types.NamespacedName{Namespace: l.Namespace, Name: l.Name}] = l.Status.Backends
	}
	return out, nil
}

// listenerCandidateBackends returns the backends of rule, which names an
// EdgeListener, on port: one per serving backend of that listener. A serving
// backend the datapath cannot use is pending as "namespace/name: reason". A
// backend core does not report serving is left out without a reason, unless
// no backend serves, when the listener is pending.
//
// A listener backend is a SocketAccess attachment, a veth into the provider
// pod's VRF, so its binding's egress kind is veth. Only a gateway-namespace
// service may name a listener; core writes them there, and admission keeps
// project namespaces from setting edgeListenerRef.
func listenerCandidateBackends(
	rule *bgpv1alpha1.NetworkService, listeners listenerBackends, objNS string, port uint16,
) (backends []ruleBackend, pending []string) {
	key := types.NamespacedName{Namespace: rule.Namespace, Name: rule.Spec.EdgeListenerRef.Name}
	if ruleIsTenant(rule, objNS) {
		return nil, []string{key.String() + ": only a NetworkService in " + objNS + " may name an EdgeListener"}
	}
	if listeners == nil {
		return nil, []string{key.String() + ": the EdgeListener API is not served"}
	}
	status, ok := listeners[key]
	if !ok {
		return nil, []string{key.String() + ": EdgeListener not found"}
	}
	if len(status) == 0 {
		return nil, []string{key.String() + ": the EdgeListener reports no backends"}
	}
	notServing := 0
	for i := range status {
		lb := &status[i]
		if !lb.Serving {
			// Core reports why in the listener's status. A draining or
			// unready backend is routine, so it is not pending here.
			notServing++
			continue
		}
		b, why := listenerBackend(lb, port)
		if why != "" {
			pending = append(pending, lb.Attachment+": "+why)
			continue
		}
		backends = append(backends, b)
	}
	if len(backends) == 0 && notServing > 0 {
		pending = append(pending, fmt.Sprintf("%s: none of the EdgeListener's %d backends is serving",
			key, len(status)))
	}
	return backends, pending
}

// listenerBackend converts lb into a ruleBackend on port, or returns why it
// is not one: core does not report it serving, or reports it without the
// identity, node or plain IPv6 address the datapath needs.
func listenerBackend(lb *galacticv1alpha1.EdgeListenerBackend, port uint16) (ruleBackend, string) {
	ns, name, ok := strings.Cut(lb.Attachment, "/")
	switch {
	case !lb.Serving:
		return ruleBackend{}, "not serving"
	case !ok || ns == "" || name == "":
		return ruleBackend{}, "attachment is not namespace/name"
	case lb.UID == "":
		return ruleBackend{}, "no attachment UID reported yet"
	case lb.Node == "":
		return ruleBackend{}, "no node reported"
	case lb.HostLink == "":
		return ruleBackend{}, "no host link reported yet"
	}
	addr, err := netip.ParseAddr(lb.Address)
	if err != nil || !familyIPv6.has(addr) || addr.Zone() != "" {
		return ruleBackend{}, fmt.Sprintf("address %q is not a plain IPv6 address", lb.Address)
	}
	return ruleBackend{
		attachment: types.NamespacedName{Namespace: ns, Name: name},
		uid:        types.UID(lb.UID),
		node:       lb.Node,
		addr:       addr,
		port:       port,
		egressKind: bgpv1alpha1.ServiceVIPBindingEgressKindVeth,
	}, ""
}

// listenerBackendOnNode returns the serving backend of the listener rule
// names that is on node and holds addr, or nil when none is.
func listenerBackendOnNode(
	rule *bgpv1alpha1.NetworkService, listeners listenerBackends, node string, addr netip.Addr,
) *galacticv1alpha1.EdgeListenerBackend {
	key := types.NamespacedName{Namespace: rule.Namespace, Name: rule.Spec.EdgeListenerRef.Name}
	for i, lb := range listeners[key] {
		if lb.Node != node {
			continue
		}
		if b, why := listenerBackend(&lb, 0); why == "" && b.addr == addr {
			return &listeners[key][i]
		}
	}
	return nil
}

// edgeListenerBackendsChanged passes EdgeListener events that can change a
// listener service's backends: every create, delete and generic event, and
// an update only when status.backends changed. Condition and generation
// updates are dropped.
func edgeListenerBackendsChanged() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldL, okOld := e.ObjectOld.(*galacticv1alpha1.EdgeListener)
			newL, okNew := e.ObjectNew.(*galacticv1alpha1.EdgeListener)
			if !okOld || !okNew {
				return true
			}
			return !equality.Semantic.DeepEqual(oldL.Status.Backends, newL.Status.Backends)
		},
	}
}

// rulesNamingListener returns the NetworkServices in l's namespace whose
// edgeListenerRef names l.
func rulesNamingListener(
	ctx context.Context, c client.Reader, l client.Object,
) ([]bgpv1alpha1.NetworkService, error) {
	var list bgpv1alpha1.NetworkServiceList
	if err := c.List(ctx, &list, client.InNamespace(l.GetNamespace())); err != nil {
		return nil, err
	}
	var out []bgpv1alpha1.NetworkService
	for i := range list.Items {
		if ref := list.Items[i].Spec.EdgeListenerRef; ref != nil && ref.Name == l.GetName() {
			out = append(out, list.Items[i])
		}
	}
	return out, nil
}

// listenerRuleRequests returns a request for each NetworkService naming l.
func listenerRuleRequests(ctx context.Context, c client.Reader, l client.Object) []ctrlreconcile.Request {
	rules, err := rulesNamingListener(ctx, c, l)
	if err != nil {
		return nil
	}
	out := make([]ctrlreconcile.Request, 0, len(rules))
	for i := range rules {
		out = append(out, ctrlreconcile.Request{NamespacedName: client.ObjectKeyFromObject(&rules[i])})
	}
	return out
}

// listenerVPCRuleRequests returns a request for every NetworkService in the
// VPC of each service naming l. Rules in one VPC compete for backend claims
// (ruleBackendOwners), so a listener backend starting or stopping serving can
// give a backend to, or take one from, a rule that does not name l.
func listenerVPCRuleRequests(ctx context.Context, c client.Client, l client.Object) []ctrlreconcile.Request {
	rules, err := rulesNamingListener(ctx, c, l)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []ctrlreconcile.Request
	for i := range rules {
		vpc := rules[i].Spec.VPCRef
		if seen[vpc] {
			continue
		}
		seen[vpc] = true
		out = append(out, vpcRulesRequests(ctx, c, vpc)...)
	}
	return out
}
