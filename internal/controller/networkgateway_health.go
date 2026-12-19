// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

// Per-node Programmed reasons for a loaded rule with a healthCheck. Each is
// reported with status True: the rule serves.
const (
	// reasonBackendsUnhealthy: the rule is loaded without the backends their
	// nodes report Unhealthy.
	reasonBackendsUnhealthy = "BackendsUnhealthy"

	// reasonNoHealthyBackends: every backend of a VIP family is reported
	// Unhealthy, so all of them are kept. A FailClosed rule reports it with
	// status False instead, because it is not loaded. Its IPv4Served
	// condition then reports reasonIPv4NoHealthyBackends.
	reasonNoHealthyBackends = "NoHealthyBackends"

	// reasonHealthChecksNotApplied: some gateway node in the namespace does
	// not apply backend health, so none of them does.
	reasonHealthChecksNotApplied = "HealthChecksNotApplied"
)

// errNoHealthyBackends is the build error of a FailClosed rule whose every
// backend lacks a current Healthy probe result.
var errNoHealthyBackends = errors.New("no backend has a current Healthy probe result")

// healthGate is whether one pass applies backend health to a rule, and why
// not.
//
// Health changes a rule's Maglev table, so a gateway applies it only while
// every NetworkGateway serving the rule reports BackendHealthFiltering
// (passHealthGates.gate): every gateway then reads the same decisions, and a
// gateway that does not apply health, an older one included, turns it off
// for all of them instead of building a different table.
type healthGate struct {
	// apply is set when this pass applies health.
	apply bool

	// why says why health is not applied, for a rule with a healthCheck.
	why string
}

// passHealthGates is what one pass knows about backend health across the
// namespace's gateways, from which each rule gets its healthGate (gate).
type passHealthGates struct {
	// off says why health is off on this node, when it is.
	off string

	// node is this gateway's node.
	node string

	// lacking holds the namespace's NetworkGateways that do not report
	// BackendHealthFiltering.
	lacking []bgpv1alpha1.NetworkGateway
}

// passHealth returns this pass's passHealthGates over gws, the
// NetworkGateways in this node's namespace.
func (r *NetworkGatewayReconciler) passHealth(gws []bgpv1alpha1.NetworkGateway) passHealthGates {
	if !r.BackendHealth {
		return passHealthGates{off: "backend health is off on gateway node " + r.NodeName}
	}
	p := passHealthGates{node: r.NodeName}
	for i := range gws {
		if !gws[i].Status.BackendHealthFiltering {
			p.lacking = append(p.lacking, gws[i])
		}
	}
	return p
}

// gate returns rule's healthGate. Health applies to rule only while every
// gateway serving it reports BackendHealthFiltering: for a project service,
// every gateway whose VIP pool holds it (gatewayHolds); for any other, every
// gateway in the namespace. A gateway at another site, whose pool cannot hold
// rule, never builds a table for it, so it does not turn health off here.
//
// For a FailClosed rule, another gateway that is still joining
// (gatewayJoining) does not turn health off either. Its own gate counts it
// as lacking until it reports BackendHealthFiltering, so it does not load the
// rule, and takes none of its traffic, until it applies health too. Every
// gateway serving the rule meanwhile keeps the same health decisions, so
// adding a gateway does not take the rule down. A FailOpen rule has no such
// guard: a joining gateway would serve it without health, so health stays
// off on all of them until the joining gateway reports, and every table
// matches.
func (p passHealthGates) gate(scope ServiceScope, rule *bgpv1alpha1.NetworkService) healthGate {
	if p.off != "" {
		return healthGate{why: p.off}
	}
	pooled := scope.isPooledService(rule)
	failClosed := failClosedHealth(rule)
	var missing []string
	for i := range p.lacking {
		gw := &p.lacking[i]
		if pooled && !gatewayHolds(gw, rule) {
			continue
		}
		if failClosed && gw.Spec.TargetRef.Name != p.node && gatewayJoining(gw) {
			continue
		}
		missing = append(missing, gw.Spec.TargetRef.Name)
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return healthGate{why: "backend health is not applied by gateway nodes " + cappedList(missing)}
	}
	return healthGate{apply: true}
}

// gatewayJoining reports whether gw's gateway has not written its status yet:
// it carries no Ready condition, which every status write a gateway makes
// sets, an older gateway's included. Such a gateway serves nothing so far,
// and whether it applies health is not known until its first write.
func gatewayJoining(gw *bgpv1alpha1.NetworkGateway) bool {
	return meta.FindStatusCondition(gw.Status.Conditions, bgpv1alpha1.ConditionTypeReady) == nil
}

// heldByOtherGateway reports whether a NetworkGateway among gws other than
// this node's publishes a VIP pool that holds every VIP address of rule, a
// project service. Such a gateway, at another site, serves the rule; this
// node leaves it alone rather than report it not loaded.
func (r *NetworkGatewayReconciler) heldByOtherGateway(
	gws []bgpv1alpha1.NetworkGateway, rule *bgpv1alpha1.NetworkService,
) bool {
	for i := range gws {
		if gws[i].Spec.TargetRef.Name == r.NodeName {
			continue
		}
		pool, ok := publishedPool(&gws[i])
		if !ok {
			continue
		}
		if in, _ := poolHolds(pool, rule); in {
			return true
		}
	}
	return false
}

// unhealthy reports whether b's node reports b Unhealthy for rule's VIP vip:
// the binding b's node writes for rule today (generatedBinding), not being
// deleted, carries a status.health of Unhealthy for b's attachment and rule's
// health check port. FailOpen keeps other decisions; FailClosed requires
// a fresh Healthy result for the current service generation. Whatever the
// rule's healthCheck, b is left out while its Local handoff is not ready
// (localHandoffNotReady).
func (idx serviceBindings) unhealthy(
	rule *bgpv1alpha1.NetworkService, objNS string, vip netip.Addr, b ruleBackend,
) bool {
	want := generatedBinding(rule, objNS, b.node, vip, b)
	got, ok := idx[want.Name]
	if !ok || !got.DeletionTimestamp.IsZero() || !generatedFor(got, rule) || !reflect.DeepEqual(got.Spec, want.Spec) {
		return failClosedHealth(rule)
	}
	h := got.Status.Health
	if localHandoffNotReady(h, b) {
		return true
	}
	if rule.Spec.HealthCheck == nil {
		return false
	}
	if failClosedHealth(rule) {
		return h == nil || h.State != bgpv1alpha1.BackendHealthHealthy || h.AttachmentUID != b.uid ||
			h.Port != ruleHealthCheckPort(rule) || h.ObservedGeneration != rule.Generation ||
			h.LastProbeTime.IsZero() || time.Since(h.LastProbeTime.Time) >= healthResultLifetime(rule)
	}
	return h != nil && h.State == bgpv1alpha1.BackendHealthUnhealthy &&
		h.AttachmentUID == b.uid && h.Port == ruleHealthCheckPort(rule)
}

// localHandoffNotReady reports whether h is the decision galactic-router
// publishes for backend b while the gateway on b's node reports its Local
// handoff not ready. It applies whatever the rule's healthCheck, and names
// the attachment alone: a Local handoff serves every port of it.
func localHandoffNotReady(h *bgpv1alpha1.ServiceVIPBindingHealth, b ruleBackend) bool {
	return h != nil && h.State == bgpv1alpha1.BackendHealthUnhealthy &&
		h.Reason == bgpv1alpha1.BackendHealthReasonLocalHandoffNotReady && h.AttachmentUID == b.uid
}

// ruleHealth is what health did to one rule's backends in a pass.
type ruleHealth struct {
	// unhealthy lists the backends left out, or kept with noneHealthy, as
	// "address:port", sorted, once per VIP family.
	unhealthy []string

	// noneHealthy is set when every backend of some VIP family was reported
	// Unhealthy, so all of them were kept.
	noneHealthy bool

	// notApplied says why the rule's healthCheck was not applied, or "".
	notApplied string
}

// gatewayHealthFilteringChanged passes NetworkGateway events that can change
// what another gateway in the namespace builds: a create or delete, and an
// update of BackendHealthFiltering or of whether the gateway is still joining
// (gatewayJoining), which decide whether health applies, or of VIPPrefixes,
// which decides which gateways serve a project service.
func gatewayHealthFilteringChanged() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldGW, okOld := e.ObjectOld.(*bgpv1alpha1.NetworkGateway)
			newGW, okNew := e.ObjectNew.(*bgpv1alpha1.NetworkGateway)
			return !okOld || !okNew || oldGW.Status.BackendHealthFiltering != newGW.Status.BackendHealthFiltering ||
				gatewayJoining(oldGW) != gatewayJoining(newGW) ||
				!slices.Equal(oldGW.Status.VIPPrefixes, newGW.Status.VIPPrefixes)
		},
	}
}

func failClosedHealth(rule *bgpv1alpha1.NetworkService) bool {
	return rule.Spec.HealthCheck != nil &&
		rule.Spec.HealthCheck.FailurePolicy == bgpv1alpha1.NetworkServiceHealthFailClosed
}

// Allow three complete probe cycles before a stopped producer loses authority.
func healthResultLifetime(rule *bgpv1alpha1.NetworkService) time.Duration {
	interval, timeout := rule.Spec.HealthCheck.IntervalSeconds, rule.Spec.HealthCheck.TimeoutSeconds
	if interval < 1 {
		interval = 5
	}
	if timeout < 1 {
		timeout = 2
	}
	return 3 * time.Duration(interval+timeout) * time.Second
}

// Expiry must withdraw stale health even if its producer stops sending events.
func healthExpiryRequeue(rules []bgpv1alpha1.NetworkService, next time.Duration) time.Duration {
	for i := range rules {
		if failClosedHealth(&rules[i]) && (next == 0 || next > 5*time.Second) {
			return 5 * time.Second
		}
	}
	return next
}
