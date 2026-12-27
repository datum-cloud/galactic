// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/attachment"
)

// refusal is why core does not accept a listener: an Accepted reason and a
// message.
type refusal struct {
	reason, message string
}

func refuse(reason, format string, args ...any) *refusal {
	return &refusal{reason: reason, message: fmt.Sprintf(format, args...)}
}

// grant is what an accepted listener's admission read.
type grant struct {
	// vpc is the provider's ingress gVPC.
	vpc *cloudv1alpha1.VPC
	// notAfter is when the service stops granting, its validUntil less the
	// cell's maximum skew, or zero for never.
	notAfter time.Time
	// awaiting is why a listener already accepted keeps this grant without
	// its EdgeService's admission being current, or "" when the admission is
	// current.
	awaiting string
	// awaitingUntil is when the wait for the admission ends and the listener
	// withdraws, or zero when it is not waiting.
	awaitingUntil time.Time
}

// admit decides whether l is accepted, in order: its provider may hold a
// listener, svc grants it SocketAccess and PublicListener on the provider's
// ingress gVPC and serves no older listener that contends, every address is
// in the cell's gateway VIP prefixes, and no other service or older
// listener that contends serves one of its addresses on one of its ports.
// svc is the listener's EdgeService, nil when it does not exist, and
// listeners and services are every EdgeListener in l's namespace and every
// NetworkService.
func (r *Reconciler) admit(ctx context.Context, l *galacticv1alpha1.EdgeListener, svc *galacticv1alpha1.EdgeService,
	listeners []galacticv1alpha1.EdgeListener, services []bgpv1alpha1.NetworkService, now time.Time,
) (*grant, *refusal, error) {
	name := l.Spec.ProviderRef.Name
	var prov *galacticv1alpha1.EdgeProvider
	var p galacticv1alpha1.EdgeProvider
	switch err := r.APIReader.Get(ctx, client.ObjectKey{Name: name}, &p); {
	case err == nil:
		prov = &p
	case !apierrors.IsNotFound(err):
		return nil, nil, err
	}
	if why := providerRefusal(prov, name); why != "" {
		return nil, refuse(galacticv1alpha1.EdgeListenerReasonProviderNotApproved, "%s", why), nil
	}
	g, ref, err := r.checkGrant(ctx, l, svc, listeners, now)
	if ref != nil || err != nil {
		return nil, ref, err
	}
	if a, outside := outsidePool(l.Spec.Addresses, r.VIPPrefixes); outside {
		if len(r.VIPPrefixes) == 0 {
			return nil, refuse(galacticv1alpha1.EdgeListenerReasonAddressOutsidePool,
				"address %s is outside the cell's gateway VIP prefixes: none are configured", a), nil
		}
		return nil, refuse(galacticv1alpha1.EdgeListenerReasonAddressOutsidePool,
			"address %s is outside the cell's gateway VIP prefixes %s", a, joinPrefixes(r.VIPPrefixes)), nil
	}
	if by, c := claimedBy(l, listeners, services); by != "" {
		return nil, refuse(galacticv1alpha1.EdgeListenerReasonAddressClaimed,
			"%s already serves %s on %s port %d", by, c.addr, c.protocol, c.port), nil
	}
	return g, nil, nil
}

// checkGrant checks l's EdgeService svc: it exists and is not being deleted,
// grants l's provider SocketAccess and PublicListener on the provider's
// ingress gVPC, has not expired, and serves no older listener that contends.
// Last, it reads svc's Admitted condition: False for its current generation
// refuses l, while one for an older generation, which the EdgeService
// reconciler has yet to replace, lets l keep its grant when keepsServing, and
// otherwise has it wait. A listener keeps it for at most the admission wait,
// counted from when its Accepted condition began reporting AwaitingAdmission:
// past that it is refused until the admission catches up.
func (r *Reconciler) checkGrant(ctx context.Context, l *galacticv1alpha1.EdgeListener,
	svc *galacticv1alpha1.EdgeService, listeners []galacticv1alpha1.EdgeListener, now time.Time,
) (*grant, *refusal, error) {
	ref := l.Spec.ServiceRef
	notGranted := galacticv1alpha1.EdgeListenerReasonCapabilityNotGranted
	switch {
	case svc == nil:
		return nil, refuse(notGranted, "EdgeService %s/%s does not exist", ref.Namespace, ref.Name), nil
	case !svc.DeletionTimestamp.IsZero():
		return nil, refuse(notGranted, "EdgeService %s/%s is being deleted", ref.Namespace, ref.Name), nil
	case svc.Spec.ProviderRef != l.Spec.ProviderRef:
		return nil, refuse(notGranted, "EdgeService %s/%s grants provider %q, not %q", ref.Namespace, ref.Name,
			svc.Spec.ProviderRef.Name, l.Spec.ProviderRef.Name), nil
	}
	stale, why := serviceNotAdmitted(svc)
	if why != "" {
		return nil, refuse(notGranted, "EdgeService %s/%s %s", ref.Namespace, ref.Name, why), nil
	}
	for _, c := range []string{SocketAccess, PublicListener} {
		if !slices.Contains(svc.Spec.Capabilities, c) {
			return nil, refuse(notGranted, "EdgeService %s/%s does not grant %s", ref.Namespace, ref.Name, c), nil
		}
	}
	vpc, why, err := r.VPCs.IngressVPC(ctx, l.Spec.ProviderRef.Name)
	if err != nil {
		return nil, nil, err
	}
	if vpc == nil {
		return nil, refuse(notGranted, "%s", why), nil
	}
	if svc.Namespace != vpc.Namespace || svc.Spec.VPCRef.UID != string(vpc.UID) {
		return nil, refuse(notGranted, "EdgeService %s/%s grants VPC %s, not the provider's ingress gVPC %s/%s",
			ref.Namespace, ref.Name, svc.Spec.VPCRef.Name, vpc.Namespace, vpc.Name), nil
	}
	var notAfter time.Time
	if svc.Spec.ValidUntil != nil {
		notAfter = svc.Spec.ValidUntil.Add(-r.MaxSkew)
		if !now.Before(notAfter) {
			return nil, refuse(notGranted, "EdgeService %s/%s expired", ref.Namespace, ref.Name), nil
		}
	}
	for i := range listeners {
		o := &listeners[i]
		if o.UID != l.UID && contends(o) && o.Spec.ServiceRef == l.Spec.ServiceRef && older(o, l) {
			return nil, refuse(notGranted, "EdgeService %s/%s already serves the older EdgeListener %s",
				ref.Namespace, ref.Name, o.Name), nil
		}
	}
	g := &grant{vpc: vpc, notAfter: notAfter}
	if stale != "" {
		g.awaiting = fmt.Sprintf("EdgeService %s/%s %s", ref.Namespace, ref.Name, stale)
		if !keepsServing(l, svc) {
			if m := timedOutMessage(l, g.awaiting); m != "" {
				return nil, refuse(galacticv1alpha1.EdgeListenerReasonAwaitingAdmission, "%s", m), nil
			}
			return nil, refuse(galacticv1alpha1.EdgeListenerReasonAwaitingAdmission, "%s", g.awaiting), nil
		}
		g.awaitingUntil = awaitingSince(l, now).Add(r.admissionWait())
		if !now.Before(g.awaitingUntil) {
			return nil, refuse(galacticv1alpha1.EdgeListenerReasonAwaitingAdmission,
				"%s for longer than %s; the listener is withdrawn until the admission catches up",
				g.awaiting, r.admissionWait()), nil
		}
	}
	return g, nil, nil
}

// timedOutMessage returns l's Accepted message when l was withdrawn at its
// admission deadline for the same wait on svc's admission, so the next pass
// does not replace it with the plain stale message. It is empty for a listener
// that has not timed out at its current generation.
// A later EdgeService generation, or a changed admission wait, names a new
// wait, so the message then falls back to the plain one.
func timedOutMessage(l *galacticv1alpha1.EdgeListener, awaiting string) string {
	a := meta.FindStatusCondition(l.Status.Conditions, galacticv1alpha1.EdgeListenerAccepted)
	if a == nil || a.Status != metav1.ConditionFalse || a.ObservedGeneration != l.Generation ||
		a.Reason != galacticv1alpha1.EdgeListenerReasonAwaitingAdmission ||
		!strings.HasPrefix(a.Message, awaiting+" for longer than ") {
		return ""
	}
	return a.Message
}

// awaitingSince is when l's Accepted condition began reporting
// AwaitingAdmission, or now when it does not yet.
func awaitingSince(l *galacticv1alpha1.EdgeListener, now time.Time) time.Time {
	a := meta.FindStatusCondition(l.Status.Conditions, galacticv1alpha1.EdgeListenerAccepted)
	if a == nil || a.Reason != galacticv1alpha1.EdgeListenerReasonAwaitingAdmission || a.LastTransitionTime.IsZero() {
		return now
	}
	return a.LastTransitionTime.Time
}

// contends reports whether listener l may hold its addresses and service
// against a newer listener: it is not being deleted and has not been refused
// at its current generation.
func contends(l *galacticv1alpha1.EdgeListener) bool {
	c := meta.FindStatusCondition(l.Status.Conditions, galacticv1alpha1.EdgeListenerAccepted)
	return l.DeletionTimestamp.IsZero() &&
		(c == nil || c.Status != metav1.ConditionFalse || c.ObservedGeneration != l.Generation)
}

// keepsServing reports whether l may keep its grant while svc's Admitted
// condition is behind svc's generation: l was accepted at its own current
// generation, and svc was admitted at an earlier generation of its own. A
// listener whose spec has moved since, or a service with no admission yet,
// such as a new one under a reused name, waits instead.
func keepsServing(l *galacticv1alpha1.EdgeListener, svc *galacticv1alpha1.EdgeService) bool {
	a := meta.FindStatusCondition(l.Status.Conditions, galacticv1alpha1.EdgeListenerAccepted)
	c := meta.FindStatusCondition(svc.Status.Conditions, attachment.ConditionServiceAdmitted)
	return a != nil && a.Status == metav1.ConditionTrue && a.ObservedGeneration == l.Generation &&
		c != nil && c.Status == metav1.ConditionTrue
}

// serviceNotAdmitted returns why svc's own Admitted condition does not admit
// it. stale is set when the condition does not describe svc's current
// generation yet, which the EdgeService reconciler settles on its own; why is
// set when it describes the current generation and does not admit.
func serviceNotAdmitted(svc *galacticv1alpha1.EdgeService) (stale, why string) {
	c := meta.FindStatusCondition(svc.Status.Conditions, attachment.ConditionServiceAdmitted)
	switch {
	case c == nil || c.ObservedGeneration != svc.Generation:
		return fmt.Sprintf("has no Admitted condition for generation %d yet", svc.Generation), ""
	case c.Status != metav1.ConditionTrue:
		return "", fmt.Sprintf("is not admitted: %s: %s", c.Reason, c.Message)
	}
	return "", ""
}

// older reports whether listener a was created before b, breaking a tie by
// name.
func older(a, b *galacticv1alpha1.EdgeListener) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// gatewayRefusals are the reasons the gateway gives on a NetworkService's
// Accepted condition, or on a node's Programmed condition, when it refuses
// to serve the service's addresses (internal/controller servicescope.go).
var gatewayRefusals = []string{"VIPClaimed", "VIPOutsidePool", "ProjectServicesOff",
	bgpv1alpha1.AcceptedReasonOwnershipDenied}

// gatewayRefused reports whether the gateway refuses to serve s: any of its
// conditions is False with one of gatewayRefusals.
func gatewayRefused(s *bgpv1alpha1.NetworkService) bool {
	return slices.ContainsFunc(s.Status.Conditions, func(c metav1.Condition) bool {
		return c.Status == metav1.ConditionFalse && slices.Contains(gatewayRefusals, c.Reason)
	})
}

// serviceClaims reports whether NetworkService s, which serves no listener
// in l's namespace that still exists, claims its addresses against l, as
// the gateway decides between the two (tenantVIPConflicts in
// internal/controller/servicescope.go): s is in l's namespace, the gateway
// namespace, since a project-namespace service always loses to a gateway
// one; the gateway has not refused it; and it was created no later than l,
// so a service created after an accepted listener never evicts it. The
// gateway itself does not choose between two gateway-namespace services
// without an address group, and serves both; core refuses the newer
// listener instead.
func serviceClaims(s *bgpv1alpha1.NetworkService, l *galacticv1alpha1.EdgeListener) bool {
	return s.Namespace == l.Namespace && !gatewayRefused(s) && !l.CreationTimestamp.Before(&s.CreationTimestamp)
}

// outsidePool returns the first of addresses that no prefix of pool
// contains, and true, or false when pool contains them all. An address that
// does not parse is outside.
func outsidePool(addresses []string, pool []netip.Prefix) (string, bool) {
	for _, a := range addresses {
		addr, err := netip.ParseAddr(a)
		if err != nil || !slices.ContainsFunc(pool, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }) {
			return a, true
		}
	}
	return "", false
}

func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

// vipPort is one address served on a protocol and an inclusive port range.
type vipPort struct {
	addr      netip.Addr
	protocol  string
	port, end int32
}

func (a vipPort) overlaps(b vipPort) bool {
	return a.addr == b.addr && a.protocol == b.protocol && a.port <= b.end && b.port <= a.end
}

// listenerPorts is every address and port l serves.
func listenerPorts(l *galacticv1alpha1.EdgeListener) []vipPort {
	var out []vipPort
	for _, a := range l.Spec.Addresses {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		for _, p := range l.Spec.Ports {
			out = append(out, vipPort{addr: addr.Unmap(), protocol: string(p.Protocol), port: p.Port, end: p.Port})
		}
	}
	return out
}

// servicePorts is every VIP address and port s serves.
func servicePorts(s *bgpv1alpha1.NetworkService) []vipPort {
	start, end := s.Spec.Port, s.Spec.Port
	if r := s.Spec.PortRange; r != nil {
		start, end = r.Start, r.End
	}
	var out []vipPort
	for _, v := range s.Spec.VIPAddresses {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			continue
		}
		out = append(out, vipPort{addr: addr.Unmap(), protocol: string(s.Spec.Protocol), port: start, end: end})
	}
	return out
}

// claimedBy returns what already serves one of l's addresses on one of its
// protocols and ports, and that address and port, or "" when nothing does.
// The oldest claim wins:
//
//   - A NetworkService naming another listener in l's namespace that still
//     exists claims only when that listener is older than l, whatever its
//     status, so it claims while it lingers being torn down. One naming a
//     younger listener never claims: that listener's own pass refuses
//     itself and withdraws its services.
//   - Any other NetworkService claims as serviceClaims says: only in the
//     gateway namespace, only while the gateway serves it, and only when it
//     was created no later than l. Those naming l never claim.
//   - An older listener in l's namespace that contends claims its ports.
//
// Of several claims, the one with the least name is returned.
func claimedBy(l *galacticv1alpha1.EdgeListener, listeners []galacticv1alpha1.EdgeListener,
	services []bgpv1alpha1.NetworkService) (string, vipPort) {
	mine := listenerPorts(l)
	byName := map[string]*galacticv1alpha1.EdgeListener{}
	for i := range listeners {
		if o := &listeners[i]; o.Namespace == l.Namespace {
			byName[o.Name] = o
		}
	}
	var by string
	var at vipPort
	claim := func(name string, theirs []vipPort) {
		for _, m := range mine {
			for _, t := range theirs {
				if m.overlaps(t) && (by == "" || name < by) {
					by, at = name, m
				}
			}
		}
	}
	for i := range services {
		s := &services[i]
		if ref := s.Spec.EdgeListenerRef; ref != nil && s.Namespace == l.Namespace {
			if ref.Name == l.Name {
				continue
			}
			if o := byName[ref.Name]; o != nil {
				if o.UID != l.UID && older(o, l) {
					claim("NetworkService "+s.Namespace+"/"+s.Name, servicePorts(s))
				}
				continue
			}
		}
		if serviceClaims(s, l) {
			claim("NetworkService "+s.Namespace+"/"+s.Name, servicePorts(s))
		}
	}
	for i := range listeners {
		o := &listeners[i]
		if o.UID == l.UID || o.Namespace != l.Namespace || !contends(o) || !older(o, l) {
			continue
		}
		claim("EdgeListener "+o.Namespace+"/"+o.Name, listenerPorts(o))
	}
	return by, at
}
