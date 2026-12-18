// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
)

// maxInstances is the most instances the status lists, its MaxItems.
const maxInstances = 64

// Observed is what the reconciler saw of an ExternalTailnet's link.
type Observed struct {
	// Refusal, when set, is why the link is not served.
	Refusal *Refusal
	// KeyMissing, when set, says why the auth key could not be read.
	KeyMissing string
	// ServiceUID is the UID of the link's EdgeService.
	ServiceUID types.UID
	// Reports are the provider instances' reports for the EdgeService.
	Reports []galacticv1alpha1.ExternalTailnetReport
	// Nodes maps an EdgeInstance name to its node.
	Nodes map[string]string
	// RoutePrefix is the prefix the link routes into the gVPC (RoutePrefix).
	RoutePrefix netip.Prefix
	// Route is the EdgeRoute for RoutePrefix in the gVPC, if any.
	Route *galacticv1alpha1.EdgeRoute
	// Peers are a Translated link's current peers: those the reconciler
	// has not deleted for absence.
	Peers []galacticv1alpha1.ExternalTailnetPeer
	// PeersExpireIn is how long until the first of Peers expires, or zero
	// when none will.
	PeersExpireIn time.Duration
	// Attachments are the provider's attachments to the EdgeService.
	Attachments []galacticv1alpha1.EdgeAttachment
}

// ServesAttachment reports whether the attachment named name is to the
// EdgeService with uid: attachment names end in the service's UID.
func ServesAttachment(uid types.UID, name string) bool {
	return uid != "" && strings.HasSuffix(name, "-"+string(uid))
}

// Status returns et's status for what obs saw. It keeps the transition
// times of conditions whose status does not change.
func Status(et *galacticv1alpha1.ExternalTailnet, obs Observed) galacticv1alpha1.ExternalTailnetStatus {
	st := galacticv1alpha1.ExternalTailnetStatus{
		ObservedGeneration: et.Generation,
		Conditions:         slices.Clone(et.Status.Conditions),
		// The reconciler alone sets these, and never takes them back.
		TranslatedPrefix: et.Status.TranslatedPrefix,
		NextPeerIndex:    et.Status.NextPeerIndex,
		Peers:            slices.Clone(et.Status.Peers),
		PeerCount:        et.Status.PeerCount,
	}
	set := func(typ string, ok bool, reason, msg string) {
		status := metav1.ConditionFalse
		if ok {
			status = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{
			Type: typ, Status: status, Reason: reason, Message: msg, ObservedGeneration: et.Generation,
		})
	}
	if obs.Refusal != nil {
		const msg = "the link is not served"
		set(galacticv1alpha1.ExternalTailnetRegistered, false, galacticv1alpha1.ExternalTailnetReasonPending, msg)
		set(galacticv1alpha1.ExternalTailnetRoutesApproved, false, galacticv1alpha1.ExternalTailnetReasonPending, msg)
		set(galacticv1alpha1.ExternalTailnetRouteAccepted, false, galacticv1alpha1.ExternalTailnetReasonPending, msg)
		set(galacticv1alpha1.ExternalTailnetReady, false, obs.Refusal.Reason, obs.Refusal.Message)
		return st
	}
	st.TailnetPrefix = TailnetPrefix.String()
	st.Instances = instances(obs)
	if Translated(et) {
		st.Peers, st.PeerCount = peerStatus(obs.Peers)
	}

	registered, approved, primary := false, false, false
	var rejected *galacticv1alpha1.ExternalTailnetInstanceStatus
	var rejection galacticv1alpha1.ExternalTailnetReportRejection
	for i := range obs.Reports {
		r := &obs.Reports[i].Spec
		registered = registered || r.Registered
		approved = approved || (r.Registered && r.RoutesApproved)
		primary = primary || (r.Registered && r.Primary)
		if !r.Registered && r.Rejection != "" && rejection == "" {
			rejection = r.Rejection
			rejected = &galacticv1alpha1.ExternalTailnetInstanceStatus{Name: r.InstanceRef.Name}
		}
	}
	switch {
	case registered:
		set(galacticv1alpha1.ExternalTailnetRegistered, true, galacticv1alpha1.ExternalTailnetReasonRegistered,
			"an instance is a node of the tailnet")
	case obs.KeyMissing != "":
		set(galacticv1alpha1.ExternalTailnetRegistered, false, galacticv1alpha1.ExternalTailnetReasonAuthKeyNotFound,
			obs.KeyMissing)
	case rejected != nil:
		set(galacticv1alpha1.ExternalTailnetRegistered, false, string(rejection),
			"the tailnet refused instance "+rejected.Name)
	default:
		set(galacticv1alpha1.ExternalTailnetRegistered, false, galacticv1alpha1.ExternalTailnetReasonPending,
			"no instance has registered")
	}
	switch {
	case approved:
		set(galacticv1alpha1.ExternalTailnetRoutesApproved, true, galacticv1alpha1.ExternalTailnetReasonApproved,
			"the tailnet approved every advertised prefix for an instance")
	case registered:
		set(galacticv1alpha1.ExternalTailnetRoutesApproved, false, galacticv1alpha1.ExternalTailnetReasonNotApproved,
			"the tailnet has not approved every advertised prefix for any registered instance")
	default:
		set(galacticv1alpha1.ExternalTailnetRoutesApproved, false, galacticv1alpha1.ExternalTailnetReasonPending,
			"no instance has registered")
	}
	route := obs.RoutePrefix
	if !route.IsValid() {
		route, _ = RoutePrefix(et)
	}
	if holder := routeHolder(obs); holder != "" {
		set(galacticv1alpha1.ExternalTailnetRouteAccepted, true, galacticv1alpha1.ExternalTailnetReasonAccepted,
			fmt.Sprintf("instance %s holds the route for %s", holder, route))
	} else if msg := overlap(obs); msg != "" {
		set(galacticv1alpha1.ExternalTailnetRouteAccepted, false, galacticv1alpha1.ExternalTailnetReasonAddressOverlap,
			msg)
	} else if len(obs.Reports) > 0 && !primary {
		// Only the tailnet's primary subnet router claims the route.
		set(galacticv1alpha1.ExternalTailnetRouteAccepted, false, galacticv1alpha1.ExternalTailnetReasonNoPrimary,
			"no instance is the tailnet's primary subnet router for every advertised prefix")
	} else {
		set(galacticv1alpha1.ExternalTailnetRouteAccepted, false, galacticv1alpha1.ExternalTailnetReasonPending,
			fmt.Sprintf("no instance holds the route for %s", route))
	}

	for _, typ := range []string{
		galacticv1alpha1.ExternalTailnetRegistered, galacticv1alpha1.ExternalTailnetRoutesApproved,
		galacticv1alpha1.ExternalTailnetRouteAccepted,
	} {
		if c := meta.FindStatusCondition(st.Conditions, typ); c.Status != metav1.ConditionTrue {
			set(galacticv1alpha1.ExternalTailnetReady, false, galacticv1alpha1.ExternalTailnetReasonNotReady,
				fmt.Sprintf("%s is %s: %s", typ, c.Reason, c.Message))
			return st
		}
	}
	set(galacticv1alpha1.ExternalTailnetReady, true, galacticv1alpha1.ExternalTailnetReasonReady,
		"an instance is registered, its routes are approved and the tailnet route is accepted")
	return st
}

// routeHolder returns the instance holding the tailnet prefix route for the
// link's EdgeService, or "".
func routeHolder(obs Observed) string {
	rt := obs.Route
	if rt == nil || rt.Status.Accepted == nil ||
		!meta.IsStatusConditionTrue(rt.Status.Conditions, galacticv1alpha1.EdgeRouteAccepted) ||
		!ServesAttachment(obs.ServiceUID, rt.Status.Accepted.Attachment) {
		return ""
	}
	return rt.Status.Accepted.Instance
}

// overlap returns core's message when it refused the link's claim on the
// tailnet prefix route, or one of its attachments, with PrefixConflict.
func overlap(obs Observed) string {
	conflict := string(admission.PrefixConflict)
	if rt := obs.Route; rt != nil && rt.Spec.Claim != nil && ServesAttachment(obs.ServiceUID, rt.Spec.Claim.Attachment) {
		if c := meta.FindStatusCondition(rt.Status.Conditions, galacticv1alpha1.EdgeRouteClaimed); c != nil &&
			c.Status == metav1.ConditionFalse && c.Reason == conflict {
			return fmt.Sprintf("EdgeRoute %s: %s", rt.Name, c.Message)
		}
	}
	for i := range obs.Attachments {
		a := &obs.Attachments[i]
		for _, c := range a.Status.Conditions {
			if c.Status == metav1.ConditionFalse && c.Reason == conflict {
				return fmt.Sprintf("EdgeAttachment %s: %s", a.Name, c.Message)
			}
		}
	}
	return ""
}

// instances lists each reporting instance, and the route holder, by name.
func instances(obs Observed) []galacticv1alpha1.ExternalTailnetInstanceStatus {
	byName := map[string]*galacticv1alpha1.ExternalTailnetInstanceStatus{}
	get := func(name string) *galacticv1alpha1.ExternalTailnetInstanceStatus {
		if s, ok := byName[name]; ok {
			return s
		}
		s := &galacticv1alpha1.ExternalTailnetInstanceStatus{Name: name, Node: obs.Nodes[name]}
		byName[name] = s
		return s
	}
	for i := range obs.Reports {
		r := &obs.Reports[i].Spec
		s := get(r.InstanceRef.Name)
		s.Registered = s.Registered || r.Registered
		s.RoutesApproved = s.RoutesApproved || (r.Registered && r.RoutesApproved)
		s.Primary = s.Primary || r.Primary
		if r.Registered {
			s.TailnetAddresses = slices.Clone(r.TailnetAddresses)
			slices.Sort(s.TailnetAddresses)
		}
	}
	if holder := routeHolder(obs); holder != "" {
		s := get(holder)
		s.RouteHolder = true
		if s.Node == "" {
			s.Node = obs.Route.Status.Accepted.Node
		}
	}
	out := make([]galacticv1alpha1.ExternalTailnetInstanceStatus, 0, len(byName))
	for _, s := range byName {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b galacticv1alpha1.ExternalTailnetInstanceStatus) int {
		return strings.Compare(a.Name, b.Name)
	})
	if len(out) > maxInstances {
		out = out[:maxInstances]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
