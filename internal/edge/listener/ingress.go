// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/cloud/identifier"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/edge/admission"
)

// Capability names a listener needs from its provider and service.
const (
	PublicListener = "PublicListener"
	SocketAccess   = "SocketAccess"
)

// Markers of a VPC core created as a provider's ingress gVPC. The provider is
// an annotation, since a provider's name may be longer than a label value.
const (
	// LabelIngress is LabelIngressValue on every ingress gVPC core created.
	LabelIngress      = "galactic.datumapis.com/edge-ingress"
	LabelIngressValue = "true"
	// AnnotationIngressProvider is the provider the ingress gVPC is for.
	AnnotationIngressProvider = "galactic.datumapis.com/edge-ingress-provider"
)

// Reasons of an ingress gVPC's Ready condition, and of the Events core
// records on a provider whose ingress gVPC it cannot create.
const (
	ConditionReady         = "Ready"
	ReasonIdentityAssigned = "IdentityAssigned"
	ReasonIdentityMismatch = "IdentityMismatch"
	ReasonIdentityMissing  = "IngressIdentityMissing"
	ReasonPrefixExhausted  = "IngressPrefixExhausted"
	ReasonNameTaken        = "IngressVPCNameTaken"
	ReasonIdentityInUse    = "IdentityInUse"
	ReasonNameTooLong      = "IngressVPCNameTooLong"
	eventAction            = "ReconcileIngressVPC"
)

// IngressVPCName is the name of provider's ingress gVPC.
func IngressVPCName(provider string) string { return "edge-ingress-" + provider }

// ingressVPCNameError returns why IngressVPCName(provider) cannot name an
// object, or nil when it can: a provider name may be up to the object-name
// limit itself, which the prefix then exceeds.
func ingressVPCNameError(provider string) error {
	name := IngressVPCName(provider)
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return fmt.Errorf("ingress gVPC name %q is not a valid object name: %s", name, strings.Join(errs, "; "))
	}
	return nil
}

// IngressVPCs finds a provider's ingress gVPC.
type IngressVPCs interface {
	// IngressVPC returns provider's ingress gVPC once it has a fabric
	// identifier. Otherwise it returns nil and why the provider has none.
	IngressVPC(ctx context.Context, provider string) (*cloudv1alpha1.VPC, string, error)
}

// VPCLookup finds the ingress gVPCs IngressReconciler creates.
type VPCLookup struct {
	// Reader should read from the API server.
	Reader client.Reader
	// Namespace holds the ingress gVPCs.
	Namespace string
}

// IngressVPC implements IngressVPCs.
func (l VPCLookup) IngressVPC(ctx context.Context, provider string) (*cloudv1alpha1.VPC, string, error) {
	var vpc cloudv1alpha1.VPC
	key := client.ObjectKey{Namespace: l.Namespace, Name: IngressVPCName(provider)}
	switch err := l.Reader.Get(ctx, key, &vpc); {
	case apierrors.IsNotFound(err):
		return nil, fmt.Sprintf("provider %s has no ingress gVPC %s", provider, key), nil
	case err != nil:
		return nil, "", err
	case !isIngressVPC(&vpc, provider):
		return nil, fmt.Sprintf("VPC %s is not provider %s's ingress gVPC", key, provider), nil
	case !vpc.DeletionTimestamp.IsZero():
		return nil, fmt.Sprintf("ingress gVPC %s is being deleted", key), nil
	case vpc.Status.VPC == "":
		return nil, fmt.Sprintf("ingress gVPC %s has no fabric identifier yet", key), nil
	}
	if c := meta.FindStatusCondition(vpc.Status.Conditions, ConditionReady); c != nil &&
		c.Status == metav1.ConditionFalse && c.Reason == ReasonIdentityInUse {
		return nil, fmt.Sprintf("ingress gVPC %s: %s", key, c.Message), nil
	}
	return &vpc, "", nil
}

// isIngressVPC reports whether vpc is the ingress gVPC core created for
// provider: it carries core's markers and no controller. Core never sets a
// controller on an ingress gVPC, so one that has a controller was adopted
// by another writer, such as NSO's NetworkContext reconciler, which takes
// over the VPC named after a NetworkContext in the same namespace, and core
// neither trusts nor writes it.
func isIngressVPC(vpc *cloudv1alpha1.VPC, provider string) bool {
	return vpc.Labels[LabelIngress] == LabelIngressValue && vpc.Annotations[AnnotationIngressProvider] == provider &&
		metav1.GetControllerOf(vpc) == nil
}

// providerRefusal returns why prov may not hold a listener, or "" when it
// may: it exists, is approved and not being deleted, and lists
// PublicListener at a version core implements. prov nil means the provider
// does not exist.
func providerRefusal(prov *galacticv1alpha1.EdgeProvider, name string) string {
	switch {
	case prov == nil:
		return fmt.Sprintf("EdgeProvider %s does not exist", name)
	case !prov.Status.Approved || !prov.DeletionTimestamp.IsZero():
		return fmt.Sprintf("EdgeProvider %s is not approved", name)
	case !slices.ContainsFunc(prov.Spec.Capabilities, func(c galacticv1alpha1.EdgeCapability) bool {
		return c.Name == PublicListener && admission.CoreImplements(admission.Capability(c))
	}):
		return fmt.Sprintf("EdgeProvider %s does not implement %s at a version core implements", name, PublicListener)
	}
	return ""
}

// IngressReconciler keeps one ingress gVPC per provider that may hold a
// listener. Requests name providers.
//
// For an approved provider listing PublicListener with an identity
// configured, it creates the VPC IngressVPCName(provider) in Namespace with a
// /64 carved from Prefix, and records the identity as the VPC's status.vpc.
// A provider without an identity gets no gVPC, and an Event says why. The
// /64 and the identity, once recorded, never move: the VPC's spec is
// immutable, and an identity that no longer matches the configured one is
// kept and reported in the VPC's Ready condition. A provider that may no
// longer hold a listener loses its gVPC, but only once nothing uses it (see
// holder). A provider the prefix has no free /64 for is retried every
// PrefixRetry.
type IngressReconciler struct {
	// Client writes VPCs and their status.
	Client client.Client
	// APIReader reads every input uncached.
	APIReader client.Reader
	// Namespace holds the ingress gVPCs.
	Namespace string
	// Identities maps a provider name to its ingress gVPC's fabric
	// identity.
	Identities map[string]uint64
	// Prefix is the platform prefix ingress gVPCs take their /64s from.
	Prefix netip.Prefix
	// Events records why a provider has no ingress gVPC; nil records none.
	Events events.EventRecorder
	// PrefixRetry is how soon a provider the ingress prefix has no free /64
	// for is tried again. Zero means defaultPrefixRetry.
	PrefixRetry time.Duration
}

// defaultPrefixRetry is PrefixRetry's default.
const defaultPrefixRetry = time.Minute

// Reconcile implements reconcile.Reconciler for providers.
func (r *IngressReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	name := req.Name
	logger := log.FromContext(ctx).WithValues("provider", name)
	var prov *galacticv1alpha1.EdgeProvider
	var p galacticv1alpha1.EdgeProvider
	switch err := r.APIReader.Get(ctx, client.ObjectKey{Name: name}, &p); {
	case err == nil:
		prov = &p
	case !apierrors.IsNotFound(err):
		return ctrl.Result{}, err
	}
	if err := ingressVPCNameError(name); err != nil {
		// Nothing can change the name, so the provider is not retried.
		logger.Info("provider name too long for an ingress gVPC", "reason", err.Error())
		r.event(prov, ReasonNameTooLong, err.Error()+"; the provider gets no ingress gVPC")
		return ctrl.Result{}, nil
	}
	var vpc cloudv1alpha1.VPC
	key := client.ObjectKey{Namespace: r.Namespace, Name: IngressVPCName(name)}
	exists := true
	switch err := r.APIReader.Get(ctx, key, &vpc); {
	case apierrors.IsNotFound(err):
		exists = false
	case err != nil:
		return ctrl.Result{}, err
	}
	if exists && !isIngressVPC(&vpc, name) {
		msg := fmt.Sprintf("VPC %s exists and is not an ingress gVPC core created; it is left alone", key)
		logger.Info("ingress gVPC name taken", "vpc", key)
		r.event(prov, ReasonNameTaken, msg)
		return ctrl.Result{}, nil
	}
	if why := providerRefusal(prov, name); why != "" {
		if !exists {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, r.reclaim(ctx, &vpc, name, why)
	}
	identity, ok := r.Identities[name]
	if !ok {
		msg := fmt.Sprintf("no ingress identity is configured for provider %s, so it has no ingress gVPC "+
			"and its listeners are refused", name)
		logger.Info("ingress identity missing", "vpc", key)
		r.event(prov, ReasonIdentityMissing, msg)
		return ctrl.Result{}, nil
	}
	want, err := identifier.VPCBase62(identity)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("render ingress identity of provider %s: %w", name, err)
	}
	if !exists {
		created, err := r.create(ctx, key, name)
		if errors.Is(err, errPrefixExhausted) {
			msg := fmt.Sprintf("ingress prefix %s has no free /64 for provider %s", r.Prefix, name)
			logger.Info("ingress prefix exhausted", "vpc", key, "prefix", r.Prefix)
			r.event(prov, ReasonPrefixExhausted, msg)
			return ctrl.Result{RequeueAfter: r.retry()}, nil
		}
		if err != nil {
			return ctrl.Result{}, err
		}
		vpc = *created
	}
	inUse, err := r.setIdentity(ctx, &vpc, want, prov)
	if inUse {
		// The other VPC's events do not reach this provider, so its
		// release is seen on a retry.
		return ctrl.Result{RequeueAfter: r.retry()}, err
	}
	return ctrl.Result{}, err
}

// retry is PrefixRetry, or defaultPrefixRetry when it is zero.
func (r *IngressReconciler) retry() time.Duration {
	if r.PrefixRetry == 0 {
		return defaultPrefixRetry
	}
	return r.PrefixRetry
}

// create creates provider's ingress gVPC with a /64 no other VPC in the
// namespace overlaps.
func (r *IngressReconciler) create(ctx context.Context, key client.ObjectKey, provider string,
) (*cloudv1alpha1.VPC, error) {
	var vpcs cloudv1alpha1.VPCList
	if err := r.APIReader.List(ctx, &vpcs, client.InNamespace(r.Namespace)); err != nil {
		return nil, fmt.Errorf("list VPCs in %s: %w", r.Namespace, err)
	}
	var used []netip.Prefix
	for i := range vpcs.Items {
		for _, n := range vpcs.Items[i].Spec.Networks {
			if p, err := netip.ParsePrefix(string(n)); err == nil {
				used = append(used, p.Masked())
			}
		}
	}
	network, err := carve(r.Prefix, provider, func(p netip.Prefix) bool {
		return slices.ContainsFunc(used, p.Overlaps)
	})
	if err != nil {
		return nil, err
	}
	vpc := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: key.Namespace, Name: key.Name,
			Labels:      map[string]string{LabelIngress: LabelIngressValue},
			Annotations: map[string]string{AnnotationIngressProvider: provider},
		},
		Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{cloudv1alpha1.Network(network.String())}},
	}
	if err := r.Client.Create(ctx, vpc); err != nil {
		return nil, fmt.Errorf("create ingress gVPC %s: %w", key, err)
	}
	log.FromContext(ctx).Info("created ingress gVPC", "vpc", key, "network", network)
	return vpc, nil
}

// setIdentity records want as vpc's fabric identifier and marks it Ready,
// unless vpc already records another, which it keeps and reports, or another
// VPC, in any namespace, already records want, which it reports as
// IdentityInUse without writing want. It returns whether want is in use.
func (r *IngressReconciler) setIdentity(ctx context.Context, vpc *cloudv1alpha1.VPC, want string,
	prov *galacticv1alpha1.EdgeProvider) (bool, error) {
	before := vpc.DeepCopy()
	cond := metav1.Condition{Type: ConditionReady, Status: metav1.ConditionTrue, Reason: ReasonIdentityAssigned,
		Message: "fabric identifier " + want + " is the configured ingress identity", ObservedGeneration: vpc.Generation}
	holder, err := r.identityHolder(ctx, vpc, want)
	if err != nil {
		return false, err
	}
	inUse := false
	switch {
	case vpc.Status.VPC != "" && vpc.Status.VPC != want:
		cond.Status, cond.Reason = metav1.ConditionFalse, ReasonIdentityMismatch
		cond.Message = fmt.Sprintf("fabric identifier %s is kept: the configured ingress identity is now %s, "+
			"and an identifier never moves", vpc.Status.VPC, want)
		r.event(prov, ReasonIdentityMismatch, cond.Message)
	case holder != "":
		inUse = true
		cond.Status, cond.Reason = metav1.ConditionFalse, ReasonIdentityInUse
		cond.Message = fmt.Sprintf("fabric identifier %s, the configured ingress identity, is already VPC %s's",
			want, holder)
		r.event(prov, ReasonIdentityInUse, cond.Message)
	default:
		vpc.Status.VPC = want
	}
	vpc.Status.ObservedGeneration = vpc.Generation
	meta.SetStatusCondition(&vpc.Status.Conditions, cond)
	if vpc.Status.VPC == before.Status.VPC && vpc.Status.ObservedGeneration == before.Status.ObservedGeneration &&
		sameCondition(before.Status.Conditions, cond) {
		return inUse, nil
	}
	if err := r.Client.Status().Patch(ctx, vpc,
		client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return inUse, fmt.Errorf("update ingress gVPC %s/%s status: %w", vpc.Namespace, vpc.Name, err)
	}
	return inUse, nil
}

// identityHolder returns the namespace and name of a VPC other than vpc, in
// any namespace, whose status.vpc is id, or "" when there is none.
func (r *IngressReconciler) identityHolder(ctx context.Context, vpc *cloudv1alpha1.VPC, id string) (string, error) {
	var vpcs cloudv1alpha1.VPCList
	if err := r.APIReader.List(ctx, &vpcs); err != nil {
		return "", fmt.Errorf("list VPCs: %w", err)
	}
	for i := range vpcs.Items {
		if o := &vpcs.Items[i]; o.UID != vpc.UID && o.Status.VPC == id {
			return o.Namespace + "/" + o.Name, nil
		}
	}
	return "", nil
}

// reclaim deletes vpc, provider's ingress gVPC, whose provider may no longer
// hold a listener for reason why, once nothing uses it. The delete is
// conditioned on the version inspected, so a VPC changed since, for example
// adopted by another controller, is not deleted: it is read again, and one
// that is no longer an ingress gVPC core created (isIngressVPC) is left
// alone, while one that still is is decided again on the next pass.
func (r *IngressReconciler) reclaim(ctx context.Context, vpc *cloudv1alpha1.VPC, provider, why string) error {
	if !vpc.DeletionTimestamp.IsZero() {
		return nil
	}
	logger := log.FromContext(ctx).WithValues("vpc", client.ObjectKeyFromObject(vpc))
	switch by, err := r.holder(ctx, vpc); {
	case err != nil:
		return err
	case by != "":
		logger.Info("keeping ingress gVPC in use", "reason", why, "usedBy", by)
		return nil
	}
	uid, rv := vpc.UID, vpc.ResourceVersion
	switch err := r.Client.Delete(ctx, vpc, client.Preconditions{UID: &uid, ResourceVersion: &rv}); {
	case apierrors.IsNotFound(err):
		return nil
	case apierrors.IsConflict(err):
		return r.reclaimConflict(ctx, client.ObjectKeyFromObject(vpc), provider, err)
	case err != nil:
		return fmt.Errorf("delete ingress gVPC %s/%s: %w", vpc.Namespace, vpc.Name, err)
	}
	logger.Info("deleted ingress gVPC", "reason", why)
	return nil
}

// reclaimConflict handles a reclaim whose delete conflicted with err: the
// VPC at key changed since it was inspected. One that is gone, or is no
// longer provider's ingress gVPC, is left alone; otherwise err is returned
// so the provider is decided again.
func (r *IngressReconciler) reclaimConflict(ctx context.Context, key client.ObjectKey, provider string,
	conflict error) error {
	var cur cloudv1alpha1.VPC
	switch err := r.APIReader.Get(ctx, key, &cur); {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	case !isIngressVPC(&cur, provider):
		log.FromContext(ctx).Info("ingress gVPC changed hands before its reclaim; it is left alone", "vpc", key)
		return nil
	}
	return fmt.Errorf("delete ingress gVPC %s: changed since inspected: %w", key, conflict)
}

// holder returns what still uses vpc, or "" when nothing does: an
// EdgeService in its namespace that grants it, a NetworkService, in any
// namespace, whose vpcRef is its fabric identifier, or a listener /128
// advertisement published in it.
func (r *IngressReconciler) holder(ctx context.Context, vpc *cloudv1alpha1.VPC) (string, error) {
	var services galacticv1alpha1.EdgeServiceList
	if err := r.APIReader.List(ctx, &services, client.InNamespace(vpc.Namespace)); err != nil {
		return "", fmt.Errorf("list EdgeServices in %s: %w", vpc.Namespace, err)
	}
	for i := range services.Items {
		if services.Items[i].Spec.VPCRef.UID == string(vpc.UID) {
			return "EdgeService " + services.Items[i].Namespace + "/" + services.Items[i].Name, nil
		}
	}
	if vpc.Status.VPC == "" {
		return "", nil
	}
	var netsvcs bgpv1alpha1.NetworkServiceList
	if err := r.APIReader.List(ctx, &netsvcs); err != nil {
		return "", fmt.Errorf("list NetworkServices: %w", err)
	}
	for i := range netsvcs.Items {
		if netsvcs.Items[i].Spec.VPCRef == vpc.Status.VPC {
			return "NetworkService " + netsvcs.Items[i].Namespace + "/" + netsvcs.Items[i].Name, nil
		}
	}
	var advs bgpv1alpha1.BGPAdvertisementList
	if err := r.APIReader.List(ctx, &advs, client.InNamespace(r.Namespace),
		client.MatchingLabels{crdnames.LabelEdgeListenerVPC: vpc.Status.VPC}); err != nil {
		return "", fmt.Errorf("list listener advertisements: %w", err)
	}
	if len(advs.Items) > 0 {
		return "BGPAdvertisement " + advs.Items[0].Namespace + "/" + advs.Items[0].Name, nil
	}
	return "", nil
}

// event records a Warning Event on prov, when it exists.
func (r *IngressReconciler) event(prov *galacticv1alpha1.EdgeProvider, reason, message string) {
	if r.Events == nil || prov == nil {
		return
	}
	r.Events.Eventf(prov, nil, corev1.EventTypeWarning, reason, eventAction, "%s", message)
}

// sameCondition reports whether conds holds c with the same status, reason,
// message and observed generation.
func sameCondition(conds []metav1.Condition, c metav1.Condition) bool {
	cur := meta.FindStatusCondition(conds, c.Type)
	return cur != nil && cur.Status == c.Status && cur.Reason == c.Reason && cur.Message == c.Message &&
		cur.ObservedGeneration == c.ObservedGeneration
}
