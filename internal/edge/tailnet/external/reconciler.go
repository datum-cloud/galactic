// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
)

// ErrKeyCopyTaken is returned when an object the reconciler did not make
// holds the name of an ExternalTailnet's key copy.
var ErrKeyCopyTaken = errors.New("key copy name held by a Secret of another ExternalTailnet")

// ErrKeyReaderUnbounded is returned when the admission policies that
// bound the auth key RoleBindings are not in place.
var ErrKeyReaderUnbounded = errors.New("auth key RoleBindings are not bounded by their admission policies")

var errKeyReaderPending = errors.New("auth key RoleBinding not yet in force")

const (
	defaultKeyInterval   = time.Minute
	defaultSweepInterval = 10 * time.Minute
	keyReaderRetry       = time.Second
)

// Reconciler derives each ExternalTailnet's EdgeService and key copy, and
// writes its status.
type Reconciler struct {
	// Client writes, and reads what a write depends on, without a cache.
	Client client.Client
	// Reader may read through a cache.
	Reader client.Reader
	// Provider is the EdgeProvider every EdgeService grants.
	Provider string
	// ProviderNamespace holds the provider's key copies, EdgeInstances,
	// EdgeAttachments, EdgeRoutes and ExternalTailnetReports.
	ProviderNamespace string
	// Now is the clock peers expire by. Nil uses time.Now.
	Now func() time.Time
	// KeyInterval is how often source auth keys are read again. Zero uses
	// one minute.
	KeyInterval time.Duration
	// SweepInterval is how often RoleBindings left in a namespace without
	// an ExternalTailnet are deleted. Zero uses ten minutes.
	SweepInterval time.Duration
}

// SetupWithManager registers the reconciler with mgr. Besides its own
// objects it watches the gVPCs and their VPCAttachments, and the provider's
// reports, attachments, routes and Translated links' peers. It watches no
// Secret: Reconcile reads each auth key again every KeyInterval.
func (r *Reconciler) SetupWithManager(mgr manager.Manager) error {
	if r.Provider == "" || r.ProviderNamespace == "" {
		return errors.New("external tailnet reconciler needs a provider and its namespace")
	}
	inProvider := predicate.NewPredicateFuncs(func(o client.Object) bool {
		return o.GetNamespace() == r.ProviderNamespace
	})
	if err := mgr.Add(manager.RunnableFunc(r.sweepKeyReaders)); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("external-tailnet").
		For(&galacticv1alpha1.ExternalTailnet{}, builder.WithPredicates(tailnetChanged())).
		Owns(&galacticv1alpha1.EdgeService{}).
		Watches(&cloudv1alpha1.VPC{}, handler.EnqueueRequestsFromMapFunc(r.forVPC)).
		Watches(&cloudv1alpha1.VPCAttachment{}, handler.EnqueueRequestsFromMapFunc(r.forVPCAttachment)).
		Watches(&galacticv1alpha1.ExternalTailnetReport{}, handler.EnqueueRequestsFromMapFunc(r.forReport),
			builder.WithPredicates(inProvider)).
		Watches(&galacticv1alpha1.EdgeAttachment{}, handler.EnqueueRequestsFromMapFunc(r.forAttachment),
			builder.WithPredicates(inProvider)).
		Watches(&galacticv1alpha1.EdgeRoute{}, handler.EnqueueRequestsFromMapFunc(r.forRoute),
			builder.WithPredicates(inProvider)).
		Watches(&galacticv1alpha1.ExternalTailnetPeer{}, handler.EnqueueRequestsFromMapFunc(r.forPeer),
			builder.WithPredicates(inProvider)).
		Complete(r)
}

// tailnetChanged admits an ExternalTailnet event when its spec changed or
// it is being deleted. The deletion is admitted explicitly, not left to the
// API server raising generation when it sets the deletion timestamp.
func tailnetChanged() predicate.Predicate {
	deleting := predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			return e.ObjectNew.GetDeletionTimestamp() != nil
		},
	}
	return predicate.Or(predicate.GenerationChangedPredicate{}, deleting)
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var et galacticv1alpha1.ExternalTailnet
	if err := r.Reader.Get(ctx, req.NamespacedName, &et); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !et.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalize(ctx, &et)
	}
	if !controllerutil.ContainsFinalizer(&et, Finalizer) {
		base := et.DeepCopy()
		controllerutil.AddFinalizer(&et, Finalizer)
		patch := client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})
		if err := r.Client.Patch(ctx, &et, patch); err != nil {
			return ctrl.Result{}, err
		}
	}
	obs, err := r.serve(ctx, &et)
	if errors.Is(err, errKeyReaderPending) {
		return ctrl.Result{RequeueAfter: keyReaderRetry}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	// Neither a departed peer nor a changed auth key raises an event: come
	// back when the next peer expires or the key is due to be read again.
	return ctrl.Result{RequeueAfter: r.requeueAfter(obs)}, r.writeStatus(ctx, &et, obs)
}

func (r *Reconciler) requeueAfter(obs Observed) time.Duration {
	if obs.Refusal != nil {
		return obs.PeersExpireIn
	}
	after := r.KeyInterval
	if after == 0 {
		after = defaultKeyInterval
	}
	if obs.PeersExpireIn > 0 {
		after = min(after, obs.PeersExpireIn)
	}
	return after
}

// serve brings et's EdgeService and key copy in line with its spec, and
// returns what it saw of the link.
func (r *Reconciler) serve(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) (Observed, error) {
	vpc, networks, ref, err := r.checkVPC(ctx, et)
	if err != nil {
		return Observed{}, err
	}
	if ref != nil {
		// A link refused after it was served stops being served: its
		// provider instances would otherwise keep a grant into a gVPC that
		// is gone or does not hold what they advertise. Its key copy goes
		// too.
		if err := r.withdraw(ctx, et); err != nil {
			return Observed{}, err
		}
		return Observed{Refusal: ref}, nil
	}
	if Translated(et) {
		if ref, err := r.ensureTranslatedPrefix(ctx, et, vpc, networks); err != nil || ref != nil {
			if err == nil {
				err = r.withdraw(ctx, et)
			}
			return Observed{Refusal: ref}, err
		}
	}
	grant, _ := RoutePrefix(et)
	svc, ref, err := r.ensureService(ctx, et, vpc, networks[0], grant)
	if err != nil || ref != nil {
		return Observed{Refusal: ref}, err
	}
	obs := Observed{ServiceUID: svc.UID, RoutePrefix: grant}
	if obs.KeyMissing, err = r.ensureKeyCopy(ctx, et); err != nil {
		return Observed{}, err
	}
	if Translated(et) {
		peers, next, err := r.expirePeers(ctx, et)
		if err != nil {
			return Observed{}, err
		}
		if obs.Peers, err = r.allocatePeers(ctx, et, grant, peers); err != nil {
			return Observed{}, err
		}
		obs.PeersExpireIn = next
	}
	return obs, r.observe(ctx, et, svc, &obs)
}

// ensureTranslatedPrefix refuses a Translated link whose gVPC holds an
// address in the tailnet prefix, and allocates its /96 from the gVPC's first
// IPv6 network once, recording it in et's status. It refuses the link when
// no /96 is free.
func (r *Reconciler) ensureTranslatedPrefix(ctx context.Context, et *galacticv1alpha1.ExternalTailnet,
	vpc *cloudv1alpha1.VPC, networks []netip.Prefix) (*Refusal, error) {
	subnets, err := r.workloadSubnets(ctx, et, vpc)
	if err != nil {
		return nil, err
	}
	if ref := CheckTailnetOverlap(networks, subnets); ref != nil {
		return ref, nil
	}
	if _, ok := RoutePrefix(et); ok {
		return nil, nil
	}
	taken, err := r.taken(ctx, et, vpc)
	if err != nil {
		return nil, err
	}
	if svcPool, err := r.servicePool(ctx, et); err != nil {
		return nil, err
	} else if svcPool.IsValid() {
		taken = append(taken, svcPool)
	}
	prefix, ok := ChooseTranslatedPrefix(networks[0], taken)
	if !ok {
		return refuse(galacticv1alpha1.ExternalTailnetReasonNoTranslatedPrefix,
			"no /%d of network %s is free for the tailnet's peers", translatedBits, networks[0]), nil
	}
	et.Status.TranslatedPrefix = prefix.String()
	if err := r.Client.Status().Update(ctx, et); err != nil {
		return nil, err
	}
	ctrl.LoggerFrom(ctx).Info("allocated external tailnet translated prefix", "prefix", prefix)
	return nil, nil
}

// servicePool returns the client pool of et's EdgeService, if it has one.
func (r *Reconciler) servicePool(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) (netip.Prefix, error) {
	var svc galacticv1alpha1.EdgeService
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: et.Namespace, Name: ServiceName(et.Name)}, &svc)
	if err != nil {
		return netip.Prefix{}, client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(&svc, et) {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(svc.Spec.ClientPool)
	if err != nil {
		return netip.Prefix{}, nil
	}
	return p.Masked(), nil
}

// checkVPC reads et's gVPC and its IPv6 networks. It returns a refusal when
// the gVPC definitively cannot serve et: it does not exist, has another UID,
// has no IPv6 network, or does not hold every advertised prefix. A failed
// read is returned as an error, never as a refusal, so a transient failure
// withdraws nothing.
func (r *Reconciler) checkVPC(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) (
	*cloudv1alpha1.VPC, []netip.Prefix, *Refusal, error) {
	var vpc cloudv1alpha1.VPC
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: et.Namespace, Name: et.Spec.VPCRef.Name}, &vpc)
	switch {
	case apierrors.IsNotFound(err):
		return nil, nil, refuse(galacticv1alpha1.ExternalTailnetReasonVPCNotFound,
			"VPC %s does not exist", et.Spec.VPCRef.Name), nil
	case err != nil:
		return nil, nil, nil, err
	case string(vpc.UID) != et.Spec.VPCRef.UID:
		return nil, nil, refuse(galacticv1alpha1.ExternalTailnetReasonVPCNotFound,
			"VPC %s has UID %s, not %s", vpc.Name, vpc.UID, et.Spec.VPCRef.UID), nil
	}
	networks := IPv6Networks(&vpc)
	if len(networks) == 0 {
		return nil, nil, refuse(galacticv1alpha1.ExternalTailnetReasonVPCNotFound,
			"VPC %s has no IPv6 network", vpc.Name), nil
	}
	if ref := CheckPrefixes(et, networks); ref != nil {
		return nil, nil, ref, nil
	}
	return &vpc, networks, nil, nil
}

// withdraw deletes et's EdgeService and key copy, each only if it is et's.
func (r *Reconciler) withdraw(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) error {
	if err := r.deleteService(ctx, et); err != nil {
		return err
	}
	return r.deleteKeyCopy(ctx, et)
}

// ensureService creates or updates et's EdgeService. It refuses the link
// when another object holds the name, or no pool is free.
func (r *Reconciler) ensureService(ctx context.Context, et *galacticv1alpha1.ExternalTailnet,
	vpc *cloudv1alpha1.VPC, network, grant netip.Prefix) (*galacticv1alpha1.EdgeService, *Refusal, error) {
	key := types.NamespacedName{Namespace: et.Namespace, Name: ServiceName(et.Name)}
	var existing galacticv1alpha1.EdgeService
	err := r.Client.Get(ctx, key, &existing)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, nil, err
	}
	found := err == nil
	if found && !metav1.IsControlledBy(&existing, et) {
		return nil, refuse(galacticv1alpha1.ExternalTailnetReasonServiceNameTaken,
			"EdgeService %s is not controlled by this ExternalTailnet", key.Name), nil
	}
	var pool netip.Prefix
	if !found || existing.Spec.ClientPool == "" {
		taken, err := r.taken(ctx, et, vpc)
		if err != nil {
			return nil, nil, err
		}
		var ok bool
		if pool, ok = ChoosePool(network, taken); !ok {
			return nil, refuse(galacticv1alpha1.ExternalTailnetReasonNoClientPool,
				"no /%d of network %s is free for the client pool", poolBits, network), nil
		}
	}
	desired := DesiredEdgeService(et, r.Provider, pool, grant)
	if !found {
		if err := r.Client.Create(ctx, desired); err != nil {
			return nil, nil, err
		}
		ctrl.LoggerFrom(ctx).Info("issued external tailnet EdgeService", "edgeService", desired.Name,
			"clientPool", desired.Spec.ClientPool)
		return desired, nil, nil
	}
	if UpdateEdgeService(&existing, desired) {
		if err := r.Client.Update(ctx, &existing); err != nil {
			return nil, nil, err
		}
	}
	return &existing, nil, nil
}

// taken returns what a new client pool or translated prefix in vpc must not
// overlap: every other EdgeService's grant and pool in the gVPC, every other
// Translated link's /96 there, its workload subnets, and et's advertised
// prefixes and own /96.
func (r *Reconciler) taken(ctx context.Context, et *galacticv1alpha1.ExternalTailnet,
	vpc *cloudv1alpha1.VPC) ([]netip.Prefix, error) {
	var out []netip.Prefix
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	for _, p := range et.Spec.AdvertisedPrefixes {
		add(p)
	}
	add(et.Status.TranslatedPrefix)
	var links galacticv1alpha1.ExternalTailnetList
	if err := r.Client.List(ctx, &links, client.InNamespace(et.Namespace)); err != nil {
		return nil, err
	}
	for i := range links.Items {
		if l := &links.Items[i]; l.UID != et.UID && l.Spec.VPCRef.UID == et.Spec.VPCRef.UID {
			add(l.Status.TranslatedPrefix)
		}
	}
	var services galacticv1alpha1.EdgeServiceList
	if err := r.Client.List(ctx, &services, client.InNamespace(et.Namespace)); err != nil {
		return nil, err
	}
	for i := range services.Items {
		s := &services.Items[i]
		if s.Spec.VPCRef.UID != et.Spec.VPCRef.UID || s.Name == ServiceName(et.Name) {
			continue
		}
		for _, p := range s.Spec.Prefixes {
			add(p)
		}
		add(s.Spec.ClientPool)
	}
	subnets, err := r.workloadSubnets(ctx, et, vpc)
	if err != nil {
		return nil, err
	}
	return append(out, subnets...), nil
}

// workloadSubnets returns the pod subnets of vpc's VPCAttachments.
func (r *Reconciler) workloadSubnets(ctx context.Context, et *galacticv1alpha1.ExternalTailnet,
	vpc *cloudv1alpha1.VPC) ([]netip.Prefix, error) {
	var subnets cloudv1alpha1.VPCAttachmentList
	if err := r.Client.List(ctx, &subnets, client.InNamespace(et.Namespace)); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for i := range subnets.Items {
		if va := &subnets.Items[i]; va.Spec.VPC.Name == vpc.Name {
			if p, err := netip.ParsePrefix(va.Status.PodSubnet); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out, nil
}

// ensureKeyCopy copies et's auth key into the provider namespace. It
// returns why the key could not be read, leaving any copy as it is.
func (r *Reconciler) ensureKeyCopy(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) (string, error) {
	ref := et.Spec.AuthKeySecretRef
	bound, bindErr := r.ensureKeyReader(ctx, et.Namespace)
	var src corev1.Secret
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: et.Namespace, Name: ref.Name}, &src)
	if apierrors.IsForbidden(err) && bound {
		return "", errKeyReaderPending
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return "", errors.Join(err, bindErr)
	}
	if bindErr != nil {
		ctrl.LoggerFrom(ctx).Error(bindErr, "auth key read without its RoleBinding", "namespace", et.Namespace)
	}
	if err != nil {
		return fmt.Sprintf("Secret %s does not exist", ref.Name), nil
	}
	value := src.Data[ref.Key]
	if len(value) == 0 {
		return fmt.Sprintf("Secret %s has no key %s", ref.Name, ref.Key), nil
	}
	desired := DesiredKeyCopy(et, r.ProviderNamespace, value)
	var existing corev1.Secret
	err = r.Client.Get(ctx, client.ObjectKeyFromObject(desired), &existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, desired); err != nil {
			return "", err
		}
		ctrl.LoggerFrom(ctx).Info("copied external tailnet auth key", "secret", desired.Namespace+"/"+desired.Name)
		return "", nil
	case err != nil:
		return "", err
	case existing.Labels[LabelUID] != string(et.UID):
		return "", fmt.Errorf("%w: %s/%s", ErrKeyCopyTaken, existing.Namespace, existing.Name)
	}
	if UpdateKeyCopy(&existing, desired) {
		if err := r.Client.Update(ctx, &existing); err != nil {
			return "", err
		}
		ctrl.LoggerFrom(ctx).Info("updated external tailnet auth key copy",
			"secret", existing.Namespace+"/"+existing.Name)
	}
	return "", nil
}

func (r *Reconciler) ensureKeyReader(ctx context.Context, namespace string) (bool, error) {
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: KeyReaderName}, &rbacv1.RoleBinding{})
	if err == nil || !apierrors.IsNotFound(err) {
		return false, err
	}
	if err := r.checkKeyReaderPolicies(ctx); err != nil {
		return false, err
	}
	err = r.Client.Create(ctx, DesiredKeyReaderBinding(namespace))
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return false, fmt.Errorf("bind auth key reader: %w", err)
	}
	ctrl.LoggerFrom(ctx).Info("bound external tailnet auth key reader", "namespace", namespace)
	return true, nil
}

func (r *Reconciler) checkKeyReaderPolicies(ctx context.Context) error {
	if _, err := r.denyingBinding(ctx, RoleBindingPolicyName); err != nil {
		return err
	}
	binding, err := r.denyingBinding(ctx, KeyReaderName)
	if err != nil {
		return err
	}
	param := binding.Spec.ParamRef
	if param == nil || param.ParameterNotFoundAction == nil || *param.ParameterNotFoundAction != admissionv1.DenyAction {
		return fmt.Errorf("%w: binding %s admits a namespace without an ExternalTailnet",
			ErrKeyReaderUnbounded, KeyReaderName)
	}
	return nil
}

func (r *Reconciler) denyingBinding(
	ctx context.Context, name string,
) (*admissionv1.ValidatingAdmissionPolicyBinding, error) {
	key := types.NamespacedName{Name: name}
	var policy admissionv1.ValidatingAdmissionPolicy
	if err := r.Client.Get(ctx, key, &policy); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyReaderUnbounded, err)
	}
	var binding admissionv1.ValidatingAdmissionPolicyBinding
	if err := r.Client.Get(ctx, key, &binding); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyReaderUnbounded, err)
	}
	if binding.Spec.PolicyName != name || !slices.Contains(binding.Spec.ValidationActions, admissionv1.Deny) {
		return nil, fmt.Errorf("%w: binding %s does not deny", ErrKeyReaderUnbounded, name)
	}
	return &binding, nil
}

func (r *Reconciler) releaseKeyReader(ctx context.Context, namespace string, released types.UID) error {
	var links galacticv1alpha1.ExternalTailnetList
	if err := r.Client.List(ctx, &links, client.InNamespace(namespace)); err != nil {
		return err
	}
	for i := range links.Items {
		if l := &links.Items[i]; l.UID != released && l.DeletionTimestamp.IsZero() {
			return nil
		}
	}
	return client.IgnoreNotFound(r.Client.Delete(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: KeyReaderName}}))
}

func (r *Reconciler) sweepKeyReaders(ctx context.Context) error {
	interval := r.SweepInterval
	if interval == 0 {
		interval = defaultSweepInterval
	}
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := r.releaseUnusedKeyReaders(ctx); err != nil && ctx.Err() == nil {
			ctrl.LoggerFrom(ctx).Error(err, "sweep external tailnet auth key readers")
		}
	}, interval)
	return nil
}

func (r *Reconciler) releaseUnusedKeyReaders(ctx context.Context) error {
	var bindings rbacv1.RoleBindingList
	if err := r.Client.List(ctx, &bindings, client.MatchingFields{"metadata.name": KeyReaderName}); err != nil {
		return err
	}
	var errs []error
	for i := range bindings.Items {
		errs = append(errs, r.releaseKeyReader(ctx, bindings.Items[i].Namespace, ""))
	}
	return errors.Join(errs...)
}

// observe reads the provider's reports and attachments for svc, and the
// gVPC's route for obs.RoutePrefix, into obs.
func (r *Reconciler) observe(ctx context.Context, et *galacticv1alpha1.ExternalTailnet,
	svc *galacticv1alpha1.EdgeService, obs *Observed) error {
	in := client.InNamespace(r.ProviderNamespace)
	var reports galacticv1alpha1.ExternalTailnetReportList
	if err := r.Reader.List(ctx, &reports, in); err != nil {
		return err
	}
	for _, rep := range reports.Items {
		if rep.Spec.ServiceRef.UID == string(svc.UID) {
			obs.Reports = append(obs.Reports, rep)
		}
	}
	var atts galacticv1alpha1.EdgeAttachmentList
	if err := r.Reader.List(ctx, &atts, in); err != nil {
		return err
	}
	for _, a := range atts.Items {
		if a.Spec.ServiceRef.UID == string(svc.UID) {
			obs.Attachments = append(obs.Attachments, a)
		}
	}
	var instances galacticv1alpha1.EdgeInstanceList
	if err := r.Reader.List(ctx, &instances, in); err != nil {
		return err
	}
	obs.Nodes = make(map[string]string, len(instances.Items))
	for _, i := range instances.Items {
		obs.Nodes[i.Name] = i.Spec.NodeName
	}
	var rt galacticv1alpha1.EdgeRoute
	key := types.NamespacedName{Namespace: r.ProviderNamespace,
		Name: provider.RouteName(et.Spec.VPCRef.UID, obs.RoutePrefix)}
	switch err := r.Reader.Get(ctx, key, &rt); {
	case err == nil:
		obs.Route = &rt
	case !apierrors.IsNotFound(err):
		return err
	}
	return nil
}

// writeStatus writes et's status for obs, if it changed.
func (r *Reconciler) writeStatus(ctx context.Context, et *galacticv1alpha1.ExternalTailnet, obs Observed) error {
	st := Status(et, obs)
	if reflect.DeepEqual(st, et.Status) {
		return nil
	}
	et.Status = st
	return r.Client.Status().Update(ctx, et)
}

// finalize deletes et's EdgeService, key copy and peers, and the auth key
// RoleBinding of a namespace et is the last to use, then releases et.
func (r *Reconciler) finalize(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) error {
	if !controllerutil.ContainsFinalizer(et, Finalizer) {
		return nil
	}
	if err := r.withdraw(ctx, et); err != nil {
		return err
	}
	if err := r.deletePeers(ctx, et); err != nil {
		return err
	}
	if err := r.releaseKeyReader(ctx, et.Namespace, et.UID); err != nil {
		return err
	}
	base := et.DeepCopy()
	controllerutil.RemoveFinalizer(et, Finalizer)
	return r.Client.Patch(ctx, et, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

// deleteKeyCopy deletes et's auth key copy in the provider namespace if the
// copy carries et's UID.
func (r *Reconciler) deleteKeyCopy(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) error {
	var cp corev1.Secret
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.ProviderNamespace, Name: KeyCopyName(et.UID)}, &cp)
	if err != nil {
		return client.IgnoreNotFound(err)
	}
	if cp.Labels[LabelUID] != string(et.UID) {
		return nil
	}
	pre := client.Preconditions{UID: &cp.UID, ResourceVersion: &cp.ResourceVersion}
	return client.IgnoreNotFound(r.Client.Delete(ctx, &cp, pre))
}

// deleteService deletes et's EdgeService if et controls it.
func (r *Reconciler) deleteService(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) error {
	var svc galacticv1alpha1.EdgeService
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: et.Namespace, Name: ServiceName(et.Name)}, &svc)
	if err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(&svc, et) {
		return nil
	}
	pre := client.Preconditions{UID: &svc.UID, ResourceVersion: &svc.ResourceVersion}
	if err := r.Client.Delete(ctx, &svc, pre); client.IgnoreNotFound(err) != nil {
		return err
	}
	ctrl.LoggerFrom(ctx).Info("deleted external tailnet EdgeService", "edgeService", svc.Name)
	return nil
}

// list returns the ExternalTailnets in namespace ("" for all) that match.
func (r *Reconciler) list(ctx context.Context, namespace string,
	match func(*galacticv1alpha1.ExternalTailnet) bool) []reconcile.Request {
	var l galacticv1alpha1.ExternalTailnetList
	var opts []client.ListOption
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := r.Reader.List(ctx, &l, opts...); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "list ExternalTailnets")
		return nil
	}
	var out []reconcile.Request
	for i := range l.Items {
		if et := &l.Items[i]; match(et) {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(et)})
		}
	}
	return out
}

func (r *Reconciler) forVPC(ctx context.Context, o client.Object) []reconcile.Request {
	return r.list(ctx, o.GetNamespace(), func(et *galacticv1alpha1.ExternalTailnet) bool {
		return et.Spec.VPCRef.Name == o.GetName()
	})
}

// forVPCAttachment maps a VPCAttachment to the Translated links on its
// gVPC, whose AddressOverlap refusal its pod subnet can cause or clear.
func (r *Reconciler) forVPCAttachment(ctx context.Context, o client.Object) []reconcile.Request {
	va, ok := o.(*cloudv1alpha1.VPCAttachment)
	if !ok {
		return nil
	}
	return r.list(ctx, va.Namespace, func(et *galacticv1alpha1.ExternalTailnet) bool {
		return Translated(et) && et.Spec.VPCRef.Name == va.Spec.VPC.Name
	})
}

func (r *Reconciler) forService(ctx context.Context, ref galacticv1alpha1.EdgeServiceReference) []reconcile.Request {
	return r.list(ctx, ref.Namespace, func(et *galacticv1alpha1.ExternalTailnet) bool {
		return ServiceName(et.Name) == ref.Name
	})
}

func (r *Reconciler) forReport(ctx context.Context, o client.Object) []reconcile.Request {
	rep, ok := o.(*galacticv1alpha1.ExternalTailnetReport)
	if !ok {
		return nil
	}
	return r.forService(ctx, rep.Spec.ServiceRef)
}

func (r *Reconciler) forAttachment(ctx context.Context, o client.Object) []reconcile.Request {
	a, ok := o.(*galacticv1alpha1.EdgeAttachment)
	if !ok {
		return nil
	}
	return r.forService(ctx, a.Spec.ServiceRef)
}

// forPeer maps an ExternalTailnetPeer to the ExternalTailnet it names.
func (r *Reconciler) forPeer(_ context.Context, o client.Object) []reconcile.Request {
	p, ok := o.(*galacticv1alpha1.ExternalTailnetPeer)
	if !ok {
		return nil
	}
	ref := p.Spec.ExternalTailnetRef
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}}}
}

// forRoute maps a route of the provider in a gVPC, for the tailnet prefix
// or a Translated link's /96, to every ExternalTailnet on that gVPC.
func (r *Reconciler) forRoute(ctx context.Context, o client.Object) []reconcile.Request {
	rt, ok := o.(*galacticv1alpha1.EdgeRoute)
	if !ok {
		return nil
	}
	return r.list(ctx, "", func(et *galacticv1alpha1.ExternalTailnet) bool {
		return et.Spec.VPCRef.UID == rt.Spec.VPCUID
	})
}
