// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package route

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
)

const nodeNameExtra = "authentication.kubernetes.io/node-name"

// as is a client for user whose token carries extra, holding only the
// permissions RBAC grants it.
func (f *fixture) as(user string, extra map[string][]string) client.Client {
	f.t.Helper()
	cfg := rest.CopyConfig(f.cfg)
	cfg.Impersonate = rest.ImpersonationConfig{
		UserName: user, Extra: extra,
		Groups: []string{"system:serviceaccounts", "system:authenticated"},
	}
	c, err := client.New(cfg, client.Options{Scheme: f.scheme})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// providerPolicyName is the provider ValidatingAdmissionPolicy the bindings
// in these tests name.
const providerPolicyName = "galactic-edge-provider"

func (f *fixture) providerPod(h *podHolder) client.Client {
	return f.as("system:serviceaccount:"+providerNS+":"+providerName, map[string][]string{
		admission.PodUIDExtra: {string(h.pod.UID)},
		nodeNameExtra:         {h.pod.Spec.NodeName},
	})
}

func (f *fixture) nodeAgent(node string) client.Client {
	return f.as("system:serviceaccount:galactic-system:galactic-edge", map[string][]string{nodeNameExtra: {node}})
}

// bindProvider binds the provider policy and role as galactic-controller
// does for an approved provider, and waits until the binding is enforced.
func (f *fixture) bindProvider(probe *podHolder) {
	f.t.Helper()
	deny := admissionregistrationv1.DenyAction
	f.create(&admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "galactic-edge-provider-test"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        providerPolicyName,
			ParamRef:          &admissionregistrationv1.ParamRef{Name: providerName, ParameterNotFoundAction: &deny},
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	})
	f.create(&rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "galactic-edge-provider-test", Namespace: providerNS},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "galactic-edge-provider"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: providerNS, Name: providerName}},
	})
	c := f.providerPod(probe)
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for n := 0; ; n++ {
		rt := routeObject("probe", "fd00:10:0:f:ff::/80", string(f.vpc.UID))
		rt.Name += string(rune('a' + n%26))
		rt.Spec.Claim = &galacticv1alpha1.EdgeRouteClaim{Attachment: "x", HolderPodUID: "someone-else",
			HolderInstance: "x", InstanceEpoch: 1, Epoch: 1}
		err := c.Create(context.Background(), rt)
		// Only the binding's own refusal shows that it is enforced. A
		// RoleBinding that has not taken effect refuses with Forbidden,
		// and a transient error is no evidence, so probe again until the
		// deadline. A policy refusal is Invalid, which is also how the
		// provider's store reports a lost lease.
		if apierrors.IsInvalid(err) {
			return
		}
		if err == nil {
			_ = f.admin.Delete(context.Background(), rt)
		} else {
			last = err
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("provider policy binding not enforced: %v", last)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func routeObject(name, prefix, vpcUID string) *galacticv1alpha1.EdgeRoute {
	return &galacticv1alpha1.EdgeRoute{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: providerNS},
		Spec: galacticv1alpha1.EdgeRouteSpec{ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerName},
			VPCUID: vpcUID, Prefix: prefix, Incarnation: "inc-" + name},
	}
}

// TestRoutePolicies checks what each identity may write: a provider pod its
// own claims, taking another pod's claim only with a new
// epoch and never releasing or deleting it; galactic-edge only the
// closedEpoch of routes accepted on its own node, never lowered or past the
// accepted epoch.
func TestRoutePolicies(t *testing.T) {
	t.Parallel()
	f := startAPI(t)
	ctx := context.Background()
	a, b := f.newHolder("a", nodeA, "fd00:10:0:e::1"), f.newHolder("b", nodeB, "fd00:10:0:e::2")
	f.bindProvider(a)
	podA, podB := f.providerPod(a), f.providerPod(b)
	claimOf := func(h *podHolder, epoch int64) *galacticv1alpha1.EdgeRouteClaim {
		return &galacticv1alpha1.EdgeRouteClaim{Attachment: h.att.Name, HolderPodUID: string(h.pod.UID),
			HolderInstance: h.inst.Name, InstanceEpoch: 1, Epoch: epoch}
	}
	expect := func(what string, ok bool, err error) {
		t.Helper()
		if ok && err != nil {
			t.Errorf("%s refused: %v", what, err)
		}
		if !ok && err == nil {
			t.Errorf("%s allowed", what)
		}
	}

	get := func(c client.Client, obj client.Object) {
		t.Helper()
		if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatal(err)
		}
	}

	// Claims.
	foreign := routeObject("foreign", prefixA, string(f.vpc.UID))
	foreign.Spec.Claim = claimOf(b, 1)
	expect("a pod creating a route claimed for another pod", false, podA.Create(ctx, foreign))
	rt := routeObject("r", prefixA, string(f.vpc.UID))
	rt.Spec.Claim = claimOf(a, 1)
	expect("a pod creating a route claimed for itself", true, podA.Create(ctx, rt))

	get(podB, rt)
	rt.Spec.Claim.Released = true
	expect("a pod releasing another pod's claim", false, podB.Update(ctx, rt))
	get(podB, rt)
	expect("a pod deleting another pod's claimed route", false, podB.Delete(ctx, rt))
	get(podB, rt)
	rt.Spec.Claim = claimOf(b, 2)
	rt.Spec.Claim.Released = true
	expect("a pod taking a claim over already released", false, podB.Update(ctx, rt))
	get(podB, rt)
	rt.Spec.Claim = claimOf(b, 2)
	expect("a pod taking another pod's claim over at the next epoch", true, podB.Update(ctx, rt))
	get(podA, rt)
	rt.Spec.Claim = claimOf(a, 2)
	expect("the former holder rewriting the claim at the taker's epoch", false, podA.Update(ctx, rt))

	// Route status: core accepts, the node records closing.
	get(podB, rt)
	rt.Status.ClosedEpoch = 1
	expect("a provider writing route status", false, podB.Status().Update(ctx, rt))
	get(f.admin, rt)
	rt.Status.Accepted = &galacticv1alpha1.EdgeRouteHolder{Epoch: 2, Attachment: b.att.Name,
		AttachmentUID: string(b.att.UID), Instance: b.inst.Name, InstanceIncarnation: b.incarnation, InstanceEpoch: 1,
		Node: nodeB, VPCNamespace: tenantNS}
	if err := f.admin.Status().Update(ctx, rt); err != nil {
		t.Fatal(err)
	}
	// galactic-edge patches, with the route's resourceVersion as precondition.
	patch := func(c client.Client, mutate func(*galacticv1alpha1.EdgeRoute)) error {
		get(c, rt)
		before := rt.DeepCopy()
		mutate(rt)
		return c.Status().Patch(ctx, rt, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
	}
	closeAt := func(c client.Client, epoch int64) error {
		return patch(c, func(r *galacticv1alpha1.EdgeRoute) { r.Status.ClosedEpoch = epoch })
	}
	expect("galactic-edge on another node recording closed", false, closeAt(f.nodeAgent(nodeA), 2))
	expect("galactic-edge recording past the accepted epoch", false, closeAt(f.nodeAgent(nodeB), 3))
	expect("galactic-edge recording its own node's route closed", true, closeAt(f.nodeAgent(nodeB), 2))
	expect("galactic-edge lowering closedEpoch", false, closeAt(f.nodeAgent(nodeB), 1))
	moveHolder := func(r *galacticv1alpha1.EdgeRoute) { r.Status.Accepted.Epoch = 1 }
	expect("galactic-edge changing the accepted holder", false, patch(f.nodeAgent(nodeB), moveHolder))
}

// TestLeasePolicies checks instance leases: a provider pod writes only its
// own, never deletes it or moves it to another provider, pod or owner, and
// writes no other Lease, while other workloads' Leases are untouched; and
// whoever writes a lease, its epoch
// never decreases, a release holds until a new epoch, and its protocol
// annotations stay well formed.
func TestLeasePolicies(t *testing.T) {
	t.Parallel()
	f := startAPI(t)
	ctx := context.Background()
	a, b := f.newHolder("a", nodeA, "fd00:10:0:e::1"), f.newHolder("b", nodeB, "fd00:10:0:e::2")
	f.bindProvider(a)
	podA, podB := f.providerPod(a), f.providerPod(b)
	expect := func(what string, ok bool, err error) {
		t.Helper()
		if ok && err != nil {
			t.Errorf("%s refused: %v", what, err)
		}
		if !ok && err == nil {
			t.Errorf("%s allowed", what)
		}
	}
	renew := func(c client.Client, h *podHolder) error {
		store := provider.InstanceStore{Client: c, Namespace: providerNS}
		r, err := store.Get(ctx, h.inst.Name)
		if err != nil {
			return err
		}
		r.Sequence++
		_, err = store.Update(ctx, r)
		return err
	}
	edit := func(c client.Client, h *podHolder, mutate func(*coordinationv1.Lease)) error {
		var l coordinationv1.Lease
		if err := f.admin.Get(ctx, client.ObjectKey{Namespace: providerNS, Name: h.inst.Name}, &l); err != nil {
			t.Fatal(err)
		}
		mutate(&l)
		return c.Update(ctx, &l)
	}

	expect("a pod renewing its own lease", true, renew(podA, a))
	refused := renew(podB, a)
	expect("a pod writing another pod's lease", false, refused)
	if refused != nil && !errors.Is(refused, claim.ErrLost) {
		t.Errorf("a refused lease write: %v, want ErrLost, not a conflict to retry", refused)
	}
	expect("a pod removing its lease's provider label", false, edit(podA, a, func(l *coordinationv1.Lease) {
		delete(l.Labels, galacticv1alpha1.EdgeLeaseProviderLabel)
	}))
	expect("a pod moving its lease to another provider", false, edit(podA, a, func(l *coordinationv1.Lease) {
		l.Labels[galacticv1alpha1.EdgeLeaseProviderLabel] = "other"
	}))
	expect("a pod deleting its lease", false, podA.Delete(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: providerNS, Name: a.inst.Name}}))
	forged := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Namespace: providerNS, Name: "forged",
		Labels: map[string]string{galacticv1alpha1.EdgeLeaseProviderLabel: providerName},
		Annotations: map[string]string{galacticv1alpha1.EdgeLeasePodUIDAnnotation: string(b.pod.UID),
			galacticv1alpha1.EdgeLeaseRenewStartAnnotation: "1", galacticv1alpha1.EdgeLeaseSequenceAnnotation: "0",
			galacticv1alpha1.EdgeLeaseReleasedAnnotation: "false"},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: galacticv1alpha1.GroupVersion.String(),
			Kind: "EdgeInstance", Name: "forged", UID: b.inst.UID}},
	}}
	expect("a pod creating a lease for another pod", false, podA.Create(ctx, forged))

	// A pod creates its instance and lease only under its own name, so it
	// cannot take a name another pod has yet to use.
	victim := provider.InstanceName("victim-pod-uid")
	squat := provider.NewInstance(providerNS, providerName, "a", string(a.pod.UID), nodeA, "boot")
	squat.Name = victim
	err := podA.Create(ctx, squat)
	expect("a pod creating an instance under another pod's name", false, err)
	if err != nil && !strings.Contains(err.Error(), "must be named "+a.inst.Name+" for the pod they name, not "+victim) {
		t.Errorf("instance name refusal does not name the conflict: %v", err)
	}
	squatLease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Namespace: providerNS, Name: victim,
		Labels: map[string]string{galacticv1alpha1.EdgeLeaseProviderLabel: providerName},
		Annotations: map[string]string{galacticv1alpha1.EdgeLeasePodUIDAnnotation: string(a.pod.UID),
			galacticv1alpha1.EdgeLeaseRenewStartAnnotation: "1", galacticv1alpha1.EdgeLeaseSequenceAnnotation: "0",
			galacticv1alpha1.EdgeLeaseReleasedAnnotation: "false"},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: galacticv1alpha1.GroupVersion.String(),
			Kind: "EdgeInstance", Name: victim, UID: a.inst.UID}},
	}}
	expect("a pod creating a lease under another pod's name", false, podA.Create(ctx, squatLease))
	own := &podHolder{pod: &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: providerNS},
		Spec: corev1.PodSpec{NodeName: nodeA, ServiceAccountName: providerName,
			Containers: []corev1.Container{{Name: "p", Image: "p"}}},
	}}
	f.create(own.pod)
	podC := f.providerPod(own)
	_, err = provider.CreateInstance(ctx, podC,
		provider.NewInstance(providerNS, providerName, "c", string(own.pod.UID), nodeA, "boot"))
	expect("a pod creating its own instance", true, err)
	_, err = provider.InstanceStore{Client: podC, Namespace: providerNS}.Create(ctx,
		claim.Record{Key: provider.InstanceName(string(own.pod.UID))})
	expect("a pod creating its own lease", true, err)
	expect("a pod writing a Lease that is not an instance's", false, podA.Create(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: providerNS, Name: "leader-election"}}))
	const otherElection = "other-election"
	f.create(&rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: otherElection, Namespace: providerNS},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{coordinationv1.GroupName}, Resources: []string{"leases"},
			Verbs: []string{"create"}}},
	})
	f.create(&rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: otherElection, Namespace: providerNS},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: otherElection},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: providerNS, Name: "other"}},
	})
	// The authorizer sees a new RoleBinding a moment after it is written:
	// retry while RBAC still refuses the binding's subject.
	otherSA := f.as("system:serviceaccount:"+providerNS+":other", nil)
	var otherErr error
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		otherErr = otherSA.Create(ctx, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: providerNS, Name: otherElection}})
		if otherErr == nil || !strings.Contains(otherErr.Error(), "cannot create resource") || time.Now().After(deadline) {
			break
		}
	}
	expect("another workload's ServiceAccount writing its own Lease", true, otherErr)

	// The ordering holds for every writer, an administrator included.
	transitions := func(n int32) func(*coordinationv1.Lease) {
		return func(l *coordinationv1.Lease) { l.Spec.LeaseTransitions = &n }
	}
	annotate := func(key, value string) func(*coordinationv1.Lease) {
		return func(l *coordinationv1.Lease) { l.Annotations[key] = value }
	}
	expect("a lower epoch", false, edit(f.admin, b, transitions(0)))
	expect("a malformed renew start", false, edit(f.admin, b,
		annotate(galacticv1alpha1.EdgeLeaseRenewStartAnnotation, "soon")))
	expect("a changed pod", false, edit(f.admin, b, annotate(galacticv1alpha1.EdgeLeasePodUIDAnnotation, "other")))
	expect("a changed owner", false, edit(f.admin, b, func(l *coordinationv1.Lease) { l.OwnerReferences[0].UID = "x" }))
	expect("a release", true, edit(f.admin, b, annotate(galacticv1alpha1.EdgeLeaseReleasedAnnotation, "true")))
	expect("an unrelease at the same epoch", false, edit(f.admin, b,
		annotate(galacticv1alpha1.EdgeLeaseReleasedAnnotation, "false")))
	expect("a takeover at the next epoch", true, edit(f.admin, b, func(l *coordinationv1.Lease) {
		transitions(2)(l)
		annotate(galacticv1alpha1.EdgeLeaseReleasedAnnotation, "false")(l)
	}))
	forged.Name, forged.OwnerReferences = "unowned", nil
	forged.Annotations[galacticv1alpha1.EdgeLeasePodUIDAnnotation] = string(a.pod.UID)
	expect("a lease without its instance as owner", false, f.admin.Create(ctx, forged))

	// galactic-controller writes a Lease outside its namespace only to fence
	// an instance lease.
	core := f.as("system:serviceaccount:galactic-system:galactic-controller", nil)
	held, err := provider.InstanceStore{Client: f.admin, Namespace: providerNS}.Get(ctx, b.inst.Name)
	if err != nil {
		t.Fatal(err)
	}
	expect("galactic-controller giving an instance lease a holder", false, edit(core, b, func(l *coordinationv1.Lease) {
		transitions(*l.Spec.LeaseTransitions + 1)(l)
		l.Spec.HolderIdentity = ptr.To("core")
	}))
	expect("galactic-controller fencing an instance lease", true, provider.Fence(ctx, core, providerNS, held))
	var other coordinationv1.Lease
	if err := f.admin.Get(ctx, client.ObjectKey{Namespace: providerNS, Name: otherElection}, &other); err != nil {
		t.Fatal(err)
	}
	other.Spec.HolderIdentity = ptr.To("core")
	expect("galactic-controller writing another workload's Lease", false, core.Update(ctx, &other))
}

// systemLeaseNamespaces are where Kubernetes writes its own Leases.
var systemLeaseNamespaces = []string{"kube-system", "kube-node-lease"}

// A provider binding that cannot find its provider, as right after an API
// server starts, denies every Lease write it matches. Kubernetes' own Leases
// in kube-system and kube-node-lease are outside it, and no provider may act
// from those namespaces.
func TestLeasePoliciesLeaveSystemNamespacesAlone(t *testing.T) {
	t.Parallel()
	f := startAPI(t)
	ctx := context.Background()
	deny := admissionregistrationv1.DenyAction
	f.create(&admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "galactic-edge-provider-missing"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        providerPolicyName,
			ParamRef:          &admissionregistrationv1.ParamRef{Name: "not-cached", ParameterNotFoundAction: &deny},
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	})
	const writer = "lease-writer"
	for _, ns := range append(append([]string(nil), systemLeaseNamespaces...), providerNS) {
		f.create(&rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: writer, Namespace: ns},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{coordinationv1.GroupName}, Resources: []string{"leases"},
				Verbs: []string{"create"}}},
		})
		f.create(&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: writer, Namespace: ns},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: writer},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: writer}},
		})
	}
	write := func(ns, name string) error {
		return f.as("system:serviceaccount:"+ns+":"+writer, nil).Create(ctx, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}})
	}
	// The binding is enforced once its own denial reaches a write in the
	// provider's namespace; RBAC may still be catching up before then.
	const missing = "no params found"
	deadline := time.Now().Add(20 * time.Second)
	for n := 0; ; n++ {
		err := write(providerNS, fmt.Sprintf("probe-%d", n))
		if err != nil && strings.Contains(err.Error(), missing) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("binding with a missing provider not enforced: last result %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, ns := range systemLeaseNamespaces {
		var err error
		for n := range 50 {
			if err = write(ns, fmt.Sprintf("heartbeat-%d", n)); err == nil ||
				strings.Contains(err.Error(), missing) {
				break
			}
			time.Sleep(100 * time.Millisecond) // RBAC for the new Role may lag.
		}
		if err != nil {
			t.Errorf("a Lease write in %s refused: %v", ns, err)
		}
	}

	// A provider cannot list a ServiceAccount in those namespaces, so the
	// policy never needs to hold a provider there.
	for _, ns := range systemLeaseNamespaces {
		err := f.admin.Create(ctx, &galacticv1alpha1.EdgeProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "in-" + ns},
			Spec: galacticv1alpha1.EdgeProviderSpec{
				ContractVersions: []string{galacticv1alpha1.GroupVersion.Version},
				Capabilities:     []galacticv1alpha1.EdgeCapability{{Name: socketAccess, Version: "v1"}},
				ServiceAccounts:  []galacticv1alpha1.ServiceAccountReference{{Namespace: ns, Name: writer}},
				Configuration:    galacticv1alpha1.ConfigurationKind{Group: "connect.example.com", Kind: "Config"},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "cannot be in kube-system or kube-node-lease") {
			t.Errorf("an EdgeProvider acting from %s: %v, want it refused", ns, err)
		}
	}
}
