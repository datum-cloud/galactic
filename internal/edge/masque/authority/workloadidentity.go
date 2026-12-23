// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
	"go.datum.net/galactic/internal/edge/masque/wake"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

// Ready condition reasons of a NetworkWorkloadIdentity, besides
// ReasonDisabled, ReasonInvalidSpec, ReasonVPCNotFound, ReasonVPCUnreadable,
// ReasonPrefixConflict and ReasonTrafficPolicyFailed, which mean what they
// mean for a MASQUEAuthorizedKey.
const (
	// ReasonApplied reports that the network's pool and configuration are
	// written in the cell.
	ReasonApplied = "Applied"
	// ReasonNotServed reports that no endpoint of the cell answers for any
	// of the configuration's audiences, so the cell holds nothing for it.
	ReasonNotServed = "NotServed"
	// ReasonNetworkMismatch reports that the VPC is not controlled by a
	// network context of the network the resource names: the network was
	// re-created, or the VPC belongs to another one.
	ReasonNetworkMismatch = "NetworkMismatch"
	// ReasonNetworkUnreadable reports that the authority may not read the
	// VPC's network context, or that the cell has no such kind.
	ReasonNetworkUnreadable = "NetworkUnreadable"
	// ReasonConfigurationRefused reports a configuration the gateway would
	// refuse. The configuration last written stays.
	ReasonConfigurationRefused = "ConfigurationRefused"
	// ReasonPoolConflict reports that a pool the authority didn't write
	// already serves the VPC in the cell, that a configuration of the VPC's
	// name exists and wasn't written by the authority, or that another
	// NetworkWorkloadIdentity took the VPC in this pass without holding its
	// pool yet. Retiring another resource doesn't clear the first two.
	ReasonPoolConflict = "PoolConflict"
	// ReasonVPCHeld reports that another NetworkWorkloadIdentity, present and
	// enabled, holds the VPC's pool and configuration, and that this one,
	// checked in full, ranges and the traffic policies it needs included,
	// takes them over once that one is disabled or deleted. A writer handing a
	// network over from one resource to another waits for it. Nothing written
	// later is checked in advance.
	ReasonVPCHeld = "VPCHeld"
)

// ManagedByWorkloadIdentity is LabelManagedBy's value on the pools and
// configurations the authority writes for NetworkWorkloadIdentities. It
// differs from ManagedBy, so nothing that handles the grants the authority
// issues ever selects them.
const ManagedByWorkloadIdentity = "masque-authority-workload-identity"

// LabelWorkloadIdentityProvider names the provider whose authority wrote a
// pool or configuration for a NetworkWorkloadIdentity, so the authority of
// one provider never takes or removes another's.
const LabelWorkloadIdentityProvider = annotationPrefix + "provider"

// AnnotationWorkloadIdentityOwner holds the UID of the NetworkWorkloadIdentity
// a pool or configuration the authority wrote belongs to.
const AnnotationWorkloadIdentityOwner = annotationPrefix + "workload-identity-owner"

// LabelNetworkUID is the label of a network context that holds the UID of its
// network in the control plane.
const LabelNetworkUID = "networking.datumapis.com/network-uid"

// networkContextGroupKind is the kind of the object that controls a tenant
// VPC and carries LabelNetworkUID.
var networkContextGroupKind = schema.GroupKind{Group: "networking.datumapis.com", Kind: "NetworkContext"}

// DefaultWorkloadIdentityResync is how often WorkloadIdentityController
// syncs without a watch event, for the changes it does not watch: the VPCs,
// network contexts and TrafficPolicies of tenant namespaces, and the ledgers.
const DefaultWorkloadIdentityResync = 30 * time.Second

// PoolName is the name of the pool EdgeService the authority writes for the
// VPC with UID vpcUID, in the VPC's namespace.
func PoolName(vpcUID string) string { return "workload-identity-" + vpcUID }

// poolConnector names the TrafficPolicies of the pool of the VPC with UID
// vpcUID, as PolicyName's connector.
func poolConnector(vpcUID string) string { return "wi-" + vpcUID }

// Fixed messages of the failures a NetworkWorkloadIdentity's status reports.
const (
	msgNetworkForbidden = "the authority is not allowed to read the VPC's network context, or the cell has none"
	msgNotOurs          = "an object of this name exists and was not written by the authority"
	msgPoolPolicyTaken  = "a traffic policy of the network's pool exists and was not written by the authority " +
		"for a NetworkWorkloadIdentity of this VPC; remove it to let the pool be written"
	msgPoolPolicyDeleting = "a traffic policy the network's pool needs is being deleted; the pool is written once " +
		"it is gone"
)

// errPolicyDeleting is a TrafficPolicy a pool needs that is being deleted.
var errPolicyDeleting = errors.New("the traffic policy is being deleted")

// WorkloadIdentityController makes each NetworkWorkloadIdentity of Namespace
// whose provider is Provider real in the cell: for the VPC it names, checked
// against the network UID its network context carries, it writes the
// network's pool EdgeService and its TrafficPolicies in the VPC's namespace,
// and the network's configuration in ConfigNamespace, which the provider's
// follower reads. It writes nothing for a network no endpoint of the cell
// serves. Each sync also deletes the pools, TrafficPolicies and
// configurations it wrote that no present, enabled resource needs, as
// AuthorizedKeyController does with its records. It reports what it wrote in
// each resource's status. Client must read without a cache.
type WorkloadIdentityController struct {
	Client    client.Client
	Namespace string
	Provider  string
	Cell      string
	// ConfigNamespace holds the networks' configurations; empty means
	// tokenauth.DefaultConfigNamespace.
	ConfigNamespace string
	// Resync is how often Run syncs without a watch event; zero means
	// DefaultWorkloadIdentityResync.
	Resync time.Duration
	Log    *slog.Logger
	// Retry is the wait before a failed sync is retried. Zero means
	// wake.DefaultBackoff.
	Retry wake.Backoff
}

func (c *WorkloadIdentityController) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

func (c *WorkloadIdentityController) configNamespace() string {
	if c.ConfigNamespace != "" {
		return c.ConfigNamespace
	}
	return tokenauth.DefaultConfigNamespace
}

// keys is an AuthorizedKeyController on the same cluster, for the range
// checks and TrafficPolicy writes the two controllers share.
func (c *WorkloadIdentityController) keys() *AuthorizedKeyController {
	return &AuthorizedKeyController{Client: c.Client, Namespace: c.Namespace, Provider: c.Provider, Cell: c.Cell,
		Log: c.Log, waitOnDeletingPolicies: true}
}

// Run syncs when a watch of the resources, the endpoints, the grant records,
// the pools or the configurations reports a change, after a failed sync has
// waited out its backoff, and every Resync. Client must be able to watch.
func (c *WorkloadIdentityController) Run(ctx context.Context) {
	watcher, ok := c.Client.(client.WithWatch)
	if !ok {
		panic("authority: WorkloadIdentityController.Client cannot watch")
	}
	resync := c.Resync
	if resync <= 0 {
		resync = DefaultWorkloadIdentityResync
	}
	trigger := wake.NewTrigger()
	in := client.InNamespace(c.Namespace)
	set := wake.NewSet(watcher, trigger.Fire,
		&wake.Watch{List: &galacticv1alpha1.NetworkWorkloadIdentityList{}, Options: []client.ListOption{in},
			IgnoreStatus: true},
		&wake.Watch{List: &galacticv1alpha1.MASQUEEndpointList{}, Options: []client.ListOption{in}, IgnoreStatus: true},
		&wake.Watch{List: &corev1.SecretList{}, Options: []client.ListOption{in, client.MatchingLabels{LabelGrant: yes}}},
		&wake.Watch{List: &galacticv1alpha1.EdgeServiceList{},
			Options: []client.ListOption{client.MatchingLabels{tokenauth.LabelKey: tokenauth.LabelPool}}},
		&wake.Watch{List: &corev1.ConfigMapList{}, Options: []client.ListOption{client.InNamespace(c.configNamespace()),
			client.MatchingLabels{tokenauth.LabelKey: tokenauth.LabelConfig}}},
	)
	set.Start(ctx)
	var last time.Time
	(&wake.Loop{Trigger: trigger, Backoff: c.Retry, Deadline: func() time.Time { return last.Add(resync) },
		Pass: func(ctx context.Context) error {
			last = time.Now()
			ctx, cancel := context.WithTimeout(ctx, syncTimeout)
			defer cancel()
			// A kind whose CRD was missing at start is watched once it exists.
			set.Reopen()
			err := c.Sync(ctx)
			// A cell without the NetworkWorkloadIdentity API has nothing to sync.
			if err != nil && ctx.Err() == nil && !meta.IsNoMatchError(err) {
				c.log().Warn("workload identity sync failed", "error", err)
			}
			return err
		}}).Run(ctx)
}

// wiOutcome is what one resource's reconcile decided.
type wiOutcome struct {
	// keep names the pools ("namespace/name") and configurations (name) the
	// resource still needs.
	keepPools, keepConfigs []string
	// report is false when the resource is not this controller's to report.
	report         bool
	ready          bool
	reason, detail string
	vpcUID         string
	cfg            *workloadidentity.Config
	err            error
	// failed is set for a failure the sync retries but reports: only the
	// Ready condition changes, and the rest of the status stays.
	failed bool
}

// wiState is what one Sync read, shared by its reconciles.
type wiState struct {
	hosts   map[string]bool
	pools   []galacticv1alpha1.EdgeService
	configs map[string]*corev1.ConfigMap
	records map[string]*Record
	held    *heldRanges
	// claimed holds, by VPC UID, the resource that holds each VPC this sync.
	claimed map[string]string
	// live names, by UID, each present and enabled resource of the provider:
	// a pool or configuration one of them owns is never taken over.
	live map[string]string
	// named holds, by UID, the VPC ("namespace/name") each resource of the
	// provider names, in any state: the independent record of who may own the
	// TrafficPolicies of a VPC's pool.
	named map[string]string
}

// Sync reconciles every NetworkWorkloadIdentity of the namespace and deletes
// the pools, TrafficPolicies and configurations that none needs.
func (c *WorkloadIdentityController) Sync(ctx context.Context) error {
	if c.Cell == "" || c.Provider == "" {
		return errors.New("cell and provider are required")
	}
	var list galacticv1alpha1.NetworkWorkloadIdentityList
	if err := c.Client.List(ctx, &list, client.InNamespace(c.Namespace)); err != nil {
		return fmt.Errorf("list network workload identities: %w", err)
	}
	st, err := c.read(ctx)
	if err != nil {
		return err
	}
	for i := range list.Items {
		w := &list.Items[i]
		if w.Spec.ProviderRef.Name != c.Provider {
			continue
		}
		st.named[string(w.UID)] = w.Spec.VPCRef.Namespace + "/" + w.Spec.VPCRef.Name
		if w.Spec.Enabled && w.DeletionTimestamp.IsZero() {
			st.live[string(w.UID)] = w.Name
		}
	}
	// The earliest resource takes a VPC another one also names, unless the
	// other already holds it (heldByAnother).
	slices.SortStableFunc(list.Items, func(a, b galacticv1alpha1.NetworkWorkloadIdentity) int {
		if d := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	keepPools, keepConfigs := map[string]bool{}, map[string]bool{}
	outcomes := make([]wiOutcome, len(list.Items))
	var errs []error
	for i := range list.Items {
		out := c.reconcile(ctx, &list.Items[i], st)
		for _, k := range out.keepPools {
			keepPools[k] = true
		}
		for _, k := range out.keepConfigs {
			keepConfigs[k] = true
		}
		if out.err != nil {
			errs = append(errs, fmt.Errorf("network workload identity %s: %w", list.Items[i].Name, out.err))
		}
		outcomes[i] = out
	}
	left := c.sweep(ctx, st, keepPools, keepConfigs, &errs)
	for i := range list.Items {
		w, out := &list.Items[i], outcomes[i]
		if !out.report {
			continue
		}
		if !out.ready && left[string(w.UID)] {
			// It holds nothing only once what it had is gone.
			continue
		}
		if err := c.report(ctx, w, out); err != nil {
			errs = append(errs, fmt.Errorf("status of network workload identity %s: %w", w.Name, err))
		}
	}
	return errors.Join(errs...)
}

// read lists what every reconcile of a Sync needs.
func (c *WorkloadIdentityController) read(ctx context.Context) (*wiState, error) {
	st := &wiState{hosts: map[string]bool{}, configs: map[string]*corev1.ConfigMap{}, claimed: map[string]string{},
		live: map[string]string{}, named: map[string]string{}}
	var endpoints galacticv1alpha1.MASQUEEndpointList
	if err := c.Client.List(ctx, &endpoints, client.InNamespace(c.Namespace)); err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	for _, e := range endpoints.Items {
		if e.Spec.Provider == c.Provider && e.Spec.Enabled && e.DeletionTimestamp.IsZero() {
			st.hosts[strings.ToLower(e.Spec.Hostname)] = true
		}
	}
	var err error
	if st.pools, err = workloadPools(ctx, c.Client); err != nil {
		return nil, err
	}
	var configs corev1.ConfigMapList
	if err := c.Client.List(ctx, &configs, client.InNamespace(c.configNamespace()),
		client.MatchingLabels{tokenauth.LabelKey: tokenauth.LabelConfig}); err != nil {
		return nil, fmt.Errorf("list configurations: %w", err)
	}
	for i := range configs.Items {
		st.configs[configs.Items[i].Name] = &configs.Items[i]
	}
	// What else holds ranges in the VPCs: the authorized keys' records and
	// the ledgers, as AuthorizedKeyController sees them.
	keys := c.keys()
	var secrets corev1.SecretList
	if err := c.Client.List(ctx, &secrets, client.InNamespace(c.Namespace),
		client.MatchingLabels{LabelGrant: yes}); err != nil {
		return nil, fmt.Errorf("list grant records: %w", err)
	}
	records, _, foreign := keys.splitRecords(secrets.Items)
	st.records = records
	st.held = &heldRanges{live: map[string]bool{}, foreign: foreign}
	var authorized galacticv1alpha1.MASQUEAuthorizedKeyList
	switch err := c.Client.List(ctx, &authorized, client.InNamespace(c.Namespace)); {
	case err != nil && !meta.IsNoMatchError(err):
		return nil, fmt.Errorf("list authorized keys: %w", err)
	case err == nil:
		for i := range authorized.Items {
			if authorized.Items[i].Spec.Enabled && authorized.Items[i].DeletionTimestamp.IsZero() {
				st.held.live[string(authorized.Items[i].UID)] = true
			}
		}
	}
	st.held.ledgers, st.held.unread, st.held.err = keys.vpcLedgers(ctx)
	return st, nil
}

// owned returns the pools and configurations w's UID owns, which a resource
// that fails or is refused for now keeps.
func (st *wiState) owned(w *galacticv1alpha1.NetworkWorkloadIdentity, provider string) ([]string, []string) {
	var pools, configs []string
	for i := range st.pools {
		if ours(&st.pools[i], provider) && st.pools[i].Annotations[AnnotationWorkloadIdentityOwner] == string(w.UID) {
			pools = append(pools, st.pools[i].Namespace+"/"+st.pools[i].Name)
		}
	}
	for name, cm := range st.configs {
		if ours(cm, provider) && cm.Annotations[AnnotationWorkloadIdentityOwner] == string(w.UID) {
			configs = append(configs, name)
		}
	}
	return pools, configs
}

// ours reports whether the authority of provider wrote obj for a
// NetworkWorkloadIdentity.
func ours(obj client.Object, provider string) bool {
	return obj.GetLabels()[LabelManagedBy] == ManagedByWorkloadIdentity &&
		obj.GetLabels()[LabelWorkloadIdentityProvider] == provider &&
		obj.GetAnnotations()[AnnotationWorkloadIdentityOwner] != ""
}

func wiRefused(reason, detail string) wiOutcome {
	return wiOutcome{report: true, reason: reason, detail: detail}
}

// reconcile writes w's pool, TrafficPolicies and configuration, and returns
// what it decided.
func (c *WorkloadIdentityController) reconcile(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	st *wiState) wiOutcome {
	kept := func(out wiOutcome) wiOutcome {
		out.keepPools, out.keepConfigs = st.owned(w, c.Provider)
		return out
	}
	transient := func(err error) wiOutcome { return kept(wiOutcome{err: err}) }
	failed := func(reason, detail string, err error) wiOutcome {
		return kept(wiOutcome{report: true, failed: true, reason: reason, detail: detail, err: err})
	}
	switch {
	case w.Spec.ProviderRef.Name != c.Provider:
		// The authority of its provider reports it.
		return wiOutcome{}
	case !w.Spec.Enabled || !w.DeletionTimestamp.IsZero():
		return wiRefused(ReasonDisabled, "the network's workload identity is disabled")
	}
	var vpc cloudv1alpha1.VPC
	switch err := c.Client.Get(ctx, client.ObjectKey{Namespace: w.Spec.VPCRef.Namespace, Name: w.Spec.VPCRef.Name},
		&vpc); {
	case apierrors.IsNotFound(err):
		return wiRefused(ReasonVPCNotFound, "VPC "+w.Spec.VPCRef.Namespace+"/"+w.Spec.VPCRef.Name+" does not exist")
	case denied(err):
		return failed(ReasonVPCUnreadable, msgVPCForbidden, err)
	case err != nil:
		return transient(err)
	case !vpc.DeletionTimestamp.IsZero():
		return wiRefused(ReasonVPCNotFound, "the VPC is being deleted")
	}
	vpcUID := string(vpc.UID)
	switch detail, err := c.checkNetwork(ctx, &vpc, w.Spec.NetworkUID); {
	case err != nil && (denied(err) || meta.IsNoMatchError(err)):
		return failed(ReasonNetworkUnreadable, msgNetworkForbidden, err)
	case err != nil:
		return transient(err)
	case detail != "":
		return wiRefused(ReasonNetworkMismatch, detail)
	}
	data, cfg, err := workloadidentity.LoadWithNetwork([]byte(w.Spec.Configuration),
		workloadidentity.NetworkRef{Namespace: vpc.Namespace, Name: vpc.Name, UID: vpcUID})
	if err != nil {
		// The configuration last written stays.
		return kept(wiRefused(ReasonConfigurationRefused, err.Error()))
	}
	if !c.served(cfg, st.hosts) {
		return wiRefused(ReasonNotServed, "no endpoint of this cell answers for the configuration's audiences")
	}
	name := tokenauth.ConfigMapName(vpcUID)
	cm := st.configs[name]
	existing, conflict := st.pool(&vpc, c.Provider)
	ranges, note, refusal := st.settleRanges(w, &vpc, c.Provider, existing, cm)
	if refusal != nil && ranges == nil {
		return kept(*refusal)
	}
	if conflict != "" {
		return wiRefused(ReasonPoolConflict, conflict)
	}
	if cm != nil && !ours(cm, c.Provider) {
		return wiRefused(ReasonPoolConflict, "configuration "+name+": "+msgNotOurs)
	}
	// The policies it needs are checked, reading only, before it waits on a
	// holder or claims the VPC: a successor a policy blocks never reports
	// VPCHeld, which a writer takes as its cue to retire the holder, and never
	// claims the VPC from a resource that could finish.
	owners := st.policyOwners(&vpc)
	if out, stop := c.policyCheck(ctx, w, &vpc, owners, st); stop {
		return out
	}
	if live := st.heldByAnother(string(w.UID), existing, cm); live != "" {
		return wiRefused(ReasonVPCHeld, "NetworkWorkloadIdentity "+live+
			" holds the VPC; this one takes it over once that one is disabled or deleted")
	}
	if holder := st.claimed[vpcUID]; holder != "" {
		return wiRefused(ReasonPoolConflict, "NetworkWorkloadIdentity "+holder+" already serves the VPC")
	}
	st.claimed[vpcUID] = w.Name
	if err := beingDeleted(existing, cm); err != nil {
		return transient(err)
	}
	refs, err := c.policies(ctx, w, &vpc, existing, owners)
	if err != nil {
		if detail := wiPolicyFailure(err); detail != "" {
			return failed(ReasonTrafficPolicyFailed, detail, err)
		}
		return transient(err)
	}
	if err := c.writePool(ctx, w, &vpc, existing, ranges, refs); err != nil {
		return transient(err)
	}
	if err := c.writeConfig(ctx, w, cm, name, data); err != nil {
		return transient(err)
	}
	out := wiOutcome{report: true, ready: true, reason: ReasonApplied,
		detail: fmt.Sprintf("revision %d is written for VPC %s", cfg.Revision, vpc.Namespace+"/"+vpc.Name) + note}
	if refusal != nil {
		out = *refusal
	}
	out.keepPools, out.keepConfigs = []string{vpc.Namespace + "/" + PoolName(vpcUID)}, []string{name}
	out.vpcUID, out.cfg = vpcUID, cfg
	return out
}

// settleRanges returns the ranges w's pool gets in vpc, whose pool is existing
// and configuration cm: those w asks for, or, when they are refused, those of
// the pool w already holds, beside the refusal to report. The ranges are nil
// when they are refused and w holds no pool. note names what overlaps a pool
// that is already written.
func (st *wiState) settleRanges(w *galacticv1alpha1.NetworkWorkloadIdentity, vpc *cloudv1alpha1.VPC, provider string,
	existing *galacticv1alpha1.EdgeService, cm *corev1.ConfigMap) (ranges *Assignment, note string, refusal *wiOutcome) {
	asked, err := parsePool(&w.Spec.Pool, vpc.Spec.Networks)
	if err != nil {
		out := wiRefused(ReasonInvalidSpec, "invalid pool: "+err.Error())
		refusal = &out
	} else if note, refusal = st.judgeRanges(existing, string(vpc.UID), asked); refusal == nil {
		return asked, note, nil
	}
	// The rest of w may take access away, so it doesn't wait for its ranges.
	if !holdsBoth(w, provider, existing, cm) {
		return nil, "", refusal
	}
	return poolRanges(existing), "", refusal
}

// holdsBoth reports whether w wrote both pool and cm, and neither is being
// deleted.
func holdsBoth(w *galacticv1alpha1.NetworkWorkloadIdentity, provider string, pool *galacticv1alpha1.EdgeService,
	cm *corev1.ConfigMap) bool {
	return pool != nil && cm != nil && ours(cm, provider) && beingDeleted(pool, cm) == nil &&
		pool.Annotations[AnnotationWorkloadIdentityOwner] == string(w.UID) &&
		cm.Annotations[AnnotationWorkloadIdentityOwner] == string(w.UID)
}

// judgeRanges says why a pool of ranges can't be written for the VPC with UID
// vpcUID, whose pool is existing, or returns no refusal. It never refuses a
// pool already written with these ranges, and note then names what overlaps
// it. The refusal is an error when what else holds ranges could not be read.
func (st *wiState) judgeRanges(existing *galacticv1alpha1.EdgeService, vpcUID string, ranges *Assignment) (
	note string, refusal *wiOutcome) {
	// A written pool held its ranges first. What comes to overlap it never
	// holds back a change of its settings, which may take access away.
	written := sameAssignment(poolRanges(existing), ranges)
	if st.held.err != nil {
		if written {
			return "", nil
		}
		return "", &wiOutcome{err: st.held.err}
	}
	switch holder := st.held.holder(&Record{VPC: VPCRef{UID: vpcUID}, Assigned: ranges}, "", st.records); {
	case holder == "":
		return "", nil
	case written:
		return "; its pool, written first, overlaps the ranges of " + holder, nil
	default:
		out := wiRefused(ReasonPrefixConflict, "the pool overlaps the ranges of "+holder)
		return "", &out
	}
}

// heldByAnother names the present, enabled resource other than the one with
// UID uid that owns pool or cm, or returns "". A resource keeps the pool and
// configuration it wrote while it is enabled, even in a pass that refuses its
// own configuration or ends before it reaches them, as on a failed read, so
// another resource for the same VPC never takes them over and the two never
// write in turn. A holder refused without keeping them, as when no endpoint
// of the cell serves it, has them removed in that pass while the other is
// still refused, so the other writes its own on the next pass: a gap of one
// pass, only with two resources for one VPC, whose holder served nothing.
func (st *wiState) heldByAnother(uid string, pool *galacticv1alpha1.EdgeService, cm *corev1.ConfigMap) string {
	var owners []string
	if pool != nil {
		owners = append(owners, pool.Annotations[AnnotationWorkloadIdentityOwner])
	}
	if cm != nil {
		owners = append(owners, cm.Annotations[AnnotationWorkloadIdentityOwner])
	}
	for _, owner := range owners {
		if live := st.live[owner]; owner != uid && live != "" {
			return live
		}
	}
	return ""
}

// policyOwners returns the UIDs that may own the TrafficPolicies of vpc's
// pool: every resource of the provider that names vpc, present in any state,
// so a policy left behind by one disabled after a failed write is taken over.
// A policy's own owner annotation proves nothing on its own, since whoever can
// write TrafficPolicies in the VPC's namespace can set it; a policy naming any
// other owner is never adopted, changed or deleted, and blocks the pool until
// an operator removes it.
func (st *wiState) policyOwners(vpc *cloudv1alpha1.VPC) []string {
	var owners []string
	for uid, named := range st.named {
		if named == vpc.Namespace+"/"+vpc.Name {
			owners = append(owners, uid)
		}
	}
	slices.Sort(owners)
	return owners
}

// policyCheck reads the TrafficPolicies w needs, before w waits on a holder or
// claims the VPC, and returns the outcome that stops it there, and true, or
// false when none does.
func (c *WorkloadIdentityController) policyCheck(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	vpc *cloudv1alpha1.VPC, owners []string, st *wiState) (wiOutcome, bool) {
	block, err := c.policyBlocker(ctx, w, vpc, owners)
	var out wiOutcome
	switch {
	case err != nil && denied(err):
		out = wiOutcome{report: true, failed: true, reason: ReasonTrafficPolicyFailed, detail: msgPolicyForbidden,
			err: err}
	case err != nil:
		out = wiOutcome{err: err}
	case block != nil:
		// Reported and retried, never a bare error: a VPCHeld reported earlier
		// must not stay visible while the policy blocks the pool.
		out = wiOutcome{report: true, failed: true, reason: ReasonTrafficPolicyFailed, detail: block.detail,
			err: fmt.Errorf("traffic policy %s: %w", block.name, block.cause)}
	default:
		return wiOutcome{}, false
	}
	// Like any failure, it keeps what w wrote.
	out.keepPools, out.keepConfigs = st.owned(w, c.Provider)
	return out, true
}

// beingDeleted returns an error naming pool or cm when either is being
// deleted, as after a replacement or a disabling. Neither is then written to
// or reported as written, and nothing else is written before both are gone,
// so the cell never holds one of them without the other: both are written
// again on a later pass.
func beingDeleted(pool *galacticv1alpha1.EdgeService, cm *corev1.ConfigMap) error {
	if pool != nil && !pool.DeletionTimestamp.IsZero() {
		return fmt.Errorf("pool %s/%s is still being deleted", pool.Namespace, pool.Name)
	}
	if cm != nil && !cm.DeletionTimestamp.IsZero() {
		return fmt.Errorf("configuration %s is still being deleted", cm.Name)
	}
	return nil
}

// wiPolicyFailure is policyFailure for a pool's TrafficPolicies: one the
// write itself finds being deleted, after policyBlocker read it live, waits
// like one policyBlocker finds.
func wiPolicyFailure(err error) string {
	if errors.Is(err, errPolicyDeleting) {
		return msgPoolPolicyDeleting
	}
	return policyFailure(err)
}

// policyBlock is a TrafficPolicy that stops a pool from being written.
type policyBlock struct {
	name, detail string
	cause        error
}

// policyBlocker returns a TrafficPolicy of vpc's pool that w's rules need and
// that is being deleted, or that the authority did not write for one of
// owners, or nil. It only reads: a policy the pool doesn't need is never
// written by w, so it doesn't block it. A policy being deleted is never
// reused: a pool naming it would name a missing policy once it is gone.
func (c *WorkloadIdentityController) policyBlocker(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	vpc *cloudv1alpha1.VPC, owners []string) (*policyBlock, error) {
	if w.Spec.TrafficPolicy == nil {
		return nil, nil
	}
	connector := poolConnector(string(vpc.UID))
	for _, direction := range []string{policyIngress, policyEgress} {
		if (direction == policyIngress && w.Spec.TrafficPolicy.Ingress == nil) ||
			(direction == policyEgress && w.Spec.TrafficPolicy.Egress == nil) {
			continue
		}
		var p galacticv1alpha1.TrafficPolicy
		name := PolicyName(connector, direction)
		switch err := c.Client.Get(ctx, client.ObjectKey{Namespace: vpc.Namespace, Name: name}, &p); {
		case apierrors.IsNotFound(err):
		case err != nil:
			return nil, fmt.Errorf("read traffic policy %s/%s: %w", vpc.Namespace, name, err)
		case !p.DeletionTimestamp.IsZero():
			return &policyBlock{name: vpc.Namespace + "/" + name, detail: msgPoolPolicyDeleting,
				cause: errPolicyDeleting}, nil
		case !written(&p, connector, owners):
			return &policyBlock{name: vpc.Namespace + "/" + name, detail: msgPoolPolicyTaken, cause: errPolicyTaken},
				nil
		}
	}
	return nil, nil
}

// checkNetwork returns why vpc does not belong to the network with UID
// networkUID, or "" when it does: its controller must be a network context
// labelled with that UID.
func (c *WorkloadIdentityController) checkNetwork(ctx context.Context, vpc *cloudv1alpha1.VPC,
	networkUID string) (string, error) {
	owner := metav1.GetControllerOf(vpc)
	if owner == nil {
		return "the VPC has no network context", nil
	}
	gv, err := schema.ParseGroupVersion(owner.APIVersion)
	if err != nil || gv.Group != networkContextGroupKind.Group || owner.Kind != networkContextGroupKind.Kind {
		return "the VPC is not controlled by a network context", nil
	}
	nc := &metav1.PartialObjectMetadata{}
	nc.SetGroupVersionKind(gv.WithKind(owner.Kind))
	switch err := c.Client.Get(ctx, client.ObjectKey{Namespace: vpc.Namespace, Name: owner.Name}, nc); {
	case apierrors.IsNotFound(err):
		return "the VPC's network context does not exist", nil
	case err != nil:
		return "", err
	case nc.UID != owner.UID:
		return "the VPC's network context was replaced", nil
	case nc.Labels[LabelNetworkUID] != networkUID:
		return "the VPC belongs to another network, or another incarnation of the network", nil
	}
	return "", nil
}

// served reports whether an endpoint of the cell answers for one of cfg's
// audiences.
func (c *WorkloadIdentityController) served(cfg *workloadidentity.Config, hosts map[string]bool) bool {
	for _, audience := range cfg.Audiences {
		if u, err := url.Parse(audience); err == nil && hosts[strings.ToLower(u.Hostname())] {
			return true
		}
	}
	return false
}

// parsePool parses p, whose ranges must lie inside one of networks and apart
// from each other.
func parsePool(p *galacticv1alpha1.NetworkWorkloadIdentityPool,
	networks []cloudv1alpha1.Network) (*Assignment, error) {
	prefix, err := netip.ParsePrefix(p.Prefix)
	if err != nil || !prefix.Addr().Is6() || prefix != prefix.Masked() || prefix.Bits() > 96 {
		return nil, fmt.Errorf("prefix %q is not a masked IPv6 prefix of /96 or shorter",
			p.Prefix)
	}
	pool, err := netip.ParsePrefix(p.ClientPool)
	if err != nil || !pool.Addr().Is6() || pool != pool.Masked() {
		return nil, fmt.Errorf("clientPool %q is not a masked IPv6 prefix", p.ClientPool)
	}
	if prefix.Overlaps(pool) {
		return nil, errors.New("prefix and clientPool overlap")
	}
	for _, r := range []netip.Prefix{prefix, pool} {
		if !inNetworks(networks, r) {
			return nil, fmt.Errorf("range %s is outside the VPC's networks", r)
		}
	}
	return &Assignment{Prefix: prefix, Pool: pool}, nil
}

// workloadPools lists the workload identity pools opts select, those an
// operator applied included.
func workloadPools(ctx context.Context, c client.Client, opts ...client.ListOption) (
	[]galacticv1alpha1.EdgeService, error) {
	var pools galacticv1alpha1.EdgeServiceList
	if err := c.List(ctx, &pools,
		append(opts, client.MatchingLabels{tokenauth.LabelKey: tokenauth.LabelPool})...); err != nil {
		return nil, fmt.Errorf("list workload identity pools: %w", err)
	}
	return pools.Items, nil
}

// poolRanges returns the ranges of a pool the authority writes, or nil when
// pool is nil or doesn't grant one prefix and a client pool.
func poolRanges(pool *galacticv1alpha1.EdgeService) *Assignment {
	if pool == nil || len(pool.Spec.Prefixes) != 1 {
		return nil
	}
	prefix, err := netip.ParsePrefix(pool.Spec.Prefixes[0])
	if err != nil {
		return nil
	}
	clients, err := netip.ParsePrefix(pool.Spec.ClientPool)
	if err != nil {
		return nil
	}
	return &Assignment{Prefix: prefix, Pool: clients}
}

// pool returns the authority's pool for vpc, if it exists, or why vpc's pool
// is taken: the provider's follower holds the first pool it sees for a VPC
// and refuses another.
func (st *wiState) pool(vpc *cloudv1alpha1.VPC, provider string) (*galacticv1alpha1.EdgeService, string) {
	var existing *galacticv1alpha1.EdgeService
	for i := range st.pools {
		p := &st.pools[i]
		if p.Namespace != vpc.Namespace || p.Spec.ProviderRef.Name != provider || p.Spec.VPCRef.UID != string(vpc.UID) {
			continue
		}
		if p.Name != PoolName(string(vpc.UID)) || !ours(p, provider) {
			return nil, "pool " + p.Namespace + "/" + p.Name + " already serves the VPC, and was not written by the authority"
		}
		existing = p
	}
	return existing, ""
}

// poolRecord is the record whose connector and owner name the
// TrafficPolicies of vpc's pool, for the writer AuthorizedKeyController uses.
func poolRecord(vpc *cloudv1alpha1.VPC, owner string, policies *galacticv1alpha1.TrafficPolicyBindingSpec) *Record {
	return &Record{Connector: poolConnector(string(vpc.UID)), Owner: owner, TrafficPolicy: policies,
		VPC: VPCRef{Namespace: vpc.Namespace, Name: vpc.Name, UID: string(vpc.UID)}}
}

// policies writes w's traffic rules as the TrafficPolicies of vpc's pool and
// returns the references the pool carries, as policies does for a key.
func (c *WorkloadIdentityController) policies(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	vpc *cloudv1alpha1.VPC, existing *galacticv1alpha1.EdgeService,
	owners []string) (*galacticv1alpha1.TrafficPolicyBindingSpec, error) {
	var ingress, egress *galacticv1alpha1.TrafficPolicySpec
	if w.Spec.TrafficPolicy != nil {
		ingress, egress = w.Spec.TrafficPolicy.Ingress, w.Spec.TrafficPolicy.Egress
	}
	r := poolRecord(vpc, string(w.UID), nil)
	var had galacticv1alpha1.TrafficPolicyBindingSpec
	if existing != nil && existing.Spec.TrafficPolicy != nil {
		had = *existing.Spec.TrafficPolicy
	}
	// owners are policyOwners': the policies of this VPC's pool are taken over
	// from any resource that names the VPC, as when a replacement's create
	// failed and its resource was then disabled. reconcile calls this only
	// once no other present, enabled resource holds the VPC.
	keys := c.keys()
	var refs galacticv1alpha1.TrafficPolicyBindingSpec
	var err error
	if refs.IngressPolicyRef, err = keys.policy(ctx, r, policyIngress, ingress, had.IngressPolicyRef != nil,
		owners); err != nil {
		return nil, err
	}
	if refs.EgressPolicyRef, err = keys.policy(ctx, r, policyEgress, egress, had.EgressPolicyRef != nil,
		owners); err != nil {
		return nil, err
	}
	if refs.IngressPolicyRef == nil && refs.EgressPolicyRef == nil {
		return nil, nil
	}
	return &refs, nil
}

// writePool creates vpc's pool for w, or updates existing when it differs.
func (c *WorkloadIdentityController) writePool(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	vpc *cloudv1alpha1.VPC, existing *galacticv1alpha1.EdgeService, ranges *Assignment,
	refs *galacticv1alpha1.TrafficPolicyBindingSpec) error {
	spec := galacticv1alpha1.EdgeServiceSpec{
		ProviderRef:   galacticv1alpha1.EdgeProviderReference{Name: c.Provider},
		VPCRef:        galacticv1alpha1.EdgeVPCReference{Name: vpc.Name, UID: string(vpc.UID)},
		Capabilities:  []string{packetAccess, prefixReachability},
		Prefixes:      []string{ranges.Prefix.String()},
		ClientPool:    ranges.Pool.String(),
		TrafficPolicy: refs,
	}
	labels := map[string]string{tokenauth.LabelKey: tokenauth.LabelPool, LabelManagedBy: ManagedByWorkloadIdentity,
		LabelWorkloadIdentityProvider: c.Provider}
	annotations := map[string]string{AnnotationWorkloadIdentityOwner: string(w.UID)}
	if existing != nil && existing.Spec.ClientPool != spec.ClientPool {
		// An EdgeService's client pool can't change once set, so the pool is
		// replaced. Its attachments drain as core releases them, and clients
		// must reconnect to the new one. Should the old pool still exist, the
		// new one is written on a later pass.
		if err := c.Client.Delete(ctx, existing, client.Preconditions{UID: &existing.UID,
			ResourceVersion: &existing.ResourceVersion}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("replace pool %s/%s: %w", existing.Namespace, existing.Name, err)
		}
		c.log().Info("workload identity pool removed for a new client pool", "pool",
			existing.Namespace+"/"+existing.Name, "networkWorkloadIdentity", w.Name)
		existing = nil
	}
	if existing == nil {
		p := &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Namespace: vpc.Namespace,
			Name: PoolName(string(vpc.UID)), Labels: labels, Annotations: annotations}, Spec: spec}
		if err := c.Client.Create(ctx, p); err != nil {
			return fmt.Errorf("create pool %s/%s: %w", p.Namespace, p.Name, err)
		}
		c.log().Info("workload identity pool written", "pool", p.Namespace+"/"+p.Name, "prefix", ranges.Prefix,
			"networkWorkloadIdentity", w.Name)
		return nil
	}
	if equality.Semantic.DeepEqual(existing.Spec, spec) &&
		existing.Annotations[AnnotationWorkloadIdentityOwner] == string(w.UID) {
		return nil
	}
	p := existing.DeepCopy()
	p.Spec = spec
	p.Annotations[AnnotationWorkloadIdentityOwner] = string(w.UID)
	if err := c.Client.Update(ctx, p); err != nil {
		return fmt.Errorf("update pool %s/%s: %w", p.Namespace, p.Name, err)
	}
	c.log().Info("workload identity pool updated", "pool", p.Namespace+"/"+p.Name, "prefix", ranges.Prefix,
		"networkWorkloadIdentity", w.Name)
	return nil
}

// writeConfig creates the configuration name for w, or updates existing when
// it differs.
func (c *WorkloadIdentityController) writeConfig(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	existing *corev1.ConfigMap, name string, data []byte) error {
	if existing == nil {
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: c.configNamespace(), Name: name,
				Labels: map[string]string{tokenauth.LabelKey: tokenauth.LabelConfig,
					LabelManagedBy: ManagedByWorkloadIdentity, LabelWorkloadIdentityProvider: c.Provider},
				Annotations: map[string]string{AnnotationWorkloadIdentityOwner: string(w.UID)}},
			Data: map[string]string{tokenauth.ConfigKey: string(data)},
		}
		if err := c.Client.Create(ctx, cm); err != nil {
			return fmt.Errorf("create configuration %s: %w", name, err)
		}
		return nil
	}
	if existing.Data[tokenauth.ConfigKey] == string(data) &&
		existing.Annotations[AnnotationWorkloadIdentityOwner] == string(w.UID) {
		return nil
	}
	cm := existing.DeepCopy()
	cm.Data = map[string]string{tokenauth.ConfigKey: string(data)}
	cm.Annotations[AnnotationWorkloadIdentityOwner] = string(w.UID)
	if err := c.Client.Update(ctx, cm); err != nil {
		return fmt.Errorf("update configuration %s: %w", name, err)
	}
	return nil
}

// sweep deletes the pools, with their TrafficPolicies, and the
// configurations the authority wrote that no resource kept, each conditioned
// on the UID and resourceVersion read. It returns the owners whose pools or
// configurations aren't gone yet: a deletion failed, waits on finalizers, or
// was already under way.
func (c *WorkloadIdentityController) sweep(ctx context.Context, st *wiState, keepPools, keepConfigs map[string]bool,
	errs *[]error) map[string]bool {
	left := map[string]bool{}
	// Configurations go first, so the follower never holds a configuration
	// whose pool is gone.
	for name, cm := range st.configs {
		if !ours(cm, c.Provider) || keepConfigs[name] {
			continue
		}
		owner := cm.Annotations[AnnotationWorkloadIdentityOwner]
		if !cm.DeletionTimestamp.IsZero() {
			left[owner] = true
			continue
		}
		if err := c.Client.Delete(ctx, cm, client.Preconditions{UID: &cm.UID,
			ResourceVersion: &cm.ResourceVersion}); err != nil && !apierrors.IsNotFound(err) {
			*errs = append(*errs, fmt.Errorf("delete configuration %s: %w", name, err))
			left[owner] = true
			continue
		}
		left[owner] = left[owner] || len(cm.Finalizers) > 0
		c.log().Info("workload identity configuration removed", "configuration", name)
	}
	for i := range st.pools {
		p := &st.pools[i]
		if !ours(p, c.Provider) || keepPools[p.Namespace+"/"+p.Name] {
			continue
		}
		owner := p.Annotations[AnnotationWorkloadIdentityOwner]
		if !p.DeletionTimestamp.IsZero() {
			left[owner] = true
			continue
		}
		if err := c.Client.Delete(ctx, p, client.Preconditions{UID: &p.UID,
			ResourceVersion: &p.ResourceVersion}); err != nil && !apierrors.IsNotFound(err) {
			*errs = append(*errs, fmt.Errorf("delete pool %s/%s: %w", p.Namespace, p.Name, err))
			left[owner] = true
			continue
		}
		left[owner] = left[owner] || len(p.Finalizers) > 0
		vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: p.Spec.VPCRef.Name,
			UID: types.UID(p.Spec.VPCRef.UID)}}
		c.keys().dropPolicies(ctx, poolRecord(vpc, owner, p.Spec.TrafficPolicy))
		c.log().Info("workload identity pool removed", "pool", p.Namespace+"/"+p.Name)
	}
	return left
}

// report writes out into w's status when it changed. A failed outcome
// changes only the Ready condition, at w's generation. A refusal that keeps
// nothing clears what the status says was written: Sync reports one only once
// what w held is gone. The write carries the resourceVersion Sync read, so a
// resource changed or replaced since, even under the same name and
// generation, never takes this outcome: the API server refuses it as a
// conflict, or as not found, and the next sync reads the resource again.
func (c *WorkloadIdentityController) report(ctx context.Context, w *galacticv1alpha1.NetworkWorkloadIdentity,
	out wiOutcome) error {
	status := *w.Status.DeepCopy()
	if !out.failed {
		status.ObservedGeneration = w.Generation
	}
	switch {
	case out.cfg != nil:
		status.VPCUID, status.Revision = out.vpcUID, out.cfg.Revision
		at := metav1.NewTime(out.cfg.RenderedAt)
		status.RenderedAt = &at
	case !out.failed && len(out.keepPools) == 0 && len(out.keepConfigs) == 0:
		status.VPCUID, status.Revision, status.RenderedAt = "", 0, nil
	}
	condition := metav1.Condition{Type: galacticv1alpha1.NetworkWorkloadIdentityReadyCondition,
		Status: metav1.ConditionFalse, Reason: out.reason, Message: out.detail, ObservedGeneration: w.Generation}
	if out.ready {
		condition.Status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&status.Conditions, condition)
	if equality.Semantic.DeepEqual(status, w.Status) {
		return nil
	}
	base := w.DeepCopy()
	w.Status = status
	return c.Client.Status().Patch(ctx, w, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}
