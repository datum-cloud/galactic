// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

const (
	// LabelKey marks the objects that drive workload identity admission. Its
	// value is LabelConfig on a network's configuration, and LabelPool on the
	// EdgeService that grants a network's pool.
	LabelKey    = "masque.galactic.datumapis.com/workload-identity"
	LabelConfig = "config"
	LabelPool   = "pool"
	// ConfigKey is the ConfigMap data key that holds a network's
	// configuration.
	ConfigKey = "config.json"
	// DefaultConfigNamespace holds the networks' configurations, apart from
	// the grant authority's own records.
	DefaultConfigNamespace = "masque-workload-identity"

	// DefaultResync is how often a Source lists everything again, so that a
	// missed event or a VPC that gets its identifier later is picked up.
	DefaultResync = 30 * time.Second
	retryDelay    = 2 * time.Second

	// conditionAdmitted is the EdgeService condition core sets when the grant
	// can admit attachments (attachment.ConditionServiceAdmitted).
	conditionAdmitted = "Admitted"
)

// ConfigMapName is the name of the ConfigMap that holds the configuration of
// the network whose VPC has UID vpcUID. Binding the name to the network means
// one network can never have two configurations.
func ConfigMapName(vpcUID string) string {
	return "workload-identity-" + vpcUID
}

// Source keeps an Authorizer's networks and configurations in step with the
// cluster. A network admits workloads by identity when two objects exist for
// it:
//   - its configuration: a ConfigMap in ConfigNamespace labelled
//     LabelKey=LabelConfig and named ConfigMapName(its VPC's UID), whose
//     ConfigKey holds what LoadConfig reads;
//   - its pool: an EdgeService labelled LabelKey=LabelPool that grants this
//     provider one prefix in the VPC, from which sessions take their /112s,
//     once core admits it. The first pool seen for a VPC holds it; another
//     is refused.
//
// It lists both kinds, then watches them, and lists again after any error and
// every Resync. Once it has listed both, it marks the Authorizer synced. A
// network whose pool core admitted but that it can't add yet, as while its
// VPC can't be read, stays retryable until a later pass adds it.
type Source struct {
	Client          client.WithWatch
	Auth            *Authorizer
	Provider        string
	ConfigNamespace string
	Log             *slog.Logger
	Resync          time.Duration

	// mu guards the fields below. It is also held while a configuration is
	// installed in or cleared from Auth, so that Auth's configurations follow
	// the order of the Source's events: a pool event never installs one that
	// a configuration event replaced or removed meanwhile. Auth never calls
	// back into the Source.
	mu        sync.Mutex
	configs   map[string]*workloadidentity.Config // by VPC UID, which the ConfigMap's name binds
	configUID map[string]string                   // ConfigMap name to VPC UID
	holder    map[string]string                   // VPC selector to the EdgeService holding its pool
	pools     map[string]Network                  // by VPC selector, as last added
	vpcIDs    map[string]string                   // VPC UID to its fabric identifier
	// poolsListed and configsListed say each kind has been listed once: the
	// Authorizer is synced once both have.
	poolsListed, configsListed bool
}

// Run follows the cluster until ctx ends.
func (s *Source) Run(ctx context.Context) {
	if s.Log == nil {
		s.Log = slog.Default()
	}
	if s.Resync <= 0 {
		s.Resync = DefaultResync
	}
	if s.ConfigNamespace == "" {
		s.ConfigNamespace = DefaultConfigNamespace
	}
	s.configs, s.configUID = map[string]*workloadidentity.Config{}, map[string]string{}
	s.holder, s.pools, s.vpcIDs = map[string]string{}, map[string]Network{}, map[string]string{}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.follow(ctx, "configurations", "ConfigMap", &corev1.ConfigMapList{},
			[]client.ListOption{client.InNamespace(s.ConfigNamespace), client.MatchingLabels{LabelKey: LabelConfig}},
			s.resyncConfigs, s.configEvent)
	}()
	go func() {
		defer wg.Done()
		s.follow(ctx, "pools", "EdgeService", &galacticv1alpha1.EdgeServiceList{},
			[]client.ListOption{client.MatchingLabels{LabelKey: LabelPool}}, s.resyncPools, s.poolEvent)
	}()
	wg.Wait()
}

// follow lists, applies the list, then applies each event of a watch from the
// list's resource version, until the watch ends, an error arrives or Resync
// passes; then it starts again.
func (s *Source) follow(ctx context.Context, kind, resourceKind string, list client.ObjectList,
	opts []client.ListOption, resync func(context.Context, client.ObjectList), event func(context.Context, watch.Event)) {
	for ctx.Err() == nil {
		if err := s.Client.List(ctx, list, opts...); err != nil {
			listErrors.WithLabelValues(resourceKind).Inc()
			s.Log.Warn("workload identity: list failed", "kind", kind, "error", err)
			sleep(ctx, retryDelay)
			continue
		}
		resync(ctx, list)
		raw := &metav1.ListOptions{ResourceVersion: list.GetResourceVersion()}
		w, err := s.Client.Watch(ctx, list, append(opts, &client.ListOptions{Raw: raw})...)
		if err != nil {
			listErrors.WithLabelValues(resourceKind).Inc()
			s.Log.Warn("workload identity: watch failed", "kind", kind, "error", err)
			sleep(ctx, retryDelay)
			continue
		}
		s.drain(ctx, w, event)
	}
}

func (s *Source) drain(ctx context.Context, w watch.Interface, event func(context.Context, watch.Event)) {
	defer w.Stop()
	resync := time.NewTimer(s.Resync)
	defer resync.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-resync.C:
			return
		case ev, ok := <-w.ResultChan():
			if !ok || ev.Type == watch.Error {
				return
			}
			event(ctx, ev)
		}
	}
}

func (s *Source) resyncConfigs(_ context.Context, list client.ObjectList) {
	items := list.(*corev1.ConfigMapList).Items
	seen := map[string]bool{}
	for i := range items {
		seen[items[i].Name] = true
		s.applyConfig(&items[i])
	}
	s.mu.Lock()
	var gone []string
	for name := range s.configUID {
		if !seen[name] {
			gone = append(gone, name)
		}
	}
	s.mu.Unlock()
	for _, name := range gone {
		s.dropConfig(name)
	}
	s.listed(&s.configsListed)
}

// listed records that one kind has been listed, and marks the Authorizer
// synced once both have.
func (s *Source) listed(kind *bool) {
	s.mu.Lock()
	*kind = true
	both := s.poolsListed && s.configsListed
	s.mu.Unlock()
	if both {
		s.Auth.MarkSynced()
	}
}

func (s *Source) configEvent(_ context.Context, ev watch.Event) {
	cm, ok := ev.Object.(*corev1.ConfigMap)
	if !ok {
		return
	}
	if ev.Type == watch.Deleted {
		s.dropConfig(cm.Name)
		return
	}
	s.applyConfig(cm)
}

// applyConfig loads a network's configuration. One that fails to load, whose
// name doesn't match its network, or that the Authorizer refuses for its pool,
// leaves the last good one in place. A configuration whose pool hasn't been
// seen yet waits for it, unchecked by the Authorizer until then.
func (s *Source) applyConfig(cm *corev1.ConfigMap) {
	if cm.Namespace != s.ConfigNamespace || cm.Labels[LabelKey] != LabelConfig {
		s.dropConfig(cm.Name)
		return
	}
	cfg, err := workloadidentity.LoadConfig([]byte(cm.Data[ConfigKey]))
	if err == nil && (cfg.Network.UID == "" || cm.Name != ConfigMapName(cfg.Network.UID)) {
		err = fmt.Errorf("a configuration for VPC UID %q must be named %s", cfg.Network.UID,
			ConfigMapName(cfg.Network.UID))
	}
	if err != nil {
		configurationsRefused.WithLabelValues(refusedInvalid).Inc()
		s.Log.Warn("workload identity: configuration refused; the last good one stays", "configMap", cm.Name,
			"error", err)
		return
	}
	vpc, uid := cfg.Network.Namespace+"/"+cfg.Network.Name, cfg.Network.UID
	s.mu.Lock()
	previous := s.configs[uid]
	pool, pooled := s.poolFor(uid)
	if !pooled {
		// Its pool hasn't been seen yet; applyPool installs it then.
		s.configUID[cm.Name], s.configs[uid] = uid, cfg
		s.mu.Unlock()
		s.Log.Debug("workload identity: configuration waits for its pool", "vpc", vpc)
		return
	}
	// Installed and recorded under one hold of s.mu (see Source.mu).
	err = s.Auth.SetConfig(cfg)
	if err == nil {
		s.configUID[cm.Name], s.configs[uid] = uid, cfg
	}
	s.mu.Unlock()
	if err != nil {
		configurationsRefused.WithLabelValues(refusedNetwork).Inc()
		s.Log.Warn("workload identity: configuration refused; the last good one stays", "configMap", cm.Name,
			"vpc", vpc, "pool", pool.VPC, "error", err)
		return
	}
	if previous == nil || previous.Revision != cfg.Revision || !previous.RenderedAt.Equal(cfg.RenderedAt) {
		s.Log.Info("workload identity: configuration loaded", "vpc", vpc, "revision", cfg.Revision,
			"renderedAt", cfg.RenderedAt.Format(time.RFC3339))
	}
}

// dropConfig removes a ConfigMap's configuration, and clears it from the
// network whose pool has the same VPC UID, if any.
func (s *Source) dropConfig(name string) {
	s.mu.Lock()
	uid, ok := s.configUID[name]
	delete(s.configUID, name)
	if ok {
		delete(s.configs, uid)
	}
	pool, pooled := s.poolFor(uid)
	if ok && pooled {
		// Cleared under the same hold of s.mu (see Source.mu).
		s.Auth.ClearConfig(pool.VPC)
	}
	s.mu.Unlock()
	if ok && pooled {
		s.Log.Info("workload identity: configuration removed", "vpc", pool.VPC)
	}
}

// poolFor returns the network whose pool has VPC UID uid. The caller holds
// s.mu.
func (s *Source) poolFor(uid string) (Network, bool) {
	for _, n := range s.pools {
		if uid != "" && n.VPCUID == uid {
			return n, true
		}
	}
	return Network{}, false
}

func (s *Source) resyncPools(ctx context.Context, list client.ObjectList) {
	items := list.(*galacticv1alpha1.EdgeServiceList).Items
	seen := map[string]bool{}
	var pending []string
	for i := range items {
		seen[items[i].Namespace+"/"+items[i].Name] = true
		if vpc := s.applyPool(ctx, &items[i]); vpc != "" {
			pending = append(pending, vpc)
		}
	}
	s.mu.Lock()
	var gone []string
	for _, key := range s.holder {
		if !seen[key] {
			gone = append(gone, key)
		}
	}
	s.mu.Unlock()
	for _, key := range gone {
		s.dropPool(key)
	}
	s.Auth.SetPending(pending)
	s.listed(&s.poolsListed)
}

func (s *Source) poolEvent(ctx context.Context, ev watch.Event) {
	es, ok := ev.Object.(*galacticv1alpha1.EdgeService)
	if !ok {
		return
	}
	if ev.Type == watch.Deleted {
		s.dropPool(es.Namespace + "/" + es.Name)
		return
	}
	if vpc := s.applyPool(ctx, es); vpc != "" {
		s.Auth.MarkPending(vpc)
	}
}

// applyPool adds or updates the network an EdgeService grants a pool for,
// and installs that network's configuration if it came first. A pool offers
// its network only while core admits it, and one that core stops admitting
// drops it: core has revoked the pool. A second pool for a VPC that another
// already holds is refused. It returns the VPC of a pool core admitted but
// that couldn't be added, or "".
func (s *Source) applyPool(ctx context.Context, es *galacticv1alpha1.EdgeService) string {
	key := es.Namespace + "/" + es.Name
	if es.Labels[LabelKey] != LabelPool || es.Spec.ProviderRef.Name != s.Provider || !es.DeletionTimestamp.IsZero() {
		s.dropPool(key)
		return ""
	}
	if why := notAdmitted(es); why != "" {
		s.dropPool(key)
		if meta.IsStatusConditionFalse(es.Status.Conditions, conditionAdmitted) {
			// An operator's mistake, such as overlapping pools: say so, as for
			// a pool not usable yet.
			s.Log.Warn("workload identity: pool refused by core", "edgeService", key, "why", why)
		} else {
			s.Log.Debug("workload identity: pool waits for core to admit it", "edgeService", key)
		}
		return ""
	}
	vpc := es.Namespace + "/" + es.Spec.VPCRef.Name
	s.mu.Lock()
	holder, held := s.holder[vpc]
	s.mu.Unlock()
	if held && holder != key {
		s.Log.Warn("workload identity: a second pool for a VPC is refused", "vpc", vpc, "edgeService", key,
			"holder", holder)
		return ""
	}
	n, err := s.network(ctx, es)
	if err != nil {
		s.Log.Warn("workload identity: pool not usable yet", "edgeService", key, "error", err)
		return vpc
	}
	if err := s.Auth.SetNetwork(n); err != nil {
		s.Log.Warn("workload identity: pool refused", "edgeService", key, "error", err)
		return vpc
	}
	s.mu.Lock()
	s.holder[vpc] = key
	previous, existed := s.pools[vpc]
	s.pools[vpc] = n
	// The configuration is installed under the same hold of s.mu that read
	// it (see Source.mu).
	var refused error
	if cfg := s.configs[n.VPCUID]; cfg != nil {
		if refused = s.Auth.SetConfig(cfg); refused != nil {
			// One that waited for this pool, unchecked: forget it, so it is never
			// installed later.
			delete(s.configs, n.VPCUID)
		}
	}
	s.mu.Unlock()
	if refused != nil {
		configurationsRefused.WithLabelValues(refusedNetwork).Inc()
		s.Log.Warn("workload identity: configuration refused", "vpc", vpc, "error", refused)
	}
	// A renewed validUntil alone isn't news.
	renewed := previous
	renewed.ValidUntil = n.ValidUntil
	if !existed || renewed != n {
		s.Log.Info("workload identity: pool ready", "vpc", vpc, "pool", n.Pool, "edgeService", key)
	}
	return ""
}

// network reads the Network an EdgeService grants a pool for. The VPC's
// fabric identifier comes from the VPC itself, as the grant authority reads
// it, and is remembered by the VPC's UID.
func (s *Source) network(ctx context.Context, es *galacticv1alpha1.EdgeService) (Network, error) {
	if len(es.Spec.Prefixes) != 1 {
		return Network{}, fmt.Errorf("a pool's EdgeService grants exactly one prefix, not %d", len(es.Spec.Prefixes))
	}
	pool, err := netip.ParsePrefix(es.Spec.Prefixes[0])
	if err != nil {
		return Network{}, fmt.Errorf("parse the pool's prefix: %w", err)
	}
	ref := es.Spec.VPCRef
	s.mu.Lock()
	vpcID, known := s.vpcIDs[ref.UID]
	s.mu.Unlock()
	if !known {
		var vpc cloudv1alpha1.VPC
		if err := s.Client.Get(ctx, client.ObjectKey{Namespace: es.Namespace, Name: ref.Name}, &vpc); err != nil {
			return Network{}, fmt.Errorf("read VPC %s/%s: %w", es.Namespace, ref.Name, err)
		}
		switch {
		case string(vpc.UID) != ref.UID:
			return Network{}, fmt.Errorf("VPC %s/%s was replaced", es.Namespace, ref.Name)
		case vpc.Status.VPC == "":
			return Network{}, errors.New("the VPC has no fabric identifier yet")
		}
		vpcID = vpc.Status.VPC
		s.mu.Lock()
		s.vpcIDs[ref.UID] = vpcID
		s.mu.Unlock()
	}
	n := Network{
		VPC:     es.Namespace + "/" + ref.Name,
		VPCUID:  ref.UID,
		VPCID:   vpcID,
		Service: masque.ServiceRef{Namespace: es.Namespace, Name: es.Name, UID: string(es.UID)},
		Pool:    pool,
	}
	if es.Spec.ValidUntil != nil {
		n.ValidUntil = es.Spec.ValidUntil.Time
	}
	return n, nil
}

// notAdmitted returns why core doesn't admit es, or "" when it does. An
// Admitted condition from an earlier generation counts until core judges the
// current one: renewing validUntil changes the generation, and the VPC and
// provider a pool grants can't change. Core sets the condition to False when
// it refuses or revokes the pool.
func notAdmitted(es *galacticv1alpha1.EdgeService) string {
	c := meta.FindStatusCondition(es.Status.Conditions, conditionAdmitted)
	switch {
	case c == nil:
		return "no Admitted condition yet"
	case c.Status != metav1.ConditionTrue:
		return c.Reason + ": " + c.Message
	}
	return ""
}

// dropPool removes the network whose pool key holds. A pool that holds none,
// such as a refused second one, changes nothing.
func (s *Source) dropPool(key string) {
	s.mu.Lock()
	var vpc string
	for v, holder := range s.holder {
		if holder == key {
			vpc = v
		}
	}
	if vpc != "" {
		// A fabric identifier is read again when the pool comes back.
		delete(s.vpcIDs, s.pools[vpc].VPCUID)
		delete(s.holder, vpc)
		delete(s.pools, vpc)
	}
	s.mu.Unlock()
	if vpc != "" {
		s.Auth.RemoveNetwork(vpc)
		s.Log.Info("workload identity: pool removed", "vpc", vpc, "edgeService", key)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
