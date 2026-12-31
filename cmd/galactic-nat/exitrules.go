// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/controller"
	"go.datum.net/galactic/internal/exitrule"
	"go.datum.net/galactic/internal/plumbing/ebpf/natmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/natprog"
	"go.datum.net/galactic/internal/plumbing/ebpf/uformat"
)

// exitShardSource reads this node's EgressShard from the manager's cache and
// the identity the datapath translates with.
type exitShardSource struct {
	reader   client.Reader
	node     string
	datapath controller.EgressDatapath
}

func (s *exitShardSource) Shard(ctx context.Context) (exitrule.Shard, bool, error) {
	var list bgpv1alpha1.EgressShardList
	if err := s.reader.List(ctx, &list); err != nil {
		return exitrule.Shard{}, false, fmt.Errorf("list EgressShards: %w", err)
	}
	var mine []bgpv1alpha1.EgressShard
	for _, sh := range list.Items {
		if sh.Spec.TargetRef.Name == s.node && sh.DeletionTimestamp.IsZero() {
			mine = append(mine, sh)
		}
	}
	if len(mine) != 1 {
		return exitrule.Shard{}, false, nil
	}
	out := exitrule.Shard{
		Name: mine[0].Name, Namespace: mine[0].Namespace, UID: mine[0].UID, Labels: mine[0].Labels,
		DedicatedDisabled: mine[0].Spec.DisableDedicatedEgress, Node: mine[0].Spec.TargetRef.Name,
	}
	cd := meta.FindStatusCondition(mine[0].Status.Conditions, bgpv1alpha1.ConditionTypeNodeClassesServed)
	if cd != nil && cd.Status == metav1.ConditionFalse {
		out.ClassGap = cd.Message
	}
	identity, programmed := s.datapath.Programmed()
	if !programmed {
		return out, true, nil
	}
	arg, err := uformat.Argument(identity.ShardSID)
	if err != nil {
		return out, true, fmt.Errorf("read the Argument of shard SID %s: %w", identity.ShardSID, err)
	}
	out.Programmed = true
	out.ServesIPv4 = identity.ShardAddressIPv4.IsValid()
	out.ServesIPv6 = identity.ShardAddressIPv6.IsValid()
	out.TenantArg = arg
	return out, true, nil
}

// reservedExitTable adapts natmap.ExitTables to the control loop. Before each
// Put it gives the table the addresses a rule must never claim: the shard's own
// masquerade addresses and every address configured on the node. A rule whose
// prefix contains one is refused with natmap.ErrExitReserved. The control loop
// calls Put from one goroutine.
type reservedExitTable struct {
	*natmap.ExitTables
	datapath controller.EgressDatapath
	// localAddrs lists the node's addresses; natmap.LocalAddrs unless a test
	// replaces it.
	localAddrs func() ([]netip.Addr, error)
	mu         sync.Mutex
}

func (t *reservedExitTable) Put(rule exitrule.Rule, drain time.Duration) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.prepare(); err != nil {
		return err
	}
	return t.ExitTables.Put(natmap.ExitRule{
		ID: rule.ID, Blocks: rule.Blocks, Prefixes: rule.Prefixes, Suspended: rule.Suspended,
		IPv6Bases: rule.IPv6Bases,
	}, drain)
}

// prepare gives the table the addresses a Put must refuse, read now: the node's
// addresses change, and so does the shard's identity.
func (t *reservedExitTable) prepare() error {
	local, err := t.localAddrs()
	if err != nil {
		return err
	}
	identity, programmed := t.datapath.Programmed()
	t.Reserved = reservedAddrs(identity, programmed, local)
	return nil
}

// exitAdvertiser adapts controller.ExitAdvertiser to exitrule.Advertiser, so the
// controller package, which the router and gateway also build, does not import
// the exit rule package and the NAT datapath bindings behind it.
type exitAdvertiser struct{ *controller.ExitAdvertiser }

func (a exitAdvertiser) Apply(ctx context.Context, shard exitrule.Shard, ranks [][]netip.Prefix) error {
	return a.ExitAdvertiser.Apply(ctx,
		controller.ExitShard{Name: shard.Name, Namespace: shard.Namespace, UID: shard.UID}, ranks)
}

var _ exitrule.Advertiser = exitAdvertiser{}

// startExitRulesFn is startExitRules unless a test replaces it.
var startExitRulesFn = startExitRules

// startExitRulesIfEnabled starts the exit rule control loop on a shard whose
// datapath is enabled. A shard without one holds no tables to program.
func startExitRulesIfEnabled(
	ctx context.Context, mgr ctrl.Manager, cfg *config.NATConfig, datapath controller.EgressDatapath,
) error {
	if !cfg.DatapathEnabled {
		return nil
	}
	return startExitRulesFn(ctx, mgr, cfg, datapath)
}

// reservedAddrs is what an exit prefix must not contain: the shard's own
// masquerade addresses once the datapath is programmed, and every address
// configured on the node.
func reservedAddrs(identity controller.EgressShardIdentity, programmed bool, local []netip.Addr) []netip.Addr {
	out := slices.Clone(local)
	if !programmed {
		return out
	}
	for _, a := range []netip.Addr{identity.ShardAddressIPv4, identity.ShardAddressIPv6} {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	return out
}

// newExitTables opens the dedicated egress maps of the loaded datapath.
func newExitTables(objs *natprog.NatObjects, cfg *config.NATConfig) *natmap.ExitTables {
	return &natmap.ExitTables{
		Block:       natmap.KernelTable{Map: objs.NatExitBlock},
		Addr:        natmap.KernelTable{Map: objs.NatExitAddr},
		Rules:       natmap.KernelTable{Map: objs.NatExitRule},
		Bases:       natmap.KernelTable{Map: objs.NatExitBases},
		Conns:       natmap.KernelTable{Map: objs.NatExitConnTable},
		Sessions:    natmap.KernelTable{Map: objs.NatExitSessions},
		Refused:     natmap.KernelTable{Map: objs.NatExitRefused},
		RefusedFull: natmap.KernelTable{Map: objs.NatExitRefusedFull},
		Settings: natmap.ExitSettings{
			SessionBudget: uint32(cfg.ExitSessionBudget), //nolint:gosec // validated against its maximum at startup
			DrainLimit:    cfg.ExitDrainLimit,
		},
	}
}

// startExitRules runs the exit rule control loop once the manager's caches are
// synced. Rules, attachments, routers, advertisements and this node's shard
// each kick a pass when they change; the pass itself is event driven, and
// exitrule.Run documents the five timers it keeps.
func startExitRules(
	ctx context.Context, mgr ctrl.Manager, cfg *config.NATConfig, datapath controller.EgressDatapath,
) error {
	objs := natDatapathKeepAlive.objs
	if objs == nil {
		return errors.New("the datapath's maps are not loaded")
	}
	loop := exitrule.New(exitrule.Options{
		Client: mgr.GetClient(),
		Table: &reservedExitTable{
			ExitTables: newExitTables(objs, cfg), datapath: datapath, localAddrs: natmap.LocalAddrs,
		},
		Shards:   &exitShardSource{reader: mgr.GetClient(), node: cfg.NodeName, datapath: datapath},
		Recorder: mgr.GetEventRecorder("galactic-nat"),
		// The shard advertises a workload's exit prefixes through the same
		// BGPAdvertisement path as its own address; see exitrule.Advertiser.
		Advertiser: exitAdvertiser{&controller.ExitAdvertiser{
			Client: mgr.GetClient(), NodeName: cfg.NodeName, OriginateUnicast: cfg.OriginateExitPrefixes,
		}},
		Drain:          cfg.ExitDrainLimit,
		Grace:          exitRebindGrace,
		NodeEgressMode: cfg.NodeEgressMode,
	})
	poke := func(any) { loop.Kick() }
	for _, obj := range []client.Object{
		&bgpv1alpha1.EgressExitRule{}, &cloudv1alpha1.VPCAttachment{}, &bgpv1alpha1.BGPAdvertisement{},
		&bgpv1alpha1.BGPStaticRoute{}, &bgpv1alpha1.BGPRouter{}, &bgpv1alpha1.EgressShard{},
	} {
		inf, err := mgr.GetCache().GetInformer(ctx, obj, cache.BlockUntilSynced(false))
		if err != nil {
			return fmt.Errorf("informer for %T: %w", obj, err)
		}
		if _, err := inf.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
			AddFunc: poke, UpdateFunc: func(_, n any) { poke(n) }, DeleteFunc: poke,
		}); err != nil {
			return fmt.Errorf("handler for %T: %w", obj, err)
		}
	}
	go func() {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return
		}
		slog.Info("Exit rule control loop starting", "drain", cfg.ExitDrainLimit, "rebindGrace", exitRebindGrace)
		loop.Run(ctx)
	}()
	return nil
}

// exitRebindGrace is how long a rule keeps its entries while its workload's
// attachment is missing. A replacement deletes the attachment and creates it
// again under the same name within seconds, so a couple of minutes covers a
// slow one without holding addresses for a workload that is gone.
const exitRebindGrace = 2 * time.Minute
