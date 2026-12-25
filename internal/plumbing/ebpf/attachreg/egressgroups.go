// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package attachreg

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"

	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// shardGroupReader is what installing a VRF's egress routes needs from the
// egress shard groups. *egressroutemap.ShardGroupTable implements it.
type shardGroupReader interface {
	AnyOpen() (bool, error)
	FindClass(class egressroutemap.TranslationClass) (uint32, egressroutemap.GroupStatus, bool, error)
}

// openShardGroupsFn opens the shard groups pinned under pinDir. A datapath
// older than the shard group map has no such pin, which reads as nil: ordered
// mode, as before. A variable so tests can state the groups without a pinned
// map.
var openShardGroupsFn = func(pinDir string) (shardGroupReader, io.Closer, error) {
	groups, closer, err := egressroutemap.OpenPinnedShardGroupTable(pinDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, io.NopCloser(nil), nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("open pinned egress shard groups: %w", err)
	}
	return groups, closer, nil
}

// egressGroupRouteAddFn is a variable so tests can observe group route
// installs without a pinned map.
var egressGroupRouteAddFn = func(
	table *egressroutemap.EgressRouteTable, vrfTableID uint32, prefix *net.IPNet, groupID uint32, argument uint16,
) error {
	return table.RegisterGroup(vrfTableID, prefix, groupID, argument)
}

// egressPrefixes returns the routes a VRF's egress needs: ::/0, then one per
// NAT64 prefix in nat64Raw.
func egressPrefixes(nat64Raw string) ([]*net.IPNet, error) {
	prefixes, err := config.ParseNAT64Prefixes(nat64Raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", config.EnvCNINAT64Prefix, err)
	}
	return append([]*net.IPNet{egressroutemap.DefaultPrefix}, prefixes...), nil
}

// installVRFEgress installs vrfTableID's egress routes, in hashed mode when
// any shard group is open and in ordered mode otherwise. exists, when not nil,
// skips routes already present.
//
// In hashed mode each route names the group serving its translation class:
// NAT66 for ::/0, the matching NAT64 prefix for the others. NAT66 with no
// group, or no eligible shard, gets no route, as an empty static list gives
// none. A NAT64 prefix with no eligible shard names its empty group instead,
// so ::/0 cannot catch it. A class whose shards are all unreachable or
// draining fails the ADD, as an ordered list with no resolvable shard does.
//
// Once the routes are written the groups are read again. galactic-cni marks
// every group closing before it moves the cluster back to ordered mode, and
// moves routes off a group only after that; a route written by an ADD that
// read the groups before they closed, and is written after galactic-cni's last
// scan, would otherwise outlive the group. If the groups closed meanwhile,
// this ADD rewrites its routes in ordered mode itself.
//
// local is the shard SID of the VRF's egress_local_shard row, or the zero Addr
// when it has none. Only ordered mode reads it: see installOrderedEgress.
func installVRFEgress(
	groups shardGroupReader, table *egressroutemap.EgressRouteTable, vrfTableID uint32, argument uint16,
	local netip.Addr, cfg EgressConfig, exists routeExistsFn,
) (int, error) {
	open := false
	if groups != nil {
		var err error
		if open, err = groups.AnyOpen(); err != nil {
			return 0, fmt.Errorf("read egress shard groups: %w", err)
		}
	}
	if !open {
		return installOrderedEgress(table, vrfTableID, argument, local, cfg, exists)
	}

	n, err := installGroupRoutesIn(groups, table, vrfTableID, argument, cfg.NAT64Prefix, exists)
	if err != nil && !errors.Is(err, errClassGroupNotOpen) {
		return n, err
	}
	stillOpen, rerr := groups.AnyOpen()
	if rerr != nil {
		return n, fmt.Errorf("re-read egress shard groups: %w", rerr)
	}
	if stillOpen {
		return n, err
	}
	slog.Info("egress shard groups closed while installing this VRF's routes; installing them in ordered mode",
		"vrfTable", vrfTableID)
	m, err := installOrderedEgress(table, vrfTableID, argument, local, cfg, nil)
	if err != nil {
		return n, fmt.Errorf("egress shard groups closed during install, and ordered install failed: %w", err)
	}
	return m, nil
}

// installOrderedEgress installs vrfTableID's routes toward the first usable
// shard of cfg's static list. An empty list installs nothing. A shard is
// usable when it resolves over an uplink or, for the shard local names, when
// the VRF has that egress_local_shard row: its routes then go into the VPC's
// veth pair, as the egress sweep places them (srv6.EgressPrefixRouteAddTo).
func installOrderedEgress(
	table *egressroutemap.EgressRouteTable, vrfTableID uint32, argument uint16, local netip.Addr,
	cfg EgressConfig, exists routeExistsFn,
) (int, error) {
	tenantSIDs, err := tenantShardSIDs(cfg, argument)
	if err != nil || len(tenantSIDs) == 0 {
		return 0, err
	}
	return installEgressRoutesIn(table, vrfTableID, tenantSIDs, local, cfg.NAT64Prefix, exists)
}

// OwnShardFn returns the SID of the EgressShard running on this node, or the
// zero Addr when it runs none that is translating.
type OwnShardFn func() (netip.Addr, error)

// installFirstEgress is installVRFEgress for CNI ADD, which may run before the
// VRF has an egress_local_shard row.
//
// Galactic Worker writes that row only for a VPC with an admitted attachment
// on this node whose interface is registered, and ADD publishes both after
// these routes. So when no shard is usable, failing the ADD of the VPC's first
// attachment would keep the row from ever being written. If the static list
// names this node's own shard, ADD writes the PassThroughLocalNAT routes ahead
// of the row instead. Until the row and the VPC's pair exist, translated
// destinations are dropped by the VRF's unreachable default. The sweep moves
// the routes to a remote shard if one resolves first.
//
// A usable remote shard still wins, since it carries traffic at once. In
// hashed mode the routes name shard groups, which ownShard does not change, so
// the error stands; a group whose one candidate is the cluster's only
// EgressShard, on this node, is handled by installGroupRoutesIn itself.
func installFirstEgress(
	groups shardGroupReader, table *egressroutemap.EgressRouteTable, vrfTableID uint32, argument uint16,
	local netip.Addr, cfg EgressConfig, ownShard OwnShardFn,
) error {
	_, err := installVRFEgress(groups, table, vrfTableID, argument, local, cfg, nil)
	if !errors.Is(err, srv6.ErrNoShardResolvable) || ownShard == nil {
		return err
	}
	own, ownErr := ownShard()
	if ownErr != nil {
		return errors.Join(err, fmt.Errorf("look up this node's own egress shard: %w", ownErr))
	}
	if !own.IsValid() {
		return err
	}
	if _, err := installVRFEgress(groups, table, vrfTableID, argument, own, cfg, nil); err != nil {
		return err
	}
	slog.Info("No egress shard is usable yet; installed this VRF's routes onto this node's own shard, "+
		"which carries them once Galactic Worker serves the VPC", "vrfTable", vrfTableID, "shardSID", own)
	return nil
}

// localShardReader is what installing a VRF's egress routes needs from
// egress_local_shard. *egressroutemap.LocalShardTable implements it.
type localShardReader interface {
	Get(tableID uint32) (egressroutemap.LocalShard, bool, error)
}

// localShardSID returns the shard SID of vrfTableID's egress_local_shard row,
// or the zero Addr when it has none. A nil reader, for a datapath older than
// the map, has no rows.
func localShardSID(shards localShardReader, vrfTableID uint32) (netip.Addr, error) {
	if shards == nil {
		return netip.Addr{}, nil
	}
	row, ok, err := shards.Get(vrfTableID)
	if err != nil || !ok {
		return netip.Addr{}, err
	}
	return row.ShardSID, nil
}

// errClassGroupNotOpen reports a configured NAT64 prefix whose class has no
// open group while hashed mode is in force.
var errClassGroupNotOpen = errors.New("no open egress shard group for this NAT64 prefix's class")

// groupRoute is one sentinel installGroupRoutesIn will write.
type groupRoute struct {
	prefix  *net.IPNet
	class   egressroutemap.TranslationClass
	groupID uint32
}

// installGroupRoutesIn writes, for each of the VRF's egress prefixes, a
// sentinel naming the open group that serves the prefix's class, carrying
// argument. Nothing is resolved here: the group's shards carry their own next
// hops.
//
// A NAT64 prefix is never left to ::/0. One whose group has no candidate gets
// a sentinel naming that empty group, which drops its packets, and one with no
// open group fails the install. Every route is checked before any is written,
// and NAT64 routes are written before ::/0.
//
// A group with no active member fails the install, except on a single-node
// site, where the cluster's only EgressShard runs on this node, is the group's
// one candidate, and takes new tenants through its local view
// (GroupStatus.OnlyLocal). Its route is written, as
// ordered mode writes its routes onto this node's own shard in
// installFirstEgress. Galactic Worker writes the VPC's egress_local_shard row
// only once this ADD has registered the attachment, so failing here would keep
// the row from ever being written. Until the row exists the VPC reads the base
// view, which has no active member, and its egress is dropped; once it exists
// the VPC reads the local view, whose one member is the local shard. On a
// cluster with any other EgressShard, ready or not, the install fails as
// before.
func installGroupRoutesIn(
	groups shardGroupReader, table *egressroutemap.EgressRouteTable, vrfTableID uint32, argument uint16,
	nat64Raw string, exists routeExistsFn,
) (int, error) {
	prefixes, err := egressPrefixes(nat64Raw)
	if err != nil {
		return 0, err
	}
	var nat64, nat66 []groupRoute
	for _, prefix := range prefixes {
		if exists != nil {
			found, err := exists(prefix)
			if err != nil {
				return 0, err
			}
			if found {
				continue
			}
		}
		class, ok := egressroutemap.ClassForRoute(prefix)
		if !ok {
			continue
		}
		groupID, status, found, err := groups.FindClass(class)
		if err != nil {
			return 0, fmt.Errorf("find the %s egress shard group: %w", class, err)
		}
		switch {
		case (!found || !status.Open()) && class.NAT64:
			return 0, fmt.Errorf("%w: %s", errClassGroupNotOpen, prefix)
		case !found || !status.Open() || (status.Candidates == 0 && !class.NAT64):
			slog.Warn("no egress shard in the cluster translates this route's class; installing no route for it",
				"vrfTable", vrfTableID, "prefix", prefix, "class", class.String())
			continue
		case status.Candidates == 0:
			slog.Warn("no egress shard in the cluster translates this NAT64 prefix; its route drops",
				"vrfTable", vrfTableID, "prefix", prefix, "class", class.String(), "group", groupID)
		case status.OnlyLocal():
			slog.Warn("This node runs the cluster's only EgressShard; the route names its group, which drops "+
				"this VPC's egress as group_empty until Galactic Worker writes the VPC's egress_local_shard row. "+
				"If the row never appears, check galactic-nat's Worker integration and the VPC's local pair "+
				"(LocalShardIneligible)",
				"vrfTable", vrfTableID, "prefix", prefix, "class", class.String(), "group", groupID)
		case status.Active == 0:
			return 0, fmt.Errorf("%w yet for %s: the %s egress shard group has %d candidates and none is "+
				"reachable and accepting", srv6.ErrNoShardResolvable, prefix, class, status.Candidates)
		}
		route := groupRoute{prefix: prefix, class: class, groupID: groupID}
		if class.NAT64 {
			nat64 = append(nat64, route)
		} else {
			nat66 = append(nat66, route)
		}
	}
	written := 0
	for _, r := range append(nat64, nat66...) {
		if err := egressGroupRouteAddFn(table, vrfTableID, r.prefix, r.groupID, argument); err != nil {
			return written, fmt.Errorf("install %s group route for %s: %w", r.class, r.prefix, err)
		}
		written++
	}
	return written, nil
}
