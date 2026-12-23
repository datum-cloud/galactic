// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"go.datum.net/galactic/internal/plumbing/ebpf/egressroutemap"
	"go.datum.net/galactic/internal/plumbing/srv6"
	"go.datum.net/galactic/internal/plumbing/vrf"
)

// Backend is the kernel-facing interface Store converges VRF and SRv6 egress
// route state against. kernelBackend wires it to the same primitives the CNI
// pod-attachment path uses; tests use a fake.
type Backend interface {
	// EnsureVRF creates (idempotently) the per-VPC Linux VRF device and
	// returns its kernel routing table ID.
	EnsureVRF(vpc string) (tableID uint32, err error)
	// RemoveVRF tears down the per-VPC VRF device. Callers must only call it
	// once no route for this VPC remains live or in its grace period, since
	// deleting out from under a live sibling breaks it.
	RemoveVRF(vpc string) error
	// EnsureRoute idempotently installs the encapsulating route for prefix,
	// toward sid, in tableID.
	EnsureRoute(prefix *net.IPNet, sid net.IP, tableID uint32) error
	// RemoveRoute removes the route EnsureRoute installed.
	RemoveRoute(prefix *net.IPNet, tableID uint32) error
	// ListVRFs returns every per-VPC VRF device present on the host, resolved
	// back to its owning VPC, for the startup inventory.
	ListVRFs() ([]VRFInfo, error)
	// MarkLoaded records in the pod's network namespace that the sidecar has
	// loaded its routes, and Loaded reports whether any container of this pod
	// has.
	MarkLoaded() error
	Loaded() bool
	// ListRoutes returns the egress routes this pod installed in tableID,
	// the route half of the same startup-inventory step. A route's SID is
	// nil when its egress_route_table entry is gone. See listRoutes for how
	// a route is known to be this pod's.
	ListRoutes(tableID uint32) ([]RouteInfo, error)
	// DatapathGeneration returns an opaque value that changes whenever the
	// shared eBPF datapath this sidecar writes into is reloaded out from under
	// it. Store compares successive values to know when every VRF and route
	// must be reapplied.
	DatapathGeneration() (string, error)
	// PruneDatapath removes every row in the node's shared eBPF maps that an
	// ingress sidecar wrote for a VRF whose routing table is not in
	// keepTableIDs, and reports how many it removed. Those rows belong to an
	// earlier sidecar pod on this node, which never removes its own on exit.
	PruneDatapath(keepTableIDs map[uint32]struct{}) (removed int, err error)
	// DatapathRowsPresent reports whether the shared eBPF maps still hold the
	// rows EnsureVRF registered for every VRF in tableIDs. Another writer can
	// remove them without reloading the datapath, which DatapathGeneration
	// does not see.
	DatapathRowsPresent(tableIDs []uint32) (bool, error)
	// EnsureNodeSourceAddress makes the node's shared node_src_addr_table
	// hold this node's own SRv6 source address, writing it only when the
	// table holds nothing or another address, and reports whether it wrote.
	// A reloaded datapath starts with the table empty, and every VRF's
	// encapsulation fails open until it is set again.
	EnsureNodeSourceAddress() (wrote bool, err error)
}

// VRFInfo describes one kernel VRF device discovered by Backend.ListVRFs.
type VRFInfo struct {
	VPC     string
	TableID uint32
}

// RouteInfo describes one seg6 egress route discovered by
// Backend.ListRoutes.
type RouteInfo struct {
	Prefix *net.IPNet
	SID    net.IP
}

// kernelBackend is the production Backend.
type kernelBackend struct{}

// NewKernelBackend returns the production Backend, wired to real kernel state.
// Requires CAP_NET_ADMIN.
//
// It also makes the process accept a default route to a backend's SID. The
// sidecar resolves SIDs in Envoy's pod namespace, where the default toward the
// host is the only route, so the shard check that rejects a default-route
// match would refuse every backend.
func NewKernelBackend() Backend {
	egressroutemap.AcceptDefaultRoute()
	return kernelBackend{}
}

func (kernelBackend) EnsureVRF(vpc string) (uint32, error) {
	if err := vrf.AddInRange(vpc, sidecarTableIDMin, sidecarTableIDMax); err != nil {
		if errors.Is(err, vrf.ErrTableOutOfRange) {
			return 0, fmt.Errorf("create VRF for vpc %s: %w; an older sidecar created it in this pod, "+
				"so replace the pod rather than restarting the container", vpc, err)
		}
		return 0, fmt.Errorf("create VRF for vpc %s: %w", vpc, err)
	}
	tableID, err := vrf.TableID(vpc)
	if err != nil {
		return 0, fmt.Errorf("resolve VRF table ID for vpc %s: %w", vpc, err)
	}
	// Without this, the egress route entries below have nothing attached in
	// this pod's namespace to read them. vpc is threaded through, not just
	// tableID, so this can also derive and assign the VPC's return-path gateway
	// address when one is configured.
	if err := ensureEgressDatapath(vpc, tableID); err != nil {
		return 0, fmt.Errorf("attach eBPF egress datapath for vpc %s: %w", vpc, err)
	}
	return tableID, nil
}

func (kernelBackend) RemoveVRF(vpc string) error {
	if err := removeGatewayReplyRedirect(vpc); err != nil {
		return fmt.Errorf("remove gateway reply redirect for vpc %s: %w", vpc, err)
	}
	tableID, err := vrf.TableID(vpc)
	switch {
	case errors.Is(err, vrf.ErrNotFound):
		// VRF already gone, which is idempotent, but a removal that failed
		// after deleting it may have left its table ID reserved.
		if err := vrf.DeleteInRange(vpc, sidecarTableIDMin, sidecarTableIDMax); err != nil {
			return fmt.Errorf("release VRF table for vpc %s: %w", vpc, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("resolve VRF table ID for vpc %s: %w", vpc, err)
	}
	// Torn down before the interface is removed below, while its ifindex can
	// still be resolved.
	if err := removeEgressDatapath(tableID); err != nil {
		return fmt.Errorf("detach eBPF egress datapath for vpc %s: %w", vpc, err)
	}
	if err := vrf.DeleteInRange(vpc, sidecarTableIDMin, sidecarTableIDMax); err != nil {
		return fmt.Errorf("delete VRF for vpc %s: %w", vpc, err)
	}
	return nil
}

func (kernelBackend) EnsureRoute(prefix *net.IPNet, sid net.IP, tableID uint32) error {
	if err := srv6.RouteEgressAdd(prefix, sid, tableID); err != nil {
		return fmt.Errorf("install seg6 route for %s: %w", prefix, err)
	}
	// Without this, nothing routes this pod's outbound traffic for prefix into
	// the VRF interface the entry above was just registered against.
	if err := ensureRedirectRoute(prefix, tableID); err != nil {
		return fmt.Errorf("install main-table redirect route for %s: %w", prefix, err)
	}
	return nil
}

func (kernelBackend) RemoveRoute(prefix *net.IPNet, tableID uint32) error {
	if err := removeRedirectRoute(prefix, tableID); err != nil {
		return fmt.Errorf("remove main-table redirect route for %s: %w", prefix, err)
	}
	if err := srv6.RouteEgressDel(prefix, tableID); err != nil {
		return fmt.Errorf("remove seg6 route for %s: %w", prefix, err)
	}
	return nil
}

func (kernelBackend) EnsureNodeSourceAddress() (bool, error) {
	return ensureNodeSourceAddress()
}

func (kernelBackend) DatapathGeneration() (string, error) {
	return datapathGeneration()
}

func (kernelBackend) DatapathRowsPresent(tableIDs []uint32) (bool, error) {
	return datapathRowsPresent(tableIDs)
}

func (kernelBackend) PruneDatapath(keepTableIDs map[uint32]struct{}) (int, error) {
	return pruneDatapath(keepTableIDs)
}

// vrfNameRegex matches the interface name generated for a VPC: a leading
// letter, nine zero-padded base62 characters, and a trailing letter.
//
// Duplicated from the garbage collector rather than imported, that package not
// exporting it, and carrying the same caveat: a VPC value legitimately
// beginning with "0" round-trips lossily through the padded name.
var vrfNameRegex = regexp.MustCompile(`^G([A-Za-z0-9]{9})V$`)

func (kernelBackend) MarkLoaded() error { return setLoadMarker(loadedMarker) }

func (kernelBackend) Loaded() bool { return loadMarker() == loadedMarker }

func (kernelBackend) ListVRFs() ([]VRFInfo, error) {
	links, err := vrf.ListVRFLinks()
	if err != nil {
		return nil, fmt.Errorf("list VRF interfaces: %w", err)
	}
	infos := make([]VRFInfo, 0, len(links))
	for _, link := range links {
		matches := vrfNameRegex.FindStringSubmatch(link.Name)
		if matches == nil {
			continue // not one of this sidecar's per-VPC VRFs
		}
		vpc := strings.TrimLeft(matches[1], "0")
		if vpc == "" {
			continue // defensive: an all-zero match can't be a real vpc
		}
		infos = append(infos, VRFInfo{VPC: vpc, TableID: link.Table})
	}
	return infos, nil
}

func (kernelBackend) ListRoutes(tableID uint32) ([]RouteInfo, error) {
	return listRoutes(tableID)
}
