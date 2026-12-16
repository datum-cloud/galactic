// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package gc

import (
	"context"
	"errors"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.datum.net/galactic/internal/edge/maintenance"
)

// ReclaimVPC is RunGC's reclamation of one VPC's orphaned BGPVRFInstance and
// host VRF on nodeName, for the process that owns the VPC's write fence and
// calls it with the fence held, inside its own commit. It judges the VPC on
// the same evidence RunGC does: live or unknown BGPAdvertisements on this
// node, the ingress sidecar's gateway advertisement included, edge
// attachments and links enslaved to the VRF. A VRF whose table sits in the
// sidecar's range is never collected. It deletes under the VRF lock, so a
// link enslaved since collection keeps both. It never takes the fence
// itself. BGPAdvertisements are left to RunGC.
//
// Both collections finish before anything is deleted, and the VRF goes
// before its BGPVRFInstance, which is deleted only once no VRF of the VPC is
// left. A reclaim that fails part way, such as on a list the caller may not
// make, therefore never leaves a VRF without its instance: it leaves either
// everything, or an instance whose VRF is gone, which the caller's next
// reclaim removes.
func ReclaimVPC(ctx context.Context, k8s client.Client, namespace, nodeName, vpc string, edge EdgeUsers) (
	CleanupResult, error) {
	var result CleanupResult
	// Collection reads edge use once for the pass; each delete reads it
	// again, as maintenance.Guard does under the fence.
	held := &passEdgeUsers{EdgeUsers: heldFence{EdgeUsers: edge}}
	want := map[string]struct{}{}
	addVPC(want, vpc)

	orphans, err := CollectOrphanedCRDs(ctx, k8s, namespace, nodeName, held)
	if err != nil {
		return result, fmt.Errorf("collect orphaned BGPVRFInstances: %w", err)
	}
	var instances []OrphanedCRD
	for _, o := range orphans {
		if o.Kind == kindBGPVRFInstance && vpcInSet(want, vpcFromName(o.Name)) {
			instances = append(instances, o)
		}
	}
	names, err := CollectOrphanedVRFs(ctx, k8s, namespace, nodeName, held)
	if err != nil {
		return result, fmt.Errorf("collect orphaned VRFs: %w", err)
	}
	var vrfs []string
	for _, name := range names {
		if v, ok := vpcFromVRFName(name); ok && vpcInSet(want, v) {
			vrfs = append(vrfs, name)
		}
	}

	r := RemoveOrphanedVRFs(ctx, vrfs, held)
	result.OrphanedVRFsRemoved, result.Errors = r.OrphanedVRFsRemoved, r.Errors
	if result.Errors > 0 {
		return result, errors.New("reclaim VPC: some VRF deletions failed")
	}
	// A VRF still standing, one a link joined or an ingress sidecar claims,
	// keeps the instance that carries its SID Argument.
	standing, err := listVRFLinksFn()
	if err != nil {
		return result, fmt.Errorf("list VRF links: %w", err)
	}
	for _, l := range standing {
		if v, ok := vpcFromVRFName(l.Name); ok && vpcInSet(want, v) {
			return result, nil
		}
	}

	r = RemoveOrphanedCRDs(ctx, k8s, instances, held)
	result.OrphanedCRDsRemoved, result.Errors = r.OrphanedCRDsRemoved, r.Errors
	if result.Errors > 0 {
		return result, errors.New("reclaim VPC: some BGPVRFInstance deletions failed")
	}
	return result, nil
}

// heldFence is an EdgeUsers for a caller that already holds the VPC's write
// fence: Reclaim checks edge use again and runs reclaim directly, since
// taking the fence again would deadlock on its lock.
type heldFence struct {
	EdgeUsers
}

// Reclaim runs reclaim unless an edge attachment uses vpc, when it returns an
// error wrapping maintenance.ErrInUse.
func (h heldFence) Reclaim(ctx context.Context, vpc string, reclaim func() error) error {
	vpcs, err := h.VPCs(ctx)
	if err != nil {
		return err
	}
	if vpcInSet(vpcs, vpc) {
		return fmt.Errorf("%w: VPC %s", maintenance.ErrInUse, vpc)
	}
	return reclaim()
}

// VPCFromVRFName returns the base62 VPC a Galactic host VRF's interface name
// carries, without zero padding, and whether name is one.
func VPCFromVRFName(name string) (string, bool) { return vpcFromVRFName(name) }
