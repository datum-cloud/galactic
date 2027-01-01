// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package cnibgp

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/cniipam"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/plumbing/intf"
)

// openTenantSrcFn opens the source-check maps from their pins. A test
// override point.
var openTenantSrcFn = func(pinDir string) (*tenantsrcmap.Filter, io.Closer, error) {
	return tenantsrcmap.OpenPinned(pinDir)
}

// linkIndexFn returns the ifindex of the named link. A test override point.
var linkIndexFn = func(name string) (int, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return 0, err
	}
	return l.Attrs().Index, nil
}

// seedTenantSource writes the new attachment's source-check row, with the
// enforce flag, when its VPC is already enforced on this node, and reports
// whether the row is in place. It runs before the egress program is attached
// to the host interface and before the attachment's BGPAdvertisement is
// published, so the check covers the workload's first packet and a dedicated
// egress rule never sees an unchecked neighbour.
//
// The VPC is enforced when a sibling host interface in its VRF has an enforced
// row, the same sign galactic-cni run reads before it knows the rules. When no
// sibling is enforced the daemon's pass writes the row as before. A false
// result is never an error to the ADD: the daemon's pass still writes the row,
// and the attachment stays unmarked, so a rule is refused until it is.
func seedTenantSource(pinDir, vpc, vpcAttachment string, ipamResult *cniipam.IPAMResult) bool {
	if ipamResult == nil || ipamResult.IPv6Subnet == nil {
		return false
	}
	block, err := netip.ParsePrefix(ipamResult.IPv6Subnet.String())
	if err != nil || !block.Addr().Is6() || block.Addr().Is4In6() {
		return false
	}
	table, closer, err := openTenantSrcFn(pinDir)
	if err != nil {
		// A missing map is warned about too. The row is then left to the node
		// daemon's pass, which counts it in galactic_usid_tenant_src_late_rows_total.
		slog.Warn("ADD: cannot open the source-check maps; the node daemon writes the row",
			"vpc", vpc, "vpcAttachment", vpcAttachment, "missing", errors.Is(err, os.ErrNotExist), "err", err)
		return false
	}
	defer func() { _ = closer.Close() }()

	enforced, err := vpcEnforced(table, vpc, vpcAttachment)
	if err != nil {
		slog.Warn("ADD: cannot read the source-check rows; the node daemon writes the row",
			"vpc", vpc, "vpcAttachment", vpcAttachment, "err", err)
		return false
	}
	if !enforced {
		// Expected for the first attachment of a VPC on the node, and while the
		// only enforced sibling is being replaced. The advertisement goes out
		// unmarked until the node daemon's pass writes the row.
		slog.Info("ADD: no sibling attachment is enforced; publishing the advertisement without a source-check mark",
			"vpc", vpc, "vpcAttachment", vpcAttachment)
		return false
	}
	own, err := linkIndexFn(intf.GenerateInterfaceNameHost(vpc, vpcAttachment))
	if err != nil || own <= 0 {
		slog.Warn("ADD: cannot find the host interface for its source-check row",
			"vpc", vpc, "vpcAttachment", vpcAttachment, "err", err)
		return false
	}
	//nolint:gosec // a kernel ifindex
	if err := table.PutBlock(uint32(own), tenantsrcmap.Block{Prefix: block.Masked(), Enforce: true}); err != nil {
		slog.Warn("ADD: cannot write the source-check row; the node daemon writes it",
			"vpc", vpc, "vpcAttachment", vpcAttachment, "err", err)
		return false
	}
	return true
}

// vpcEnforced reports whether a sibling attachment of the VPC on this node has
// an enforced row.
func vpcEnforced(table *tenantsrcmap.Filter, vpc, vpcAttachment string) (bool, error) {
	siblings, err := siblingHostLinks(vpc, vpcAttachment)
	if err != nil {
		return false, fmt.Errorf("list sibling interfaces: %w", err)
	}
	if len(siblings) == 0 {
		return false, nil
	}
	rows, err := table.ListBlocks()
	if err != nil {
		return false, err
	}
	for _, name := range siblings {
		idx, err := linkIndexFn(name)
		if err != nil || idx <= 0 {
			continue
		}
		//nolint:gosec // a kernel ifindex
		if row, ok := rows[uint32(idx)]; ok && row.Enforce {
			return true, nil
		}
	}
	return false, nil
}
