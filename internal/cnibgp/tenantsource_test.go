// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package cnibgp

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"

	"go.datum.net/galactic/internal/cniipam"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
	"go.datum.net/galactic/internal/plumbing/intf"
)

// captureWarnings routes the default logger to a buffer for the test.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	return captureLogs(t, slog.LevelWarn)
}

// captureLogs routes the default logger to a buffer, from level up.
func captureLogs(t *testing.T, level slog.Level) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	prev := slog.Default()
	out := &lockedWriter{w: &buf, mu: &mu}
	slog.SetDefault(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// failingPut is a table whose writes fail.
type failingPut struct{ usidmap.Table }

func (failingPut) Put(any, any) error { return errors.New("map full") }

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

var _ io.Closer = nopCloser{}

// tenantSourceFixture puts a VPC with an existing sibling and the new
// attachment on the node, over an in-memory source-check table, and returns
// the table and the ifindex of each.
func tenantSourceFixture(t *testing.T, siblingEnforced bool) (table *tenantsrcmap.Filter, own uint32) {
	t.Helper()
	const vrfIndex, ownIndex, siblingIndex = 10, 11, 12
	vrfLink := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: intf.GenerateInterfaceNameVRF(testVPC), Index: vrfIndex}}
	ownName := intf.GenerateInterfaceNameHost(testVPC, testAttachment)
	siblingName := intf.GenerateInterfaceNameHost(testVPC, "ghi")
	withLinks(t, vrfLink,
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: ownName, Index: ownIndex, MasterIndex: vrfIndex}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: siblingName, Index: siblingIndex, MasterIndex: vrfIndex}})

	table, _ = tenantsrcmap.NewFake()
	if err := table.PutBlock(siblingIndex, tenantsrcmap.Block{
		Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Enforce: siblingEnforced,
	}); err != nil {
		t.Fatal(err)
	}
	origOpen, origIdx := openTenantSrcFn, linkIndexFn
	openTenantSrcFn = func(string) (*tenantsrcmap.Filter, io.Closer, error) { return table, nopCloser{}, nil }
	linkIndexFn = func(name string) (int, error) {
		switch name {
		case ownName:
			return ownIndex, nil
		case siblingName:
			return siblingIndex, nil
		}
		return 0, netlink.LinkNotFoundError{}
	}
	t.Cleanup(func() { openTenantSrcFn, linkIndexFn = origOpen, origIdx })
	return table, ownIndex
}

func newAttachmentIPAM() *cniipam.IPAMResult {
	_, subnet, _ := net.ParseCIDR("2001:db8:2::5/128")
	return &cniipam.IPAMResult{IPv6Subnet: subnet}
}

// A new neighbour of an enforced VPC has its row, with the enforce flag, before
// the egress program is attached, so it is checked from its first packet.
func TestSeedTenantSource_NewNeighbourOfEnforcedVPCIsEnforcedBeforeItsFirstPacket(t *testing.T) {
	table, own := tenantSourceFixture(t, true)
	if !seedTenantSource(t.TempDir(), testVPC, testAttachment, newAttachmentIPAM()) {
		t.Fatal("the row was not reported in place")
	}
	rows, err := table.ListBlocks()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := rows[own]
	if !ok || !got.Enforce || got.Prefix != netip.MustParsePrefix("2001:db8:2::5/128") {
		t.Fatalf("row = %+v present = %v, want an enforced row for the attachment's block", got, ok)
	}
}

// A VPC no rule has enforced is left to the daemon: no row, and no mark.
func TestSeedTenantSource_UnenforcedVPCIsLeftToTheDaemon(t *testing.T) {
	table, _ := tenantSourceFixture(t, false)
	buf := captureLogs(t, slog.LevelInfo)
	if seedTenantSource(t.TempDir(), testVPC, testAttachment, newAttachmentIPAM()) {
		t.Fatal("reported a row in an unenforced VPC")
	}
	if rows, _ := table.ListBlocks(); len(rows) != 1 {
		t.Fatalf("rows = %v, want the sibling's row only", rows)
	}
	// The unmarked advertisement that follows is announced, so an operator can
	// tell it from one the daemon is late to mark.
	if got := buf.String(); !strings.Contains(got, "without a source-check mark") ||
		!strings.Contains(got, testAttachment) {
		t.Errorf("logs = %q, want the unmarked publish named", got)
	}
}

// An attachment with no IPv6 block has nothing to check.
func TestSeedTenantSource_NoIPv6BlockWritesNothing(t *testing.T) {
	tenantSourceFixture(t, true)
	if seedTenantSource(t.TempDir(), testVPC, testAttachment, nil) {
		t.Fatal("reported a row for an attachment with no addressing")
	}
}

// Every failure on the seed path leaves the row to the node daemon and says so
// in a warning, a missing map included.
func TestSeedTenantSource_EveryFailureWarns(t *testing.T) {
	t.Run("missing map", func(t *testing.T) {
		tenantSourceFixture(t, true)
		openTenantSrcFn = func(string) (*tenantsrcmap.Filter, io.Closer, error) { return nil, nil, os.ErrNotExist }
		buf := captureWarnings(t)
		if seedTenantSource(t.TempDir(), testVPC, testAttachment, newAttachmentIPAM()) {
			t.Fatal("reported a row with no map")
		}
		got := buf.String()
		if !strings.Contains(got, "cannot open the source-check maps") || !strings.Contains(got, "missing=true") {
			t.Errorf("warnings = %q", buf.String())
		}
	})
	t.Run("link lookup", func(t *testing.T) {
		tenantSourceFixture(t, true)
		ownName := intf.GenerateInterfaceNameHost(testVPC, testAttachment)
		inner := linkIndexFn
		linkIndexFn = func(name string) (int, error) {
			if name == ownName {
				return 0, errors.New("no such link")
			}
			return inner(name)
		}
		buf := captureWarnings(t)
		if seedTenantSource(t.TempDir(), testVPC, testAttachment, newAttachmentIPAM()) {
			t.Fatal("reported a row with no host interface")
		}
		if !strings.Contains(buf.String(), "cannot find the host interface") {
			t.Errorf("warnings = %q", buf.String())
		}
	})
	t.Run("write", func(t *testing.T) {
		tenantSourceFixture(t, true)
		table, tables := tenantsrcmap.NewFake()
		if err := table.PutBlock(12, tenantsrcmap.Block{
			Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Enforce: true,
		}); err != nil {
			t.Fatal(err)
		}
		tables.Blocks = failingPut{tables.Blocks}
		openTenantSrcFn = func(string) (*tenantsrcmap.Filter, io.Closer, error) {
			return tenantsrcmap.New(tables), nopCloser{}, nil
		}
		buf := captureWarnings(t)
		if seedTenantSource(t.TempDir(), testVPC, testAttachment, newAttachmentIPAM()) {
			t.Fatal("reported a row whose write failed")
		}
		if !strings.Contains(buf.String(), "cannot write the source-check row") {
			t.Errorf("warnings = %q", buf.String())
		}
	})
}
