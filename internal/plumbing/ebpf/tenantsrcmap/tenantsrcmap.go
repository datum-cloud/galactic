// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenantsrcmap

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/usidmap"
)

// configKey is the only key of the single-entry tenant_src_config_table.
const configKey uint32 = 0

// Mode selects how the datapath acts on a source outside the attachment's block.
type Mode uint32

const (
	// ModeOff checks nothing, except an attachment whose row carries the
	// enforce flag.
	ModeOff = Mode(prog.TenantSrcModeOff)
	// ModeAudit counts and records a source outside the block but delivers it.
	ModeAudit = Mode(prog.TenantSrcModeAudit)
	// ModeEnforce drops it.
	ModeEnforce = Mode(prog.TenantSrcModeEnforce)
)

// String returns the mode's configuration name.
func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModeAudit:
		return "audit"
	case ModeEnforce:
		return "enforce"
	default:
		return fmt.Sprintf("unknown(%d)", uint32(m))
	}
}

// ParseMode returns the Mode named by s, case-insensitively. An empty s is
// ModeOff, the default. Any other unknown name is an error.
func ParseMode(s string) (Mode, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return ModeOff, nil
	}
	for _, m := range []Mode{ModeOff, ModeAudit, ModeEnforce} {
		if strings.EqualFold(s, m.String()) {
			return m, nil
		}
	}
	return ModeOff, fmt.Errorf("tenantsrcmap: unknown mode %q (want off, audit or enforce)", s)
}

// Valid reports whether m is one of the three modes.
func (m Mode) Valid() bool { return m <= ModeEnforce }

// Config is the check's global state.
type Config struct {
	Mode Mode
	// Generation is an opaque control-plane counter the datapath never reads.
	Generation uint32
}

// Block is the block one attachment owns.
type Block struct {
	// Prefix is an IPv6 prefix of length 1 to 128; Put stores it masked.
	Prefix netip.Prefix
	// Enforce checks the attachment in enforce mode whatever the global mode
	// is. It is set on an attachment that holds an exit rule.
	Enforce bool
}

// Stats is the sum of the datapath's per-CPU decision counters.
type Stats struct {
	Checked           uint64
	Allowed           uint64
	DenyBlock         uint64
	Dropped           uint64
	BypassUnpopulated uint64
	ExemptLocal       uint64
}

// DeniedSource is one tenant_src_denied record.
type DeniedSource struct {
	Ifindex    uint32
	Src        netip.Addr
	Count      uint64
	LastSeenNs uint64
}

// Tables are the four maps a Filter reads and writes.
type Tables struct {
	Blocks usidmap.Table
	Config usidmap.Table
	Stats  usidmap.Table
	Denied usidmap.Table
}

// Filter is the read/write API over the tenant source-block maps. It holds no
// state of its own, so it is safe for concurrent use whenever its tables are.
type Filter struct {
	t Tables
}

// New returns a Filter over tables.
func New(tables Tables) *Filter {
	return &Filter{t: tables}
}

// NewFromObjects returns a Filter over the maps of an already loaded datapath
// collection. The caller keeps ownership of objs.
func NewFromObjects(objs *prog.UsidObjects) *Filter {
	return New(Tables{
		Blocks: usidmap.KernelTable{Map: objs.TenantBlockTable},
		Config: usidmap.KernelTable{Map: objs.TenantSrcConfigTable},
		Stats:  usidmap.KernelTable{Map: objs.TenantSrcStats},
		Denied: usidmap.KernelTable{Map: objs.TenantSrcDenied},
	})
}

// pinnedMaps closes the maps OpenPinned opened.
type pinnedMaps []*ebpf.Map

func (p pinnedMaps) Close() error {
	errs := make([]error, 0, len(p))
	for _, m := range p {
		errs = append(errs, m.Close())
	}
	return errors.Join(errs...)
}

// OpenPinned opens the check's maps from their pins under pinDir, as a CNI
// plugin does to write a row before the daemon's pass runs. The caller closes
// the returned closer. The error wraps os.ErrNotExist when the running
// datapath has no such pins.
func OpenPinned(pinDir string) (*Filter, io.Closer, error) {
	var (
		opened pinnedMaps
		t      Tables
	)
	for _, p := range []struct {
		name string
		dst  *usidmap.Table
	}{
		{prog.UsidMapTenantBlockTable, &t.Blocks},
		{prog.UsidMapTenantSrcConfigTable, &t.Config},
		{prog.UsidMapTenantSrcStats, &t.Stats},
		{prog.UsidMapTenantSrcDenied, &t.Denied},
	} {
		m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, p.name), nil)
		if err != nil {
			_ = opened.Close()
			return nil, nil, fmt.Errorf("tenantsrcmap: open pinned map %q: %w", p.name, err)
		}
		opened = append(opened, m)
		*p.dst = usidmap.KernelTable{Map: m}
	}
	return New(t), opened, nil
}

func blockValue(b Block) (prog.UsidTenantBlockValue, netip.Prefix, error) {
	p := b.Prefix
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() < 1 {
		return prog.UsidTenantBlockValue{}, netip.Prefix{}, fmt.Errorf("tenantsrcmap: %s is not an IPv6 block", p)
	}
	p = p.Masked()
	v := prog.UsidTenantBlockValue{Addr: p.Addr().As16(), Prefixlen: uint32(p.Bits())}
	if b.Enforce {
		v.Flags |= prog.TenantBlockFlagEnforce
	}
	return v, p, nil
}

// PutBlock creates or overwrites the block of the attachment on ifindex. An
// overwrite is a single map update, so the datapath sees the old row or the
// new one and never a gap.
func (f *Filter) PutBlock(ifindex uint32, b Block) error {
	v, p, err := blockValue(b)
	if err != nil {
		return err
	}
	if err := f.t.Blocks.Put(ifindex, v); err != nil {
		return fmt.Errorf("tenantsrcmap: tenant_block_table: put ifindex %d %s: %w", ifindex, p, err)
	}
	return nil
}

// DeleteBlock removes the row of ifindex. An absent row is not an error.
func (f *Filter) DeleteBlock(ifindex uint32) error {
	if err := f.t.Blocks.Delete(ifindex); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("tenantsrcmap: tenant_block_table: delete ifindex %d: %w", ifindex, err)
	}
	return nil
}

// ListBlocks returns every row, keyed by host-side ifindex. A row whose prefix
// length is not a block (zero or above 128) is skipped, as the datapath reads
// it as no row.
func (f *Filter) ListBlocks() (map[uint32]Block, error) {
	var (
		ifindex uint32
		val     prog.UsidTenantBlockValue
	)
	out := make(map[uint32]Block)
	it := f.t.Blocks.Iterate()
	for it.Next(&ifindex, &val) {
		if val.Prefixlen < 1 || val.Prefixlen > 128 {
			continue
		}
		out[ifindex] = Block{
			Prefix:  netip.PrefixFrom(netip.AddrFrom16(val.Addr), int(val.Prefixlen)),
			Enforce: val.Flags&prog.TenantBlockFlagEnforce != 0,
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("tenantsrcmap: tenant_block_table: iterate: %w", err)
	}
	return out, nil
}

// SyncResult counts what SyncBlocks changed.
type SyncResult struct {
	Added     int
	Updated   int
	Removed   int
	Unchanged int
}

// Changed reports whether the sync wrote or removed anything.
func (r SyncResult) Changed() bool { return r.Added+r.Updated+r.Removed > 0 }

// SyncBlocks makes the table exactly desired. It writes new and changed rows
// first and only then removes rows desired no longer names, so an attachment
// whose block changed is never briefly without a row. A failed write does not
// stop the removals, and every error is returned.
func (f *Filter) SyncBlocks(desired map[uint32]Block) (SyncResult, error) {
	observed, err := f.ListBlocks()
	if err != nil {
		return SyncResult{}, err
	}
	return f.SyncBlocksFrom(observed, desired)
}

// SyncBlocksFrom is SyncBlocks for a caller that decided desired from the rows
// it read earlier, observed. It removes only a row it can prove stale at
// delete time: one that observed held, with the same value now. A row written
// since, as galactic-bgp does for a new neighbour of an enforced VPC before the
// next pass runs, or one rewritten, is left for the pass that sees it.
func (f *Filter) SyncBlocksFrom(observed, desired map[uint32]Block) (SyncResult, error) {
	want := make(map[uint32]Block, len(desired))
	for ifindex, b := range desired {
		_, p, err := blockValue(b)
		if err != nil {
			return SyncResult{}, fmt.Errorf("ifindex %d: %w", ifindex, err)
		}
		b.Prefix = p
		want[ifindex] = b
	}
	have, err := f.ListBlocks()
	if err != nil {
		return SyncResult{}, err
	}

	var (
		res  SyncResult
		errs []error
	)
	for _, ifindex := range sortedKeys(want) {
		b := want[ifindex]
		old, ok := have[ifindex]
		switch {
		case ok && old == b:
			res.Unchanged++
			continue
		case ok:
			res.Updated++
		default:
			res.Added++
		}
		if err := f.PutBlock(ifindex, b); err != nil {
			errs = append(errs, err)
		}
	}
	// Removals run whether or not a write failed. A row for an interface that
	// is gone must not outlive it: an interface number reused later would
	// inherit the old block and have its traffic dropped.
	for _, ifindex := range sortedKeys(have) {
		if _, ok := want[ifindex]; ok {
			continue
		}
		if seen, ok := observed[ifindex]; !ok || seen != have[ifindex] {
			continue
		}
		if err := f.DeleteBlock(ifindex); err != nil {
			errs = append(errs, err)
			continue
		}
		res.Removed++
	}
	return res, errors.Join(errs...)
}

func sortedKeys[V any](m map[uint32]V) []uint32 {
	out := make([]uint32, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Config returns the global state. A never-written config reads as ModeOff.
func (f *Filter) Config() (Config, error) {
	var v prog.UsidTenantSrcConfig
	if err := f.t.Config.Lookup(configKey, &v); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("tenantsrcmap: tenant_src_config_table: lookup: %w", err)
	}
	return Config{Mode: Mode(v.Mode), Generation: v.Generation}, nil
}

// SetConfig writes the global state. It returns an error for an unknown mode.
func (f *Filter) SetConfig(c Config) error {
	if !c.Mode.Valid() {
		return fmt.Errorf("tenantsrcmap: tenant_src_config_table: invalid mode %s", c.Mode)
	}
	v := prog.UsidTenantSrcConfig{Mode: uint32(c.Mode), Generation: c.Generation}
	if err := f.t.Config.Put(configKey, v); err != nil {
		return fmt.Errorf("tenantsrcmap: tenant_src_config_table: put: %w", err)
	}
	return nil
}

// Stats returns the datapath's decision counters summed across CPUs.
func (f *Filter) Stats() (Stats, error) {
	var (
		s    Stats
		errs []error
	)
	for slot, dst := range map[uint32]*uint64{
		prog.TenantSrcStatChecked:           &s.Checked,
		prog.TenantSrcStatAllowed:           &s.Allowed,
		prog.TenantSrcStatDenyBlock:         &s.DenyBlock,
		prog.TenantSrcStatDropped:           &s.Dropped,
		prog.TenantSrcStatBypassUnpopulated: &s.BypassUnpopulated,
		prog.TenantSrcStatExemptLocal:       &s.ExemptLocal,
	} {
		var perCPU []uint64
		if err := f.t.Stats.Lookup(slot, &perCPU); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("tenantsrcmap: tenant_src_stats: lookup %s: %w",
				prog.TenantSrcStatNames[slot], err))
			continue
		}
		for _, v := range perCPU {
			*dst += v
		}
	}
	return s, errors.Join(errs...)
}

// DeniedSources returns every recorded denied source, most denials first.
func (f *Filter) DeniedSources() ([]DeniedSource, error) {
	var (
		key prog.UsidTenantSrcDeniedKey
		val prog.UsidTenantSrcDeniedValue
		out []DeniedSource
	)
	it := f.t.Denied.Iterate()
	for it.Next(&key, &val) {
		out = append(out, DeniedSource{
			Ifindex:    key.Ifindex,
			Src:        netip.AddrFrom16(key.Src),
			Count:      val.Count,
			LastSeenNs: val.LastNs,
		})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("tenantsrcmap: tenant_src_denied: iterate: %w", err)
	}
	slices.SortFunc(out, func(a, b DeniedSource) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		if a.Ifindex != b.Ifindex {
			return int(a.Ifindex) - int(b.Ifindex)
		}
		return a.Src.Compare(b.Src)
	})
	return out, nil
}
