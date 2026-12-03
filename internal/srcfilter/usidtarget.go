// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package srcfilter

import (
	"fmt"
	"net/netip"

	"github.com/gaissmai/bart"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.datum.net/galactic/internal/plumbing/ebpf/srcfiltermap"
	"go.datum.net/galactic/internal/plumbing/nldump"
	"go.datum.net/galactic/internal/plumbing/srv6"
)

// USIDTarget adapts the uSID datapath's source filter maps to Target.
type USIDTarget struct {
	Filter *srcfiltermap.Filter
}

var _ Target = USIDTarget{}

// ListAllow implements Target.
func (t USIDTarget) ListAllow() ([]Entry, error) {
	in, err := t.Filter.ListAllow()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(in))
	for _, e := range in {
		out = append(out, Entry{Prefix: e.Prefix, IfaceMask: e.IfaceMask, AnyIface: e.AnyIface})
	}
	return out, nil
}

// PutAllow implements Target.
func (t USIDTarget) PutAllow(e Entry) error {
	return t.Filter.PutAllow(srcfiltermap.Entry{Prefix: e.Prefix, IfaceMask: e.IfaceMask, AnyIface: e.AnyIface})
}

// DeleteAllow implements Target.
func (t USIDTarget) DeleteAllow(p netip.Prefix) error { return t.Filter.DeleteAllow(p) }

// UplinkSlots implements Target.
func (t USIDTarget) UplinkSlots() (map[uint32]uint8, error) { return t.Filter.UplinkSlots() }

// SyncUplinkSlots implements Target.
func (t USIDTarget) SyncUplinkSlots(slots map[uint32]uint8) error {
	return t.Filter.SyncUplinkSlots(slots)
}

// State implements Target.
func (t USIDTarget) State() (State, error) {
	c, err := t.Filter.Config()
	if err != nil {
		return State{}, err
	}
	m, err := fromMapMode(c.Mode)
	if err != nil {
		return State{}, err
	}
	return State{Mode: m, Populated: c.Populated, Generation: uint64(c.Generation)}, nil
}

// SetState implements Target. The map holds a 32-bit generation, so the
// counter wraps there.
func (t USIDTarget) SetState(s State) error {
	m, err := toMapMode(s.Mode)
	if err != nil {
		return err
	}
	return t.Filter.SetConfig(srcfiltermap.Config{
		Mode:       m,
		Populated:  s.Populated,
		Generation: uint32(s.Generation), //nolint:gosec // an opaque counter; wrapping is harmless
	})
}

func toMapMode(m Mode) (srcfiltermap.Mode, error) {
	switch m {
	case ModeOff:
		return srcfiltermap.ModeOff, nil
	case ModeAudit:
		return srcfiltermap.ModeAudit, nil
	case ModeEnforce:
		return srcfiltermap.ModeEnforce, nil
	default:
		return srcfiltermap.ModeOff, fmt.Errorf("srcfilter: invalid mode %s", m)
	}
}

func fromMapMode(m srcfiltermap.Mode) (Mode, error) {
	switch m {
	case srcfiltermap.ModeOff:
		return ModeOff, nil
	case srcfiltermap.ModeAudit:
		return ModeAudit, nil
	case srcfiltermap.ModeEnforce:
		return ModeEnforce, nil
	default:
		return ModeOff, fmt.Errorf("srcfilter: datapath holds unknown mode %s", m)
	}
}

// FabricRoutes reads both tables consulted by the host's routing policy.
func FabricRoutes() ([]netlink.Route, error) {
	main, err := nldump.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("list main-table routes: %w", err)
	}
	plain, err := nldump.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{Table: int(srv6.PlainRouteTable), Protocol: srv6.PlainRouteProtocol},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return nil, fmt.Errorf("list plain routes: %w", err)
	}
	return withUnshadowedPlainRoutes(main, plain), nil
}

// A specific main-table route takes precedence over the plain-route table.
// A partially shadowed fallback cannot grant its interface for the whole prefix.
func withUnshadowedPlainRoutes(main, plain []netlink.Route) []netlink.Route {
	var specific bart.Lite
	for _, r := range main {
		if r.Dst == nil {
			continue
		}
		bits, width := r.Dst.Mask.Size()
		addr, ok := netip.AddrFromSlice(r.Dst.IP)
		if ok && width == 128 && bits > 0 && r.Type != unix.RTN_THROW {
			specific.Insert(netip.PrefixFrom(addr, bits).Masked())
		}
	}
	for _, r := range plain {
		if p, ok := routePrefix(&r); ok && !specific.OverlapsPrefix(p) {
			main = append(main, r)
		}
	}
	return main
}
