// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"go.datum.net/galactic/internal/cloud/identifier"
)

// ulaRange is fc00::/7, the IPv6 unique local address range an ingress
// prefix must fall in.
var ulaRange = netip.MustParsePrefix("fc00::/7")

// ParseIdentities parses provider-to-identity mappings, each
// "<provider>=<identity>" with a decimal fabric VPC identity, into a map from
// provider name to identity. It returns an error for a malformed entry, an
// identity that is reserved or out of range, a provider mapped twice, or one
// identity given to two providers.
func ParseIdentities(entries []string) (map[string]uint64, error) {
	out := make(map[string]uint64, len(entries))
	owners := make(map[uint64]string, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		name, value, ok := strings.Cut(e, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("ingress identity %q is not <provider>=<identity>", e)
		}
		id, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("ingress identity of provider %s: %q is not a decimal identity", name, value)
		}
		if _, err := identifier.VPCBase62(id); err != nil {
			return nil, fmt.Errorf("ingress identity of provider %s: %w", name, err)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("provider %s has more than one ingress identity", name)
		}
		if other, dup := owners[id]; dup {
			return nil, fmt.Errorf("ingress identity %d is given to both %s and %s", id, other, name)
		}
		out[name], owners[id] = id, name
	}
	return out, nil
}

// ParseIngressPrefix parses the platform prefix that ingress gVPCs take
// their /64s from. Empty returns the zero prefix. Anything else must be a
// masked IPv6 unique local prefix no longer than /64.
func ParseIngressPrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("ingress prefix %q: %w", s, err)
	case !p.Addr().Is6() || p.Addr().Is4In6():
		return netip.Prefix{}, fmt.Errorf("ingress prefix %s is not IPv6", p)
	case p != p.Masked():
		return netip.Prefix{}, fmt.Errorf("ingress prefix %s is not masked", p)
	case p.Bits() > 64:
		return netip.Prefix{}, fmt.Errorf("ingress prefix %s is longer than /64", p)
	case !ulaRange.Contains(p.Addr()) || p.Bits() < ulaRange.Bits():
		return netip.Prefix{}, fmt.Errorf("ingress prefix %s is not a unique local prefix inside %s", p, ulaRange)
	}
	return p, nil
}

// errPrefixExhausted is returned by carve when every /64 of the parent
// prefix it may try is taken.
var errPrefixExhausted = errors.New("no free /64 left in the ingress prefix")

// carveLimit bounds how many /64s carve tries, so a large parent prefix is
// never walked end to end.
const carveLimit = 1 << 16

// carve returns a /64 of parent for provider that taken does not reject.
// parent, the platform ULA prefix of --edge-ingress-prefix, must be reserved
// for ingress gVPCs: taken sees only the VPCs in the gateway namespace, so a
// /64 of it used anywhere else is not avoided. The
// first /64 tried is fixed by a hash of the provider's name, so a provider
// gets the same /64 whenever it is free; the following /64s, in order and
// wrapping at the end of parent, are tried while it is not. It returns
// errPrefixExhausted when none of them is free.
func carve(parent netip.Prefix, provider string, taken func(netip.Prefix) bool) (netip.Prefix, error) {
	if !parent.IsValid() || !parent.Addr().Is6() || parent.Bits() > 64 {
		return netip.Prefix{}, fmt.Errorf("ingress prefix %s cannot hold a /64", parent)
	}
	free := uint(64 - parent.Bits())
	var count uint64 // zero stands for 2^64, when parent is ::/0
	if free < 64 {
		count = 1 << free
	}
	sum := sha256.Sum256([]byte(provider))
	start := binary.BigEndian.Uint64(sum[:8])
	if count != 0 {
		start %= count
	}
	tries := uint64(carveLimit)
	if count != 0 && count < tries {
		tries = count
	}
	base := parent.Addr().As16()
	hi := binary.BigEndian.Uint64(base[:8])
	for i := range tries {
		idx := start + i
		if count != 0 {
			idx %= count
		}
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], hi|idx)
		p := netip.PrefixFrom(netip.AddrFrom16(b), 64)
		if !taken(p) {
			return p, nil
		}
	}
	return netip.Prefix{}, errPrefixExhausted
}

// ParseVIPPrefixes parses the cell's gateway VIP prefixes, of either family,
// and masks each. It returns an error for an entry that is not a prefix or
// is an IPv4-mapped IPv6 prefix.
func ParseVIPPrefixes(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, fmt.Errorf("listener VIP prefix %q: %w", e, err)
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("listener VIP prefix %s is IPv4-mapped; write an IPv4 prefix in dotted form", p)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
