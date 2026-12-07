// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package datapath

import (
	"encoding/binary"
	"net/netip"
)

// IPv6 header layout and the next-header values the rewrite reads.
const (
	ipv6HeaderLen = 40
	srcOffset     = 8
	dstOffset     = 24

	protoHopByHop = 0
	protoTCP      = 6
	protoUDP      = 17
	protoRouting  = 43
	protoFragment = 44
	protoAH       = 51
	protoICMPv6   = 58
	protoDestOpts = 60

	// icmpv6ErrorMax is the highest ICMPv6 error type; informational
	// messages start at 128.
	icmpv6ErrorMax = 127
	// icmpv6HeaderLen is the ICMPv6 header an error's quoted packet
	// follows.
	icmpv6HeaderLen = 8
)

// translations returns the lookups of a Translated table: each peer's gVPC
// address by its tailnet address, and the reverse. It keeps a mapping only
// when its tailnet address is in peers and neither of its addresses is in
// another mapping, so the rewrite is one to one.
func translations(ms []Mapping, peers map[netip.Addr]struct{}) (toMapped, toTailnet map[netip.Addr]netip.Addr) {
	valid := func(a netip.Addr) bool { return a.Is6() && !a.Is4In6() }
	unique := map[Mapping]struct{}{}
	tailnet, mapped := map[netip.Addr]int{}, map[netip.Addr]int{}
	for _, m := range ms {
		if _, dup := unique[m]; dup || !valid(m.Tailnet) || !valid(m.Mapped) {
			continue
		}
		unique[m] = struct{}{}
		tailnet[m.Tailnet]++
		mapped[m.Mapped]++
	}
	toMapped = make(map[netip.Addr]netip.Addr, len(unique))
	toTailnet = make(map[netip.Addr]netip.Addr, len(unique))
	for m := range unique {
		if _, ok := peers[m.Tailnet]; !ok || tailnet[m.Tailnet] != 1 || mapped[m.Mapped] != 1 {
			continue
		}
		toMapped[m.Tailnet], toTailnet[m.Mapped] = m.Mapped, m.Tailnet
	}
	return toMapped, toTailnet
}

// translateToVPC rewrites a packet a peer sends into the gVPC: its source
// from the peer's tailnet address to its gVPC address. When the packet is
// an ICMPv6 error about a packet the gVPC sent the peer, the quoted
// packet's destination is rewritten the same way. It returns false, and
// returns the drop reason, and leaves pkt unchanged, for a packet it
// cannot rewrite validly (rewrite).
func translateToVPC(pkt []byte, toMapped map[netip.Addr]netip.Addr) string {
	return rewrite(pkt, srcOffset, dstOffset, toMapped)
}

// translateToTailnet rewrites a packet the gVPC sends a peer: its
// destination from the peer's gVPC address to its tailnet address. When the
// packet is an ICMPv6 error about a packet the peer sent, the quoted
// packet's source is rewritten the same way. It returns the drop reason,
// and leaves pkt unchanged, for a packet it cannot rewrite validly.
func translateToTailnet(pkt []byte, toTailnet map[netip.Addr]netip.Addr) string {
	return rewrite(pkt, dstOffset, srcOffset, toTailnet)
}

// transportState is what transport found of a packet's transport header.
type transportState int

const (
	// transportFound: the header starts at the returned offset.
	transportFound transportState = iota
	// transportAbsent: the packet is a non-first fragment, which carries no
	// transport header.
	transportAbsent
	// transportTruncated: the extension headers run past the packet.
	transportTruncated
	// transportUnsupported: the packet carries an Authentication Header,
	// whose integrity check covers the addresses, so no rewrite can keep
	// it valid.
	transportUnsupported
)

// rewrite replaces the address at off in the IPv6 packet pkt by its value
// in m, and updates the transport checksum, whose pseudo-header holds it.
// In an ICMPv6 error it also replaces the quoted packet's address at
// quotedOff, the other side, as the quoted packet travelled the other way.
// A non-first fragment has no transport header, so only its address
// changes; the first fragment's checksum covers the whole datagram, and the
// address enters it once, so updating it there is enough. It returns
// malformed, changing nothing, when the extension headers run past the
// packet, or a TCP, UDP or ICMPv6 header is too short to hold its checksum:
// rewriting the address alone would pass a packet whose checksum cannot
// verify. It returns unsupported_header, changing nothing, for a packet
// with an Authentication Header, whose integrity check the receiver would
// fail once an address changed.
func rewrite(pkt []byte, off, quotedOff int, m map[netip.Addr]netip.Addr) string {
	if len(pkt) < ipv6HeaderLen {
		return dropMalformed
	}
	old := [16]byte(pkt[off : off+16])
	to, ok := m[netip.AddrFrom16(old)]
	if !ok {
		return dropMalformed
	}
	next := to.As16()
	proto, l4, state := transport(pkt)
	switch state {
	case transportTruncated:
		return dropMalformed
	case transportUnsupported:
		return dropUnsupportedHeader
	}
	field, hasChecksum := -1, false
	if state == transportFound {
		if _, known := checksumOffset(proto); known {
			if field, hasChecksum = checksumField(pkt, proto, l4); !hasChecksum {
				return dropMalformed
			}
		}
	}
	copy(pkt[off:off+16], next[:])
	if !hasChecksum {
		return ""
	}
	updateChecksum(pkt, field, proto, old[:], next[:])
	if proto == protoICMPv6 && pkt[l4] <= icmpv6ErrorMax {
		rewriteQuoted(pkt, l4, quotedOff, m)
	}
	return ""
}

// rewriteQuoted replaces the address at quotedOff of the packet an ICMPv6
// error at icmp quotes, then its transport checksum, and carries both
// changes into the error's own checksum, which covers the quoted bytes. A
// quote too short to hold a field leaves that field alone.
func rewriteQuoted(pkt []byte, icmp, quotedOff int, m map[netip.Addr]netip.Addr) {
	outer := icmp + 2
	q := icmp + icmpv6HeaderLen
	if len(pkt) < q+ipv6HeaderLen || pkt[q]>>4 != 6 {
		return
	}
	at := q + quotedOff
	old := [16]byte(pkt[at : at+16])
	to, ok := m[netip.AddrFrom16(old)]
	if !ok {
		return
	}
	next := to.As16()
	copy(pkt[at:at+16], next[:])
	putChecksum(pkt, outer, adjustChecksum(checksumAt(pkt, outer), old[:], next[:]))

	quoted := pkt[q:]
	proto, l4, state := transport(quoted)
	if state != transportFound {
		return
	}
	field, ok := checksumField(quoted, proto, l4)
	if !ok {
		return
	}
	before := [2]byte(quoted[field : field+2])
	updateChecksum(quoted, field, proto, old[:], next[:])
	after := [2]byte(quoted[field : field+2])
	putChecksum(pkt, outer, adjustChecksum(checksumAt(pkt, outer), before[:], after[:]))
}

// transport walks pkt's extension headers and returns its transport
// protocol and the offset of its header, or why there is none. It stops at
// an Authentication Header: a packet carrying one cannot be rewritten.
func transport(pkt []byte) (byte, int, transportState) {
	if len(pkt) < ipv6HeaderLen {
		return 0, 0, transportTruncated
	}
	next, off := pkt[6], ipv6HeaderLen
	for {
		switch next {
		case protoHopByHop, protoRouting, protoDestOpts:
			if len(pkt) < off+2 {
				return 0, 0, transportTruncated
			}
			next, off = pkt[off], off+(int(pkt[off+1])+1)*8
		case protoFragment:
			if len(pkt) < off+8 {
				return 0, 0, transportTruncated
			}
			if binary.BigEndian.Uint16(pkt[off+2:off+4])&^7 != 0 {
				return 0, 0, transportAbsent
			}
			next, off = pkt[off], off+8
		case protoAH:
			return 0, 0, transportUnsupported
		default:
			if off > len(pkt) {
				return 0, 0, transportTruncated
			}
			return next, off, transportFound
		}
	}
}

// checksumOffset returns where proto keeps its checksum in its header, or
// false for a protocol without a pseudo-header checksum.
func checksumOffset(proto byte) (int, bool) {
	switch proto {
	case protoTCP:
		return 16, true
	case protoUDP:
		return 6, true
	case protoICMPv6:
		return 2, true
	default:
		return 0, false
	}
}

// checksumField returns the offset in pkt of the checksum of the transport
// header at l4, or false for a protocol without a pseudo-header checksum or
// a header too short to hold it.
func checksumField(pkt []byte, proto byte, l4 int) (int, bool) {
	off, ok := checksumOffset(proto)
	if !ok {
		return 0, false
	}
	at := l4 + off
	return at, len(pkt) >= at+2
}

// updateChecksum updates the checksum at field for a pseudo-header address
// changing from old to next. A UDP checksum of zero, which no IPv6 sender
// should send, is left as it is, and a UDP checksum never becomes zero.
func updateChecksum(pkt []byte, field int, proto byte, old, next []byte) {
	c := checksumAt(pkt, field)
	if proto == protoUDP && c == 0 {
		return
	}
	c = adjustChecksum(c, old, next)
	if proto == protoUDP && c == 0 {
		c = 0xffff
	}
	putChecksum(pkt, field, c)
}

func checksumAt(pkt []byte, at int) uint16 { return binary.BigEndian.Uint16(pkt[at : at+2]) }

func putChecksum(pkt []byte, at int, c uint16) { binary.BigEndian.PutUint16(pkt[at:at+2], c) }

// adjustChecksum returns the Internet checksum c updated for the 16-bit
// aligned bytes old becoming next, as RFC 1624 (equation 3) does. old and
// next have the same even length.
func adjustChecksum(c uint16, old, next []byte) uint16 {
	sum := uint32(^c)
	for i := 0; i+1 < len(old); i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(next[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
