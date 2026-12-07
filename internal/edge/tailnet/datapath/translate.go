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
// packet's destination is rewritten the same way.
func translateToVPC(pkt []byte, toMapped map[netip.Addr]netip.Addr) {
	rewrite(pkt, srcOffset, dstOffset, toMapped)
}

// translateToTailnet rewrites a packet the gVPC sends a peer: its
// destination from the peer's gVPC address to its tailnet address. When the
// packet is an ICMPv6 error about a packet the peer sent, the quoted
// packet's source is rewritten the same way.
func translateToTailnet(pkt []byte, toTailnet map[netip.Addr]netip.Addr) {
	rewrite(pkt, dstOffset, srcOffset, toTailnet)
}

// rewrite replaces the address at off in the IPv6 packet pkt by its value
// in m, and updates the transport checksum, whose pseudo-header holds it.
// In an ICMPv6 error it also replaces the quoted packet's address at
// quotedOff, the other side, as the quoted packet travelled the other way.
// A non-first fragment has no transport header, so only its address
// changes; the first fragment's checksum covers the whole datagram, and the
// address enters it once, so updating it there is enough.
func rewrite(pkt []byte, off, quotedOff int, m map[netip.Addr]netip.Addr) {
	if len(pkt) < ipv6HeaderLen {
		return
	}
	old := [16]byte(pkt[off : off+16])
	to, ok := m[netip.AddrFrom16(old)]
	if !ok {
		return
	}
	next := to.As16()
	copy(pkt[off:off+16], next[:])
	proto, l4, ok := transport(pkt)
	if !ok {
		return
	}
	field, ok := checksumField(pkt, proto, l4)
	if !ok {
		return
	}
	updateChecksum(pkt, field, proto, old[:], next[:])
	if proto == protoICMPv6 && pkt[l4] <= icmpv6ErrorMax {
		rewriteQuoted(pkt, l4, quotedOff, m)
	}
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
	proto, l4, ok := transport(quoted)
	if !ok {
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
// protocol and the offset of its header. It returns false when the headers
// run past pkt, or pkt is a non-first fragment, which carries no transport
// header.
func transport(pkt []byte) (byte, int, bool) {
	if len(pkt) < ipv6HeaderLen {
		return 0, 0, false
	}
	next, off := pkt[6], ipv6HeaderLen
	for {
		switch next {
		case protoHopByHop, protoRouting, protoDestOpts:
			if len(pkt) < off+2 {
				return 0, 0, false
			}
			next, off = pkt[off], off+(int(pkt[off+1])+1)*8
		case protoFragment:
			if len(pkt) < off+8 {
				return 0, 0, false
			}
			if binary.BigEndian.Uint16(pkt[off+2:off+4])&^7 != 0 {
				return 0, 0, false
			}
			next, off = pkt[off], off+8
		case protoAH:
			if len(pkt) < off+2 {
				return 0, 0, false
			}
			next, off = pkt[off], off+(int(pkt[off+1])+2)*4
		default:
			return next, off, off <= len(pkt)
		}
	}
}

// checksumField returns the offset in pkt of the checksum of the transport
// header at l4, or false for a protocol without a pseudo-header checksum or
// a header too short to hold it.
func checksumField(pkt []byte, proto byte, l4 int) (int, bool) {
	var at int
	switch proto {
	case protoTCP:
		at = l4 + 16
	case protoUDP:
		at = l4 + 6
	case protoICMPv6:
		at = l4 + 2
	default:
		return 0, false
	}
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
