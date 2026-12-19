// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

// icmpv6Proto is ICMPv6's IP protocol number.
const icmpv6Proto = 58

// pingOptions are the ping subcommand's flags.
type pingOptions struct {
	count    int
	interval time.Duration
	wait     time.Duration
	size     int
	id       int
}

// ping sends p.count ICMPv6 echo requests from s.src to dst through the
// tunnel, p.interval apart, and prints each reply and every ICMPv6 error the
// tunnel delivers to out. After the last request it waits p.wait for late
// replies, then prints a summary. It returns an error when no reply arrived.
func ping(ctx context.Context, s *session, dst netip.Addr, p pingOptions, out io.Writer) error {
	if !dst.Is6() || dst.Is4In6() {
		return fmt.Errorf("destination %s is not IPv6", dst)
	}
	// reply is an echo reply, or, with note set, another ICMPv6 message
	// to print.
	type reply struct {
		seq  int
		from netip.Addr
		size int
		note string
	}
	replies := make(chan reply, 64)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 65535)
		for {
			n, err := s.conn.ReadPacket(buf)
			if err != nil {
				return
			}
			from, m, ok := parseICMPv6(buf[:n])
			if !ok {
				continue
			}
			if e, isEcho := m.Body.(*icmp.Echo); isEcho && m.Type == ipv6.ICMPTypeEchoReply {
				if e.ID == p.id {
					select {
					case replies <- reply{seq: e.Seq, from: from, size: n}:
					default:
					}
				}
				continue
			}
			if m.Type != ipv6.ICMPTypeEchoRequest {
				select {
				case replies <- reply{from: from, note: fmt.Sprintf("ICMPv6 %v code %d", m.Type, m.Code)}:
				default:
				}
			}
		}
	}()

	_, _ = fmt.Fprintf(out, "PING %s from %s: %d-byte packets\n", dst, s.src, p.size)
	sentAt := map[int]time.Time{}
	received := 0
	record := func(r reply) {
		if r.note != "" {
			_, _ = fmt.Fprintf(out, "from %s: %s\n", r.from, r.note)
			return
		}
		start, ok := sentAt[r.seq]
		if !ok {
			return
		}
		delete(sentAt, r.seq)
		received++
		_, _ = fmt.Fprintf(out, "%d bytes from %s: icmp_seq=%d time=%s\n", r.size, r.from, r.seq,
			time.Since(start).Round(10*time.Microsecond))
	}
	tick := time.NewTicker(p.interval)
	defer tick.Stop()
	sent := 0
send:
	for sent < p.count {
		pkt, err := echoRequest(s.src, dst, p.id, sent, p.size)
		if err != nil {
			return err
		}
		sentAt[sent] = time.Now()
		icmpErr, err := s.conn.WritePacket(pkt)
		if err != nil {
			return fmt.Errorf("could not send echo request %d: %w", sent, err)
		}
		if icmpErr != nil {
			_, _ = fmt.Fprintf(out, "icmp_seq=%d: packet too big for the tunnel\n", sent)
		}
		sent++
		if sent == p.count {
			break
		}
		for {
			select {
			case r := <-replies:
				record(r)
				continue
			case <-tick.C:
			case <-readDone:
				break send
			case <-ctx.Done():
				break send
			}
			break
		}
	}
	timer := time.NewTimer(p.wait)
	defer timer.Stop()
wait:
	for len(sentAt) > 0 {
		select {
		case r := <-replies:
			record(r)
		case <-timer.C:
			break wait
		case <-readDone:
			break wait
		case <-ctx.Done():
			break wait
		}
	}
	_, _ = fmt.Fprintf(out, "--- %s ping statistics ---\n%d sent, %d received\n", dst, sent, received)
	if received == 0 {
		return fmt.Errorf("no echo reply from %s", dst)
	}
	return nil
}

// parseICMPv6 returns the source and message of an IPv6 packet carrying
// ICMPv6, and false for any other packet.
func parseICMPv6(pkt []byte) (netip.Addr, *icmp.Message, bool) {
	if len(pkt) < ipv6.HeaderLen || pkt[0]>>4 != 6 || pkt[6] != icmpv6Proto {
		return netip.Addr{}, nil, false
	}
	m, err := icmp.ParseMessage(icmpv6Proto, pkt[ipv6.HeaderLen:])
	if err != nil {
		return netip.Addr{}, nil, false
	}
	return netip.AddrFrom16([16]byte(pkt[8:24])), m, true
}

// echoRequest returns an IPv6 packet of size bytes, at least the headers,
// carrying an ICMPv6 echo request from src to dst.
func echoRequest(src, dst netip.Addr, id, seq, size int) ([]byte, error) {
	data := make([]byte, max(size-ipv6.HeaderLen-8, 0))
	m := icmp.Message{Type: ipv6.ICMPTypeEchoRequest, Body: &icmp.Echo{ID: id, Seq: seq & 0xffff, Data: data}}
	s, d := src.As16(), dst.As16()
	body, err := m.Marshal(icmp.IPv6PseudoHeader(s[:], d[:]))
	if err != nil {
		return nil, fmt.Errorf("could not build an echo request: %w", err)
	}
	pkt := make([]byte, ipv6.HeaderLen, ipv6.HeaderLen+len(body))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	pkt[6], pkt[7] = icmpv6Proto, 64
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	return append(pkt, body...), nil
}
