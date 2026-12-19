// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// tcpConnect opens a TCP connection from s.src to dst through a userspace
// netstack on the tunnel, reports it on log, then copies in to the
// connection and the connection to out. When in ends it half-closes the
// connection and returns once the peer closes its side. It closes s before
// returning.
func tcpConnect(ctx context.Context, s *session, dst netip.AddrPort, mtu uint32, in io.Reader, out, log io.Writer) error {
	if !dst.Addr().Is6() || dst.Addr().Is4In6() {
		return fmt.Errorf("destination %s is not IPv6", dst)
	}
	ns, err := newNetstack(s.src, mtu)
	if err != nil {
		return err
	}
	defer ns.close()
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	var pumps sync.WaitGroup
	defer func() {
		cancel()
		s.close()
		pumps.Wait()
	}()
	pump(ctx, cancel, &pumps, ns, s)

	conn, err := gonet.DialContextTCP(ctx, ns.stack, tcpip.FullAddress{
		NIC: nicID, Addr: tcpip.AddrFrom16(dst.Addr().As16()), Port: dst.Port(),
	}, ipv6.ProtocolNumber)
	if err != nil {
		return fmt.Errorf("could not connect to %s: %w", dst, err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(log, "TCP connected to %s from %s\n", dst, conn.LocalAddr())

	recv := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, conn)
		recv <- err
	}()
	go func() {
		if _, err := io.Copy(conn, in); err != nil {
			_, _ = fmt.Fprintf(log, "could not send: %v\n", err)
		}
		_ = conn.CloseWrite()
	}()
	select {
	case err := <-recv:
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("could not receive from %s: %w", dst, err)
		}
		return nil
	case <-ctx.Done():
		if err := parent.Err(); err != nil {
			return err
		}
		return errors.New("the CONNECT-IP tunnel closed")
	}
}

// pump moves packets between ns and the tunnel on two goroutines in wg. Both
// stop when the tunnel ends, which also calls stop, and the one sending
// stops when ctx is done. An ICMPv6 Packet Too Big the tunnel returns for an oversized packet
// goes back to ns.
func pump(ctx context.Context, stop context.CancelFunc, wg *sync.WaitGroup, ns *netstack, s *session) {
	wg.Go(func() {
		defer stop()
		buf := make([]byte, 65535)
		for {
			n, err := s.conn.ReadPacket(buf)
			if err != nil {
				return
			}
			ns.inject(buf[:n])
		}
	})
	wg.Go(func() {
		for {
			pkt := ns.read(ctx)
			if pkt == nil {
				return
			}
			icmpErr, err := s.conn.WritePacket(pkt)
			if err != nil {
				return
			}
			if icmpErr != nil {
				ns.inject(icmpErr)
			}
		}
	})
}
