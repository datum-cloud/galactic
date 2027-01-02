// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// nicID is the netstack's only interface.
const nicID tcpip.NICID = 1

// netstack is a userspace IPv6 stack with one interface. Packets the stack
// sends come out of read, and packets for it go in through inject, so it
// needs no TUN device and no privileges.
type netstack struct {
	stack *stack.Stack
	link  *channel.Endpoint
}

// newNetstack returns a stack that owns addr, routes every IPv6 destination
// through its one interface and sends packets of at most mtu bytes. It
// answers ICMPv6 echo requests to addr and carries TCP.
func newNetstack(addr netip.Addr, mtu uint32) (*netstack, error) {
	if !addr.Is6() || addr.Is4In6() {
		return nil, fmt.Errorf("netstack address %s is not IPv6", addr)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, icmp.NewProtocol6},
	})
	link := channel.New(512, mtu, "")
	if err := s.CreateNIC(nicID, link); err != nil {
		s.Close()
		return nil, fmt.Errorf("could not create the netstack interface: %s", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom16(addr.As16()).WithPrefix(),
	}
	if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
		s.Close()
		return nil, fmt.Errorf("could not add %s to the netstack: %s", addr, err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: nicID}})
	return &netstack{stack: s, link: link}, nil
}

// inject delivers one IPv6 packet to the stack. The stack does not retain
// pkt.
func (n *netstack) inject(pkt []byte) {
	if len(pkt) == 0 || pkt[0]>>4 != 6 {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	n.link.InjectInbound(ipv6.ProtocolNumber, pb)
	pb.DecRef()
}

// read blocks until the stack sends a packet and returns it, or returns nil
// once ctx is done.
func (n *netstack) read(ctx context.Context) []byte {
	pb := n.link.ReadContext(ctx)
	if pb == nil {
		return nil
	}
	defer pb.DecRef()
	v := pb.ToView()
	defer v.Release()
	return append([]byte(nil), v.AsSlice()...)
}

// close stops the stack and its interface.
func (n *netstack) close() {
	n.link.Close()
	n.stack.Close()
}
