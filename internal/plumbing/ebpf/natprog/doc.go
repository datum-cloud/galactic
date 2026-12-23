// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package natprog holds the compiled XDP programs implementing one shard of
// the sharded, stateful egress translation tier -- NAT66 (IPv6 to IPv6) and
// NAT64 (IPv6 to IPv4, RFC 6146) over one session table and one port
// allocator.
//
// It is deliberately its own datapath rather than a second personality on the
// edge gateway's: tenant egress toward an arbitrary internet destination is a
// different pattern from ingress toward a fixed VIP and backend pool, and needs
// its own placement ring, state, and maps, sharing nothing with that tier.
//
// nat.c is the single source of truth for the packet path; its header comment
// walks it, including why the two families' translation paths are separate
// tail-called programs behind one dispatcher rather than branches in one.
// `go generate` compiles it with clang into a CO-RE-portable BPF object and
// generates the matching Go bindings here.
//
// The generated files are gitignored rather than committed, as in the sibling
// datapath packages: a committed binary blob can drift out of sync with its
// source with nothing short of a byte-diff to catch it.
//
// This package neither loads nor attaches the programs; internal/plumbing/ebpf/
// natattach does, driven by cmd/galactic-nat.
package natprog

// Tail-call slot indices into the nat_progs program array, mirroring the
// datapath's own NAT_PROG_* constants. natattach populates every slot before
// the dispatcher is attached, so a packet never arrives at an empty one.
const (
	ProgNAT66Forward uint32 = 0
	ProgNAT66Return  uint32 = 1
	ProgNAT64Forward uint32 = 2
	ProgNAT64Return  uint32 = 3

	ProgNAT66ICMPForward uint32 = 4
	ProgNAT66ICMPReturn  uint32 = 5
	ProgNAT64ICMPForward uint32 = 6
	ProgNAT64ICMPReturn  uint32 = 7
	ProgNAT64ICMPError   uint32 = 8

	ProgNAT66TenantICMPError uint32 = 9
	ProgNAT64TenantICMPError uint32 = 10

	ProgCount uint32 = 11
)

// ShardFlagEchoResponder is shard_config.flags' NAT_SHARD_FLAG_ECHO_RESPONDER:
// set, the shard answers an Echo Request addressed to its own masquerade
// address instead of dropping it as unsolicited.
const ShardFlagEchoResponder uint8 = 0x1

// ShardFlagWKP is shard_config.flags' NAT_SHARD_FLAG_WKP: set, the shard also
// translates the RFC 6052 Well-Known Prefix 64:ff9b::/96 alongside its NAT64
// prefix.
const ShardFlagWKP uint8 = 0x2

// Address families as the datapath writes them into conn_key.family. They
// discriminate a NAT64 row, whose IPv4 addresses are stored IPv4-mapped, from a
// genuine IPv6 flow that happens to fall in ::ffff:0:0/96.
const (
	FamilyIPv6 uint8 = 6
	FamilyIPv4 uint8 = 4
)

// Session idle timeouts in seconds, mirroring the datapath's NAT_TIMEOUT_*
// constants; see nat.c for the RFC each follows.
const (
	TimeoutUDP            uint32 = 120
	TimeoutUDPDNS         uint32 = 30
	TimeoutTCPEstablished uint32 = 7440
	TimeoutTCPTransitory  uint32 = 240
	TimeoutICMP           uint32 = 60
)

// Session state bits in conn_value.state, mirroring NAT_SESS_*.
const (
	SessionTCPEstablished uint8 = 0x1
	SessionTCPClosing     uint8 = 0x2
)

// See the uSID program package's doc.go for why the include flags list both
// multiarch directories and why the compiler is not named explicitly.
//
// The packed-member warning is suppressed for a known false positive: the
// pointer fields into the L4 view all sit at compile-time-fixed even offsets
// within their packed structs, so they are genuinely 2-byte aligned despite the
// packed attribute.
//
// -mcpu=v3 lets the dedicated session budget read the value its own atomic add
// returned, which the default instruction set cannot express. It needs kernel
// 5.12 or later.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cflags "-O2 -g -mcpu=v3 -Wall -Wno-address-of-packed-member -idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include/aarch64-linux-gnu" -target bpfel,bpfeb -type conn_key -type conn_value -type shard_config -type nat_traffic_counter -type src_allow_key -type src_allow_value -type src_filter_config -type src_denied_key -type src_denied_value -type vlan_egress_value -type exit_block_key -type exit_block_value -type exit_addr_key -type exit_addr_value -type exit_rule -type exit_conn_value -type exit_probe_args Nat nat.c
