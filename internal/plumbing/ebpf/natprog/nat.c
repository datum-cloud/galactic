//go:build ignore

// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// nat.c implements the XDP datapath for one shard of the sharded, stateful
// egress translation tier. It serves two address families: NAT66 (IPv6 -> IPv6
// PAT) and NAT64 (IPv6 -> IPv4, RFC 6146). They are the same function --
// stateful egress PAT with a VRF-scoped session table, port allocation, and
// decap/re-encap on the return path -- so they share one session table, one
// port allocator, and one set of drop counters rather than existing as two
// near-duplicate programs.
//
// Both directions leave from the driver. A shard resolves its own next hop and
// transmits every packet it claims, forward and return alike, and hands nothing
// up to the kernel's forwarding path. That is a property, not an optimization:
// a shard's return leg is claimed at ingress and re-encapsulated back out
// before netfilter runs, so any leg that did go up would open connection
// tracking state whose other half never arrives. The kernel would then hold a
// TCP flow permanently in SYN_SENT and adjudicate the tenant's own ACK against
// it -- INVALID, by the state table, and dropped by any invalid-state rule on
// the node. Either both directions are visible to conntrack or neither is, and
// the return leg cannot be without giving up the SRv6 re-encapsulation it
// exists to perform. So: neither.
//
// The cost is that a shard node's netfilter rules do not see tenant egress at
// all, and that routing this program performs is a bpf_fib_lookup rather than
// the kernel's full output path -- no policy routing, no neighbour resolution
// it can wait on, and only the ICMP errors this program builds itself (see
// Scope). Each of the rest surfaces as a named drop counter instead.
//
// The whole tier is deliberately separate from the gateway's ingress datapath:
// tenant egress toward an arbitrary internet destination is a different traffic
// pattern from ingress toward a fixed VIP and backend pool, and gets its own
// placement ring, state, and return path, sharing no map or hash ring with that
// tier.
//
// A shard's identity is a SID plus one public address per family it serves.
// shard_sid is a real SRv6 uSID that other nodes' tenant-VRF egress routes
// encapsulate toward, with the Argument carrying the requesting tenant's VRFID:
// that reuses the existing per-node Argument allocation rather than inventing a
// second one, and gives this program tenant isolation the same way the ingress
// datapath's vrf_table lookup does. One SID serves both families -- which
// translation a packet gets is decided from the inner destination, not from a
// second SID, so a tenant VRF needs no second route and no second shard
// assignment to gain NAT64. shard_pub_addr6 (IPv6) and shard_pub_addr4 (IPv4)
// are the masquerade sources for their respective families, so ordinary unicast
// routing returns a reply to this exact shard with no hashing or cross-shard
// lookup on the return path.
//
// ---------------------------------------------------------------------
// Program structure: one dispatcher, tail-called leaves.
// ---------------------------------------------------------------------
//
// nat_ingress is the only program attached to the wire. It parses just far
// enough to decide which translation path a packet belongs to, then tail-calls
// into it:
//
//   nat66_forward       tenant -> IPv6 internet    (PAT, no header-family change)
//   nat66_return        IPv6 internet -> tenant
//   nat64_forward       tenant -> IPv4 internet    (RFC 6146/7915 translation)
//   nat64_return        IPv4 internet -> tenant
//   nat66_icmp_forward  tenant's ICMPv6 -> IPv6 internet
//   nat66_icmp_return   IPv6 internet's ICMPv6 -> tenant
//   nat64_icmp_forward  tenant's ICMPv6 -> IPv4 internet as ICMPv4
//   nat64_icmp_return   IPv4 internet's ICMPv4 Echo -> tenant as ICMPv6
//   nat64_icmp_error    IPv4 internet's ICMPv4 errors -> tenant as ICMPv6
//   nat66_tenant_icmp_error  tenant's ICMPv6 errors about a flow -> IPv6 internet
//   nat64_tenant_icmp_error  tenant's ICMPv6 errors about a flow -> IPv4 internet as ICMPv4
//
// The ICMP leaves are their own programs rather than branches in the TCP/UDP
// ones for the same budget reason the families are split: an ICMP error carries
// a second, quoted packet to parse and rewrite, and none of that belongs in the
// instruction count of a leaf that never sees one.
//
// Each leaf ends in leave_via: XDP_TX where the route egresses the interface
// the packet arrived on, XDP_REDIRECT where it does not. No leaf ends in
// XDP_PASS once it has touched the packet, with one exception: a return
// packet whose next hop toward the tenant node has no neighbor entry goes to
// the kernel fully encapsulated, so the kernel resolves the neighbor (see
// push_outer_header).
//
// The split is not stylistic. A single program holding both families' full
// translation paths -- each with its own header synthesis, checksum handling,
// and an unrolled port-allocation probe loop, all force-inlined -- is a
// verifier complexity risk with no upside. Tail calls give each leaf its own
// instruction budget, and keep a defect in one family's translation from
// growing the other's program at all. The dispatcher itself only reads.
//
// Dispatch, on the outer header:
//
//  1. Not IPv6 and not IPv4: XDP_PASS. Not configured yet, serving neither
//     family: XDP_PASS, this shard claiming nothing until it knows its own
//     identity.
//  2. IPv6 destination equal to shard_pub_addr6 is a reply from the IPv6
//     internet addressed to a masquerade source this shard allocated ->
//     nat66_return, or nat66_icmp_return for an ICMPv6 next header.
//  3. IPv6 destination whose top 64 bits match shard_sid, with an
//     IPv6-in-IPv6 next header, is a tenant's outbound packet encapsulated the
//     way any cross-node SRv6 destination is. The *inner* destination decides
//     the family: inside nat64_prefix, or inside 64:ff9b::/96 when
//     NAT_SHARD_FLAG_WKP is set -> nat64_forward, otherwise nat66_forward;
//     or the _icmp_ leaf of the same family for an inner ICMPv6 packet.
//     The source filter, when on, runs first; see its section below.
//  4. IPv4 destination equal to shard_pub_addr4 is a reply from the IPv4
//     internet -> nat64_return; for ICMPv4, nat64_icmp_error for an error
//     type and nat64_icmp_return for anything else.
//  5. Anything else: XDP_PASS.
//
// Step 3 always reads the inner header, which the IPv6-only dispatch did not
// need to before ICMP: the inner next header picks the leaf.
//
// ---------------------------------------------------------------------
// Scope.
// ---------------------------------------------------------------------
//
// TCP, UDP, and ICMP, both families. Fragment handling (RFC 6146 section 3.4)
// is deliberately absent, not overlooked: it is a subsystem rather than a
// branch, tracked as its own follow-on. Its absence is counted, not silent --
// an IPv4 fragment or a packet carrying IPv4 options on the return path
// increments a named drop reason, so "NAT64 works except for X" is a readable
// counter rather than a support ticket.
//
// NAT66 ICMPv6 covers what a tenant behind a translator needs: its own ping,
// and the errors the internet sends back about its flows. A tenant's Echo
// Request is translated like a UDP datagram, the Echo Identifier standing in
// for the port. Destination Unreachable, Packet Too Big, Time Exceeded, and
// Parameter Problem are matched by the packet they quote -- which is the packet
// this shard sent -- and rewritten so the tenant sees an error about the packet
// it sent. Neighbor Discovery is passed to the kernel untouched; every other
// ICMPv6 message addressed to a masquerade address is dropped against a named
// reason. NAT64 translates a tenant's ping the same way, ICMPv6 Echo to ICMPv4
// Echo and back, and translates the ICMPv4 errors the IPv4 internet sends
// about a tenant's flows into the ICMPv6 errors RFC 7915 section 4.2 maps them
// to, quoted packet included.
//
// The one error this shard sends on its own behalf is the one only it can: a
// reply that fits the internet path but not the fabric once re-encapsulated
// gets its sender a Packet Too Big, or a Fragmentation Needed over NAT64 (see
// send_too_big6). A tenant packet whose hop limit expires here is still
// dropped without a Time Exceeded, counted as hop_limit_exceeded.
//
// An Echo Request addressed to a masquerade address itself is answered only
// when the operator turns on the echo responder (NAT_SHARD_FLAG_ECHO_RESPONDER),
// and every reply comes out of a per-CPU token bucket (icmp_rate_bucket).
//
// There is no tenant-identity check beyond the Argument itself. A forged
// Argument misdirects only the forger's own isolation bucket, never a
// legitimate tenant's.
//
// ---------------------------------------------------------------------
// SRv6 source filtering.
// ---------------------------------------------------------------------
//
// Before either forward leg, the dispatcher can verify the outer source of an
// encapsulated tenant packet, as a second check alongside the underlay's own
// isolation. nat_src_filter_config selects the mode: off (the default, a
// single array read and no other change), audit (count every decision,
// forward everything), or enforce (drop what fails).
//
// The source must first be a well-formed tenant SID: Function End.DT46, a
// non-zero Argument, and zero padding. The return leg re-encapsulates toward
// that exact address, so a source that fails this could never receive a reply
// and loses nothing by being refused. This part needs no control-plane state
// and applies from the moment the mode leaves off.
//
// Once the control plane marks the allow-list populated, the source must also
// fall inside a prefix in nat_src_allow, and arrive on an uplink that prefix is
// bound to: nat_uplink_slot maps an ingress ifindex to a slot, and the entry's
// iface_mask names the slots it is reachable through. Until the first
// complete sync the prefix and interface checks are bypassed and counted as
// such, so a control plane that has not run yet cannot black-hole egress.
//
// Denied sources are recorded by locator (their top 64 bits) in an LRU for
// triage. None of this state shares a map with the translation paths, so
// adding it leaves every existing pinned map as it was.
#include <linux/bpf.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define NAT_ALWAYS_INLINE inline __attribute__((always_inline))

// NAT_BARRIER_VAR handles the same verifier bounds-narrowing behavior the
// other datapath files document under their own names. Each file is
// self-contained with one external header dependency, so the macro is repeated
// rather than imported.
#define NAT_BARRIER_VAR(var) asm volatile("" : "=r"(var) : "0"(var))

// ---------------------------------------------------------------------
// BPF helper function declarations.
// ---------------------------------------------------------------------

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
				    __u64 flags) = (void *) BPF_FUNC_map_update_elem;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_delete_elem;
static long (*bpf_xdp_adjust_head)(void *ctx, int delta) = (void *) BPF_FUNC_xdp_adjust_head;
static __s64 (*bpf_csum_diff)(__be32 *from, __u32 from_size, __be32 *to, __u32 to_size,
			       __wsum seed) = (void *) BPF_FUNC_csum_diff;
static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params, __s32 plen,
			       __u32 flags) = (void *) BPF_FUNC_fib_lookup;
static long (*bpf_tail_call)(void *ctx, void *prog_array_map, __u32 index) = (void *) BPF_FUNC_tail_call;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *) BPF_FUNC_redirect;
static __u64 (*bpf_ktime_get_ns)(void) = (void *) BPF_FUNC_ktime_get_ns;
static __u32 (*bpf_get_prandom_u32)(void) = (void *) BPF_FUNC_get_prandom_u32;
static long (*bpf_xdp_adjust_tail)(void *ctx, int delta) = (void *) BPF_FUNC_xdp_adjust_tail;

// ---------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------

#define NAT_AF_INET 2
#define NAT_AF_INET6 10
#define NAT_ETH_P_IPV6 0x86DD
#define NAT_ETH_P_8021Q 0x8100
#define NAT_VLAN_HLEN 4
#define NAT_ETH_P_IP 0x0800
#define NAT_IPPROTO_TCP 6
#define NAT_IPPROTO_UDP 17
#define NAT_IPPROTO_IPV6 41 // both this shard's own pushed header, and the tenant's inbound one
#define NAT_IPPROTO_ICMPV6 58
#define NAT_IPPROTO_ICMP 1

// ICMPv4 message types (RFC 792).
#define NAT_ICMP_ECHO_REPLY 0
#define NAT_ICMP_DEST_UNREACH 3
#define NAT_ICMP_ECHO_REQUEST 8
#define NAT_ICMP_TIME_EXCEEDED 11
#define NAT_ICMP_PARAM_PROBLEM 12

// A translated ICMPv4 error has its front rebuilt: its own 8-byte header, the
// quoted packet's IPv6 header, and the first 8 bytes of the quoted transport
// header. Whatever the quote carries past those stays where it lies. See
// nat64_icmp_error.
#define NAT_QUOTED_L4_LEN 8
#define NAT_ICMP6_ERR_FRONT (8 + NAT_IP6HDR_LEN + NAT_QUOTED_L4_LEN)
#define NAT_IP6_MIN_MTU 1280
// RFC 4443 section 2.4(c): an ICMPv6 error never makes its packet larger than
// the IPv6 minimum MTU. Beyond that, the quote is cut to the rebuilt front.
#define NAT_ICMP6_ERR_MAX (NAT_IP6_MIN_MTU - NAT_IP6HDR_LEN)

// ICMPv6 message types (RFC 4443, RFC 4861). The four error types share one
// layout -- an 8-byte header followed by as much of the offending packet as
// fits -- and are contiguous, which the return leaf's range test relies on.
#define NAT_ICMPV6_DEST_UNREACH 1
#define NAT_ICMPV6_PACKET_TOO_BIG 2
#define NAT_ICMPV6_TIME_EXCEEDED 3
#define NAT_ICMPV6_PARAM_PROBLEM 4
#define NAT_ICMPV6_ECHO_REQUEST 128
#define NAT_ICMPV6_ECHO_REPLY 129
#define NAT_ICMPV6_ND_FIRST 133 // Router Solicitation
#define NAT_ICMPV6_ND_LAST 137  // Redirect

#define NAT_PAT_PROBE_LIMIT 8
#define NAT_PAT_PORT_BASE 32768
#define NAT_PAT_PORT_RANGE 28000

// Session idle timeouts, in seconds. A session expires once its reverse row has
// gone this long without a translated packet in either direction; see
// session_expired.
//
//   UDP              120  RFC 4787 REQ-5's floor (RFC 6146 UDP_MIN). The
//                         recommended 300 would hold a busy shard's table
//                         full of finished flows.
//   UDP, port 53      30  REQ-5a allows a shorter timer for a well-known
//                         port. A DNS exchange is one query and one answer,
//                         and a stub resolver gives up on it within a few
//                         5-second retries, so a row older than that only
//                         holds a port.
//   TCP established 7440  RFC 5382 REQ-5, RFC 6146 TCP_EST: 2h04m.
//   TCP transitory   240  RFC 5382 REQ-5, RFC 6146 TCP_TRANS: a session
//                         the peer has not answered yet, or one either side
//                         has sent FIN or RST on.
//   ICMP Echo         60  RFC 5508 REQ-2, RFC 6146 ICMP_TIMEOUT.
#define NAT_TIMEOUT_UDP 120
#define NAT_TIMEOUT_UDP_DNS 30
#define NAT_TIMEOUT_TCP_EST 7440
#define NAT_TIMEOUT_TCP_TRANS 240
#define NAT_TIMEOUT_ICMP 60
#define NAT_DNS_PORT 53

// conn_value.state bits, meaningful on a TCP session's reverse row.
#define NAT_SESS_TCP_EST 0x1
#define NAT_SESS_TCP_CLOSING 0x2

#define NAT_TCP_FIN 0x01
#define NAT_TCP_RST 0x04
#define NAT_TCP_ACK 0x10

// conn_key.family discriminates the two families' rows inside the one session
// table. A NAT64 row stores its IPv4 addresses IPv4-mapped into the 16-byte
// address fields, which without this byte could alias a genuine IPv6 flow to
// ::ffff:0:0/96. Making the family part of the key is what keeps the two
// families' entries structurally separate rather than merely unlikely to
// collide.
#define NAT_FAMILY_V6 6
#define NAT_FAMILY_V4 4

// Tail-call slots in nat_progs. Kept in sync with natprog's Go constants and
// with natattach's population order.
#define NAT_PROG_NAT66_FORWARD 0
#define NAT_PROG_NAT66_RETURN 1
#define NAT_PROG_NAT64_FORWARD 2
#define NAT_PROG_NAT64_RETURN 3
#define NAT_PROG_NAT66_ICMP_FORWARD 4
#define NAT_PROG_NAT66_ICMP_RETURN 5
#define NAT_PROG_NAT64_ICMP_FORWARD 6
#define NAT_PROG_NAT64_ICMP_RETURN 7
#define NAT_PROG_NAT64_ICMP_ERROR 8
#define NAT_PROG_NAT66_TENANT_ICMP_ERROR 9
#define NAT_PROG_NAT64_TENANT_ICMP_ERROR 10
#define NAT_PROG_COUNT 11

// shard_config.flags bits.
//
// ECHO_RESPONDER makes the shard answer an Echo Request addressed to one of its
// own masquerade addresses, which it otherwise drops as unsolicited. Off unless
// an operator turns it on (GALACTIC_NAT_ECHO_RESPONDER): an internet-facing
// address that answers pings is a policy choice, not a default.
#define NAT_SHARD_FLAG_ECHO_RESPONDER 0x1
// WKP additionally translates the RFC 6052 Well-Known Prefix 64:ff9b::/96
// alongside nat64_prefix. Meaningful only with serves_v4.
#define NAT_SHARD_FLAG_WKP 0x2

// The ICMP this shard emits on its own behalf -- echo-responder replies, and
// the Packet Too Big and Fragmentation Needed it sends a sender whose reply
// the fabric cannot carry -- is limited by one token bucket per CPU: NAT_ICMP_RATE messages a second with a
// burst of NAT_ICMP_BURST, per CPU. See icmp_rate_bucket.
#define NAT_ICMP_RATE 1000
#define NAT_ICMP_BURST 100
#define NAT_ICMP_COST_NS (1000000000ULL / NAT_ICMP_RATE)

// The ICMP errors this shard translates and passes on, in either direction and
// over either family, are limited per VM rather than per CPU: NAT_XLATE_ICMP_RATE
// errors a second with a burst of NAT_XLATE_ICMP_BURST, for each tenant address
// and direction, per CPU. The rate sits far above what Path MTU discovery needs,
// since a sender sends one error per oversized packet and then shrinks its
// packets. See icmp_xlate_bucket.
#define NAT_XLATE_ICMP_RATE 100
#define NAT_XLATE_ICMP_BURST 50
#define NAT_XLATE_ICMP_COST_NS (1000000000ULL / NAT_XLATE_ICMP_RATE)

// The direction half of an icmp_xlate_key: an error the internet sent toward a
// VM, and one a VM sent toward the internet.
#define NAT_XLATE_DIR_INBOUND 0
#define NAT_XLATE_DIR_OUTBOUND 1

// The IPv6 and IPv4 fixed header sizes, and the difference a NAT64 translation
// adds to or removes from the front of a packet.
#define NAT_IP6HDR_LEN 40
#define NAT_IP4HDR_LEN 20
#define NAT_V6_V4_DELTA (NAT_IP6HDR_LEN - NAT_IP4HDR_LEN)

// ---------------------------------------------------------------------
// Minimal, self-contained header structs, byte-exact to the wire formats.
// ---------------------------------------------------------------------

struct nat_ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__be16 h_proto;
} __attribute__((packed));

struct nat_ip6hdr {
	__u8 vtc_flow[4];
	__be16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
} __attribute__((packed));

struct nat_iphdr {
	__u8 version_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__be16 check;
	__be32 saddr;
	__be32 daddr;
} __attribute__((packed));

struct nat_tcphdr {
	__be16 source;
	__be16 dest;
	__be32 seq;
	__be32 ack_seq;
	__u8 doff_reserved;
	__u8 flags;
	__be16 window;
	__be16 check;
	__be16 urg_ptr;
} __attribute__((packed));

struct nat_udphdr {
	__be16 source;
	__be16 dest;
	__be16 len;
	__be16 check;
} __attribute__((packed));

// struct nat_icmphdr is the fixed 8-byte header every ICMP message this program
// reads starts with. id and seq are an Echo message's Identifier and Sequence
// Number; on an error message the same four bytes are the type-specific word
// (unused, an MTU, or a pointer), which this program does not rewrite.
struct nat_icmphdr {
	__u8 type;
	__u8 code;
	__be16 check;
	__be16 id;
	__be16 seq;
} __attribute__((packed));

// ---------------------------------------------------------------------
// Map key/value types.
// ---------------------------------------------------------------------

// struct conn_key. The forward row is keyed by the tenant backend's facing
// tuple, plus the two fields that together identify which tenant it belongs to.
// The reverse row is keyed by the internet peer's tuple against this shard's
// public address for the family and the masquerade port, with both tenant
// fields zero: that pair is already globally unique, this shard having
// allocated it from its own address.
//
// Tenant identity is composed, not carried in one field:
//
//   encap_src   the source of the SRv6 outer header -- the address of the
//               worker node the flow was encapsulated from, unique per node
//   tenant_arg  this flow's VRFID, read from the SRv6 Argument, unique per
//               *node* because Arguments are allocated per BGPRouter
//
// Neither alone identifies a tenant fabric-wide. Together they do, which is why
// both are in the key. Without encap_src, two tenants on different nodes
// holding the same node-local Argument -- an ordinary occurrence, since the
// allocator's uniqueness scope is one router -- share a row whenever their
// inner tuples also match, and the second tenant's replies are re-encapsulated
// toward the first tenant's node.
//
// encap_src is doing all the work today: nothing yet writes a per-tenant
// Argument into a shard SID, so tenant_arg is whatever constant the operator
// configured and is identical for every tenant. That is a gap in route
// installation, not here; this key is correct either way, and becomes
// fully per-tenant once the Argument is threaded through.
//
// family separates the two address families' rows; see NAT_FAMILY_V4.
//
// An ICMP Echo flow has no ports, so its Echo Identifier takes the port's
// place on the side this shard rewrites and the other side is zero: the
// forward row holds the tenant's Identifier in sport, the reverse row the
// masquerade Identifier in dport. proto keeps those rows apart from TCP and UDP
// rows over the same addresses, so the masquerade Identifiers are allocated
// from the same probe and range as ports without ever colliding with one.
struct conn_key {
	__u8 family;
	__u8 proto;
	__u16 tenant_arg;
	__be16 sport;
	__be16 dport;
	__u8 saddr[16];
	__u8 daddr[16];
	__u8 encap_src[16];
};

// struct conn_value carries the full picture of one translated
// egress flow -- both directions read the same value, oriented by which
// key found it.
//
// For a NAT64 flow, dest_addr holds the *synthesized* IPv6 destination the
// tenant originally sent to (whichever prefix it used plus the peer's IPv4
// address), not the peer's IPv4 address alone. The return path needs it
// verbatim as the IPv6 source it rebuilds toward the tenant: a reply whose
// source is anything else does not match the socket the tenant opened.
//
// The value holds every field of the forward key -- tenant_arg is here for
// that alone -- so a reverse row names its forward row. proto is the tenant's
// protocol, ICMPv6 for a NAT64 Echo whose reverse key holds ICMP.
//
// last_seen (seconds of the monotonic clock) and state are the session's, and
// only the reverse row's copy is kept current; a forward row's records when it
// was written.
struct conn_value {
	__u8 backend_addr[16];
	__be16 backend_port;
	__u8 dest_addr[16];
	__be16 dest_port;
	__be16 shard_port;
	__u8 backend_usid[16];
	__u8 proto;
	__u8 family;
	__u16 tenant_arg;
	__u8 state; // NAT_SESS_*
	__u8 pad;
	__u32 last_seen;
};

// struct shard_config is shard_config_table's single-entry value.
//
// serves_v6 and serves_v4 are explicit rather than inferred from an address
// being non-zero: "this shard performs NAT64" is a deployment decision, and
// making it a flag keeps a half-written config from being read as a working
// one. A shard with serves_v4 == 0 never executes an instruction of NAT64
// translation.
struct shard_config {
	__u8 shard_sid[16];
	__u8 shard_pub_addr6[16];
	__u8 nat64_prefix[16];
	__be32 shard_pub_addr4;
	__u8 serves_v6;
	__u8 serves_v4;
	__u8 flags; // NAT_SHARD_FLAG_*
	__u8 pad;
};

enum nat_drop_reason {
	// 0-8 keep the indices they had when this file served NAT66 alone, so an
	// existing counter series stays the same series after the generalization.
	DROP_REASON_NAT66_NO_RETURN_CONN     = 0,
	DROP_REASON_NAT66_MALFORMED_RETURN   = 1,
	DROP_REASON_NAT66_PAT_EXHAUSTED      = 2,
	DROP_REASON_NAT66_MALFORMED_FORWARD  = 3,
	DROP_REASON_NAT_FIB_NO_NEIGH         = 4,
	DROP_REASON_NAT_FIB_UNREACHABLE      = 5,
	DROP_REASON_NAT_FIB_FRAG_NEEDED      = 6,
	DROP_REASON_NAT_FIB_LOOKUP_FAILED    = 7,
	DROP_REASON_NAT_ADJUST_HEAD_FAILED   = 8,
	DROP_REASON_NAT64_NO_RETURN_CONN     = 9,
	DROP_REASON_NAT64_MALFORMED_RETURN   = 10,
	DROP_REASON_NAT64_PAT_EXHAUSTED      = 11,
	DROP_REASON_NAT64_MALFORMED_FORWARD  = 12,
	DROP_REASON_NAT64_V4_FRAGMENT        = 13,
	DROP_REASON_NAT64_V4_OPTIONS         = 14,
	DROP_REASON_NAT64_SHARD_UNAVAILABLE  = 15,
	// 16-18 arrived with the forward legs' own transmit. Appended rather than
	// slotted in beside the other forward-path reasons, so every counter series
	// that existed before keeps its index.
	DROP_REASON_NAT_HOP_LIMIT_EXCEEDED   = 16,
	DROP_REASON_NAT_NO_EGRESS_IFINDEX    = 17,
	DROP_REASON_NAT_REDIRECT_FAILED      = 18,
	// 19 onward arrived with ICMP, appended for the same reason.
	//
	// malformed and no_conn mirror the TCP/UDP pair. untranslatable is a
	// well-formed message this shard has no translation for -- an ICMP type it
	// does not handle, or an error quoting a packet it could not have sent --
	// and is a policy outcome, not a parse failure; unsolicited is an Echo
	// Request addressed to the masquerade address itself rather than a reply
	// to anything a tenant sent.
	DROP_REASON_NAT66_ICMP_MALFORMED     = 19,
	DROP_REASON_NAT66_ICMP_NO_CONN       = 20,
	DROP_REASON_NAT_ICMP_UNTRANSLATABLE  = 21,
	DROP_REASON_NAT_ICMP_UNSOLICITED     = 22,
	DROP_REASON_NAT64_ICMP_MALFORMED     = 23,
	DROP_REASON_NAT64_ICMP_NO_CONN       = 24,
	// A message this shard would have emitted on its own behalf, refused by
	// icmp_rate_bucket.
	DROP_REASON_NAT_ICMP_RATE_LIMITED    = 25,
	// A tenant packet, Echo included, whose NAT64 destination embeds a
	// non-global IPv4 address (see v4_non_global).
	DROP_REASON_NAT64_NON_GLOBAL_DEST    = 26,

	// A dedicated egress flow refused because its rule is at its session
	// budget, or because the dedicated session table itself is full. Neither
	// touches any other rule's sessions or the shared table.
	DROP_REASON_NAT_EXIT_BUDGET          = 27,
	DROP_REASON_NAT_EXIT_TABLE_FULL      = 28,
	// A dedicated egress flow that selects an exit address the operator has
	// suspended, or a packet addressed to one.
	DROP_REASON_NAT_EXIT_SUSPENDED       = 29,
	// A translated ICMP error, in either direction, refused because its VM has
	// used up its icmp_xlate_bucket. Counted apart from
	// DROP_REASON_NAT_ICMP_RATE_LIMITED, which covers the ICMP the shard emits
	// on its own behalf.
	DROP_REASON_NAT_ICMP_XLATE_RATE_LIMITED = 30,
	DROP_REASON_NAT_COUNT                = 31,
};

// Source filter modes, stored in src_filter_config.mode. The array's zero
// value is off, so a datapath whose control plane never writes the map
// behaves exactly as it did before the filter existed.
#define NAT_SRC_FILTER_OFF 0
#define NAT_SRC_FILTER_AUDIT 1
#define NAT_SRC_FILTER_ENFORCE 2

// src_allow_value.flags. ANY_IFACE accepts the prefix on every uplink, for a
// peer whose reachability is not tied to one link.
#define NAT_SRC_ALLOW_ANY_IFACE 0x1

// nat_uplink_slot values index a 32-bit mask, so slots run 0-31.
#define NAT_SRC_MAX_SLOT 31

// uFMT 48+16 field constants, matching internal/plumbing/ebpf/uformat.
#define NAT_USID_FUNCTION_END_DT46 0xE

// Indices into nat_src_filter_stats. The map is sized NAT_SRC_STAT_SLOTS rather
// than to the count in use, so a later counter is an append that leaves the
// pinned map's layout, and so every other pinned map, untouched.
enum nat_src_stat {
	NAT_SRC_STAT_CHECKED            = 0,
	NAT_SRC_STAT_ALLOWED            = 1,
	NAT_SRC_STAT_DENY_PREFIX        = 2,
	NAT_SRC_STAT_DENY_IFACE         = 3,
	NAT_SRC_STAT_DENY_STRUCTURE     = 4,
	NAT_SRC_STAT_BYPASS_UNPOPULATED = 5,
	NAT_SRC_STAT_COUNT              = 6,
	NAT_SRC_STAT_SLOTS              = 16,
};

// struct src_allow_key is nat_src_allow's LPM key: prefixlen in bits, then the
// address in network order.
struct src_allow_key {
	__u32 prefixlen;
	__u8 addr[16];
};

// struct src_allow_value binds an allowed prefix to the uplinks it may arrive
// on: bit N of iface_mask is uplink slot N.
struct src_allow_value {
	__u32 iface_mask;
	__u32 flags;
};

// struct src_filter_config is nat_src_filter_config's single entry. populated
// is set once the control plane has completed a full sync of nat_src_allow;
// generation is the control plane's own sync counter, exposed for
// observability and never read by the datapath.
struct src_filter_config {
	__u32 mode;
	__u32 populated;
	__u64 generation;
};

// struct src_denied_key is a denied source's locator: its top 64 bits, Block
// and Node-ID, which identify the sending node whatever its Argument.
struct src_denied_key {
	__u8 locator[8];
};

// struct src_denied_value records the most recent denial for one locator.
// packets is approximate under concurrent updates from several CPUs.
struct src_denied_value {
	__u64 packets;
	__u64 last_seen_ns;
	__u32 last_reason;
	__u32 last_ifindex;
};

// ---------------------------------------------------------------------
// Maps.
// ---------------------------------------------------------------------

// nat_conn_table holds every session this shard translates, ICMP included, as
// a forward row and a reverse row.
//
// A session expires after its protocol's idle timeout (NAT_TIMEOUT_*), with no
// sweeper: the reverse row carries the session's last_seen, which a translated
// packet in either direction refreshes, and every path that finds a row asks
// whether it has expired. An expired session translates nothing, its forward
// row is replaced by a fresh claim on the tenant's next packet, and its port is
// taken back by the first claim that collides with it (claim_masquerade_port).
// Until then it holds its slots, and the LRU still evicts under pressure.
//
// The LRU evicts each row on its own, so a session can lose one half. A forward
// row whose reverse row is gone, or names another session, is replaced by a
// fresh claim on the next packet. A reverse row whose forward row is gone keeps
// translating replies until it expires, and a claim for the same flow adopts
// it rather than leave its port held. A forward row left behind by a session
// that never sends again waits for the LRU; it holds no port.
//
// ICMP Echo rows share the table, and its 65536-entry LRU, with TCP and UDP
// rather than living in a map of their own. That is a deliberate trade: a burst
// of tenant pings to many destinations can evict live TCP and UDP sessions,
// whose next reply then counts as no_return_conn. It is accepted because a
// tenant pinging at a rate that churns the table would churn it just as hard
// with UDP, and a second map would split one capacity budget into two that
// have to be sized separately. If the trade ever stops holding, ICMP rows move
// to a separate, smaller LRU, and only the ICMP leaves change.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct conn_key);
	__type(value, struct conn_value);
} nat_conn_table SEC(".maps");

// struct session_scratch is a forward leg's session working set: the flow's
// two keys, the value a new session is written with, and the forward key
// release_session rebuilds from a reverse row. The NAT64 forward legs'
// translation already held 496 of their 512 stack bytes without it.
struct session_scratch {
	struct conn_key fwd;
	struct conn_key rev;
	struct conn_key victim;
	struct conn_value cv;
};

// nat_scratch is one session_scratch per CPU. A leg runs to completion on its
// CPU, so nothing else touches the entry while it is in use.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct session_scratch);
} nat_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct shard_config);
} shard_config_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, NAT_PROG_COUNT);
	__type(key, __u32);
	__type(value, __u32);
} nat_progs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, DROP_REASON_NAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} drop_reasons SEC(".maps");

// neigh_fallbacks counts the encapsulated return packets passed to the kernel
// because the next hop toward the tenant node had no neighbor entry; see
// push_outer_header. They are not drops, so they have their own map rather
// than a drop_reasons bucket.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} neigh_fallbacks SEC(".maps");

// struct vlan_egress_value is vlan_egress's value: the device a VLAN
// netdevice sits on and its 802.1Q VLAN ID, host order.
struct vlan_egress_value {
	__u32 lower_ifindex;
	__u16 vid;
	__u16 pad;
};

// vlan_egress maps the VLAN netdevice of each tagged uplink this shard uses to
// its lower device and VLAN ID. The control plane fills it from netlink
// (internal/plumbing/ebpf/vlanegress); nothing here writes it.
//
// bpf_fib_lookup names the VLAN netdevice for a route through it, and a native
// XDP redirect to a VLAN netdevice drops every frame, since a VLAN netdevice
// has no ndo_xdp_xmit. leave_via therefore pushes the tag itself and leaves
// through the lower device. A VLAN netdevice missing here is redirected to as
// the FIB named it, as before.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct vlan_egress_value);
} vlan_egress SEC(".maps");

// Translated traffic, by address family, direction and how the packet left.
// The slot is family * 4 + direction * 2 + action, mirrored in Go by
// natprog.TrafficSlot.
enum nat_traffic_family {
	NAT_TRAFFIC_NAT66 = 0,
	NAT_TRAFFIC_NAT64 = 1,
};

enum nat_traffic_direction {
	NAT_TRAFFIC_OUTBOUND = 0, // tenant to internet, decapsulated and translated
	NAT_TRAFFIC_RETURN = 1,   // internet to tenant, translated and encapsulated
};

enum nat_traffic_action {
	NAT_TRAFFIC_REDIRECT = 0, // left over another interface
	NAT_TRAFFIC_TX = 1,       // left over the interface it arrived on
};

#define NAT_TRAFFIC_SLOTS 8

// struct nat_traffic_counter is one slot's translated packets and bytes, per
// CPU. bytes is the translated packet's IP header and payload, without the
// Ethernet header or the SRv6 outer header a return packet carries, so the
// two directions measure the same thing.
struct nat_traffic_counter {
	__u64 packets;
	__u64 bytes;
};

// nat_traffic counts every packet a leg translated and queued for transmit.
// Packets the shard generates itself (Packet Too Big, Fragmentation Needed,
// echo replies) and packets it passes on unclaimed are not translations and
// are not counted here.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_TRAFFIC_SLOTS);
	__type(key, __u32);
	__type(value, struct nat_traffic_counter);
} nat_traffic SEC(".maps");

// nat_claims counts every new session's masquerade port claim by how many
// probes it took, per CPU: slot family * 24 + protocol * 8 + (probes - 1),
// family 0 for NAT66 and 1 for NAT64, protocol 0 TCP, 1 UDP, 2 ICMP Echo.
// Mirrored in Go by natprog.ClaimSlot. A claim that finds no port within
// NAT_PAT_PROBE_LIMIT probes is a pat_exhausted drop instead, and a claim that
// adopts a live session's port opens no new session, so neither is counted.
#define NAT_CLAIM_SLOTS (2 * 3 * NAT_PAT_PROBE_LIMIT)

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_CLAIM_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} nat_claims SEC(".maps");

// struct icmp_bucket is one CPU's token bucket, held as nanoseconds of credit
// rather than whole tokens so a refill is an addition, with no division on the
// packet path: each message costs NAT_ICMP_COST_NS, and credit accrues one
// nanosecond per nanosecond up to NAT_ICMP_BURST messages' worth.
struct icmp_bucket {
	__u64 last_ns;
	__u64 credit_ns;
};

// icmp_rate_bucket limits the ICMP this shard emits on its own behalf, with one
// independent bucket per CPU and no locking.
//
// That makes the effective limit for the whole shard the per-CPU rate times the
// number of CPUs receiving traffic, which scales with the uplinks' RSS queue
// count rather than being one fixed number per shard. It is also not per peer:
// one peer that drains a CPU's bucket suppresses this shard's messages to every
// other peer hashed to that CPU until it refills. Both are accepted for now; a
// per-peer or global limiter is the follow-up if either shows up in practice,
// and every refusal is counted as icmp_rate_limited so it will.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct icmp_bucket);
} icmp_rate_bucket SEC(".maps");

// struct icmp_xlate_key names one VM's bucket: the tenant's SRv6 SID and its
// address, so two tenants that overlap on an address stay apart, and the
// direction, so a flood one way leaves the other open. It has no padding the
// compiler would add, so a lookup of an equal key finds the same entry.
struct icmp_xlate_key {
	__u8 usid[16];
	__u8 addr[16];
	__u8 dir;
	__u8 pad[7];
};

// icmp_xlate_bucket limits the ICMP errors this shard translates and passes on,
// with one bucket per VM and direction, and one copy of each per CPU so the
// packet path takes no lock. A VM that reaches its limit stops only its own
// errors. The map is an LRU, so the entries for VMs that have gone quiet make
// room for active ones and the map cannot fill. As with icmp_rate_bucket the
// effective limit for a VM is the per-CPU rate times the CPUs receiving its
// errors. Every refusal is counted as icmp_xlate_rate_limited.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct icmp_xlate_key);
	__type(value, struct icmp_bucket);
} icmp_xlate_bucket SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct src_allow_key);
	__type(value, struct src_allow_value);
} nat_src_allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NAT_SRC_MAX_SLOT + 1);
	__type(key, __u32);
	__type(value, __u32);
} nat_uplink_slot SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct src_filter_config);
} nat_src_filter_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_SRC_STAT_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} nat_src_filter_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct src_denied_key);
	__type(value, struct src_denied_value);
} nat_src_denied SEC(".maps");

// ---------------------------------------------------------------------
// Local shard delivery (Galactic Worker's local.veth_pair handoff).
// ---------------------------------------------------------------------
//
// A tenant on this node reaches this shard through its VPC's
// service-internal veth pair instead of over the fabric. Worker's Local
// module redirects the tenant's packet into the pair's tenant end, bare and
// unencapsulated, and this program, attached native to the pair's NAT end,
// receives it. The pair is per VPC, so the NAT end it arrives on names the
// tenant: nat_local_pair maps that end to the SID Worker reports for the
// VPC on this node (its source SID completed with the VPC's Argument), and
// the forward legs key the session by it exactly as they key a remote
// tenant's by the outer source. One nat_conn_table serves both entries.
//
// A reply whose session's backend_usid has a nat_local_return row goes back
// into that pair, unencapsulated, instead of over the fabric. galactic-nat
// writes both maps from Worker's claim status.

// struct nat_local_pair_value is a NAT end's tenant SID.
struct nat_local_pair_value {
	__u8 tenant_sid[16];
};

// nat_local_pair: NAT-end ifindex to the SID naming its VPC on this node.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct nat_local_pair_value);
} nat_local_pair SEC(".maps");

struct nat_local_return_key {
	__u8 tenant_sid[16];
};

// struct nat_local_return_value is where a reply for a tenant SID goes: the
// pair's NAT end, framed from the NAT end (smac) to the tenant end (dmac).
struct nat_local_return_value {
	__u32 ifindex;
	__u8 smac[6];
	__u8 dmac[6];
};

// nat_local_return: tenant SID to the NAT end a reply for it enters.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct nat_local_return_key);
	__type(value, struct nat_local_return_value);
} nat_local_return SEC(".maps");

// struct nat_vlan_egress_value is a VLAN device's lower device and tag.
// A native XDP_REDIRECT to a VLAN device fails, since it has no XDP transmit,
// so a Local forward whose route leaves through a VLAN pushes the tag itself
// and redirects to the lower device (docs/worker/contract.md, Local
// handoffs). Returning XDP_PASS is no alternative: the reply comes back past
// netfilter, so conntrack would drop the flow's later packets as invalid.
struct nat_vlan_egress_value {
	__u32 lower_ifindex;
	__be16 vid;
	__be16 proto;
};

// nat_vlan_egress: VLAN ifindex to its lower device and tag.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct nat_vlan_egress_value);
} nat_vlan_egress SEC(".maps");

// enum nat_local_stat indexes nat_local_stats, mirrored in Go by
// natprog.LocalStat.
enum nat_local_stat {
	// A tenant packet from a pair's NAT end, translated and sent.
	NAT_LOCAL_STAT_FORWARD = 0,
	// A reply sent back into a pair.
	NAT_LOCAL_STAT_RETURN = 1,
	// A reply whose session names a pair the redirect could not reach.
	NAT_LOCAL_STAT_RETURN_NO_PAIR = 2,
	// A packet from a pair's NAT end this shard does not translate.
	NAT_LOCAL_STAT_FORWARD_UNCLAIMED = 3,
	NAT_LOCAL_STAT_COUNT = 4,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_LOCAL_STAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} nat_local_stats SEC(".maps");

static NAT_ALWAYS_INLINE void count_drop(__u32 reason)
{
	__u64 *counter = bpf_map_lookup_elem(&drop_reasons, &reason);
	if (counter)
		*counter += 1;
}

static NAT_ALWAYS_INLINE void count_local(__u32 stat)
{
	__u64 *counter = bpf_map_lookup_elem(&nat_local_stats, &stat);
	if (counter)
		*counter += 1;
}

// ---------------------------------------------------------------------
// Dedicated egress: rule lookups and the dedicated session pool.
// ---------------------------------------------------------------------
//
// A tenant can hold an exit rule: a set of public prefixes, of either family,
// that its flows may leave from instead of the shard's shared masquerade
// address. This section holds the state and lookups that feature needs and no
// translation; the translation legs call the helpers below.
//
// Three lookups, each in its own map:
//
//   nat_exit_block  (tenant, private block) -> rule. An LPM trie whose key
//                   starts with the tenant's identity, so two tenants that
//                   choose the same block never share a rule, and a lookup
//                   from the wrong tenant finds nothing. The tenant is named
//                   the way conn_key names it: encap_src, plus tenant_arg.
//                   Both are already read on every forward leg, so a leg can
//                   look up the rule with no extra state.
//
//                   encap_src is the tenant's source SID: the worker node's
//                   address with the VPC's Argument written into it, so it is
//                   one address per VPC per node, and two VPCs on one node
//                   can hold the same block. tenant_arg is read from where the
//                   packet arrives, and it differs by path. A packet over the
//                   fabric carries it in the outer destination, which is the
//                   shard's own SID, so it is the shard's constant. A packet
//                   that arrives bare on a pair's NAT end takes it from the
//                   pair's SID, so it is the VPC's Argument. A workload
//                   whose traffic can take both paths needs both entries, one
//                   with each tenant_arg, and the control plane writes them
//                   together. It rewrites them when the workload moves to
//                   another node.
//   nat_exit_addr   exit address -> rule. An LPM trie whose key starts with the
//                   address family, so an IPv4-mapped IPv6 address never
//                   matches an IPv4 entry. An entry is live, or draining until
//                   a deadline: a draining entry is still found, so replies
//                   keep being claimed while a removed prefix winds down, and
//                   is ignored once its deadline passes.
//   nat_exit_rule   rule -> its session budget and whether it is active.
//
// Dedicated flows keep their sessions in nat_exit_conn_table, a plain hash.
// The shared table is an LRU, which evicts across every flow and so cannot
// isolate one tenant from another. The dedicated table never evicts: a full
// table refuses the new session, and each rule has a budget on top, counted in
// nat_exit_sessions, so one rule at its budget refuses its own new sessions
// and touches nobody else's. A session is two rows, a forward row marked
// NAT_EXIT_ROW_FWD and a reverse row, and it counts once against its rule's
// budget, through its forward row. The table holds NAT_EXIT_CONN_ENTRIES / 2
// sessions. The control plane refuses a rule that takes the budgets of all rules
// together past that, so a rule under its budget never finds the table full
// because of the others; a session that does is refused and counted separately
// from a rule at its budget.
//
// A row carries its own expiry (expires_ns, on the monotonic clock). A row that
// is found expired is removed on the spot, by a lookup or by an admission that
// finds it in the way; the control plane removes the rest by sweeping the
// table, deleting each expired row and giving its rule the place of each forward
// row removed.

#define NAT_EXIT_MAX_RULES 16384
#define NAT_EXIT_BLOCK_ENTRIES 65536
#define NAT_EXIT_ADDR_ENTRIES 262144
#define NAT_EXIT_CONN_ENTRIES 131072

// nat_exit_rule.flags.
#define NAT_EXIT_RULE_ACTIVE 0x1

// nat_exit_addr value flags. A suspended entry is a prefix of the rule's own
// allow-list that an operator has cut off: the longest match decides, so the
// entry shadows the wider prefix around it. A flow that selects a suspended
// address is dropped, and so is a packet addressed to one.
#define NAT_EXIT_ADDR_DRAINING 0x1
#define NAT_EXIT_ADDR_SUSPENDED 0x2

// The most /96 bases an exit rule may hold, in order.
#define NAT_EXIT_MAX_BASES 16

// nat_exit_conn_table row flags.
#define NAT_EXIT_ROW_FWD 0x1

// Results of exit_session_admit.
#define NAT_EXIT_ADMIT_OK 0
#define NAT_EXIT_ADMIT_EXISTS 1
#define NAT_EXIT_ADMIT_BUDGET 2
#define NAT_EXIT_ADMIT_FULL 3
#define NAT_EXIT_ADMIT_NO_RULE 4

// The kernel's error number for a map insert that finds the key present.
#define NAT_EEXIST 17

// struct exit_block_key is nat_exit_block's LPM key. prefixlen counts the
// tenant's 144 bits (encap_src and tenant_arg) plus the block's bits, so every
// entry's prefix is at least the whole tenant. tenant_arg is in network order.
// The trailing bytes are outside the compared data.
struct exit_block_key {
	__u32 prefixlen;
	__u8 encap_src[16];
	__u8 tenant_arg[2];
	__u8 block[16];
	__u8 pad[2];
};

struct exit_block_value {
	__u32 rule_id;
};

// struct exit_addr_key is nat_exit_addr's LPM key. prefixlen counts the family
// byte's 8 bits plus the address's bits. An IPv4 address sits in the first four
// bytes of addr, in network order, the rest zero.
struct exit_addr_key {
	__u32 prefixlen;
	__u8 family; // NAT_FAMILY_V4 or NAT_FAMILY_V6
	__u8 addr[16];
	__u8 pad[3];
};

// struct exit_addr_value names an exit address's rule. deadline_ns is read only
// while NAT_EXIT_ADDR_DRAINING is set, and is on the monotonic clock.
struct exit_addr_value {
	__u32 rule_id;
	__u32 flags;
	__u64 deadline_ns;
};

// struct exit_rule is a rule's configuration. Nothing the datapath writes lives
// here, so the control plane can replace it whole.
struct exit_rule {
	__u32 budget;
	__u32 flags; // NAT_EXIT_RULE_*
};

// struct exit_conn_value is a dedicated session row: the translation value the
// shared table's rows carry, plus the rule that owns the session and the row's
// expiry.
struct exit_conn_value {
	struct conn_value val;
	__u32 rule_id;
	__u32 flags; // NAT_EXIT_ROW_*
	__u64 expires_ns;
	// The session's exit address: the 16 bytes a reply is addressed to, an IPv4
	// address in its mapped form.
	__u8 exit_addr[16];
};

// struct exit_bases is a rule's ordered IPv6 bases. Each is the top 96 bits of
// an exit address; the low 32 bits come from the workload's own source address.
struct exit_bases {
	__u32 count;
	__u8 base[NAT_EXIT_MAX_BASES][12];
};

enum nat_exit_stat {
	NAT_EXIT_STAT_BLOCK_HIT = 0,
	NAT_EXIT_STAT_BLOCK_MISS = 1,
	NAT_EXIT_STAT_ADDR_HIT = 2,
	NAT_EXIT_STAT_ADDR_DRAINING_HIT = 3,
	NAT_EXIT_STAT_ADDR_MISS = 4,
	NAT_EXIT_STAT_ADMITTED = 5,
	NAT_EXIT_STAT_REFUSED_BUDGET = 6,
	NAT_EXIT_STAT_REFUSED_FULL = 7,
	NAT_EXIT_STAT_REFUSED_NO_RULE = 8,
	NAT_EXIT_STAT_RELEASED = 9,
	NAT_EXIT_STAT_EXPIRED = 10,
	// A packet of a workload that holds a rule, which left from the shared
	// address because the address its source selects is not in the rule's
	// allow-list, or the rule is not in effect. Counted per packet.
	NAT_EXIT_STAT_FALLBACK = 11,
	NAT_EXIT_STAT_SUSPENDED = 12,
	NAT_EXIT_STAT_COUNT = 13,
	NAT_EXIT_STAT_SLOTS = 16,
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, NAT_EXIT_BLOCK_ENTRIES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct exit_block_key);
	__type(value, struct exit_block_value);
} nat_exit_block SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, NAT_EXIT_ADDR_ENTRIES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct exit_addr_key);
	__type(value, struct exit_addr_value);
} nat_exit_addr SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NAT_EXIT_MAX_RULES);
	__type(key, __u32);
	__type(value, struct exit_rule);
} nat_exit_rule SEC(".maps");

// nat_exit_bases is each rule's IPv6 bases, indexed by rule. The control plane
// writes a rule's bases before the rule's private blocks, so a flow never finds
// a rule whose bases are missing.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NAT_EXIT_MAX_RULES);
	__type(key, __u32);
	__type(value, struct exit_bases);
} nat_exit_bases SEC(".maps");

// nat_exit_sessions is each rule's live session count. Only the datapath
// writes it, with atomic adds, so the control plane never has to merge a write
// with a packet's.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NAT_EXIT_MAX_RULES);
	__type(key, __u32);
	__type(value, __u32);
} nat_exit_sessions SEC(".maps");

// nat_exit_refused counts, per rule and per CPU, the new sessions the rule's
// budget refused.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_EXIT_MAX_RULES);
	__type(key, __u32);
	__type(value, __u64);
} nat_exit_refused SEC(".maps");

// nat_exit_refused_full counts, per rule and per CPU, the new sessions refused
// because nat_exit_conn_table had no room.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_EXIT_MAX_RULES);
	__type(key, __u32);
	__type(value, __u64);
} nat_exit_refused_full SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NAT_EXIT_CONN_ENTRIES);
	__type(key, struct conn_key);
	__type(value, struct exit_conn_value);
} nat_exit_conn_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NAT_EXIT_STAT_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} nat_exit_stats SEC(".maps");

static NAT_ALWAYS_INLINE void count_exit(__u32 stat)
{
	__u64 *counter = bpf_map_lookup_elem(&nat_exit_stats, &stat);
	if (counter)
		*counter += 1;
}

// exit_block_lookup returns the rule held by the workload whose private source
// address is src (16 bytes, network order), sent by the tenant that conn_key
// names with encap_src (16 bytes) and tenant_arg (host order), or NULL.
static NAT_ALWAYS_INLINE struct exit_block_value *exit_block_lookup(const __u8 *encap_src, __u16 tenant_arg,
								     const __u8 *src)
{
	struct exit_block_key key = {};
	key.prefixlen = 8 * (16 + 2) + 128;
	__builtin_memcpy(key.encap_src, encap_src, sizeof(key.encap_src));
	key.tenant_arg[0] = tenant_arg >> 8;
	key.tenant_arg[1] = tenant_arg;
	__builtin_memcpy(key.block, src, sizeof(key.block));

	struct exit_block_value *found = bpf_map_lookup_elem(&nat_exit_block, &key);
	count_exit(found ? NAT_EXIT_STAT_BLOCK_HIT : NAT_EXIT_STAT_BLOCK_MISS);
	return found;
}

// exit_addr_lookup returns the rule that owns the exit address addr of family
// (NAT_FAMILY_V4: four bytes, NAT_FAMILY_V6: sixteen), or NULL. A draining
// entry is returned until its deadline passes, now being the monotonic clock.
static NAT_ALWAYS_INLINE struct exit_addr_value *exit_addr_lookup(__u8 family, const __u8 *addr, __u64 now)
{
	struct exit_addr_key key = {};
	key.family = family;
	if (family == NAT_FAMILY_V4) {
		key.prefixlen = 8 + 32;
		__builtin_memcpy(key.addr, addr, 4);
	} else {
		key.prefixlen = 8 + 128;
		__builtin_memcpy(key.addr, addr, 16);
	}

	struct exit_addr_value *found = bpf_map_lookup_elem(&nat_exit_addr, &key);
	if (!found) {
		count_exit(NAT_EXIT_STAT_ADDR_MISS);
		return 0;
	}
	if (found->flags & NAT_EXIT_ADDR_DRAINING) {
		if (now >= found->deadline_ns) {
			count_exit(NAT_EXIT_STAT_ADDR_MISS);
			return 0;
		}
		count_exit(NAT_EXIT_STAT_ADDR_DRAINING_HIT);
		return found;
	}
	count_exit(NAT_EXIT_STAT_ADDR_HIT);
	return found;
}

// exit_addr_find returns the entry of the IPv4 address addr4 whatever its flags,
// with no counters and no clock: a draining entry past its deadline is still
// returned, for the caller to judge.
static NAT_ALWAYS_INLINE struct exit_addr_value *exit_addr_find(const __u8 *addr4)
{
	struct exit_addr_key key = {};
	key.family = NAT_FAMILY_V4;
	key.prefixlen = 8 + 32;
	__builtin_memcpy(key.addr, addr4, 4);
	return bpf_map_lookup_elem(&nat_exit_addr, &key);
}

// exit_addr_has_deadline reports whether the entry ends at deadline_ns: a
// draining one always does, and a suspended one does when the prefix around it
// is draining, so that removing the prefix does not bring the address back; its
// deadline is zero while it has none.
static NAT_ALWAYS_INLINE int exit_addr_has_deadline(const struct exit_addr_value *addr)
{
	return (addr->flags & NAT_EXIT_ADDR_DRAINING) ||
	       ((addr->flags & NAT_EXIT_ADDR_SUSPENDED) && addr->deadline_ns != 0);
}

// exit_addr_expired is the one rule for an entry with a deadline: at it, the
// entry is absent. now is the monotonic clock.
static NAT_ALWAYS_INLINE int exit_addr_expired(const struct exit_addr_value *addr, __u64 now)
{
	return exit_addr_has_deadline(addr) && now >= addr->deadline_ns;
}

// exit_addr_peek is exit_addr_lookup for an IPv4 address without the counters.
// It returns the entry whatever its other flags, and nothing for an expired
// draining one.
static NAT_ALWAYS_INLINE struct exit_addr_value *exit_addr_peek(const __u8 *addr4, __u64 now)
{
	struct exit_addr_value *found = exit_addr_find(addr4);
	if (!found || exit_addr_expired(found, now))
		return 0;
	return found;
}

// exit_addr_claims is the dispatcher's question, which it asks of every IPv4
// packet the uplink carries that is not for the shared address: does an exit
// address claim it. The clock is read only for a draining entry, the one case
// that needs it, so a shard with no dedicated egress pays one failed lookup.
static NAT_ALWAYS_INLINE int exit_addr_claims(const __u8 *addr4)
{
	struct exit_addr_value *found = exit_addr_find(addr4);
	if (!found)
		return 0;
	if (exit_addr_has_deadline(found))
		return !exit_addr_expired(found, bpf_ktime_get_ns());
	return 1;
}

// exit_session_uncount gives back one session of rule_id's budget.
static NAT_ALWAYS_INLINE void exit_session_uncount(__u32 rule_id)
{
	__u32 *sessions = bpf_map_lookup_elem(&nat_exit_sessions, &rule_id);
	if (sessions && *sessions > 0)
		__sync_fetch_and_add(sessions, (__u32) -1);
}

// exit_row_release removes the row at key, whose current value is row, and
// gives back the session's budget when it is a forward row.
static NAT_ALWAYS_INLINE void exit_row_release(const struct conn_key *key, const struct exit_conn_value *row)
{
	__u32 rule_id = row->rule_id;
	__u32 flags = row->flags;
	if (bpf_map_delete_elem(&nat_exit_conn_table, key) != 0)
		return;
	if (flags & NAT_EXIT_ROW_FWD)
		exit_session_uncount(rule_id);
}

// exit_session_lookup returns the live dedicated row at key, or NULL. A row
// found expired is removed.
static NAT_ALWAYS_INLINE struct exit_conn_value *exit_session_lookup(const struct conn_key *key, __u64 now)
{
	struct exit_conn_value *row = bpf_map_lookup_elem(&nat_exit_conn_table, key);
	if (!row)
		return 0;
	if (now >= row->expires_ns) {
		exit_row_release(key, row);
		count_exit(NAT_EXIT_STAT_EXPIRED);
		return 0;
	}
	return row;
}

// exit_session_release removes both rows of the session fwd and rev name, and
// gives back its budget. A row already gone is not an error.
static NAT_ALWAYS_INLINE void exit_session_release(const struct conn_key *fwd, const struct conn_key *rev)
{
	struct exit_conn_value *row = bpf_map_lookup_elem(&nat_exit_conn_table, rev);
	if (row)
		exit_row_release(rev, row);
	row = bpf_map_lookup_elem(&nat_exit_conn_table, fwd);
	if (row) {
		exit_row_release(fwd, row);
		count_exit(NAT_EXIT_STAT_RELEASED);
	}
}

// exit_refuse counts a refused new session against its rule and the shard.
static NAT_ALWAYS_INLINE int exit_refuse(__u32 rule_id, int result)
{
	if (result == NAT_EXIT_ADMIT_BUDGET) {
		__u64 *refused = bpf_map_lookup_elem(&nat_exit_refused, &rule_id);
		if (refused)
			*refused += 1;
		count_exit(NAT_EXIT_STAT_REFUSED_BUDGET);
		count_drop(DROP_REASON_NAT_EXIT_BUDGET);
	} else if (result == NAT_EXIT_ADMIT_FULL) {
		__u64 *refused = bpf_map_lookup_elem(&nat_exit_refused_full, &rule_id);
		if (refused)
			*refused += 1;
		count_exit(NAT_EXIT_STAT_REFUSED_FULL);
		count_drop(DROP_REASON_NAT_EXIT_TABLE_FULL);
	} else if (result == NAT_EXIT_ADMIT_NO_RULE) {
		count_exit(NAT_EXIT_STAT_REFUSED_NO_RULE);
	}
	return result;
}

// exit_row_insert writes the row at key unless a live one is there. An expired
// row in the way is removed and replaced. It returns 0, -NAT_EEXIST when a live
// row holds the key, or the map's own error when the table is full.
static NAT_ALWAYS_INLINE long exit_row_insert(const struct conn_key *key, const struct exit_conn_value *val,
					       __u64 now)
{
	long err = bpf_map_update_elem(&nat_exit_conn_table, key, val, BPF_NOEXIST);
	if (err != -NAT_EEXIST)
		return err;
	struct exit_conn_value *old = bpf_map_lookup_elem(&nat_exit_conn_table, key);
	if (!old || now < old->expires_ns)
		return err;
	exit_row_release(key, old);
	count_exit(NAT_EXIT_STAT_EXPIRED);
	return bpf_map_update_elem(&nat_exit_conn_table, key, val, BPF_NOEXIST);
}

// exit_session_admit opens a dedicated session for rule_id: its forward row at
// fwd and its reverse row at rev, both carrying val, expiring at val->expires_ns.
// It returns NAT_EXIT_ADMIT_OK, or the reason nothing was written:
//
//   EXISTS   a live row already holds the forward or the reverse key
//   BUDGET   the rule has its budget of sessions open
//   FULL     the dedicated table has no room
//   NO_RULE  the rule is unknown or inactive
//
// An expired row in the way is removed and replaced; a live row is never
// overwritten, whichever session or rule owns it. The budget is taken before
// the rows are written and given back when they are refused, and a forward row
// written before a failed reverse row is removed again, so a session never
// counts without both rows and no row is left without its session. The sessions
// of any other rule are never read or written.
static NAT_ALWAYS_INLINE int exit_session_admit(__u32 rule_id, const struct conn_key *fwd,
						 const struct conn_key *rev, struct exit_conn_value *val,
						 __u64 now)
{
	if (rule_id >= NAT_EXIT_MAX_RULES)
		return exit_refuse(rule_id, NAT_EXIT_ADMIT_NO_RULE);
	struct exit_rule *rule = bpf_map_lookup_elem(&nat_exit_rule, &rule_id);
	if (!rule || !(rule->flags & NAT_EXIT_RULE_ACTIVE) || rule->budget == 0)
		return exit_refuse(rule_id, NAT_EXIT_ADMIT_NO_RULE);
	__u32 *sessions = bpf_map_lookup_elem(&nat_exit_sessions, &rule_id);
	if (!sessions)
		return exit_refuse(rule_id, NAT_EXIT_ADMIT_NO_RULE);

	// Take a place, then read the count. The read follows this CPU's own add,
	// so it includes this session and every add that came before it. A session
	// is admitted only when that count is within the budget, so the admitted
	// sessions of a rule never pass it. Two admissions racing for the last
	// place can both read the over-budget count and both refuse; the next
	// attempt succeeds once they give their places back.
	__sync_fetch_and_add(sessions, 1);
	__u32 taken = *(volatile __u32 *) sessions;
	if (taken > rule->budget) {
		__sync_fetch_and_add(sessions, (__u32) -1);
		return exit_refuse(rule_id, NAT_EXIT_ADMIT_BUDGET);
	}

	val->rule_id = rule_id;
	val->flags = NAT_EXIT_ROW_FWD;
	long err = exit_row_insert(fwd, val, now);
	if (err != 0) {
		__sync_fetch_and_add(sessions, (__u32) -1);
		if (err == -NAT_EEXIST)
			return NAT_EXIT_ADMIT_EXISTS;
		return exit_refuse(rule_id, NAT_EXIT_ADMIT_FULL);
	}

	val->flags = 0;
	err = exit_row_insert(rev, val, now);
	if (err != 0) {
		bpf_map_delete_elem(&nat_exit_conn_table, fwd);
		__sync_fetch_and_add(sessions, (__u32) -1);
		if (err == -NAT_EEXIST)
			return NAT_EXIT_ADMIT_EXISTS;
		return exit_refuse(rule_id, NAT_EXIT_ADMIT_FULL);
	}
	count_exit(NAT_EXIT_STAT_ADMITTED);
	return NAT_EXIT_ADMIT_OK;
}

// nat_exit_probe is a program for the control plane and for tests, never
// attached to an interface. It runs one helper above, so the rule lookups and
// the session pool can be driven, and read back, without a packet. The caller
// writes nat_exit_probe_args, runs the program on any packet, and reads
// nat_exit_probe_args again.
enum nat_exit_probe_op {
	NAT_EXIT_PROBE_BLOCK = 1,   // encap_src, tenant_arg, addr -> rule_id, status
	NAT_EXIT_PROBE_ADDR = 2,    // family, addr, now_ns -> rule_id, flags, status
	NAT_EXIT_PROBE_ADMIT = 3,   // rule_id, fwd, rev, val, now_ns -> status
	NAT_EXIT_PROBE_RELEASE = 4, // fwd, rev -> status
	NAT_EXIT_PROBE_REAP = 5,    // fwd (one row) -> status 1 when it was expired and is gone
	NAT_EXIT_PROBE_LOOKUP = 6,  // fwd, now_ns -> status 1 when a live row exists
};

struct exit_probe_args {
	__u32 op;
	__u32 rule_id;
	__u32 status;
	__u32 flags;
	__u64 now_ns;
	__u8 encap_src[16];
	__u16 tenant_arg;
	__u8 family;
	__u8 pad[5];
	__u8 addr[16];
	struct conn_key fwd;
	struct conn_key rev;
	struct exit_conn_value val;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exit_probe_args);
} nat_exit_probe_args SEC(".maps");

SEC("xdp")
int nat_exit_probe(struct xdp_md *ctx)
{
	__u32 zero = 0;
	struct exit_probe_args *a = bpf_map_lookup_elem(&nat_exit_probe_args, &zero);
	if (!a)
		return XDP_ABORTED;

	a->status = 0;
	switch (a->op) {
	case NAT_EXIT_PROBE_BLOCK: {
		struct exit_block_value *b = exit_block_lookup(a->encap_src, a->tenant_arg, a->addr);
		if (b) {
			a->rule_id = b->rule_id;
			a->status = 1;
		}
		break;
	}
	case NAT_EXIT_PROBE_ADDR: {
		struct exit_addr_value *v = exit_addr_lookup(a->family, a->addr, a->now_ns);
		if (v) {
			a->rule_id = v->rule_id;
			a->flags = v->flags;
			a->status = 1;
		}
		break;
	}
	case NAT_EXIT_PROBE_ADMIT:
		a->status = exit_session_admit(a->rule_id, &a->fwd, &a->rev, &a->val, a->now_ns);
		break;
	case NAT_EXIT_PROBE_RELEASE:
		exit_session_release(&a->fwd, &a->rev);
		break;
	case NAT_EXIT_PROBE_REAP: {
		struct exit_conn_value *row = bpf_map_lookup_elem(&nat_exit_conn_table, &a->fwd);
		if (row && a->now_ns >= row->expires_ns) {
			exit_row_release(&a->fwd, row);
			count_exit(NAT_EXIT_STAT_EXPIRED);
			a->status = 1;
		}
		break;
	}
	case NAT_EXIT_PROBE_LOOKUP:
		a->status = exit_session_lookup(&a->fwd, a->now_ns) ? 1 : 0;
		break;
	}
	return XDP_PASS;
}

// take_icmp_token reports whether this CPU's bucket can pay for one more
// message, and spends it if so.
//
// A clock reading behind last_ns earns nothing rather than underflowing into
// a full bucket. The monotonic clock does not run backwards, but a bucket is
// only ever written by its own CPU, and treating a stale or future stamp as
// "no time passed" is the reading that can never over-admit.
static NAT_ALWAYS_INLINE int bucket_take(struct icmp_bucket *b, __u64 cost_ns, __u64 burst)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 credit = b->credit_ns + (now > b->last_ns ? now - b->last_ns : 0);
	if (credit > burst * cost_ns)
		credit = burst * cost_ns;
	if (now > b->last_ns)
		b->last_ns = now;

	if (credit < cost_ns) {
		b->credit_ns = credit;
		return 0;
	}
	b->credit_ns = credit - cost_ns;
	return 1;
}

static NAT_ALWAYS_INLINE int take_icmp_token(void)
{
	__u32 key = 0;
	struct icmp_bucket *b = bpf_map_lookup_elem(&icmp_rate_bucket, &key);
	if (!b)
		return 0;
	return bucket_take(b, NAT_ICMP_COST_NS, NAT_ICMP_BURST);
}

// take_xlate_icmp_token reports whether the VM named by usid and addr may have
// one more translated ICMP error passed on in direction dir, and spends it if
// so. The caller passes an address the session match vouches for: the
// session row's tenant address inbound, and the quoted packet's destination
// outbound, never the error's own source, which the sender chooses. A VM with
// no bucket yet starts with a full one. An error is counted as
// refused by the caller. A bucket that cannot be created is not a reason to
// drop an error that matched a live session, so that case admits it.
static NAT_ALWAYS_INLINE int take_xlate_icmp_token(const __u8 usid[16], const __u8 addr[16], __u8 dir)
{
	struct icmp_xlate_key key;
	__builtin_memset(&key, 0, sizeof(key));
	__builtin_memcpy(key.usid, usid, 16);
	__builtin_memcpy(key.addr, addr, 16);
	key.dir = dir;

	struct icmp_bucket *b = bpf_map_lookup_elem(&icmp_xlate_bucket, &key);
	if (b)
		return bucket_take(b, NAT_XLATE_ICMP_COST_NS, NAT_XLATE_ICMP_BURST);

	struct icmp_bucket fresh;
	fresh.last_ns = bpf_ktime_get_ns();
	fresh.credit_ns = (NAT_XLATE_ICMP_BURST - 1) * NAT_XLATE_ICMP_COST_NS;
	bpf_map_update_elem(&icmp_xlate_bucket, &key, &fresh, BPF_NOEXIST);
	return 1;
}

static NAT_ALWAYS_INLINE void count_src_stat(__u32 stat)
{
	__u64 *counter = bpf_map_lookup_elem(&nat_src_filter_stats, &stat);
	if (counter)
		*counter += 1;
}

static NAT_ALWAYS_INLINE void record_src_denied(const __u8 saddr[16], __u32 reason, __u32 ifindex)
{
	struct src_denied_key key;
	__builtin_memcpy(key.locator, saddr, sizeof(key.locator));

	__u64 now = bpf_ktime_get_ns();
	struct src_denied_value *seen = bpf_map_lookup_elem(&nat_src_denied, &key);
	if (seen) {
		seen->packets += 1;
		seen->last_seen_ns = now;
		seen->last_reason = reason;
		seen->last_ifindex = ifindex;
		return;
	}

	struct src_denied_value fresh = {
		.packets = 1,
		.last_seen_ns = now,
		.last_reason = reason,
		.last_ifindex = ifindex,
	};
	bpf_map_update_elem(&nat_src_denied, &key, &fresh, BPF_ANY);
}

// src_well_formed reports whether saddr is a tenant SID a reply can be
// re-encapsulated toward: Function End.DT46, a non-zero Argument, and a zero
// padding tail.
static NAT_ALWAYS_INLINE int src_well_formed(const __u8 saddr[16])
{
	if ((saddr[8] >> 4) != NAT_USID_FUNCTION_END_DT46)
		return 0;
	if ((saddr[8] & 0x0F) == 0 && saddr[9] == 0)
		return 0;
	for (int i = 10; i < 16; i++) {
		if (saddr[i] != 0)
			return 0;
	}
	return 1;
}

// src_filter_check classifies one encapsulated packet's outer source, counts
// the decision, and returns the stat index it landed on. Callers treat
// NAT_SRC_STAT_ALLOWED and NAT_SRC_STAT_BYPASS_UNPOPULATED as a pass and every
// other value as a denial.
static NAT_ALWAYS_INLINE __u32 src_filter_check(struct xdp_md *ctx, const __u8 saddr[16],
						const struct src_filter_config *fcfg)
{
	__u32 verdict;

	count_src_stat(NAT_SRC_STAT_CHECKED);

	if (!src_well_formed(saddr)) {
		verdict = NAT_SRC_STAT_DENY_STRUCTURE;
		goto denied;
	}

	if (!fcfg->populated) {
		count_src_stat(NAT_SRC_STAT_BYPASS_UNPOPULATED);
		return NAT_SRC_STAT_BYPASS_UNPOPULATED;
	}

	struct src_allow_key key;
	key.prefixlen = 128;
	__builtin_memcpy(key.addr, saddr, sizeof(key.addr));
	struct src_allow_value *allow = bpf_map_lookup_elem(&nat_src_allow, &key);
	if (!allow) {
		verdict = NAT_SRC_STAT_DENY_PREFIX;
		goto denied;
	}

	if (!(allow->flags & NAT_SRC_ALLOW_ANY_IFACE)) {
		__u32 ifindex = ctx->ingress_ifindex;
		__u32 *slot = bpf_map_lookup_elem(&nat_uplink_slot, &ifindex);
		if (!slot || *slot > NAT_SRC_MAX_SLOT || !(allow->iface_mask & (1u << *slot))) {
			verdict = NAT_SRC_STAT_DENY_IFACE;
			goto denied;
		}
	}

	count_src_stat(NAT_SRC_STAT_ALLOWED);
	return NAT_SRC_STAT_ALLOWED;

denied:
	count_src_stat(verdict);
	record_src_denied(saddr, verdict, ctx->ingress_ifindex);
	return verdict;
}

static NAT_ALWAYS_INLINE int addr6_eq(const __u8 a[16], const __u8 b[16])
{
	for (int i = 0; i < 16; i++) {
		if (a[i] != b[i])
			return 0;
	}
	return 1;
}

// locator_matches checks only the top 64 bits of daddr against this shard's
// shard_sid, the same "is this mine" granularity the ingress datapath's locator
// match uses. The Argument below it varies per tenant and is read afterward, so
// it is deliberately not part of the question.
//
// That granularity requires shard_sid's Block and Node-ID to be reserved and
// disjoint from every other uSID identity sharing this node's uplink. In
// particular, a shard's Node-ID must differ from the one any co-located
// tenant-delivery BGPRouter on the same node uses. Reusing it means ordinary
// tenant ingress traffic addressed to that node's real delivery uSID, which
// shares the Block and Node-ID and also carries an IPv6-in-IPv6 next header, is
// silently hijacked here before reaching the ingress hook.
//
// That is an address-allocation conflict this function cannot detect, not a
// flaw in the 64-bit match. The EgressShard controller refuses a shard whose
// SID shares a BGPRouter's Block and Node-ID (routerLocatorConflict in
// internal/controller/egressshard_controller.go), so such a shard_sid never
// reaches this map. Widening to a full 128-bit compare breaks the
// intended case of two tenants' egress packets sharing this shard_sid with
// different Argument values.
static NAT_ALWAYS_INLINE int locator_matches(const __u8 daddr[16], const __u8 shard_sid[16])
{
	for (int i = 0; i < 8; i++) {
		if (daddr[i] != shard_sid[i])
			return 0;
	}
	return 1;
}

// nat64_prefix_matches tests an inner destination against the shard's NAT64
// Network-Specific Prefix. The prefix is a /96 -- RFC 6052's only length that
// places the embedded IPv4 address in one aligned 4-byte run, which is why this
// implementation supports that length alone -- so the first 12 bytes decide it.
static NAT_ALWAYS_INLINE int nat64_prefix_matches(const __u8 daddr[16], const __u8 prefix[16])
{
	for (int i = 0; i < 12; i++) {
		if (daddr[i] != prefix[i])
			return 0;
	}
	return 1;
}

// wkp_matches tests an address against the RFC 6052 Well-Known Prefix,
// 64:ff9b::/96.
static NAT_ALWAYS_INLINE int wkp_matches(const __u8 addr[16])
{
	if (addr[0] != 0x00 || addr[1] != 0x64 || addr[2] != 0xff || addr[3] != 0x9b)
		return 0;
	for (int i = 4; i < 12; i++) {
		if (addr[i] != 0)
			return 0;
	}
	return 1;
}

// v4_non_global reports whether an IPv4 address, as its four wire-order bytes,
// falls in a block the IANA IPv4 Special-Purpose Address Registry marks not
// globally reachable, or in multicast or reserved space. RFC 6052 section 3.1
// forbids the Well-Known Prefix from carrying such an address; a NAT64 shard
// refuses them under any prefix. 192.0.0.0/24 is refused whole, including the
// two anycast /32s inside it the registry lists as global.
static NAT_ALWAYS_INLINE int v4_non_global(const __u8 a[4])
{
	__u8 o0 = a[0], o1 = a[1], o2 = a[2];

	if (o0 == 0 || o0 == 10 || o0 == 127 || o0 >= 224)
		return 1;
	if (o0 == 100)
		return (o1 & 0xC0) == 64;
	if (o0 == 169)
		return o1 == 254;
	if (o0 == 172)
		return (o1 & 0xF0) == 16;
	if (o0 == 192)
		return (o1 == 0 && (o2 == 0 || o2 == 2)) || (o1 == 88 && o2 == 99) || o1 == 168;
	if (o0 == 198)
		return (o1 & 0xFE) == 18 || (o1 == 51 && o2 == 100);
	if (o0 == 203)
		return o1 == 0 && o2 == 113;
	return 0;
}

// read_argument extracts the 12-bit Argument from a uFMT 48+16 address at bits
// 69-80, the same bit positions the Go encoding and the ingress datapath use.
static NAT_ALWAYS_INLINE __u16 read_argument(const __u8 daddr[16])
{
	return ((__u16) (daddr[8] & 0x0F) << 8) | daddr[9];
}

// v4_mapped writes addr into out as ::ffff:a.b.c.d, the form an IPv4 address
// takes inside conn_key's 16-byte fields. conn_key.family, not this encoding,
// is what keeps such a row from aliasing a real IPv6 flow.
static NAT_ALWAYS_INLINE void v4_mapped(__u8 out[16], __be32 addr)
{
	__builtin_memset(out, 0, 16);
	out[10] = 0xff;
	out[11] = 0xff;
	__builtin_memcpy(out + 12, &addr, 4);
}

static NAT_ALWAYS_INLINE __u32 fnv1a_flow(const __u8 addr[16], __be16 port)
{
	__u32 h = 2166136261u;
	for (int i = 0; i < 16; i++) {
		h ^= addr[i];
		h *= 16777619u;
	}
	h ^= (__u8) (port & 0xff);
	h *= 16777619u;
	h ^= (__u8) (port >> 8);
	h *= 16777619u;
	return h;
}

static NAT_ALWAYS_INLINE __be16 csum_fold_add(__be16 check, __s64 diff)
{
	__s64 sum = (__u16) ~check;
	sum += diff;
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__be16) ~((__u16) sum);
}

// ---------------------------------------------------------------------
// L4 parsing and checksum fixups.
// ---------------------------------------------------------------------

// struct l4_view holds already-typed pointers to the L4 fields a rewrite needs,
// resolved exactly once, adjacent to the bounds check that proves them safe.
struct l4_view {
	__be16 sport;
	__be16 dport;
	__u8 tcp_flags; // zero for anything but TCP
	__be16 *sport_ptr;
	__be16 *dport_ptr;
	__be16 *check_ptr;
};

static NAT_ALWAYS_INLINE int parse_l4(__u8 proto, void *l4, void *data_end, struct l4_view *out)
{
	if (proto == NAT_IPPROTO_TCP) {
		struct nat_tcphdr *tcp = l4;
		if ((void *) (tcp + 1) > data_end)
			return -1;
		out->sport = tcp->source;
		out->dport = tcp->dest;
		out->tcp_flags = tcp->flags;
		out->sport_ptr = &tcp->source;
		out->dport_ptr = &tcp->dest;
		out->check_ptr = &tcp->check;
		return 0;
	}
	if (proto == NAT_IPPROTO_UDP) {
		struct nat_udphdr *udp = l4;
		if ((void *) (udp + 1) > data_end)
			return -1;
		out->sport = udp->source;
		out->dport = udp->dest;
		out->tcp_flags = 0;
		out->sport_ptr = &udp->source;
		out->dport_ptr = &udp->dest;
		out->check_ptr = &udp->check;
		return 0;
	}
	return -1;
}

// parse_echo resolves an ICMP Echo message into the same view parse_l4 gives a
// TCP or UDP header, so the translation legs need not know which they hold. The
// Echo Identifier is the port on the side this shard rewrites -- the source on
// the way out, where the tenant's Identifier is replaced by a masquerade one,
// and the destination on the way back, where it is restored -- and the other
// side reads as zero, which is what the session rows store for it.
static NAT_ALWAYS_INLINE int parse_echo(void *l4, void *data_end, int outbound, struct l4_view *out)
{
	struct nat_icmphdr *icmp = l4;
	if ((void *) (icmp + 1) > data_end)
		return -1;
	out->sport = outbound ? icmp->id : 0;
	out->dport = outbound ? 0 : icmp->id;
	out->tcp_flags = 0;
	out->sport_ptr = &icmp->id;
	out->dport_ptr = &icmp->id;
	out->check_ptr = &icmp->check;
	return 0;
}

// struct quoted_view holds the transport fields of the packet an ICMP error
// quotes. That packet is one this shard sent toward the internet, so its source
// side carries the masquerade port or Identifier and its destination side the
// peer's port.
struct quoted_view {
	__be16 masq;
	__be16 peer_port;
	__be16 *masq_ptr;
};

// parse_quoted reads the quoted packet's transport fields. It returns -1 when
// the quote is too short to hold them and 1 when it is a packet this shard
// could not have sent: neither TCP, UDP, nor an Echo Request of the given ICMP
// protocol and type.
//
// Only the first four bytes of a quoted TCP or UDP header are read, not
// parse_l4's whole header. RFC 4443 guarantees an error quotes as much of the
// offending packet as fits, which in practice is all of it, but RFC 792 for
// ICMPv4 guarantees only the first eight bytes of the transport header, and a
// full-header bounds check would reject a legitimate minimal quote.
static NAT_ALWAYS_INLINE int parse_quoted(__u8 proto, void *l4, void *data_end, __u8 icmp_proto,
					  __u8 echo_request_type, struct quoted_view *out)
{
	if (proto == NAT_IPPROTO_TCP || proto == NAT_IPPROTO_UDP) {
		__be16 *ports = l4;
		if ((void *) (ports + 2) > data_end)
			return -1;
		out->masq = ports[0];
		out->peer_port = ports[1];
		out->masq_ptr = &ports[0];
		return 0;
	}
	if (proto == icmp_proto) {
		struct nat_icmphdr *echo = l4;
		if ((void *) (echo + 1) > data_end)
			return -1;
		if (echo->type != echo_request_type)
			return 1;
		out->masq = echo->id;
		out->peer_port = 0;
		out->masq_ptr = &echo->id;
		return 0;
	}
	return 1;
}

// fix_l4_checksum applies the combined address and port checksum delta for a
// masquerade rewrite, where one address and one port change and the peer's are
// unchanged. It uses a checksum diff because XDP has no sk_buff and the
// incremental L4 helper is unavailable.
static NAT_ALWAYS_INLINE void fix_l4_checksum(__be16 *check_ptr, const __u8 old_addr[16], __be16 old_port,
					       const __u8 new_addr[16], __be16 new_port)
{
	__be32 old_words[9];
	__be32 new_words[9];

	__builtin_memcpy(&old_words[0], old_addr, 16);
	__builtin_memset(&old_words[4], 0, 16);
	old_words[8] = (__be32) old_port;

	__builtin_memcpy(&new_words[0], new_addr, 16);
	__builtin_memset(&new_words[4], 0, 16);
	new_words[8] = (__be32) new_port;

	__s64 diff = bpf_csum_diff(old_words, sizeof(old_words), new_words, sizeof(new_words), 0);
	*check_ptr = csum_fold_add(*check_ptr, diff);
}

// fix_l4_checksum_xlat applies the delta for a NAT64 translation, where the
// pseudo-header changes address *family* as well as value.
//
// Only the addresses and the one rewritten port contribute. The IPv6 and IPv4
// pseudo-headers differ in three fields -- addresses, upper-layer length, and
// the protocol/zero padding -- but the length is the same L4 length in both
// (the IPv6 form's extra 16 high bits are zero for any length that fits an
// IPv4 packet) and the protocol byte is unchanged by translation, so both
// cancel and neither needs to appear here.
//
// Both buffers are the same size and 4-byte aligned throughout, which keeps
// every 16-bit summand on the same parity it had on the wire -- the property
// that makes a positional checksum diff valid at all.
static NAT_ALWAYS_INLINE void fix_l4_checksum_xlat(__be16 *check_ptr, const __be32 *old_words,
						    const __be32 *new_words)
{
	__s64 diff = bpf_csum_diff((__be32 *) old_words, 36, (__be32 *) new_words, 36, 0);
	*check_ptr = csum_fold_add(*check_ptr, diff);
}

// xlat_words packs an address pair and a port into the 9-word form
// fix_l4_checksum_xlat compares. An IPv4 address occupies one word and the
// remaining address words stay zero; the port keeps word 8 in both forms so the
// two buffers line up.
static NAT_ALWAYS_INLINE void xlat_words6(__be32 out[9], const __u8 src[16], const __u8 dst[16], __be16 port)
{
	__builtin_memcpy(&out[0], src, 16);
	__builtin_memcpy(&out[4], dst, 16);
	out[8] = (__be32) port;
}

static NAT_ALWAYS_INLINE void xlat_words4(__be32 out[9], __be32 src, __be32 dst, __be16 port)
{
	__builtin_memset(out, 0, 36);
	out[0] = src;
	out[4] = dst;
	out[8] = (__be32) port;
}

// ipv4_header_csum computes the IPv4 header checksum over a header whose own
// check field has already been zeroed. IPv6 carries no header checksum, so
// unlike every other checksum here this one is computed outright rather than
// adjusted.
static NAT_ALWAYS_INLINE __be16 ipv4_header_csum(const struct nat_iphdr *ip4)
{
	const __u16 *words = (const __u16 *) ip4;
	__u32 sum = 0;

	#pragma unroll
	for (int i = 0; i < NAT_IP4HDR_LEN / 2; i++)
		sum += words[i];

	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__be16) ~((__u16) sum);
}

// udp_zero_checksum_fixup keeps a translated UDP datagram legal. A computed
// checksum of zero means "no checksum" in IPv4 and must be sent as 0xFFFF
// instead; the two are numerically equivalent in ones' complement. IPv6 forbids
// a zero UDP checksum outright, so the reverse direction needs the same
// treatment for the opposite reason.
static NAT_ALWAYS_INLINE void udp_zero_checksum_fixup(__u8 proto, __be16 *check_ptr)
{
	if (proto == NAT_IPPROTO_UDP && *check_ptr == 0)
		*check_ptr = 0xffff;
}

// fix_icmp_type adjusts an ICMP checksum for a change of message type alone,
// which is all an echo responder's reply differs by: swapping the addresses
// leaves the ICMPv6 pseudo-header's sum unchanged, and ICMPv4 has none.
static NAT_ALWAYS_INLINE void fix_icmp_type(struct nat_icmphdr *icmp, __u8 new_type)
{
	__be32 old_word = 0;
	__be32 new_word = 0;
	((__u8 *) &old_word)[0] = icmp->type;
	((__u8 *) &new_word)[0] = new_type;
	__s64 diff = bpf_csum_diff(&old_word, 4, &new_word, 4, 0);
	icmp->check = csum_fold_add(icmp->check, diff);
	icmp->type = new_type;
}

static NAT_ALWAYS_INLINE void floor_too_big_mtu(struct nat_icmphdr *icmp)
{
	if (icmp->type != NAT_ICMPV6_PACKET_TOO_BIG)
		return;
	__be32 old_word;
	__builtin_memcpy(&old_word, &icmp->id, 4);
	if (__builtin_bswap32(old_word) >= NAT_IP6_MIN_MTU)
		return;
	__be32 new_word = __builtin_bswap32(NAT_IP6_MIN_MTU);
	__s64 diff = bpf_csum_diff(&old_word, 4, &new_word, 4, 0);
	icmp->check = csum_fold_add(icmp->check, diff);
	__builtin_memcpy(&icmp->id, &new_word, 4);
}

// fix_echo_checksum_xlat adjusts an Echo message's checksum across a NAT64
// translation (RFC 7915 sections 4.2 and 5.2), in either direction.
//
// Unlike TCP and UDP, nothing cancels. ICMPv6's checksum covers the IPv6
// pseudo-header and ICMPv4's covers no pseudo-header at all, so the whole
// pseudo-header leaves the sum on the way to IPv4 and joins it on the way back,
// alongside the type (128/129 against 8/0) and the Identifier the shard
// rewrites. Each side is one 48-byte image -- the pseudo-header, or zeros where
// IPv4 has none, then the header's two words with the checksum held at zero --
// so one diff carries all of it. The code and Sequence Number appear in neither
// image: they are the same on both sides and would only cancel.
static NAT_ALWAYS_INLINE void fix_echo_checksum_xlat(__be16 *check_ptr, const int to_v4,
						      const __u8 src6[16], const __u8 dst6[16],
						      __u16 icmp_len, __u8 type6, __be16 id6,
						      __u8 type4, __be16 id4)
{
	__be32 v6[12];
	__be32 v4[12];
	__builtin_memset(v4, 0, sizeof(v4));
	__builtin_memcpy(&v6[0], src6, 16);
	__builtin_memcpy(&v6[4], dst6, 16);
	v6[8] = __builtin_bswap32((__u32) icmp_len);
	v6[9] = __builtin_bswap32(NAT_IPPROTO_ICMPV6);
	v6[10] = 0;
	v6[11] = 0;
	((__u8 *) &v6[10])[0] = type6;
	((__u8 *) &v4[10])[0] = type4;
	__builtin_memcpy(&v6[11], &id6, 2);
	__builtin_memcpy(&v4[11], &id4, 2);

	__s64 diff = to_v4 ? bpf_csum_diff(v6, sizeof(v6), v4, sizeof(v4), 0) :
			     bpf_csum_diff(v4, sizeof(v4), v6, sizeof(v6), 0);
	*check_ptr = csum_fold_add(*check_ptr, diff);
}

// ---------------------------------------------------------------------
// Encapsulation helpers.
// ---------------------------------------------------------------------

// The ingress interface goes in as the lookup's scope, and the interface the
// route egresses comes back out through egress_ifindex: bpf_fib_lookup
// overwrites fib_params.ifindex with it on success. leave_via below needs that
// value; discarding it is what put every encapsulated packet on the wrong wire
// in the sibling edge datapath, which resolved it the same way.
//
// A lookup refused for size reports the route's MTU through frag_mtu, when the
// caller passes one: the return legs answer that refusal rather than only
// counting it.
static NAT_ALWAYS_INLINE long resolve_fib_and_write_eth(void *ctx, __u32 ifindex, const __u8 src[16],
							 const __u8 dst[16], __u16 tot_len,
							 struct nat_ethhdr *eth, __u32 *egress_ifindex,
							 __u16 *frag_mtu)
{
	struct bpf_fib_lookup fib_params;
	__builtin_memset(&fib_params, 0, sizeof(fib_params));
	fib_params.family = NAT_AF_INET6;
	__builtin_memcpy(&fib_params.ipv6_src, src, 16);
	__builtin_memcpy(&fib_params.ipv6_dst, dst, 16);
	fib_params.ifindex = ifindex;
	fib_params.tot_len = tot_len;

	long fib_rc = bpf_fib_lookup(ctx, &fib_params, sizeof(fib_params), BPF_FIB_LOOKUP_DIRECT);
	if (fib_rc == BPF_FIB_LKUP_RET_FRAG_NEEDED && frag_mtu)
		*frag_mtu = fib_params.mtu_result;
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS)
		return fib_rc;

	__builtin_memcpy(eth->h_dest, fib_params.dmac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, fib_params.smac, sizeof(eth->h_source));
	eth->h_proto = __builtin_bswap16(NAT_ETH_P_IPV6);
	*egress_ifindex = fib_params.ifindex;
	return BPF_FIB_LKUP_RET_SUCCESS;
}

// resolve_fib_and_write_eth4 is the same lookup for the one leg that leaves
// this program as IPv4: a NAT64 forward packet, already translated. A separate
// function rather than a family parameter, because bpf_fib_lookup reads a
// different member of each address union depending on family and the EtherType
// written below differs too, so the two share no line worth merging.
static NAT_ALWAYS_INLINE long resolve_fib_and_write_eth4(void *ctx, __u32 ifindex, __be32 src,
							  __be32 dst, __u16 tot_len,
							  struct nat_ethhdr *eth, __u32 *egress_ifindex)
{
	struct bpf_fib_lookup fib_params;
	__builtin_memset(&fib_params, 0, sizeof(fib_params));
	fib_params.family = NAT_AF_INET;
	fib_params.ipv4_src = src;
	fib_params.ipv4_dst = dst;
	fib_params.ifindex = ifindex;
	fib_params.tot_len = tot_len;

	long fib_rc = bpf_fib_lookup(ctx, &fib_params, sizeof(fib_params), BPF_FIB_LOOKUP_DIRECT);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS)
		return fib_rc;

	__builtin_memcpy(eth->h_dest, fib_params.dmac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, fib_params.smac, sizeof(eth->h_source));
	eth->h_proto = __builtin_bswap16(NAT_ETH_P_IP);
	*egress_ifindex = fib_params.ifindex;
	return BPF_FIB_LKUP_RET_SUCCESS;
}

static NAT_ALWAYS_INLINE void count_fib_drop(long fib_rc)
{
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH)
		count_drop(DROP_REASON_NAT_FIB_NO_NEIGH);
	else if (fib_rc == BPF_FIB_LKUP_RET_UNREACHABLE || fib_rc == BPF_FIB_LKUP_RET_BLACKHOLE ||
		 fib_rc == BPF_FIB_LKUP_RET_PROHIBIT)
		count_drop(DROP_REASON_NAT_FIB_UNREACHABLE);
	else if (fib_rc == BPF_FIB_LKUP_RET_FRAG_NEEDED)
		count_drop(DROP_REASON_NAT_FIB_FRAG_NEEDED);
	else
		count_drop(DROP_REASON_NAT_FIB_LOOKUP_FAILED);
}

// push_vlan_tag inserts one 802.1Q header carrying vid between the Ethernet
// addresses and the EtherType, which then describes the payload as before.
static NAT_ALWAYS_INLINE int push_vlan_tag(struct xdp_md *ctx, __u16 vid)
{
	if (bpf_xdp_adjust_head(ctx, -NAT_VLAN_HLEN) != 0)
		return -1;
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + NAT_VLAN_HLEN > data_end)
		return -1;
	// Move both MAC addresses forward over the new four bytes; the old
	// EtherType stays where it is and becomes the tag's encapsulated type.
	__builtin_memmove(data, data + NAT_VLAN_HLEN, 12);
	__u8 *tag = (__u8 *) data + 12;
	tag[0] = NAT_ETH_P_8021Q >> 8;
	tag[1] = NAT_ETH_P_8021Q & 0xff;
	tag[2] = (vid >> 8) & 0x0f;
	tag[3] = vid & 0xff;
	return 0;
}

// leave_via turns a resolved egress interface into this packet's verdict, for a
// packet whose Ethernet header one of the two resolvers above has already
// written. Every leg of this program ends here: the forward legs so the kernel
// never sees a flow whose reply it will never see, and the return legs because
// they always did.
//
// Leave over the interface the route selected, which is not in general the one
// the packet arrived on. A shard reaches the fabric and the internet over the
// same uplink in the simple case, and XDP_TX is both correct and cheaper there,
// but a multi-homed shard node routes the two directions out different links.
// XDP_TX retransmits out the ingress interface unconditionally, so on those
// nodes it puts a frame carrying the egress link's source and next-hop MACs
// onto the wrong wire, where the neighbour discards it -- and the FIB lookup
// having succeeded, nothing counts that as a failure.
//
// An egress interface in vlan_egress is a tagged uplink's VLAN netdevice: the
// packet leaves through its lower device carrying exactly that uplink's tag,
// pushed here (push_vlan_tag). The frame has no tag of its own at this point:
// every hook sees untagged data, a tagged uplink's hook running on the VLAN
// netdevice after the kernel removed the tag. Where the route egresses the
// ingress interface itself, XDP_TX needs no tag push: only a generic hook on
// a VLAN netdevice can see that, and its transmit goes through the VLAN
// netdevice, which inserts the tag.
static NAT_ALWAYS_INLINE int leave_via(struct xdp_md *ctx, __u32 egress_ifindex)
{
	if (egress_ifindex == 0) {
		count_drop(DROP_REASON_NAT_NO_EGRESS_IFINDEX);
		return XDP_DROP;
	}
	if (egress_ifindex == ctx->ingress_ifindex)
		return XDP_TX;

	struct vlan_egress_value *vlan = bpf_map_lookup_elem(&vlan_egress, &egress_ifindex);
	if (vlan) {
		__u32 lower = vlan->lower_ifindex;
		if (push_vlan_tag(ctx, vlan->vid) != 0) {
			count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
			return XDP_DROP;
		}
		if (lower == ctx->ingress_ifindex)
			return XDP_TX;
		egress_ifindex = lower;
	}

	if (bpf_redirect(egress_ifindex, 0) != XDP_REDIRECT) {
		count_drop(DROP_REASON_NAT_REDIRECT_FAILED);
		return XDP_DROP;
	}
	return XDP_REDIRECT;
}

// leave_translated is leave_via for a packet a leg translated, counting it in
// nat_traffic once it is queued for transmit: one per-CPU slot update, packets
// and bytes together. A return packet carries the SRv6 outer header, which is
// left out of its bytes.
static NAT_ALWAYS_INLINE int leave_translated(struct xdp_md *ctx, __u32 egress_ifindex, __u32 family,
					      __u32 direction)
{
	__u64 len = ctx->data_end - ctx->data;
	__u64 headers = sizeof(struct nat_ethhdr) + (direction == NAT_TRAFFIC_RETURN ? NAT_IP6HDR_LEN : 0);
	int rc = leave_via(ctx, egress_ifindex);

	if (rc != XDP_TX && rc != XDP_REDIRECT)
		return rc;

	__u32 slot = family * 4 + direction * 2 + (rc == XDP_TX ? NAT_TRAFFIC_TX : NAT_TRAFFIC_REDIRECT);
	struct nat_traffic_counter *c = bpf_map_lookup_elem(&nat_traffic, &slot);

	if (c) {
		c->packets += 1;
		c->bytes += len > headers ? len - headers : 0;
	}
	return rc;
}

// NAT_NOT_LOCAL is local_return's answer for a session whose tenant is not
// on this node: the caller re-encapsulates as before.
#define NAT_NOT_LOCAL -1

// local_return sends a translated reply into the veth pair of the tenant SID
// usid names, when nat_local_return has a row for it, and otherwise returns
// NAT_NOT_LOCAL. The packet is the bare, rewritten tenant packet behind its
// Ethernet header: nothing is encapsulated, since the tenant end's tc
// program delivers it into the VPC itself. family is the nat_traffic family.
static NAT_ALWAYS_INLINE int local_return(struct xdp_md *ctx, const __u8 usid[16], __u32 family)
{
	struct nat_local_return_key k;
	__builtin_memcpy(k.tenant_sid, usid, 16);
	struct nat_local_return_value *lr = bpf_map_lookup_elem(&nat_local_return, &k);
	if (!lr)
		return NAT_NOT_LOCAL;

	__u32 ifindex = lr->ifindex;
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end || ifindex == 0) {
		count_local(NAT_LOCAL_STAT_RETURN_NO_PAIR);
		return XDP_DROP;
	}
	__builtin_memcpy(eth->h_source, lr->smac, 6);
	__builtin_memcpy(eth->h_dest, lr->dmac, 6);
	eth->h_proto = __builtin_bswap16(NAT_ETH_P_IPV6);

	__u64 len = data_end - data;
	if (bpf_redirect(ifindex, 0) != XDP_REDIRECT) {
		count_local(NAT_LOCAL_STAT_RETURN_NO_PAIR);
		return XDP_DROP;
	}
	count_local(NAT_LOCAL_STAT_RETURN);
	__u32 slot = family * 4 + NAT_TRAFFIC_RETURN * 2 + NAT_TRAFFIC_REDIRECT;
	struct nat_traffic_counter *c = bpf_map_lookup_elem(&nat_traffic, &slot);
	if (c) {
		c->packets += 1;
		c->bytes += len > sizeof(struct nat_ethhdr) ? len - sizeof(struct nat_ethhdr) : 0;
	}
	return XDP_REDIRECT;
}

#define NAT_VLAN_HLEN 4

// vlan_push_if_needed is for a Local forward, whose program runs native on a
// pair's NAT end: when the route egresses through a VLAN device, it pushes
// the device's tag and moves the egress to the lower device. A packet whose
// egress is no VLAN is left alone. Returns 0, or -1 when the push failed.
static NAT_ALWAYS_INLINE int vlan_push_if_needed(struct xdp_md *ctx, __u32 *egress_ifindex)
{
	__u32 key = *egress_ifindex;
	struct nat_vlan_egress_value *v = bpf_map_lookup_elem(&nat_vlan_egress, &key);
	if (!v)
		return 0;
	__u32 lower = v->lower_ifindex;
	__be16 vid = v->vid;
	__be16 proto = v->proto;

	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) > data_end)
		return -1;
	struct nat_ethhdr saved;
	__builtin_memcpy(&saved, data, sizeof(saved));

	if (bpf_xdp_adjust_head(ctx, -NAT_VLAN_HLEN) != 0)
		return -1;
	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + NAT_VLAN_HLEN > data_end)
		return -1;
	__u8 *p = data;
	__builtin_memcpy(p, saved.h_dest, 6);
	__builtin_memcpy(p + 6, saved.h_source, 6);
	__builtin_memcpy(p + 12, &proto, 2);
	__builtin_memcpy(p + 14, &vid, 2);
	__builtin_memcpy(p + 16, &saved.h_proto, 2);
	*egress_ifindex = lower;
	return 0;
}

// leave_local_forward is leave_translated for a Local forward: the VLAN tag
// is pushed first where the route needs one, and the packet is counted as a
// Local forward.
static NAT_ALWAYS_INLINE int leave_local_forward(struct xdp_md *ctx, __u32 egress_ifindex, __u32 family)
{
	if (vlan_push_if_needed(ctx, &egress_ifindex) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}
	int rc = leave_translated(ctx, egress_ifindex, family, NAT_TRAFFIC_OUTBOUND);
	if (rc == XDP_TX || rc == XDP_REDIRECT)
		count_local(NAT_LOCAL_STAT_FORWARD);
	return rc;
}

// push_outer_header uses the same mechanism as the other datapath programs'
// function of the same name. Copied rather than shared, since each program
// defines its own surrounding header structs.
//
// A packet the encapsulated route is too small for still counts as
// fib_frag_needed here, and also reports that route's MTU through frag_mtu so
// the caller can tell the sender.
//
// A next hop with no neighbor entry is not a failure. The return leg reaches
// the tenant node through a fabric next hop that only this datapath uses, so
// the kernel never confirms that entry: it goes stale, and the kernel's
// neighbor GC deletes it once the table holds more than gc_thresh1 entries.
// XDP has no way to start neighbor resolution, so a drop here would repeat for
// every packet until something else made the kernel resolve the neighbor. The
// encapsulated packet goes to the kernel instead, framed as the original was
// so the stack takes it as addressed to this host: the kernel forwards it to
// the tenant node's uSID, queuing it while it solicits the neighbor, and every
// later packet finds the entry and stays in XDP. That case returns
// NAT_PUSH_TO_KERNEL and is counted in neigh_fallbacks, not as a drop.
#define NAT_PUSH_TO_KERNEL 1

// flow_label is the outer flow label for the return leg's packet, the IPv6
// packet each caller has already rewritten at L3 (RFC 6438). Without it every
// reply from this shard to one tenant node shares one outer address pair and a
// zero label, and a fabric hash sends all of it down one link.
//
// It is FNV-1a over the inner source and destination addresses and the next
// header, then the four port bytes in wire order when TCP or UDP follows the
// header directly, then the fmix32 finalizer. ICMPv6 and anything else hash
// addresses and protocol only. The low 20 bits are the label, and a zero
// result, which means "no label" (RFC 6437), becomes 1. A shard's label only
// has to stay the same for one flow from that shard.
static NAT_ALWAYS_INLINE __u32 flow_label(void *data, void *data_end)
{
	struct nat_ip6hdr *ip6 = data + sizeof(struct nat_ethhdr);
	if ((void *) (ip6 + 1) > data_end)
		return 1;

	__u32 h = 2166136261u;
	for (int i = 0; i < 16; i++) {
		h ^= ip6->saddr[i];
		h *= 16777619u;
	}
	for (int i = 0; i < 16; i++) {
		h ^= ip6->daddr[i];
		h *= 16777619u;
	}
	h ^= ip6->nexthdr;
	h *= 16777619u;
	const __u8 *ports = (const __u8 *) (ip6 + 1);
	if ((ip6->nexthdr == NAT_IPPROTO_TCP || ip6->nexthdr == NAT_IPPROTO_UDP) &&
	    (void *) (ports + 4) <= data_end) {
		for (int i = 0; i < 4; i++) {
			h ^= ports[i];
			h *= 16777619u;
		}
	}

	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	h &= 0xFFFFF;
	return h ? h : 1;
}

static NAT_ALWAYS_INLINE int push_outer_header(struct xdp_md *ctx, const __u8 src[16], const __u8 dst[16],
						__be16 inner_payload_len_plus_ip6hdr,
						__u32 *egress_ifindex, __u16 *frag_mtu)
{
	struct nat_ethhdr orig_eth;
	void *orig = (void *) (long) ctx->data;
	if (orig + sizeof(orig_eth) > (void *) (long) ctx->data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return -1;
	}
	__builtin_memcpy(&orig_eth, orig, sizeof(orig_eth));
	__u32 label = flow_label(orig, (void *) (long) ctx->data_end);

	if (bpf_xdp_adjust_head(ctx, -NAT_IP6HDR_LEN) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return -1;
	}

	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + sizeof(struct nat_ip6hdr) > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return -1;
	}

	struct nat_ethhdr *eth = data;
	struct nat_ip6hdr *outer = (void *) (eth + 1);

	// The high nibble of vtc_flow[0] is the IPv6 version and must be set: a
	// zeroed default produces a header receivers parse as invalid IPv6, which a
	// synthetic program run never validates. The traffic class is 0, and the
	// low 20 bits carry the flow's label (flow_label).
	outer->vtc_flow[0] = 0x60;
	outer->vtc_flow[1] = (__u8) ((label >> 16) & 0x0F);
	outer->vtc_flow[2] = (__u8) (label >> 8);
	outer->vtc_flow[3] = (__u8) label;
	outer->payload_len = inner_payload_len_plus_ip6hdr;
	outer->nexthdr = NAT_IPPROTO_IPV6;
	outer->hop_limit = 64;
	__builtin_memcpy(outer->saddr, src, 16);
	__builtin_memcpy(outer->daddr, dst, 16);

	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, src, dst,
						 (__u16) (sizeof(*outer) + __builtin_bswap16(inner_payload_len_plus_ip6hdr)),
						 eth, egress_ifindex, frag_mtu);
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
		__builtin_memcpy(eth->h_dest, orig_eth.h_dest, sizeof(eth->h_dest));
		__builtin_memcpy(eth->h_source, orig_eth.h_source, sizeof(eth->h_source));
		eth->h_proto = __builtin_bswap16(NAT_ETH_P_IPV6);
		__u32 key = 0;
		__u64 *counter = bpf_map_lookup_elem(&neigh_fallbacks, &key);
		if (counter)
			*counter += 1;
		return NAT_PUSH_TO_KERNEL;
	}
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return -1;
	}
	return 0;
}

// strip_outer_header removes the SRv6 outer IPv6 header, leaving the inner
// packet behind its own Ethernet header.
//
// The link header has to be carried across the move explicitly. Widening the
// head past it and then reclaiming 14 bytes exposes whatever the old packet
// held at that offset -- the tail of the outer destination address and the
// front of the inner IPv6 header -- not a link header, and there is nothing
// for the forward leg's FIB resolution to overwrite the addresses of.
static NAT_ALWAYS_INLINE int strip_outer_header(struct xdp_md *ctx, struct nat_ethhdr **eth_out)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) > data_end)
		return -1;

	__u8 saved_eth[sizeof(struct nat_ethhdr)];
	__builtin_memcpy(saved_eth, data, sizeof(saved_eth));

	if (bpf_xdp_adjust_head(ctx, (int) (sizeof(struct nat_ethhdr) + sizeof(struct nat_ip6hdr))) != 0)
		return -1;
	if (bpf_xdp_adjust_head(ctx, -(int) sizeof(struct nat_ethhdr)) != 0)
		return -1;

	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) > data_end)
		return -1;

	// Restored verbatim, then overwritten: each forward leg resolves its own
	// next hop and writes real source and destination MACs over these before
	// transmitting. What the restore buys is a well-formed header to overwrite
	// on every path, including the ones that drop before resolution.
	__builtin_memcpy(data, saved_eth, sizeof(saved_eth));

	*eth_out = data;
	return 0;
}

// ---------------------------------------------------------------------
// Shared session-table logic.
// ---------------------------------------------------------------------

// now_sec reads the monotonic clock in whole seconds, the unit last_seen and
// every idle timeout are kept in.
static NAT_ALWAYS_INLINE __u32 now_sec(void)
{
	return (__u32) (bpf_ktime_get_ns() / 1000000000ULL);
}

static NAT_ALWAYS_INLINE __u32 session_timeout(const struct conn_value *v)
{
	if (v->proto == NAT_IPPROTO_TCP)
		return (v->state & (NAT_SESS_TCP_EST | NAT_SESS_TCP_CLOSING)) == NAT_SESS_TCP_EST ?
			       NAT_TIMEOUT_TCP_EST : NAT_TIMEOUT_TCP_TRANS;
	if (v->proto == NAT_IPPROTO_UDP)
		return v->dest_port == __builtin_bswap16(NAT_DNS_PORT) ? NAT_TIMEOUT_UDP_DNS : NAT_TIMEOUT_UDP;
	return NAT_TIMEOUT_ICMP;
}

// session_expired asks the question of a reverse row. The subtraction wraps,
// so a stamp from before the clock's last 32-bit wrap still reads as its true
// age.
static NAT_ALWAYS_INLINE int session_expired(const struct conn_value *v, __u32 now)
{
	return (__u32) (now - v->last_seen) > session_timeout(v);
}

// touch_session refreshes a reverse row for a packet translated through it,
// and moves a TCP session between transitory and established: established
// once the peer has answered, transitory again for good once either side sends
// FIN or RST. Writes are skipped when nothing changes, so a busy session's row
// is written about once a second rather than once a packet.
static NAT_ALWAYS_INLINE void touch_session(struct conn_value *v, __u32 now, __u8 tcp_flags, const int inbound)
{
	if (v->last_seen != now)
		v->last_seen = now;
	if (v->proto != NAT_IPPROTO_TCP)
		return;
	__u8 state = v->state;
	if (tcp_flags & (NAT_TCP_FIN | NAT_TCP_RST))
		state |= NAT_SESS_TCP_CLOSING;
	else if (inbound && (tcp_flags & NAT_TCP_ACK))
		state |= NAT_SESS_TCP_EST;
	if (state != v->state)
		v->state = state;
}

// owns_session reports whether a reverse row belongs to the flow fwd_key names.
// The reverse key pins the peer's port and protocol but not, for NAT64, which
// prefix the tenant reached the peer through, so the destination is compared
// along with the tenant side.
static NAT_ALWAYS_INLINE int owns_session(const struct conn_value *v, const struct conn_key *fwd_key)
{
	if (v->backend_port != fwd_key->sport || v->tenant_arg != fwd_key->tenant_arg)
		return 0;
	return addr6_eq(v->backend_addr, fwd_key->saddr) && addr6_eq(v->backend_usid, fwd_key->encap_src) &&
	       addr6_eq(v->dest_addr, fwd_key->daddr);
}

// release_session deletes an expired session: the reverse row at rev_key, and
// the forward row its value names, if that forward row still points here. One
// that has since moved to another port belongs to a newer session of the same
// flow and is left alone.
//
// Two CPUs can release the same session at once, and the second's delete can
// then remove the reverse row the first just claimed in its place. That first
// session's forward row is left naming a port it no longer holds, which its
// next packet notices and replaces with a fresh claim.
static NAT_ALWAYS_INLINE void release_session(struct conn_key *rev_key, const struct conn_value *v,
						struct conn_key *fwd)
{
	__builtin_memset(fwd, 0, sizeof(*fwd));
	fwd->family = v->family;
	fwd->proto = v->proto;
	fwd->tenant_arg = v->tenant_arg;
	__builtin_memcpy(fwd->saddr, v->backend_addr, 16);
	fwd->sport = v->backend_port;
	__builtin_memcpy(fwd->daddr, v->dest_addr, 16);
	fwd->dport = v->dest_port;
	__builtin_memcpy(fwd->encap_src, v->backend_usid, 16);
	struct conn_value *f = bpf_map_lookup_elem(&nat_conn_table, fwd);
	if (f && f->shard_port == rev_key->dport)
		bpf_map_delete_elem(&nat_conn_table, fwd);
	bpf_map_delete_elem(&nat_conn_table, rev_key);
}

// count_claim records a new session's claim that took probes probes.
static NAT_ALWAYS_INLINE void count_claim(const struct conn_key *rev_key, int probes)
{
	__u32 family = rev_key->family == NAT_FAMILY_V4 ? 1 : 0;
	__u32 proto = rev_key->proto == NAT_IPPROTO_TCP ? 0 : rev_key->proto == NAT_IPPROTO_UDP ? 1 : 2;
	__u32 slot = family * 3 * NAT_PAT_PROBE_LIMIT + proto * NAT_PAT_PROBE_LIMIT + (__u32) (probes - 1);
	__u64 *count = bpf_map_lookup_elem(&nat_claims, &slot);

	if (count)
		*count += 1;
}

// claim_masquerade_port probes for a free (shard address, port) pair for a new
// flow and installs the reverse row under it, returning the claimed port in
// network order or 0 when every probe collided with a live session.
//
// Installing the reverse row *is* the claim: BPF_NOEXIST makes the map itself
// the allocator, so two CPUs racing for the same candidate cannot both win. The
// forward row is written by the caller afterward.
//
// A candidate held by an expired session is released and claimed. One held by
// a live session of this same flow, whose forward row was lost, is adopted:
// its port is returned and the caller writes a forward row back for it.
//
// rev_key is mutated in place rather than copied per probe; the caller owns
// the key and has no use for it after this returns. Its dport is left holding
// whichever candidate was tried last. The loop is not unrolled: the release
// path would be copied into every probe.
static NAT_ALWAYS_INLINE __be16 claim_masquerade_port(struct session_scratch *ss, __u32 hash_base, __u32 now)
{
	struct conn_key *rev_key = &ss->rev;
	struct conn_value *cv = &ss->cv;

	#pragma clang loop unroll(disable)
	for (int i = 0; i < NAT_PAT_PROBE_LIMIT; i++) {
		__u16 candidate = NAT_PAT_PORT_BASE + ((hash_base + (__u32) i) % NAT_PAT_PORT_RANGE);
		__be16 port = __builtin_bswap16(candidate);

		rev_key->dport = port;
		cv->shard_port = port;

		if (bpf_map_update_elem(&nat_conn_table, rev_key, cv, BPF_NOEXIST) == 0) {
			count_claim(rev_key, i + 1);
			return port;
		}

		struct conn_value *held = bpf_map_lookup_elem(&nat_conn_table, rev_key);
		if (!held)
			continue;
		if (!session_expired(held, now)) {
			if (!owns_session(held, &ss->fwd))
				continue;
			if (held->last_seen != now)
				held->last_seen = now;
			return port;
		}
		release_session(rev_key, held, &ss->victim);
		if (bpf_map_update_elem(&nat_conn_table, rev_key, cv, BPF_NOEXIST) == 0) {
			count_claim(rev_key, i + 1);
			return port;
		}
	}
	return 0;
}

// session_port returns the masquerade port a tenant's outbound packet leaves
// with, claiming one for a new session, or 0 when none is free. ss arrives with
// fwd filled in, and rev with every field but dport.
//
// The reverse row decides whether a forward row is still live, which costs a
// second lookup per packet: a forward row whose reverse row expired, was
// evicted, or now names another flow is replaced by a fresh claim rather than
// sending traffic whose replies have nowhere to go.
static NAT_ALWAYS_INLINE __be16 session_port(struct session_scratch *ss, __u32 hash_base, __u8 tcp_flags)
{
	__u32 now = now_sec();
	const struct conn_key *fwd_key = &ss->fwd;

	struct conn_value *existing = bpf_map_lookup_elem(&nat_conn_table, fwd_key);
	if (existing) {
		ss->rev.dport = existing->shard_port;
		struct conn_value *rv = bpf_map_lookup_elem(&nat_conn_table, &ss->rev);
		if (rv && owns_session(rv, fwd_key) && !session_expired(rv, now)) {
			touch_session(rv, now, tcp_flags, 0);
			return ss->rev.dport;
		}
	}

	struct conn_value *cv = &ss->cv;
	__builtin_memset(cv, 0, sizeof(*cv));
	__builtin_memcpy(cv->backend_addr, fwd_key->saddr, 16);
	cv->backend_port = fwd_key->sport;
	__builtin_memcpy(cv->dest_addr, fwd_key->daddr, 16);
	cv->dest_port = fwd_key->dport;
	__builtin_memcpy(cv->backend_usid, fwd_key->encap_src, 16); // the tenant's own worker-node uSID
	cv->proto = fwd_key->proto;
	cv->family = fwd_key->family;
	cv->tenant_arg = fwd_key->tenant_arg;
	cv->last_seen = now;
	if (tcp_flags & (NAT_TCP_FIN | NAT_TCP_RST))
		cv->state = NAT_SESS_TCP_CLOSING;

	__be16 port = claim_masquerade_port(ss, hash_base, now);
	if (port)
		bpf_map_update_elem(&nat_conn_table, fwd_key, cv, BPF_ANY);
	return port;
}

// session_scratch_get returns this CPU's session_scratch, which an array map
// always has; the null check is for the verifier.
static NAT_ALWAYS_INLINE struct session_scratch *session_scratch_get(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&nat_scratch, &zero);
}

// ---------------------------------------------------------------------
// Dedicated egress: the IPv4 exit path.
// ---------------------------------------------------------------------
//
// A tenant's NAT64 flow leaves from a dedicated address when the workload
// holds a rule and its source selects one. The workload does nothing but send
// from the address: the low 32 bits of its private source are the IPv4 exit
// address, and the rule's allow-list, the entries of nat_exit_addr that name
// the rule, says which of them it may use.
//
// exit_select decides, once per new or continuing flow, from the tenant, the
// source and nothing the packet says about itself:
//
//   shared     no rule, a rule not in effect, or an address outside the
//              allow-list or draining out of it: the flow leaves from the
//              shard's shared address exactly as before, unless it is already
//              open, in which case it keeps its dedicated address. A workload
//              that holds a rule and falls back is counted for each packet, so
//              an operator can see a workload that is not using its addresses.
//   dedicated  the flow leaves from the selected address, with its session in
//              nat_exit_conn_table.
//   drop       the selected address is suspended.
//
// Two workloads that choose the same private block never share a rule, because
// the block is looked up under the tenant. A rule never selects an address that
// another rule holds, because the address's own rule must be the block's rule.
//
// A reply is claimed by its destination: the dispatcher hands the return legs
// every packet addressed to an exit address, live or draining. A draining
// address keeps translating the replies of sessions that are open and takes no
// new flow. A suspended address translates nothing.
//
// A dedicated session is two rows of nat_exit_conn_table, written by
// exit_session_admit, which counts it against its rule's budget. Both rows
// carry the same expiry and a packet in either direction moves it, so the
// control plane's sweep, which removes a row on its own expiry, never takes
// half of a live session. The forward leg builds each row in nat_exit_scratch,
// not on the stack, which its NAT64 translation has no room left in.

struct exit_scratch {
	struct exit_conn_value ev;
	__be32 addr4;
	__u32 rule_id;
	__u8 addr6[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exit_scratch);
} nat_exit_scratch SEC(".maps");

#define NAT_EXIT_SELECT_SHARED 0
#define NAT_EXIT_SELECT_DEDICATED 1
#define NAT_EXIT_SELECT_DROP 2

static NAT_ALWAYS_INLINE struct exit_scratch *exit_scratch_get(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&nat_exit_scratch, &zero);
}

// exit_open_flow reports whether the flow ss->fwd names has a live dedicated
// session of rule_id, both rows present and unexpired. It leaves the session's
// port in ss->rev.dport.
static NAT_ALWAYS_INLINE int exit_open_flow(struct session_scratch *ss, __u32 rule_id, const __u8 *addr4)
{
	__u64 now = bpf_ktime_get_ns();
	// The reverse key names the exit address the session left from.
	__be32 exit4;
	__builtin_memcpy(&exit4, addr4, 4);
	v4_mapped(ss->rev.daddr, exit4);
	struct exit_conn_value *fwd = bpf_map_lookup_elem(&nat_exit_conn_table, &ss->fwd);
	if (!fwd || !(fwd->flags & NAT_EXIT_ROW_FWD) || now >= fwd->expires_ns || fwd->rule_id != rule_id)
		return 0;
	ss->rev.dport = fwd->val.shard_port;
	struct exit_conn_value *rev = bpf_map_lookup_elem(&nat_exit_conn_table, &ss->rev);
	return rev && now < rev->expires_ns && owns_session(&rev->val, &ss->fwd);
}

// shared_flow_open reports whether the flow ss->fwd names has a live session in
// the shared table, from the shard's shared address shared4. It leaves the
// shared reverse key's destination in ss->rev; the caller sets it again.
static NAT_ALWAYS_INLINE int shared_flow_open(struct session_scratch *ss, __be32 shared4)
{
	struct conn_value *fv = bpf_map_lookup_elem(&nat_conn_table, &ss->fwd);
	if (!fv)
		return 0;
	v4_mapped(ss->rev.daddr, shared4);
	ss->rev.dport = fv->shard_port;
	struct conn_value *rv = bpf_map_lookup_elem(&nat_conn_table, &ss->rev);
	return rv && owns_session(rv, &ss->fwd) && !session_expired(rv, now_sec());
}

// exit_select decides the source address of the NAT64 flow that tenant
// (encap_src, tenant_arg) sends from the private address src6; ss->fwd names
// the flow. For a dedicated flow it leaves the address and the rule in xs.
//
// A rule that is not in effect, and an address that is draining, take no new
// flow, but a flow that is already open keeps its address: its replies are still
// claimed there, so sending from the shared address would break it.
static NAT_ALWAYS_INLINE int exit_select(struct session_scratch *ss, struct exit_scratch *xs,
					  const __u8 *encap_src, __u16 tenant_arg, const __u8 *src6,
					  __be32 shared4)
{
	struct exit_block_value *block = exit_block_lookup(encap_src, tenant_arg, src6);
	if (!block)
		return NAT_EXIT_SELECT_SHARED;
	__u32 rule_id = block->rule_id;
	if (rule_id >= NAT_EXIT_MAX_RULES)
		return NAT_EXIT_SELECT_SHARED;

	struct exit_rule *rule = bpf_map_lookup_elem(&nat_exit_rule, &rule_id);
	if (!rule) {
		count_exit(NAT_EXIT_STAT_FALLBACK);
		return NAT_EXIT_SELECT_SHARED;
	}
	int open_only = !(rule->flags & NAT_EXIT_RULE_ACTIVE) || rule->budget == 0;

	struct exit_addr_value *addr = exit_addr_find(src6 + 12);
	if (!addr || addr->rule_id != rule_id) {
		count_exit(NAT_EXIT_STAT_FALLBACK);
		return NAT_EXIT_SELECT_SHARED;
	}
	// Past its deadline an entry is absent.
	if (exit_addr_has_deadline(addr) && exit_addr_expired(addr, bpf_ktime_get_ns())) {
		count_exit(NAT_EXIT_STAT_FALLBACK);
		return NAT_EXIT_SELECT_SHARED;
	}
	if (addr->flags & NAT_EXIT_ADDR_DRAINING)
		open_only = 1;
	if (addr->flags & NAT_EXIT_ADDR_SUSPENDED) {
		count_exit(NAT_EXIT_STAT_SUSPENDED);
		count_drop(DROP_REASON_NAT_EXIT_SUSPENDED);
		return NAT_EXIT_SELECT_DROP;
	}
	if (open_only && !exit_open_flow(ss, rule_id, src6 + 12)) {
		count_exit(NAT_EXIT_STAT_FALLBACK);
		return NAT_EXIT_SELECT_SHARED;
	}
	// A flow that was already open on the shared address when the rule or the
	// prefix arrived stays there: its replies come back to the shared address,
	// so moving it would break the connection. Only a flow with no dedicated
	// session pays this lookup, and a flow that has one pays a single lookup.
	if (!open_only && !bpf_map_lookup_elem(&nat_exit_conn_table, &ss->fwd) && shared_flow_open(ss, shared4)) {
		count_exit(NAT_EXIT_STAT_FALLBACK);
		return NAT_EXIT_SELECT_SHARED;
	}

	count_exit(NAT_EXIT_STAT_ADDR_HIT);
	__builtin_memcpy(&xs->addr4, src6 + 12, 4);
	xs->rule_id = rule_id;
	return NAT_EXIT_SELECT_DEDICATED;
}

// exit_touch refreshes the session whose reverse row is rev for a packet that
// moved it, and moves a TCP session between transitory and established as
// touch_session does. The expiry of both rows moves with it, so they die
// together. A packet inside the second of the last one writes nothing.
static NAT_ALWAYS_INLINE void exit_touch(struct exit_conn_value *rev, __u8 tcp_flags, const int inbound, __u64 now)
{
	__u32 seen = rev->val.last_seen;
	__u8 state = rev->val.state;
	touch_session(&rev->val, (__u32) (now / 1000000000ULL), tcp_flags, inbound);
	if (rev->val.last_seen == seen && rev->val.state == state)
		return;
	rev->expires_ns = now + (__u64) session_timeout(&rev->val) * 1000000000ULL;

	struct session_scratch *ss = session_scratch_get();
	if (!ss)
		return;
	struct conn_key *fwd = &ss->victim;
	__builtin_memset(fwd, 0, sizeof(*fwd));
	fwd->family = rev->val.family;
	fwd->proto = rev->val.proto;
	fwd->tenant_arg = rev->val.tenant_arg;
	__builtin_memcpy(fwd->saddr, rev->val.backend_addr, 16);
	fwd->sport = rev->val.backend_port;
	__builtin_memcpy(fwd->daddr, rev->val.dest_addr, 16);
	fwd->dport = rev->val.dest_port;
	__builtin_memcpy(fwd->encap_src, rev->val.backend_usid, 16);
	struct exit_conn_value *row = bpf_map_lookup_elem(&nat_exit_conn_table, fwd);
	if (row && (row->flags & NAT_EXIT_ROW_FWD)) {
		row->val.last_seen = rev->val.last_seen;
		row->val.state = rev->val.state;
		row->expires_ns = rev->expires_ns;
	}
}

// exit_session_port returns the masquerade port a dedicated flow leaves with,
// opening its session when it has none, or 0 when the flow is refused. A refusal
// is counted before it returns: the rule's budget, a full dedicated table, or no
// port free for this destination. ss arrives as it does to session_port, with
// fwd filled in and rev with every field but dport.
//
// The probe is claim_masquerade_port's, over the dedicated table. The reverse key
// names the destination and the exit address, so the ports one destination
// holds are the ports of that exit address toward it alone: a destination whose
// candidates are all held refuses its own new flows and nobody else's.
static NAT_ALWAYS_INLINE __be16 exit_session_port(struct session_scratch *ss, struct exit_scratch *xs,
						   __u32 hash_base, __u8 tcp_flags)
{
	__u64 now = bpf_ktime_get_ns();
	struct conn_key *fwd = &ss->fwd;
	struct conn_key *rev = &ss->rev;

	struct exit_conn_value *existing = bpf_map_lookup_elem(&nat_exit_conn_table, fwd);
	if (existing) {
		rev->dport = existing->val.shard_port;
		struct exit_conn_value *rv = bpf_map_lookup_elem(&nat_exit_conn_table, rev);
		int mine = rv && owns_session(&rv->val, fwd);
		if (mine && now < rv->expires_ns && now < existing->expires_ns) {
			exit_touch(rv, tcp_flags, 0, now);
			return rev->dport;
		}
		// A session whose other row is gone, or that has expired, is replaced
		// by a fresh claim, and gives its place back first.
		if (mine)
			exit_row_release(rev, rv);
		exit_row_release(fwd, existing);
	}

	struct exit_conn_value *ev = &xs->ev;
	__builtin_memset(ev, 0, sizeof(*ev));
	struct conn_value *cv = &ev->val;
	__builtin_memcpy(cv->backend_addr, fwd->saddr, 16);
	cv->backend_port = fwd->sport;
	__builtin_memcpy(cv->dest_addr, fwd->daddr, 16);
	cv->dest_port = fwd->dport;
	__builtin_memcpy(cv->backend_usid, fwd->encap_src, 16);
	cv->proto = fwd->proto;
	cv->family = fwd->family;
	cv->tenant_arg = fwd->tenant_arg;
	cv->last_seen = (__u32) (now / 1000000000ULL);
	if (tcp_flags & (NAT_TCP_FIN | NAT_TCP_RST))
		cv->state = NAT_SESS_TCP_CLOSING;
	ev->expires_ns = now + (__u64) session_timeout(cv) * 1000000000ULL;

	#pragma clang loop unroll(disable)
	for (int i = 0; i < NAT_PAT_PROBE_LIMIT; i++) {
		__u16 candidate = NAT_PAT_PORT_BASE + ((hash_base + (__u32) i) % NAT_PAT_PORT_RANGE);
		__be16 port = __builtin_bswap16(candidate);

		rev->dport = port;
		cv->shard_port = port;
		int result = exit_session_admit(xs->rule_id, fwd, rev, ev, now);
		if (result == NAT_EXIT_ADMIT_OK) {
			count_claim(rev, i + 1);
			return port;
		}
		if (result == NAT_EXIT_ADMIT_NO_RULE) {
			count_drop(DROP_REASON_NAT64_SHARD_UNAVAILABLE);
			return 0;
		}
		if (result != NAT_EXIT_ADMIT_EXISTS)
			return 0; // budget or table full, counted by the admission
	}
	count_drop(DROP_REASON_NAT64_PAT_EXHAUSTED);
	return 0;
}

// exit_return_lookup finds the live dedicated session a reply or an error names
// by its reverse key, whose destination is an exit address. It returns 0 and the
// row in *out, -1 when nothing there translates it, or -2 when the address is
// suspended, in which case the drop is counted here. refresh is set for traffic
// on the session and clear for an error about it.
static NAT_ALWAYS_INLINE int exit_return_lookup(const struct conn_key *rev_key, __u8 tcp_flags, const int refresh,
						 struct exit_conn_value **out)
{
	__u64 now = bpf_ktime_get_ns();
	struct exit_addr_value *addr = exit_addr_peek(rev_key->daddr + 12, now);
	if (!addr) {
		count_exit(NAT_EXIT_STAT_ADDR_MISS);
		return -1;
	}
	if (addr->flags & NAT_EXIT_ADDR_SUSPENDED) {
		count_exit(NAT_EXIT_STAT_SUSPENDED);
		count_drop(DROP_REASON_NAT_EXIT_SUSPENDED);
		return -2;
	}
	count_exit((addr->flags & NAT_EXIT_ADDR_DRAINING) ? NAT_EXIT_STAT_ADDR_DRAINING_HIT : NAT_EXIT_STAT_ADDR_HIT);

	struct exit_conn_value *row = exit_session_lookup(rev_key, now);
	// A forward row never answers a reply, and a session belongs to the rule
	// that holds the address it left from.
	if (!row || (row->flags & NAT_EXIT_ROW_FWD) || row->rule_id != addr->rule_id)
		return -1;
	if (refresh)
		exit_touch(row, tcp_flags, 1, now);
	*out = row;
	return 0;
}

// ---------------------------------------------------------------------
// Dedicated egress: the IPv6 exit path.
// ---------------------------------------------------------------------
//
// The IPv6 family follows the IPv4 one, with the exit address built from the
// rule's bases rather than the source alone. A rule names up to
// NAT_EXIT_MAX_BASES /96 bases in nat_exit_bases. The workload's exit address
// is a base's top 96 bits with the low 32 bits of its private source address,
// and the first base whose address the allow-list holds wins. An address that is
// draining, or a rule that is not in effect, takes no new flow but keeps an open
// one; a suspended address drops the flow. A flow no base serves leaves from the
// shared address, counted per packet like the IPv4 fallback.
//
// The session is two rows of nat_exit_conn_table under the shared table's keys
// with the exit address in place of the shard's. The row names the exit address
// (exit_addr), which an error a workload sends about the flow needs to come
// from it.

// exit_addr_find6 returns the entry of the IPv6 address addr whatever its
// flags, with no counters and no clock.
static NAT_ALWAYS_INLINE struct exit_addr_value *exit_addr_find6(const __u8 *addr)
{
	struct exit_addr_key key = {};
	key.family = NAT_FAMILY_V6;
	key.prefixlen = 8 + 128;
	__builtin_memcpy(key.addr, addr, 16);
	return bpf_map_lookup_elem(&nat_exit_addr, &key);
}

// exit_addr_claims6 is the dispatcher's question of every IPv6 packet the uplink
// carries that is not for the shared address or the shard's SID: does an exit
// address claim it. A suspended address is claimed too, so its replies are
// dropped and counted rather than passed to the host, until its deadline when
// it has one. It counts nothing, so host traffic that no exit address claims
// does not move the exit-address miss counter.
static NAT_ALWAYS_INLINE int exit_addr_claims6(const __u8 *addr)
{
	struct exit_addr_value *found = exit_addr_find6(addr);
	if (!found)
		return 0;
	if (exit_addr_has_deadline(found))
		return !exit_addr_expired(found, bpf_ktime_get_ns());
	return 1;
}

// exit_open_flow6 reports whether the flow ss->fwd names has a live dedicated
// session of rule_id from the exit address exit6, both rows present and
// unexpired. It leaves the session's port in ss->rev.dport.
static NAT_ALWAYS_INLINE int exit_open_flow6(struct session_scratch *ss, __u32 rule_id, const __u8 *exit6)
{
	__u64 now = bpf_ktime_get_ns();
	__builtin_memcpy(ss->rev.daddr, exit6, 16);
	struct exit_conn_value *fwd = bpf_map_lookup_elem(&nat_exit_conn_table, &ss->fwd);
	if (!fwd || !(fwd->flags & NAT_EXIT_ROW_FWD) || now >= fwd->expires_ns || fwd->rule_id != rule_id)
		return 0;
	ss->rev.dport = fwd->val.shard_port;
	struct exit_conn_value *rev = bpf_map_lookup_elem(&nat_exit_conn_table, &ss->rev);
	return rev && now < rev->expires_ns && owns_session(&rev->val, &ss->fwd);
}

// shared_flow_open6 is shared_flow_open for an IPv6 flow, from the shard's
// shared address shared6. It leaves the shared reverse key's destination in
// ss->rev; the caller sets it again.
static NAT_ALWAYS_INLINE int shared_flow_open6(struct session_scratch *ss, const __u8 *shared6)
{
	struct conn_value *fv = bpf_map_lookup_elem(&nat_conn_table, &ss->fwd);
	if (!fv)
		return 0;
	__builtin_memcpy(ss->rev.daddr, shared6, 16);
	ss->rev.dport = fv->shard_port;
	struct conn_value *rv = bpf_map_lookup_elem(&nat_conn_table, &ss->rev);
	return rv && owns_session(rv, &ss->fwd) && !session_expired(rv, now_sec());
}

// exit_select6 decides the source address of the IPv6 flow that tenant
// (encap_src, tenant_arg) sends from the private address src6; ss->fwd names the
// flow, and ss->rev has every field but its destination. For a dedicated flow it
// leaves the address in xs->addr6 and the rule in xs->rule_id.
//
// A flow that is already open keeps its address whatever the rule says now: its
// replies are claimed there. That covers a base that gained an allowed prefix
// ahead of the one the flow uses, a base the rule has replaced while its prefix
// drains, a rule not in effect and a draining prefix. A flow open on the shared
// address when the rule or the prefix arrived stays there as well. Only a new
// flow takes the first base whose address the allow-list holds.
static NAT_ALWAYS_INLINE int exit_select6(struct session_scratch *ss, struct exit_scratch *xs,
					   const __u8 *encap_src, __u16 tenant_arg, const __u8 *src6,
					   const __u8 *shared6)
{
	struct exit_block_value *block = exit_block_lookup(encap_src, tenant_arg, src6);
	if (!block)
		return NAT_EXIT_SELECT_SHARED;
	__u32 rule_id = block->rule_id;
	if (rule_id >= NAT_EXIT_MAX_RULES)
		return NAT_EXIT_SELECT_SHARED;

	struct exit_rule *rule = bpf_map_lookup_elem(&nat_exit_rule, &rule_id);
	struct exit_bases *bases = bpf_map_lookup_elem(&nat_exit_bases, &rule_id);
	if (!rule || !bases) {
		count_exit(NAT_EXIT_STAT_FALLBACK);
		return NAT_EXIT_SELECT_SHARED;
	}
	int rule_open_only = !(rule->flags & NAT_EXIT_RULE_ACTIVE) || rule->budget == 0;
	__u32 count = bases->count;
	__u64 now = bpf_ktime_get_ns();

	// The flow's own session first.
	struct exit_conn_value *own = bpf_map_lookup_elem(&nat_exit_conn_table, &ss->fwd);
	if (own && (own->flags & NAT_EXIT_ROW_FWD) && now < own->expires_ns && own->rule_id == rule_id) {
		__u8 held[16];
		__builtin_memcpy(held, own->exit_addr, 16);
		struct exit_addr_value *addr = exit_addr_find6(held);
		if (addr && addr->rule_id == rule_id && !exit_addr_expired(addr, now)) {
			if (addr->flags & NAT_EXIT_ADDR_SUSPENDED) {
				count_exit(NAT_EXIT_STAT_SUSPENDED);
				count_drop(DROP_REASON_NAT_EXIT_SUSPENDED);
				return NAT_EXIT_SELECT_DROP;
			}
			if (exit_open_flow6(ss, rule_id, held)) {
				count_exit(NAT_EXIT_STAT_ADDR_HIT);
				__builtin_memcpy(xs->addr6, held, 16);
				xs->rule_id = rule_id;
				return NAT_EXIT_SELECT_DEDICATED;
			}
		}
	}

	#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < NAT_EXIT_MAX_BASES; i++) {
		if (i >= count)
			break;
		__u8 cand[16];
		__builtin_memcpy(cand, bases->base[i], 12);
		__builtin_memcpy(&cand[12], &src6[12], 4);
		struct exit_addr_value *addr = exit_addr_find6(cand);
		if (!addr || addr->rule_id != rule_id || exit_addr_expired(addr, now))
			continue;
		if (addr->flags & NAT_EXIT_ADDR_SUSPENDED) {
			count_exit(NAT_EXIT_STAT_SUSPENDED);
			count_drop(DROP_REASON_NAT_EXIT_SUSPENDED);
			return NAT_EXIT_SELECT_DROP;
		}
		// A draining address and a rule not in effect take no new flow.
		if (rule_open_only || (addr->flags & NAT_EXIT_ADDR_DRAINING))
			continue;
		if (shared_flow_open6(ss, shared6))
			break;
		count_exit(NAT_EXIT_STAT_ADDR_HIT);
		__builtin_memcpy(xs->addr6, cand, 16);
		xs->rule_id = rule_id;
		return NAT_EXIT_SELECT_DEDICATED;
	}
	count_exit(NAT_EXIT_STAT_FALLBACK);
	return NAT_EXIT_SELECT_SHARED;
}

// exit_session_port6 is exit_session_port for an IPv6 flow: the masquerade port a
// dedicated flow leaves with, opening its session when it has none, or 0 when
// the flow is refused. A refusal is counted before it returns, under the
// pool's own reason or, when every candidate port to this destination is held,
// as nat66_pat_exhausted. A rule that went inactive under the flow is counted
// as exit_session_port counts it, as nat64_shard_unavailable. ss->rev's
// destination is the exit address.
static NAT_ALWAYS_INLINE __be16 exit_session_port6(struct session_scratch *ss, struct exit_scratch *xs,
						    __u32 hash_base, __u8 tcp_flags)
{
	__u64 now = bpf_ktime_get_ns();
	struct conn_key *fwd = &ss->fwd;
	struct conn_key *rev = &ss->rev;

	struct exit_conn_value *existing = bpf_map_lookup_elem(&nat_exit_conn_table, fwd);
	if (existing) {
		rev->dport = existing->val.shard_port;
		struct exit_conn_value *rv = bpf_map_lookup_elem(&nat_exit_conn_table, rev);
		int mine = rv && owns_session(&rv->val, fwd);
		if (mine && now < rv->expires_ns && now < existing->expires_ns) {
			exit_touch(rv, tcp_flags, 0, now);
			return rev->dport;
		}
		if (mine)
			exit_row_release(rev, rv);
		exit_row_release(fwd, existing);
	}

	struct exit_conn_value *ev = &xs->ev;
	__builtin_memset(ev, 0, sizeof(*ev));
	struct conn_value *cv = &ev->val;
	__builtin_memcpy(cv->backend_addr, fwd->saddr, 16);
	cv->backend_port = fwd->sport;
	__builtin_memcpy(cv->dest_addr, fwd->daddr, 16);
	cv->dest_port = fwd->dport;
	__builtin_memcpy(cv->backend_usid, fwd->encap_src, 16);
	cv->proto = fwd->proto;
	cv->family = fwd->family;
	cv->tenant_arg = fwd->tenant_arg;
	cv->last_seen = (__u32) (now / 1000000000ULL);
	if (tcp_flags & (NAT_TCP_FIN | NAT_TCP_RST))
		cv->state = NAT_SESS_TCP_CLOSING;
	__builtin_memcpy(ev->exit_addr, xs->addr6, 16);
	ev->expires_ns = now + (__u64) session_timeout(cv) * 1000000000ULL;

	#pragma clang loop unroll(disable)
	for (int i = 0; i < NAT_PAT_PROBE_LIMIT; i++) {
		__u16 candidate = NAT_PAT_PORT_BASE + ((hash_base + (__u32) i) % NAT_PAT_PORT_RANGE);
		__be16 port = __builtin_bswap16(candidate);

		rev->dport = port;
		cv->shard_port = port;
		int result = exit_session_admit(xs->rule_id, fwd, rev, ev, now);
		if (result == NAT_EXIT_ADMIT_OK) {
			count_claim(rev, i + 1);
			return port;
		}
		if (result == NAT_EXIT_ADMIT_NO_RULE) {
			count_drop(DROP_REASON_NAT64_SHARD_UNAVAILABLE);
			return 0;
		}
		if (result != NAT_EXIT_ADMIT_EXISTS)
			return 0; // budget or table full, counted by the admission
	}
	count_drop(DROP_REASON_NAT66_PAT_EXHAUSTED);
	return 0;
}

// exit_return_lookup6 is exit_return_lookup for a reply or an error addressed to
// an IPv6 exit address: 0 and the row in *out, -1 when nothing translates it, or
// -2 when the address is suspended, the drop counted here.
static NAT_ALWAYS_INLINE int exit_return_lookup6(const struct conn_key *rev_key, __u8 tcp_flags, const int refresh,
						  struct exit_conn_value **out)
{
	__u64 now = bpf_ktime_get_ns();
	struct exit_addr_value *addr = exit_addr_find6(rev_key->daddr);
	if (!addr || exit_addr_expired(addr, now)) {
		count_exit(NAT_EXIT_STAT_ADDR_MISS);
		return -1;
	}
	if (addr->flags & NAT_EXIT_ADDR_SUSPENDED) {
		count_exit(NAT_EXIT_STAT_SUSPENDED);
		count_drop(DROP_REASON_NAT_EXIT_SUSPENDED);
		return -2;
	}
	count_exit((addr->flags & NAT_EXIT_ADDR_DRAINING) ? NAT_EXIT_STAT_ADDR_DRAINING_HIT : NAT_EXIT_STAT_ADDR_HIT);

	struct exit_conn_value *row = exit_session_lookup(rev_key, now);
	if (!row || (row->flags & NAT_EXIT_ROW_FWD) || row->rule_id != addr->rule_id)
		return -1;
	if (refresh)
		exit_touch(row, tcp_flags, 1, now);
	*out = row;
	return 0;
}

// reply_view is what a NAT66 return leg needs of the session a reply names.
struct reply_view {
	__u8 addr[16];
	__be16 port;
	__u8 usid[16];
};

// nat66_reply_session finds the live session the reply keyed rev_key names, in
// the shared table when it is addressed to the shard's own masquerade address
// and in the dedicated one otherwise, and copies what the return leg needs into
// out. With refresh set it also refreshes the session for a packet translated
// through it, tcp_flags being that packet's. It returns 0, -1 when there is no
// live session, or -2 when the exit address is suspended and the drop is
// already counted.
static NAT_ALWAYS_INLINE int nat66_reply_session(const struct shard_config *cfg, const struct conn_key *rev_key,
						  const int refresh, __u8 tcp_flags, struct reply_view *out)
{
	if (addr6_eq(rev_key->daddr, cfg->shard_pub_addr6)) {
		__u32 now = now_sec();
		struct conn_value *cv = bpf_map_lookup_elem(&nat_conn_table, rev_key);
		if (!cv || session_expired(cv, now))
			return -1;
		if (refresh)
			touch_session(cv, now, tcp_flags, 1);
		__builtin_memcpy(out->addr, cv->backend_addr, 16);
		out->port = cv->backend_port;
		__builtin_memcpy(out->usid, cv->backend_usid, 16);
		return 0;
	}

	struct exit_conn_value *row = 0;
	int rc = exit_return_lookup6(rev_key, tcp_flags, refresh, &row);
	if (rc != 0)
		return rc;
	__builtin_memcpy(out->addr, row->val.backend_addr, 16);
	out->port = row->val.backend_port;
	__builtin_memcpy(out->usid, row->val.backend_usid, 16);
	return 0;
}

// ---------------------------------------------------------------------
// NAT66: IPv6 tenant -> IPv6 internet.
// ---------------------------------------------------------------------

// nat66_forward processes a tenant's outbound IPv6 packet encapsulated toward
// this shard. It strips the outer header, resolves the tenant key from the
// Argument, allocates or reuses a masquerade port, translates the source, and
// transmits the now internet-routable packet over the interface its own FIB
// lookup selected.
//
// It resolves and transmits rather than handing the packet up because the
// return leg does: a reply is claimed at ingress and re-encapsulated straight
// back out of the driver, so netfilter never sees one. Passing the forward leg
// up opened a conntrack entry that could never leave SYN_SENT, which made the
// tenant's own ACK arrive against a half-seen flow, be marked INVALID, and be
// dropped by any invalid-state rule on the node -- kube-proxy installs one --
// with every drop counter here flat, because nothing here had dropped it.
//
// nat66_forward and nat66_icmp_forward are this one leg, specialized at compile
// time on icmp: the two differ only in how the transport header is read, and
// in which counters a packet that cannot be translated lands on.
static NAT_ALWAYS_INLINE int nat66_forward_leg(struct xdp_md *ctx, const int icmp)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	const __u32 malformed = icmp ? DROP_REASON_NAT66_ICMP_MALFORMED : DROP_REASON_NAT66_MALFORMED_FORWARD;

	// The tenant's worker-node uSID, needed below to build the reply's
	// re-encapsulation destination, must be captured into a local now. Stripping
	// the outer header adjusts the packet head twice, which invalidates every
	// pointer derived before it, so reading it afterward is a stale access the
	// verifier rejects.
	//
	// A Local forward arrives bare on a pair's NAT end, and that end's
	// nat_local_pair row is the tenant's SID: it stands in for the outer
	// source and Argument, and there is nothing to strip.
	__u32 tenant_arg;
	__u8 tenant_usid[16];
	__u32 in_ifindex = ctx->ingress_ifindex;
	struct nat_local_pair_value *lp = bpf_map_lookup_elem(&nat_local_pair, &in_ifindex);
	const int local = lp != 0;
	if (lp) {
		__builtin_memcpy(tenant_usid, lp->tenant_sid, 16);
		tenant_arg = read_argument(tenant_usid);
	} else {
		struct nat_ip6hdr *outer = (void *) (eth + 1);
		if ((void *) (outer + 1) > data_end)
			return XDP_PASS;
		tenant_arg = read_argument(outer->daddr);
		__builtin_memcpy(tenant_usid, outer->saddr, 16);
		if (strip_outer_header(ctx, &eth) != 0) {
			count_drop(malformed);
			return XDP_DROP;
		}
	}

	data_end = (void *) (long) ctx->data_end;
	struct nat_ip6hdr *inner = (void *) (eth + 1);
	if ((void *) (inner + 1) > data_end) {
		count_drop(malformed);
		return XDP_DROP;
	}

	struct l4_view l4v;
	if (icmp) {
		if (inner->nexthdr != NAT_IPPROTO_ICMPV6 ||
		    parse_echo((void *) (inner + 1), data_end, 1, &l4v) != 0) {
			count_drop(malformed);
			return XDP_DROP;
		}
		// An Echo Request is the only ICMPv6 message a tenant can open a flow
		// with. Anything else it sends outward -- an Echo Reply, an error about
		// a packet it received -- answers a flow this shard has no row for.
		struct nat_icmphdr *echo = (void *) (inner + 1);
		if (echo->type != NAT_ICMPV6_ECHO_REQUEST) {
			count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
			return XDP_DROP;
		}
	} else {
		if (inner->nexthdr != NAT_IPPROTO_TCP && inner->nexthdr != NAT_IPPROTO_UDP) {
			count_drop(malformed);
			return XDP_DROP;
		}
		if (parse_l4(inner->nexthdr, (void *) (inner + 1), data_end, &l4v) != 0) {
			count_drop(malformed);
			return XDP_DROP;
		}
	}

	// The hop decrement is this program's job now that the packet leaves from
	// the driver: the kernel's forwarding path used to do it, and without it a
	// routing loop through this shard never expires. Checked before the session
	// lookup so an expiring packet costs no port allocation. A router owes the
	// sender an ICMPv6 Time Exceeded here, which this program does not generate
	// (see Scope) -- the drop is counted instead.
	if (inner->hop_limit <= 1) {
		count_drop(DROP_REASON_NAT_HOP_LIMIT_EXCEEDED);
		return XDP_DROP;
	}
	inner->hop_limit--;

	// Unreachable for an array map, and counted as exhaustion if it ever is not.
	struct session_scratch *ss = session_scratch_get();
	if (!ss) {
		count_drop(DROP_REASON_NAT66_PAT_EXHAUSTED);
		return XDP_DROP;
	}
	struct conn_key *fwd_key = &ss->fwd;
	__builtin_memset(fwd_key, 0, sizeof(*fwd_key));
	fwd_key->family = NAT_FAMILY_V6;
	fwd_key->proto = inner->nexthdr;
	fwd_key->tenant_arg = (__u16) tenant_arg;
	__builtin_memcpy(fwd_key->saddr, inner->saddr, 16);
	fwd_key->sport = l4v.sport;
	__builtin_memcpy(fwd_key->daddr, inner->daddr, 16);
	fwd_key->dport = l4v.dport;
	__builtin_memcpy(fwd_key->encap_src, tenant_usid, 16);

	struct conn_key *rev_key = &ss->rev;
	__builtin_memset(rev_key, 0, sizeof(*rev_key));
	rev_key->family = NAT_FAMILY_V6;
	rev_key->proto = inner->nexthdr;
	__builtin_memcpy(rev_key->saddr, inner->daddr, 16);
	rev_key->sport = l4v.dport;

	// The address the flow leaves from: the shard's shared one, or the exit
	// address its workload's rule selects (see exit_select6). Held in a local so
	// both reach the rest of the leg the same way.
	__u8 pub[16];
	__builtin_memcpy(pub, cfg->shard_pub_addr6, 16);
	struct exit_scratch *xs = exit_scratch_get();
	if (xs) {
		int sel = exit_select6(ss, xs, tenant_usid, (__u16) tenant_arg, inner->saddr,
				      cfg->shard_pub_addr6);
		if (sel == NAT_EXIT_SELECT_DROP)
			return XDP_DROP;
		if (sel == NAT_EXIT_SELECT_DEDICATED)
			__builtin_memcpy(pub, xs->addr6, 16);
		else
			xs = 0;
	}
	__builtin_memcpy(rev_key->daddr, pub, 16);

	__u32 base = fnv1a_flow(inner->saddr, l4v.sport) ^ (__u32) l4v.dport ^ tenant_arg;
	__be16 shard_port;
	if (xs) {
		shard_port = exit_session_port6(ss, xs, base, l4v.tcp_flags);
		if (shard_port == 0)
			return XDP_DROP; // counted by the dedicated session pool
	} else {
		shard_port = session_port(ss, base, l4v.tcp_flags);
		if (shard_port == 0) {
			count_drop(DROP_REASON_NAT66_PAT_EXHAUSTED);
			return XDP_DROP;
		}
	}

	fix_l4_checksum(l4v.check_ptr, inner->saddr, l4v.sport, pub, shard_port);
	__builtin_memcpy(inner->saddr, pub, 16);
	*l4v.sport_ptr = shard_port;

	// Resolved from the translated source, not the tenant's: the reply has to
	// come back to this shard's own masquerade address, and a route selected
	// for any other source may leave over a different interface entirely.
	__u8 dst_addr[16];
	__builtin_memcpy(dst_addr, inner->daddr, 16);
	__u16 tot_len = (__u16) (NAT_IP6HDR_LEN + __builtin_bswap16(inner->payload_len));

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, pub,
						 dst_addr, tot_len, eth, &egress_ifindex, 0);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}

	if (local)
		return leave_local_forward(ctx, egress_ifindex, NAT_TRAFFIC_NAT66);
	return leave_translated(ctx, egress_ifindex, NAT_TRAFFIC_NAT66, NAT_TRAFFIC_OUTBOUND);
}

SEC("xdp")
int nat66_forward(struct xdp_md *ctx)
{
	return nat66_forward_leg(ctx, 0);
}

// nat66_icmp_forward: a tenant's outbound ICMPv6 Echo Request, translated like
// a UDP datagram with the Echo Identifier masqueraded in the source port's
// place.
SEC("xdp")
int nat66_icmp_forward(struct xdp_md *ctx)
{
	return nat66_forward_leg(ctx, 1);
}

// ---------------------------------------------------------------------
// Errors this shard sends on its own behalf.
// ---------------------------------------------------------------------
//
// A reply from the internet that fits the internet path can still be too big
// for the fabric once the shard re-encapsulates it: 40 bytes bigger, or 60 for
// NAT64, whose translation adds 20 more. The fabric's MSS clamp keeps TCP below
// that; anything else used to be dropped at the shard with its sender never
// told. These two answer it the way a router would, with the error a path MTU
// discovery implementation reads: a Packet Too Big to an IPv6 sender, a
// Fragmentation Needed to an IPv4 one.
//
// The MTU reported is the encapsulated route's, less what the shard adds, so
// the sender's next packet fits once wrapped. The quote is the offending packet
// as the sender sent it -- captured before translation, since by the time the
// route refuses it, it no longer is -- cut to its IP header and first 8
// transport bytes: all RFC 792 guarantees and all a sender's stack matches an
// error on. Each message draws on icmp_rate_bucket, and none is sent about an
// ICMP error; the callers translating errors pass no quote.

// NAT_FRAG_QUOTE6/4 are the quoted bytes each error carries: an IP header and
// the first 8 transport bytes.
#define NAT_FRAG_QUOTE6 (NAT_IP6HDR_LEN + 8)
#define NAT_FRAG_QUOTE4 (NAT_IP4HDR_LEN + 8)

// send_too_big6 rewrites the frame, whatever it holds, into an ICMPv6 Packet
// Too Big from shard_pub_addr6 to the sender of quote, and transmits it.
static NAT_ALWAYS_INLINE int send_too_big6(struct xdp_md *ctx, struct shard_config *cfg,
					    const __be32 quote[NAT_FRAG_QUOTE6 / 4], __u32 mtu)
{
	if (!take_icmp_token()) {
		count_drop(DROP_REASON_NAT_ICMP_RATE_LIMITED);
		return XDP_DROP;
	}

	__be32 msg[(8 + NAT_FRAG_QUOTE6) / 4];
	__builtin_memset(msg, 0, 8);
	((__u8 *) msg)[0] = NAT_ICMPV6_PACKET_TOO_BIG;
	msg[1] = __builtin_bswap32(mtu);
	__builtin_memcpy(&msg[2], quote, NAT_FRAG_QUOTE6);

	// The sender is the quoted packet's source.
	__u8 peer[16];
	__builtin_memcpy(peer, &((const __u8 *) quote)[8], 16);
	// The error comes from the address the offending packet was sent to: the
	// shard's masquerade address, or a dedicated flow's own exit address.
	__u8 self[16];
	__builtin_memcpy(self, &((const __u8 *) quote)[24], 16);

	{
		__be32 pseudo[10];
		__builtin_memcpy(&pseudo[0], self, 16);
		__builtin_memcpy(&pseudo[4], peer, 16);
		pseudo[8] = __builtin_bswap32(sizeof(msg));
		pseudo[9] = __builtin_bswap32(NAT_IPPROTO_ICMPV6);
		__s64 sum = bpf_csum_diff(0, 0, pseudo, sizeof(pseudo), 0);
		sum = bpf_csum_diff(0, 0, msg, sizeof(msg), (__wsum) sum);
		__be16 check = csum_fold_add(0xFFFF, sum);
		__builtin_memcpy(&((__u8 *) msg)[2], &check, 2);
	}

	int cur = (int) ((long) ctx->data_end - (long) ctx->data);
	int want = (int) (sizeof(struct nat_ethhdr) + NAT_IP6HDR_LEN + sizeof(msg));
	if (bpf_xdp_adjust_tail(ctx, want - cur) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + NAT_IP6HDR_LEN + sizeof(msg) > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct nat_ethhdr *eth = data;
	eth->h_proto = __builtin_bswap16(NAT_ETH_P_IPV6);
	struct nat_ip6hdr *ip6 = (void *) (eth + 1);
	__builtin_memset(ip6->vtc_flow, 0, sizeof(ip6->vtc_flow));
	ip6->vtc_flow[0] = 0x60;
	ip6->payload_len = __builtin_bswap16(sizeof(msg));
	ip6->nexthdr = NAT_IPPROTO_ICMPV6;
	ip6->hop_limit = 64;
	__builtin_memcpy(ip6->saddr, self, 16);
	__builtin_memcpy(ip6->daddr, peer, 16);
	__builtin_memcpy((void *) (ip6 + 1), msg, sizeof(msg));

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, self, peer,
						 (__u16) (NAT_IP6HDR_LEN + sizeof(msg)), eth, &egress_ifindex, 0);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}
	return leave_via(ctx, egress_ifindex);
}

// send_frag_needed4 is send_too_big6 for an IPv4 sender: an ICMPv4
// Fragmentation Needed from shard_pub_addr4, the next-hop MTU in the low half
// of its word (RFC 1191).
static NAT_ALWAYS_INLINE int send_frag_needed4(struct xdp_md *ctx, struct shard_config *cfg,
						const __be32 quote[NAT_FRAG_QUOTE4 / 4], __u32 mtu)
{
	if (!take_icmp_token()) {
		count_drop(DROP_REASON_NAT_ICMP_RATE_LIMITED);
		return XDP_DROP;
	}

	__be32 msg[(8 + NAT_FRAG_QUOTE4) / 4];
	__builtin_memset(msg, 0, 8);
	((__u8 *) msg)[0] = NAT_ICMP_DEST_UNREACH;
	((__u8 *) msg)[1] = 4; // fragmentation needed and DF set
	msg[1] = __builtin_bswap32(mtu & 0xFFFF);
	__builtin_memcpy(&msg[2], quote, NAT_FRAG_QUOTE4);
	{
		__s64 sum = bpf_csum_diff(0, 0, msg, sizeof(msg), 0);
		__be16 check = csum_fold_add(0xFFFF, sum);
		__builtin_memcpy(&((__u8 *) msg)[2], &check, 2);
	}

	// The sender is the quoted packet's source.
	__be32 peer = quote[3];
	// The address the reply was sent to: the shared one, or the dedicated exit
	// address the flow left from.
	__be32 self = quote[4];

	int cur = (int) ((long) ctx->data_end - (long) ctx->data);
	int want = (int) (sizeof(struct nat_ethhdr) + NAT_IP4HDR_LEN + sizeof(msg));
	if (bpf_xdp_adjust_tail(ctx, want - cur) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + NAT_IP4HDR_LEN + sizeof(msg) > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct nat_ethhdr *eth = data;
	eth->h_proto = __builtin_bswap16(NAT_ETH_P_IP);
	struct nat_iphdr *ip4 = (void *) (eth + 1);
	ip4->version_ihl = 0x45;
	ip4->tos = 0;
	ip4->tot_len = __builtin_bswap16(NAT_IP4HDR_LEN + sizeof(msg));
	ip4->id = 0;
	ip4->frag_off = 0;
	ip4->ttl = 64;
	ip4->protocol = NAT_IPPROTO_ICMP;
	ip4->check = 0;
	ip4->saddr = self;
	ip4->daddr = peer;
	ip4->check = ipv4_header_csum(ip4);
	__builtin_memcpy((void *) (ip4 + 1), msg, sizeof(msg));

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth4(ctx, ctx->ingress_ifindex, self, peer,
						  (__u16) (NAT_IP4HDR_LEN + sizeof(msg)), eth, &egress_ifindex);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}
	return leave_via(ctx, egress_ifindex);
}

// reencap_to_tenant is the last step every NAT66 return leg shares: push the
// SRv6 outer header toward the tenant's worker node and transmit. ip6 is the
// already-rewritten packet, read here only for its length before the head moves.
//
// quote is the packet as its sender sent it, for a Packet Too Big should the
// fabric be too small for it once encapsulated, or null where none may be sent:
// a translated ICMP error is never answered with another.
static NAT_ALWAYS_INLINE int reencap_to_tenant(struct xdp_md *ctx, struct shard_config *cfg,
						struct nat_ip6hdr *ip6, const __u8 usid[16],
						const __be32 *quote, __u32 family)
{
	// Must include the inner IPv6 header's own 40 bytes, not just its payload.
	// Passing the inner payload length alone undercounts the outer header's
	// declared length on every packet, which a validating receiver rejects.
	__be16 inner_payload_len_plus_ip6hdr =
		__builtin_bswap16((__u16) sizeof(struct nat_ip6hdr) + __builtin_bswap16(ip6->payload_len));

	__u8 backend_usid[16];
	__builtin_memcpy(backend_usid, usid, 16);

	// A tenant on this node is answered through its VPC's pair, never over
	// the underlay.
	int lr = local_return(ctx, backend_usid, family);
	if (lr != NAT_NOT_LOCAL)
		return lr;

	// The outer source is this shard's own SRv6-reachable identity, not any
	// field of the connection row. The tenant's worker node decapsulates this
	// like any cross-node SRv6 packet and does not validate the encapsulation
	// source, but it must still be a real address on this node rather than the
	// internet peer's.
	__u32 egress_ifindex = 0;
	__u16 frag_mtu = 0;
	int pushed = push_outer_header(ctx, cfg->shard_sid, backend_usid, inner_payload_len_plus_ip6hdr,
				       &egress_ifindex, &frag_mtu);
	if (pushed == NAT_PUSH_TO_KERNEL)
		return XDP_PASS;
	if (pushed != 0) {
		if (quote && frag_mtu > NAT_IP6HDR_LEN)
			return send_too_big6(ctx, cfg, quote, frag_mtu - NAT_IP6HDR_LEN);
		return XDP_DROP;
	}

	return leave_translated(ctx, egress_ifindex, family, NAT_TRAFFIC_RETURN);
}

// nat66_return_leg un-SNATs a reply whose transport view the caller has already
// resolved -- a TCP or UDP header, or an Echo Reply's Identifier -- back to the
// tenant backend's own view and re-encapsulates it. no_conn is the counter a
// reply matching no session lands on, which differs by protocol so an operator
// can tell a stale TCP flow from an unanswered ping.
static NAT_ALWAYS_INLINE int nat66_return_leg(struct xdp_md *ctx, struct shard_config *cfg,
					       struct nat_ip6hdr *ip6, struct l4_view *l4v, __u32 no_conn)
{
	struct conn_key rev_key;
	__builtin_memset(&rev_key, 0, sizeof(rev_key));
	rev_key.family = NAT_FAMILY_V6;
	rev_key.proto = ip6->nexthdr;
	__builtin_memcpy(rev_key.saddr, ip6->saddr, 16);
	rev_key.sport = l4v->sport;
	__builtin_memcpy(rev_key.daddr, ip6->daddr, 16);
	rev_key.dport = l4v->dport;

	// An expired session translates nothing: its mapping is gone, and an
	// inbound packet with no mapping is filtered (RFC 4787 section 5, RFC 6146
	// section 3.5).
	struct reply_view rv;
	int found = nat66_reply_session(cfg, &rev_key, 1, l4v->tcp_flags, &rv);
	if (found != 0) {
		// A suspended address has counted its own drop.
		if (found == -1)
			count_drop(no_conn);
		return XDP_DROP;
	}

	// The packet as the sender sent it, in case it has to be told it was too
	// big; see send_too_big6. Every caller has proven at least 8 transport
	// bytes present.
	__be32 quote[NAT_FRAG_QUOTE6 / 4];
	__builtin_memcpy(quote, ip6, NAT_FRAG_QUOTE6);

	fix_l4_checksum(l4v->check_ptr, ip6->daddr, l4v->dport, rv.addr, rv.port);
	__builtin_memcpy(ip6->daddr, rv.addr, 16);
	*l4v->dport_ptr = rv.port;

	return reencap_to_tenant(ctx, cfg, ip6, rv.usid, quote, NAT_TRAFFIC_NAT66);
}

// nat66_return: a reply from the IPv6 internet, addressed to this shard's own
// masquerade source. Un-SNATs back to the tenant backend's own view and
// re-encapsulates toward that backend's worker node via SRv6.
SEC("xdp")
int nat66_return(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;
	struct nat_ip6hdr *ip6 = (void *) (eth + 1);
	if ((void *) (ip6 + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	if (ip6->nexthdr != NAT_IPPROTO_TCP && ip6->nexthdr != NAT_IPPROTO_UDP) {
		count_drop(DROP_REASON_NAT66_MALFORMED_RETURN);
		return XDP_DROP;
	}

	struct l4_view l4v;
	if (parse_l4(ip6->nexthdr, (void *) (ip6 + 1), data_end, &l4v) != 0) {
		count_drop(DROP_REASON_NAT66_MALFORMED_RETURN);
		return XDP_DROP;
	}

	return nat66_return_leg(ctx, cfg, ip6, &l4v, DROP_REASON_NAT66_NO_RETURN_CONN);
}

// nat66_icmp_error translates an ICMPv6 error about a packet this shard sent.
//
// The quoted packet is that packet as it left: shard_pub_addr6 and a masquerade
// port or Identifier toward the peer. Read with its two sides swapped, it is
// exactly the reverse row a direct reply would be looked up by, one header
// deeper. Because every reverse row's destination is shard_pub_addr6, an error
// quoting any other source matches nothing -- the check that this shard really
// sent the packet costs no instruction of its own.
//
// Three fields change, all under the one ICMPv6 checksum: the outer destination
// (in the pseudo-header), so the error reaches the tenant, and the quoted source
// address and port or Identifier, so the tenant's stack matches it to the socket
// that sent the packet. The quoted packet's own transport checksum is left
// stale: it covers bytes the quote may have truncated, and no receiver checks
// it. A Packet Too Big reaches the tenant with the MTU the path reported, raised
// to 1280 when it is lower -- otherwise right as it stands, since the tenant's
// packet crossed the internet path decapsulated, at the size it sent.
static NAT_ALWAYS_INLINE int nat66_icmp_error(struct xdp_md *ctx, struct shard_config *cfg,
					       struct nat_ip6hdr *ip6, struct nat_icmphdr *icmp,
					       void *data_end)
{
	struct nat_ip6hdr *quoted = (void *) (icmp + 1);
	if ((void *) (quoted + 1) > data_end) {
		count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
		return XDP_DROP;
	}

	struct quoted_view q;
	int rc = parse_quoted(quoted->nexthdr, (void *) (quoted + 1), data_end, NAT_IPPROTO_ICMPV6,
			      NAT_ICMPV6_ECHO_REQUEST, &q);
	if (rc < 0) {
		count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
		return XDP_DROP;
	}
	if (rc > 0) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	// An error is addressed to the sender of the packet it is about. One sent
	// to a dedicated address that quotes another address's packet is not about
	// a flow of that address's session, and must not reach another tenant's.
	if (!addr6_eq(ip6->daddr, quoted->saddr)) {
		count_drop(DROP_REASON_NAT66_ICMP_NO_CONN);
		return XDP_DROP;
	}

	struct conn_key rev_key;
	__builtin_memset(&rev_key, 0, sizeof(rev_key));
	rev_key.family = NAT_FAMILY_V6;
	rev_key.proto = quoted->nexthdr;
	__builtin_memcpy(rev_key.saddr, quoted->daddr, 16);
	rev_key.sport = q.peer_port;
	__builtin_memcpy(rev_key.daddr, quoted->saddr, 16);
	rev_key.dport = q.masq;

	// An error about an expired session has no session to reach, and an error
	// never refreshes one (RFC 5508 section 3.2).
	struct reply_view rv;
	int found = nat66_reply_session(cfg, &rev_key, 0, 0, &rv);
	if (found != 0) {
		if (found == -1)
			count_drop(DROP_REASON_NAT66_ICMP_NO_CONN);
		return XDP_DROP;
	}
	if (!take_xlate_icmp_token(rv.usid, rv.addr, NAT_XLATE_DIR_INBOUND)) {
		count_drop(DROP_REASON_NAT_ICMP_XLATE_RATE_LIMITED);
		return XDP_DROP;
	}

	// Two diffs rather than one: fix_l4_checksum pairs one address with one
	// port, and the outer destination has no port of its own. Passing zero for
	// both ports makes the first diff an address change alone.
	fix_l4_checksum(&icmp->check, ip6->daddr, 0, rv.addr, 0);
	fix_l4_checksum(&icmp->check, quoted->saddr, q.masq, rv.addr, rv.port);
	floor_too_big_mtu(icmp);
	__builtin_memcpy(ip6->daddr, rv.addr, 16);
	__builtin_memcpy(quoted->saddr, rv.addr, 16);
	*q.masq_ptr = rv.port;

	return reencap_to_tenant(ctx, cfg, ip6, rv.usid, 0, NAT_TRAFFIC_NAT66);
}

// echo_respond6 is echo_respond4 for shard_pub_addr6. Swapping the addresses
// leaves the ICMPv6 pseudo-header's sum unchanged, so the type is the only
// change the checksum has to account for.
static NAT_ALWAYS_INLINE int echo_respond6(struct xdp_md *ctx, struct shard_config *cfg,
					    struct nat_ethhdr *eth, struct nat_ip6hdr *ip6,
					    struct nat_icmphdr *icmp)
{
	if (!(cfg->flags & NAT_SHARD_FLAG_ECHO_RESPONDER)) {
		count_drop(DROP_REASON_NAT_ICMP_UNSOLICITED);
		return XDP_DROP;
	}
	if (!take_icmp_token()) {
		count_drop(DROP_REASON_NAT_ICMP_RATE_LIMITED);
		return XDP_DROP;
	}

	fix_icmp_type(icmp, NAT_ICMPV6_ECHO_REPLY);
	__u8 peer[16];
	__builtin_memcpy(peer, ip6->saddr, 16);
	__builtin_memcpy(ip6->saddr, ip6->daddr, 16);
	__builtin_memcpy(ip6->daddr, peer, 16);
	ip6->hop_limit = 64;

	__u8 self[16];
	__builtin_memcpy(self, ip6->saddr, 16);
	__u16 tot_len = (__u16) (NAT_IP6HDR_LEN + __builtin_bswap16(ip6->payload_len));
	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, self, peer, tot_len, eth,
						 &egress_ifindex, 0);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}
	return leave_via(ctx, egress_ifindex);
}

// nat66_icmp_return handles every ICMPv6 message addressed to shard_pub_addr6:
// an Echo Reply to a tenant's ping, an error about one of its flows, or
// something that is neither.
SEC("xdp")
int nat66_icmp_return(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;
	struct nat_ip6hdr *ip6 = (void *) (eth + 1);
	if ((void *) (ip6 + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	struct nat_icmphdr *icmp = (void *) (ip6 + 1);
	if (ip6->nexthdr != NAT_IPPROTO_ICMPV6 || (void *) (icmp + 1) > data_end) {
		count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
		return XDP_DROP;
	}

	__u8 type = icmp->type;
	if (type == NAT_ICMPV6_ECHO_REPLY) {
		struct l4_view l4v;
		if (parse_echo(icmp, data_end, 0, &l4v) != 0) {
			count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
			return XDP_DROP;
		}
		return nat66_return_leg(ctx, cfg, ip6, &l4v, DROP_REASON_NAT66_ICMP_NO_CONN);
	}
	if (type >= NAT_ICMPV6_DEST_UNREACH && type <= NAT_ICMPV6_PARAM_PROBLEM)
		return nat66_icmp_error(ctx, cfg, ip6, icmp, data_end);

	// Neighbor Discovery is the kernel's. A masquerade address is normally a
	// routed /128 that no neighbour solicits, but where an operator has made one
	// on-link, dropping its Neighbor Solicitations would make the address
	// unreachable. The packet is untouched, so passing it keeps this program's
	// rule that nothing it has modified goes up.
	if (type >= NAT_ICMPV6_ND_FIRST && type <= NAT_ICMPV6_ND_LAST)
		return XDP_PASS;

	// Only the shard's own address answers a ping: a dedicated address carries
	// outbound flows and their replies and nothing inbound.
	if (type == NAT_ICMPV6_ECHO_REQUEST && addr6_eq(ip6->daddr, cfg->shard_pub_addr6))
		return echo_respond6(ctx, cfg, eth, ip6, icmp);
	if (type == NAT_ICMPV6_ECHO_REQUEST) {
		count_drop(DROP_REASON_NAT_ICMP_UNSOLICITED);
		return XDP_DROP;
	}

	count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
	return XDP_DROP;
}

// ---------------------------------------------------------------------
// NAT64: IPv6 tenant -> IPv4 internet (RFC 6146 stateful, RFC 7915 header
// translation).
// ---------------------------------------------------------------------

// nat64_forward processes a tenant's outbound packet whose destination sits
// inside the NAT64 prefix. It strips the SRv6 outer header, allocates or reuses
// a masquerade port against this shard's IPv4 address, rewrites the IPv6 header
// as IPv4, and resolves and transmits it exactly as the NAT66 forward path
// does -- for the same reason, and with the one difference that the packet
// leaving here is IPv4, so its FIB lookup is too.
//
// nat64_forward and nat64_icmp_forward are this one leg, specialized on icmp
// the way the NAT66 forward leg is. An ICMPv6 Echo Request leaves as an ICMPv4
// Echo, which changes its protocol number and its checksum's coverage as well
// as its header.
static NAT_ALWAYS_INLINE int nat64_forward_leg(struct xdp_md *ctx, const int icmp)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	// See nat66_forward_leg: a Local forward's tenant is its NAT end's
	// nat_local_pair row, and it carries no outer header.
	__u32 in_ifindex = ctx->ingress_ifindex;
	struct nat_local_pair_value *lp = bpf_map_lookup_elem(&nat_local_pair, &in_ifindex);
	const int local = lp != 0;
	__u32 tenant_arg;
	__u8 tenant_usid[16];
	if (lp) {
		__builtin_memcpy(tenant_usid, lp->tenant_sid, 16);
		tenant_arg = read_argument(tenant_usid);
	} else {
		struct nat_ip6hdr *outer = (void *) (eth + 1);
		if ((void *) (outer + 1) > data_end)
			return XDP_PASS;
		tenant_arg = read_argument(outer->daddr);
		__builtin_memcpy(tenant_usid, outer->saddr, 16);
	}

	// A shard advertising a NAT64 prefix it has no public IPv4 address to
	// translate into would otherwise fail as an unexplained forward-path drop.
	// Counting it per-tenant, distinctly from a limit refusal, is what makes
	// "this shard cannot serve you" separable from "you are over budget".
	if (cfg->shard_pub_addr4 == 0) {
		count_drop(DROP_REASON_NAT64_SHARD_UNAVAILABLE);
		return XDP_DROP;
	}

	const __u32 malformed = icmp ? DROP_REASON_NAT64_ICMP_MALFORMED : DROP_REASON_NAT64_MALFORMED_FORWARD;

	if (!local && strip_outer_header(ctx, &eth) != 0) {
		count_drop(malformed);
		return XDP_DROP;
	}

	data_end = (void *) (long) ctx->data_end;
	struct nat_ip6hdr *inner = (void *) (eth + 1);
	if ((void *) (inner + 1) > data_end) {
		count_drop(malformed);
		return XDP_DROP;
	}

	struct l4_view l4v;
	if (icmp) {
		if (inner->nexthdr != NAT_IPPROTO_ICMPV6 ||
		    parse_echo((void *) (inner + 1), data_end, 1, &l4v) != 0) {
			count_drop(malformed);
			return XDP_DROP;
		}
		// The only ICMPv6 message a tenant opens a flow with; see the NAT66
		// forward leg.
		struct nat_icmphdr *echo = (void *) (inner + 1);
		if (echo->type != NAT_ICMPV6_ECHO_REQUEST) {
			count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
			return XDP_DROP;
		}
	} else {
		if (inner->nexthdr != NAT_IPPROTO_TCP && inner->nexthdr != NAT_IPPROTO_UDP) {
			count_drop(malformed);
			return XDP_DROP;
		}
		if (parse_l4(inner->nexthdr, (void *) (inner + 1), data_end, &l4v) != 0) {
			count_drop(malformed);
			return XDP_DROP;
		}
	}

	if (v4_non_global(inner->daddr + 12)) {
		count_drop(DROP_REASON_NAT64_NON_GLOBAL_DEST);
		return XDP_DROP;
	}

	// Everything the rewritten IPv4 header needs, captured before the head
	// moves and invalidates every pointer above.
	__u8 saved_eth[sizeof(struct nat_ethhdr)];
	__builtin_memcpy(saved_eth, eth, sizeof(saved_eth));

	// Decremented here rather than on the IPv4 header below, which RFC 7915
	// section 5.1 allows either side of the translation, and which keeps the
	// check identical to the NAT66 leg's. See that leg on why the decrement is
	// this program's job at all, and on the ICMP error a router owes here.
	if (inner->hop_limit <= 1) {
		count_drop(DROP_REASON_NAT_HOP_LIMIT_EXCEEDED);
		return XDP_DROP;
	}

	// The forward row keeps the protocol the tenant sent; the reverse row and
	// the translated header carry the IPv4 one, because the reply this row
	// must match arrives as ICMPv4, not ICMPv6.
	__u8 proto = inner->nexthdr;
	const __u8 proto4 = icmp ? NAT_IPPROTO_ICMP : proto;
	__u8 hop_limit = (__u8) (inner->hop_limit - 1);
	__be16 payload_len = inner->payload_len;
	// Traffic Class spans the low nibble of vtc_flow[0] and the high nibble of
	// vtc_flow[1]; IPv4's TOS byte is exactly that field (RFC 7915 section 5.1).
	__u8 tos = (__u8) (((inner->vtc_flow[0] & 0x0F) << 4) | ((inner->vtc_flow[1] & 0xF0) >> 4));

	__u8 src6[16];
	__u8 dst6[16];
	__builtin_memcpy(src6, inner->saddr, 16);
	__builtin_memcpy(dst6, inner->daddr, 16);

	// RFC 6052: in a /96, the embedded IPv4 address is the last four bytes.
	__be32 dst4;
	__builtin_memcpy(&dst4, dst6 + 12, 4);

	__be16 sport = l4v.sport;
	__be16 dport = l4v.dport;

	// Unreachable for an array map, and counted as exhaustion if it ever is not.
	struct session_scratch *ss = session_scratch_get();
	if (!ss) {
		count_drop(DROP_REASON_NAT64_PAT_EXHAUSTED);
		return XDP_DROP;
	}
	struct conn_key *fwd_key = &ss->fwd;
	__builtin_memset(fwd_key, 0, sizeof(*fwd_key));
	fwd_key->family = NAT_FAMILY_V4;
	fwd_key->proto = proto;
	fwd_key->tenant_arg = (__u16) tenant_arg;
	__builtin_memcpy(fwd_key->saddr, src6, 16);
	fwd_key->sport = sport;
	__builtin_memcpy(fwd_key->daddr, dst6, 16);
	fwd_key->dport = dport;
	__builtin_memcpy(fwd_key->encap_src, tenant_usid, 16);

	struct conn_key *rev_key = &ss->rev;
	__builtin_memset(rev_key, 0, sizeof(*rev_key));
	rev_key->family = NAT_FAMILY_V4;
	rev_key->proto = proto4;
	v4_mapped(rev_key->saddr, dst4);
	rev_key->sport = dport;

	// The address the flow leaves from: the shard's shared one, or the dedicated
	// address the workload's source selects (see exit_select). Everything below
	// that names the translated source uses src4.
	__be32 src4 = cfg->shard_pub_addr4;
	struct exit_scratch *xs = exit_scratch_get();
	if (xs) {
		int sel = exit_select(ss, xs, tenant_usid, (__u16) tenant_arg, src6, src4);
		if (sel == NAT_EXIT_SELECT_DROP)
			return XDP_DROP;
		if (sel == NAT_EXIT_SELECT_DEDICATED)
			src4 = xs->addr4;
		else
			xs = 0;
	}
	v4_mapped(rev_key->daddr, src4);

	__u32 base = fnv1a_flow(src6, sport) ^ (__u32) dport ^ tenant_arg;
	__be16 shard_port;
	if (xs) {
		shard_port = exit_session_port(ss, xs, base, l4v.tcp_flags);
		if (shard_port == 0)
			return XDP_DROP; // counted by the dedicated session pool
	} else {
		shard_port = session_port(ss, base, l4v.tcp_flags);
		if (shard_port == 0) {
			count_drop(DROP_REASON_NAT64_PAT_EXHAUSTED);
			return XDP_DROP;
		}
	}

	// Shrink the front by the 20 bytes an IPv4 header saves over an IPv6 one.
	// Every old offset drops by that amount, which puts the untouched L4 header
	// at exactly the offset a 14-byte Ethernet plus 20-byte IPv4 header ends at,
	// so nothing after the network header has to move.
	if (bpf_xdp_adjust_head(ctx, NAT_V6_V4_DELTA) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + sizeof(struct nat_iphdr) > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct nat_ethhdr *new_eth = data;
	__builtin_memcpy(new_eth, saved_eth, sizeof(saved_eth));
	// Set here and again by the IPv4 resolver below, which cannot be reached
	// from every path: a packet dropped between the two still has to carry an
	// EtherType matching the header behind it.
	new_eth->h_proto = __builtin_bswap16(NAT_ETH_P_IP);

	struct nat_iphdr *ip4 = (void *) (new_eth + 1);
	ip4->version_ihl = 0x45;
	ip4->tos = tos;
	ip4->tot_len = __builtin_bswap16((__u16) (NAT_IP4HDR_LEN + __builtin_bswap16(payload_len)));
	// RFC 7915 section 5.1. This translator does not fragment. An IPv4 packet
	// of 1260 bytes or less came from an IPv6 packet of at most 1280, the size
	// no IPv6 path may refuse, so it leaves with DF clear and an identification
	// for the receiver to reassemble by: a router on a link smaller than the
	// IPv6 minimum can split it. A larger one keeps DF, which makes a
	// too-large packet surface as a PTB from the path rather than as silent
	// truncation, and needs no identification.
	if (NAT_IP4HDR_LEN + __builtin_bswap16(payload_len) <= NAT_IP6_MIN_MTU - NAT_V6_V4_DELTA) {
		__u16 ident = (__u16) bpf_get_prandom_u32();
		ip4->id = __builtin_bswap16(ident ? ident : 1);
		ip4->frag_off = 0;
	} else {
		ip4->id = 0;
		ip4->frag_off = __builtin_bswap16(0x4000);
	}
	// Already decremented, on the IPv6 hop limit this was read from.
	ip4->ttl = hop_limit;
	ip4->protocol = proto4;
	ip4->check = 0;
	ip4->saddr = src4;
	ip4->daddr = dst4;
	ip4->check = ipv4_header_csum(ip4);

	struct l4_view out_l4v;
	if ((icmp ? parse_echo((void *) (ip4 + 1), data_end, 1, &out_l4v) :
		    parse_l4(proto, (void *) (ip4 + 1), data_end, &out_l4v)) != 0) {
		count_drop(malformed);
		return XDP_DROP;
	}

	// Each branch's pseudo-header images live only inside it: 72 bytes of this
	// program's 512-byte stack for TCP and UDP and 96 for ICMP, and the FIB
	// lookup below needs its own 64. Ending their lifetime explicitly is what
	// lets the compiler put them in the same slots instead of stacking them
	// and overflowing.
	if (icmp) {
		fix_echo_checksum_xlat(out_l4v.check_ptr, 1, src6, dst6, __builtin_bswap16(payload_len),
				       NAT_ICMPV6_ECHO_REQUEST, sport, NAT_ICMP_ECHO_REQUEST, shard_port);
		struct nat_icmphdr *echo = (void *) (ip4 + 1);
		if ((void *) (echo + 1) > data_end) {
			count_drop(malformed);
			return XDP_DROP;
		}
		echo->type = NAT_ICMP_ECHO_REQUEST;
	} else {
		__be32 old_words[9];
		__be32 new_words[9];
		xlat_words6(old_words, src6, dst6, sport);
		xlat_words4(new_words, src4, dst4, shard_port);
		fix_l4_checksum_xlat(out_l4v.check_ptr, old_words, new_words);
	}
	udp_zero_checksum_fixup(proto, out_l4v.check_ptr);

	*out_l4v.sport_ptr = shard_port;

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth4(ctx, ctx->ingress_ifindex, src4, dst4,
						  (__u16) (NAT_IP4HDR_LEN + __builtin_bswap16(payload_len)),
						  new_eth, &egress_ifindex);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}

	if (local)
		return leave_local_forward(ctx, egress_ifindex, NAT_TRAFFIC_NAT64);
	return leave_translated(ctx, egress_ifindex, NAT_TRAFFIC_NAT64, NAT_TRAFFIC_OUTBOUND);
}

SEC("xdp")
int nat64_forward(struct xdp_md *ctx)
{
	return nat64_forward_leg(ctx, 0);
}

// nat64_icmp_forward: a tenant's outbound ICMPv6 Echo Request to a NAT64
// address, leaving as an ICMPv4 Echo with its Identifier masqueraded.
SEC("xdp")
int nat64_icmp_forward(struct xdp_md *ctx)
{
	return nat64_forward_leg(ctx, 1);
}

// nat64_v4_header_ok refuses, and counts, the IPv4 headers no NAT64 return leg
// translates.
//
// Options would move the L4 header off the fixed offset every bounds check
// assumes, and translating them has no IPv6 equivalent (RFC 7915 discards
// them). Fragment handling is an explicit non-goal for now (see this file's
// header comment). Both are counted rather than passed, since a silently
// forwarded untranslated packet is worse than a visible drop.
static NAT_ALWAYS_INLINE int nat64_v4_header_ok(struct nat_iphdr *ip4)
{
	if ((ip4->version_ihl & 0x0F) != NAT_IP4HDR_LEN / 4) {
		count_drop(DROP_REASON_NAT64_V4_OPTIONS);
		return 0;
	}
	if ((ip4->frag_off & __builtin_bswap16(0x3FFF)) != 0) {
		count_drop(DROP_REASON_NAT64_V4_FRAGMENT);
		return 0;
	}
	return 1;
}

// nat64_return_leg rewrites an IPv4 reply, whose transport view the caller has
// resolved, back to the IPv6 packet the tenant is expecting -- source being the
// synthesized NAT64 address it originally sent to -- and re-encapsulates it
// toward the tenant's worker node, the same last step nat66_return takes.
// Specialized on icmp like the forward leg: an ICMPv4 Echo Reply becomes an
// ICMPv6 one. no_conn is the counter a reply matching no session lands on.
static NAT_ALWAYS_INLINE int nat64_return_leg(struct xdp_md *ctx, struct shard_config *cfg,
					       struct nat_iphdr *ip4, struct l4_view *l4v,
					       __u32 no_conn, const int icmp)
{
	const __u32 malformed = icmp ? DROP_REASON_NAT64_ICMP_MALFORMED : DROP_REASON_NAT64_MALFORMED_RETURN;

	struct conn_key rev_key;
	__builtin_memset(&rev_key, 0, sizeof(rev_key));
	rev_key.family = NAT_FAMILY_V4;
	rev_key.proto = ip4->protocol;
	v4_mapped(rev_key.saddr, ip4->saddr);
	rev_key.sport = l4v->sport;
	v4_mapped(rev_key.daddr, ip4->daddr);
	rev_key.dport = l4v->dport;

	struct conn_value cv;
	if (ip4->daddr == cfg->shard_pub_addr4) {
		// An expired session translates nothing; see nat66_return_leg.
		__u32 now = now_sec();
		struct conn_value *found = bpf_map_lookup_elem(&nat_conn_table, &rev_key);
		if (!found || session_expired(found, now)) {
			count_drop(no_conn);
			return XDP_DROP;
		}
		touch_session(found, now, l4v->tcp_flags, 1);
		__builtin_memcpy(&cv, found, sizeof(cv));
	} else {
		// Addressed to a dedicated exit address, which the dispatcher claimed.
		struct exit_conn_value *row;
		int found = exit_return_lookup(&rev_key, l4v->tcp_flags, 1, &row);
		if (found != 0) {
			if (found == -1)
				count_drop(no_conn);
			return XDP_DROP;
		}
		__builtin_memcpy(&cv, &row->val, sizeof(cv));
	}

	// The packet as the sender sent it, in case it has to be told it was too
	// big; see send_frag_needed4. Every caller has proven at least 8 transport
	// bytes present.
	__be32 quote[NAT_FRAG_QUOTE4 / 4];
	__builtin_memcpy(quote, ip4, NAT_FRAG_QUOTE4);

	// The caller proved the header in bounds, but through its own pointer; the
	// verifier needs this one proven too before it is read.
	struct nat_ethhdr *eth = (void *) (long) ctx->data;
	if ((void *) (eth + 1) > (void *) (long) ctx->data_end)
		return XDP_DROP;
	__u8 saved_eth[sizeof(struct nat_ethhdr)];
	__builtin_memcpy(saved_eth, eth, sizeof(saved_eth));

	// The IPv6 next header is the protocol the tenant sent, which for an Echo
	// is ICMPv6, not the ICMPv4 this reply arrived as.
	__u8 proto = icmp ? NAT_IPPROTO_ICMPV6 : ip4->protocol;
	__u8 tos = ip4->tos;
	__u8 ttl = ip4->ttl;
	__be16 tot_len = ip4->tot_len;
	__be32 src4 = ip4->saddr;
	__be32 dst4 = ip4->daddr;
	__be16 dport = l4v->dport;

	__u16 l4_len = (__u16) (__builtin_bswap16(tot_len) - NAT_IP4HDR_LEN);

	// Grow the front by the 20 bytes an IPv6 header costs over an IPv4 one --
	// the exact inverse of the forward path's shrink.
	if (bpf_xdp_adjust_head(ctx, -NAT_V6_V4_DELTA) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + sizeof(struct nat_ip6hdr) > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct nat_ethhdr *new_eth = data;
	__builtin_memcpy(new_eth, saved_eth, sizeof(saved_eth));
	new_eth->h_proto = __builtin_bswap16(NAT_ETH_P_IPV6);

	struct nat_ip6hdr *ip6 = (void *) (new_eth + 1);
	__builtin_memset(ip6->vtc_flow, 0, sizeof(ip6->vtc_flow));
	// Version 6 in the high nibble, then the IPv4 TOS byte split back across the
	// Traffic Class field's two nibbles.
	ip6->vtc_flow[0] = (__u8) (0x60 | (tos >> 4));
	ip6->vtc_flow[1] = (__u8) ((tos & 0x0F) << 4);
	ip6->payload_len = __builtin_bswap16(l4_len);
	ip6->nexthdr = proto;
	ip6->hop_limit = ttl;
	__builtin_memcpy(ip6->saddr, cv.dest_addr, 16);
	__builtin_memcpy(ip6->daddr, cv.backend_addr, 16);

	struct l4_view out_l4v;
	if ((icmp ? parse_echo((void *) (ip6 + 1), data_end, 0, &out_l4v) :
		    parse_l4(proto, (void *) (ip6 + 1), data_end, &out_l4v)) != 0) {
		count_drop(malformed);
		return XDP_DROP;
	}

	// The destination port, or Identifier, is what changes on the return leg:
	// the masquerade value this shard allocated goes back to the one the
	// tenant's socket is actually bound to.
	if (icmp) {
		fix_echo_checksum_xlat(out_l4v.check_ptr, 0, cv.dest_addr, cv.backend_addr, l4_len,
				       NAT_ICMPV6_ECHO_REPLY, cv.backend_port, NAT_ICMP_ECHO_REPLY, dport);
		struct nat_icmphdr *echo = (void *) (ip6 + 1);
		if ((void *) (echo + 1) > data_end) {
			count_drop(malformed);
			return XDP_DROP;
		}
		echo->type = NAT_ICMPV6_ECHO_REPLY;
	} else {
		__be32 old_words[9];
		__be32 new_words[9];
		xlat_words4(old_words, src4, dst4, dport);
		xlat_words6(new_words, cv.dest_addr, cv.backend_addr, cv.backend_port);
		fix_l4_checksum_xlat(out_l4v.check_ptr, old_words, new_words);
	}
	udp_zero_checksum_fixup(proto, out_l4v.check_ptr);

	*out_l4v.dport_ptr = cv.backend_port;

	__be16 inner_payload_len_plus_ip6hdr =
		__builtin_bswap16((__u16) (sizeof(struct nat_ip6hdr) + l4_len));

	int lr = local_return(ctx, cv.backend_usid, NAT_TRAFFIC_NAT64);
	if (lr != NAT_NOT_LOCAL)
		return lr;

	__u32 egress_ifindex = 0;
	__u16 frag_mtu = 0;
	int pushed = push_outer_header(ctx, cfg->shard_sid, cv.backend_usid, inner_payload_len_plus_ip6hdr,
				       &egress_ifindex, &frag_mtu);
	if (pushed == NAT_PUSH_TO_KERNEL)
		return XDP_PASS;
	if (pushed != 0) {
		// The sender's packet grows by the translation's 20 bytes as well as
		// the encapsulation's 40.
		if (frag_mtu > NAT_IP6HDR_LEN + NAT_V6_V4_DELTA)
			return send_frag_needed4(ctx, cfg, quote, frag_mtu - NAT_IP6HDR_LEN - NAT_V6_V4_DELTA);
		return XDP_DROP;
	}

	return leave_translated(ctx, egress_ifindex, NAT_TRAFFIC_NAT64, NAT_TRAFFIC_RETURN);
}

// nat64_return: a TCP or UDP reply from the IPv4 internet, addressed to this
// shard's own IPv4 masquerade source.
SEC("xdp")
int nat64_return(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;
	struct nat_iphdr *ip4 = (void *) (eth + 1);
	if ((void *) (ip4 + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	if (!nat64_v4_header_ok(ip4))
		return XDP_DROP;
	if (ip4->protocol != NAT_IPPROTO_TCP && ip4->protocol != NAT_IPPROTO_UDP) {
		count_drop(DROP_REASON_NAT64_MALFORMED_RETURN);
		return XDP_DROP;
	}

	struct l4_view l4v;
	if (parse_l4(ip4->protocol, (void *) (ip4 + 1), data_end, &l4v) != 0) {
		count_drop(DROP_REASON_NAT64_MALFORMED_RETURN);
		return XDP_DROP;
	}

	return nat64_return_leg(ctx, cfg, ip4, &l4v, DROP_REASON_NAT64_NO_RETURN_CONN, 0);
}

// rfc1191_plateau is the greatest RFC 1191 plateau MTU below tot_len, the path
// MTU estimate RFC 7915 section 4.2 has a translator report when an IPv4 router
// sent Fragmentation Needed without an MTU.
static NAT_ALWAYS_INLINE __u32 rfc1191_plateau(__u16 tot_len)
{
	if (tot_len > 32000)
		return 32000;
	if (tot_len > 17914)
		return 17914;
	if (tot_len > 8166)
		return 8166;
	if (tot_len > 4352)
		return 4352;
	if (tot_len > 2002)
		return 2002;
	if (tot_len > 1492)
		return 1492;
	if (tot_len > 1006)
		return 1006;
	if (tot_len > 508)
		return 508;
	if (tot_len > 296)
		return 296;
	return 68;
}

// struct icmp6_err is the ICMPv6 message an ICMPv4 error translates to: its
// type, code and type-specific word, in host order.
struct icmp6_err {
	__u8 type;
	__u8 code;
	__u32 word;
};

// icmp4_err_to_icmp6 maps an ICMPv4 error to its ICMPv6 counterpart, as RFC
// 7915 section 4.2 specifies, returning 0 when there is one and 1 for every
// type and code that section says to drop. quoted_tot_len is the quoted
// packet's own Total Length, which a Fragmentation Needed without an MTU is
// estimated from.
//
// A Fragmentation Needed MTU grows by 20 because the tenant's packet was 20
// bytes bigger before it was translated. RFC 7915 also bounds it by the
// translator's own next-hop MTUs, which this does not: the IPv6 side of this
// shard is the fabric, whose MTU a tenant's packet meets encapsulated and which
// the fabric's own MSS clamp covers (galactic#641 for the rest), not something
// an internet router's report can say anything about.
static NAT_ALWAYS_INLINE int icmp4_err_to_icmp6(const struct nat_icmphdr *icmp4, __u16 quoted_tot_len,
						struct icmp6_err *out)
{
	__u8 code = icmp4->code;
	out->word = 0;

	if (icmp4->type == NAT_ICMP_TIME_EXCEEDED) {
		out->type = NAT_ICMPV6_TIME_EXCEEDED;
		out->code = code;
		return 0;
	}

	if (icmp4->type == NAT_ICMP_DEST_UNREACH) {
		out->type = NAT_ICMPV6_DEST_UNREACH;
		switch (code) {
		case 0: case 1: case 5: case 6: case 7: case 8: case 11: case 12:
			out->code = 0; // no route to destination
			return 0;
		case 9: case 10: case 13: case 15:
			out->code = 1; // administratively prohibited
			return 0;
		case 3:
			out->code = 4; // port unreachable
			return 0;
		case 2:
			// Protocol Unreachable becomes a Parameter Problem pointing at
			// the IPv6 header's Next Header field.
			out->type = NAT_ICMPV6_PARAM_PROBLEM;
			out->code = 1;
			out->word = 6;
			return 0;
		case 4: {
			// Fragmentation Needed: the MTU is the low half of the
			// type-specific word, which this header names seq.
			__u32 mtu = __builtin_bswap16(icmp4->seq);
			if (mtu == 0)
				mtu = rfc1191_plateau(quoted_tot_len);
			out->type = NAT_ICMPV6_PACKET_TOO_BIG;
			out->code = 0;
			// RFC 7915 section 4.2: never below the IPv6 minimum MTU. A
			// smaller report would make the tenant stop sending, or
			// fragment below what IPv6 hosts accept.
			mtu += NAT_V6_V4_DELTA;
			out->word = mtu > NAT_IP6_MIN_MTU ? mtu : NAT_IP6_MIN_MTU;
			return 0;
		}
		}
		return 1;
	}

	if (icmp4->type == NAT_ICMP_PARAM_PROBLEM && (code == 0 || code == 2)) {
		// The pointer is the word's first byte. Each IPv4 header field that
		// has an IPv6 counterpart points at it; the rest have none, and the
		// message is dropped.
		__u8 ptr = ((const __u8 *) &icmp4->id)[0];
		out->type = NAT_ICMPV6_PARAM_PROBLEM;
		out->code = 0;
		if (ptr == 0 || ptr == 1)
			out->word = ptr; // Version/IHL, Type of Service
		else if (ptr == 2 || ptr == 3)
			out->word = 4; // Total Length -> Payload Length
		else if (ptr == 8)
			out->word = 7; // Time to Live -> Hop Limit
		else if (ptr == 9)
			out->word = 6; // Protocol -> Next Header
		else if (ptr >= 12 && ptr <= 15)
			out->word = 8; // Source Address
		else if (ptr >= 16 && ptr <= 19)
			out->word = 24; // Destination Address
		else
			return 1;
		return 0;
	}

	return 1;
}

// nat64_icmp_error translates an ICMPv4 error about a packet this shard sent
// into the ICMPv6 error the tenant would have received had the path been IPv6
// end to end (RFC 7915 section 4.2), and re-encapsulates it toward the tenant.
//
// The quoted packet is matched exactly as nat66_icmp_error matches its own:
// read with its two sides swapped, it is the reverse session key. Its source
// is shard_pub_addr4 on every row, so an error quoting anything else matches
// nothing.
//
// Unlike NAT66, the quoted packet has to be translated too, and both its
// header and the outer one grow by 20 bytes. Together that is exactly the 40
// bytes the head moves back by, so every quoted byte past the first 8 of the
// transport header is already where the translated message needs it. Only the
// front is rebuilt -- outer IPv6 header, ICMPv6 header, quoted IPv6 header, and
// the first 8 transport bytes, the ones holding the ports or the Echo
// Identifier -- from fields read onto the stack before the move. The rest of
// the quote is carried untouched, and so is its quoted transport checksum, as
// in NAT66.
//
// The ICMPv6 checksum is then the ICMPv4 one adjusted for the front: the
// carried bytes sum the same in both, at the same parity. That holds while the
// whole quote is kept. Two cases cut it to the rebuilt front instead, with the
// checksum computed outright over that fixed size: a quote that would make the
// ICMPv6 packet larger than 1280 bytes, and an RFC 4884 multi-part message,
// whose length field sits at a different offset in each family. The 8 bytes
// kept are all RFC 792 guarantees an ICMPv4 error quotes, and all the kernel
// matches an error to a socket on.
//
// The outer source is the reporting router's IPv4 address synthesized into the
// NAT64 prefix, so the tenant sees which hop reported, as traceroute needs.
//
// It is its own tail-called program, not a branch of nat64_icmp_return: its
// rebuild holds more on the stack than fits in one program alongside that
// one's Echo Reply translation and echo responder.
SEC("xdp")
int nat64_icmp_error(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *old_eth = data;
	if ((void *) (old_eth + 1) > data_end)
		return XDP_PASS;
	struct nat_iphdr *ip4 = (void *) (old_eth + 1);
	if ((void *) (ip4 + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	if (!nat64_v4_header_ok(ip4))
		return XDP_DROP;

	struct nat_icmphdr *icmp = (void *) (ip4 + 1);
	if (ip4->protocol != NAT_IPPROTO_ICMP || (void *) (icmp + 1) > data_end) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}

	struct nat_iphdr *quoted = (void *) (icmp + 1);
	__u8 *quoted_l4 = (void *) (quoted + 1);
	if ((void *) (quoted_l4 + NAT_QUOTED_L4_LEN) > data_end) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}
	// This shard sends no IPv4 options and never fragments, so a quote with
	// either is not of a packet it sent.
	if ((quoted->version_ihl & 0x0F) != NAT_IP4HDR_LEN / 4 ||
	    (quoted->frag_off & __builtin_bswap16(0x1FFF)) != 0) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	struct icmp6_err err6;
	if (icmp4_err_to_icmp6(icmp, __builtin_bswap16(quoted->tot_len), &err6) != 0) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	struct quoted_view q;
	int rc = parse_quoted(quoted->protocol, quoted_l4, data_end, NAT_IPPROTO_ICMP,
			      NAT_ICMP_ECHO_REQUEST, &q);
	if (rc < 0) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}
	if (rc > 0) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	struct conn_key rev_key;
	__builtin_memset(&rev_key, 0, sizeof(rev_key));
	rev_key.family = NAT_FAMILY_V4;
	rev_key.proto = quoted->protocol;
	v4_mapped(rev_key.saddr, quoted->daddr);
	rev_key.sport = q.peer_port;
	v4_mapped(rev_key.daddr, quoted->saddr);
	rev_key.dport = q.masq;

	// Expired or not refreshed, as in nat66_icmp_error.
	struct conn_value *cv;
	if (ip4->daddr == cfg->shard_pub_addr4) {
		cv = bpf_map_lookup_elem(&nat_conn_table, &rev_key);
		if (!cv || session_expired(cv, now_sec())) {
			count_drop(DROP_REASON_NAT64_ICMP_NO_CONN);
			return XDP_DROP;
		}
	} else {
		// An error to a dedicated exit address, about a flow that left from that
		// same address: one quoting another address is about no packet sent to
		// this one.
		struct exit_conn_value *row;
		if (quoted->saddr != ip4->daddr) {
			count_drop(DROP_REASON_NAT64_ICMP_NO_CONN);
			return XDP_DROP;
		}
		int found = exit_return_lookup(&rev_key, 0, 0, &row);
		if (found != 0) {
			if (found == -1)
				count_drop(DROP_REASON_NAT64_ICMP_NO_CONN);
			return XDP_DROP;
		}
		cv = &row->val;
	}
	// The reporting router's address is synthesized into the prefix the
	// tenant's flow used, which RFC 6052 section 3.1 forbids for a non-global
	// address under the Well-Known Prefix.
	if (wkp_matches(cv->dest_addr) && v4_non_global((const __u8 *) &ip4->saddr)) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	if (!take_xlate_icmp_token(cv->backend_usid, cv->backend_addr, NAT_XLATE_DIR_INBOUND)) {
		count_drop(DROP_REASON_NAT_ICMP_XLATE_RATE_LIMITED);
		return XDP_DROP;
	}

	// The ICMPv6 message's rebuilt front, on the stack as 14 words: header,
	// quoted IPv6 header, first 8 quoted transport bytes.
	__be32 msg[NAT_ICMP6_ERR_FRONT / 4];
	__u8 *m = (__u8 *) msg;
	__builtin_memset(msg, 0, sizeof(msg));
	m[0] = err6.type;
	m[1] = err6.code;
	msg[1] = __builtin_bswap32(err6.word);

	struct nat_ip6hdr *q6 = (struct nat_ip6hdr *) &m[8];
	q6->vtc_flow[0] = (__u8) (0x60 | (quoted->tos >> 4));
	q6->vtc_flow[1] = (__u8) ((quoted->tos & 0x0F) << 4);
	// The quoted packet's own length, as it was sent, not as truncated here.
	q6->payload_len = __builtin_bswap16((__u16) (__builtin_bswap16(quoted->tot_len) - NAT_IP4HDR_LEN));
	q6->nexthdr = quoted->protocol == NAT_IPPROTO_ICMP ? NAT_IPPROTO_ICMPV6 : quoted->protocol;
	q6->hop_limit = quoted->ttl;
	__builtin_memcpy(q6->saddr, cv->backend_addr, 16);
	__builtin_memcpy(q6->daddr, cv->dest_addr, 16);

	__u8 *ql4 = &m[8 + NAT_IP6HDR_LEN];
	__builtin_memcpy(ql4, quoted_l4, NAT_QUOTED_L4_LEN);
	// The masquerade port or Identifier goes back to the tenant's own, at the
	// same offset parse_quoted found it: bytes 0-1 of TCP or UDP, 4-5 of an
	// Echo. A quoted Echo Request also goes back to its ICMPv6 type.
	if (quoted->protocol == NAT_IPPROTO_ICMP) {
		ql4[0] = NAT_ICMPV6_ECHO_REQUEST;
		__builtin_memcpy(&ql4[4], &cv->backend_port, 2);
	} else {
		__builtin_memcpy(&ql4[0], &cv->backend_port, 2);
	}

	__u8 src6[16];
	__builtin_memcpy(src6, cv->dest_addr, 12);
	__builtin_memcpy(&src6[12], &ip4->saddr, 4);
	__u8 dst6[16];
	__builtin_memcpy(dst6, cv->backend_addr, 16);
	__u8 usid[16];
	__builtin_memcpy(usid, cv->backend_usid, 16);
	__u8 tos = ip4->tos;
	__u8 ttl = ip4->ttl;

	// Keep the whole quote unless it would outgrow 1280 bytes as ICMPv6, or
	// carries an RFC 4884 length (the second byte of the word). Kept whole,
	// the ICMPv6 message is exactly as long as the IPv4 packet was: it loses
	// the outer IPv4 header's 20 bytes and its quoted header gains 20. The
	// IPv4 Total Length, not the frame, says how long that is: a frame can
	// carry link padding past it.
	__u16 tot4 = __builtin_bswap16(ip4->tot_len);
	int cur = (int) ((long) data_end - (long) old_eth);
	int keep_all = ((const __u8 *) &icmp->id)[1] == 0 &&
		       tot4 >= NAT_IP4HDR_LEN + 8 + NAT_IP4HDR_LEN + NAT_QUOTED_L4_LEN &&
		       tot4 <= NAT_ICMP6_ERR_MAX &&
		       (int) sizeof(struct nat_ethhdr) + tot4 <= cur;
	__u32 kept = keep_all ? tot4 : NAT_ICMP6_ERR_FRONT;
	// Bounded for the verifier; keep_all already guarantees it.
	if (kept > NAT_ICMP6_ERR_MAX)
		kept = NAT_ICMP6_ERR_FRONT;

	{
		__be32 now6[10 + NAT_ICMP6_ERR_FRONT / 4];
		__builtin_memcpy(&now6[0], src6, 16);
		__builtin_memcpy(&now6[4], dst6, 16);
		now6[8] = __builtin_bswap32(kept);
		now6[9] = __builtin_bswap32(NAT_IPPROTO_ICMPV6);
		__builtin_memcpy(&now6[10], msg, sizeof(msg));
		__be16 check;
		if (keep_all) {
			// The ICMPv4 message's front as it arrived, checksum zeroed:
			// its header, the quoted IPv4 header, the first 8 transport
			// bytes.
			__be32 was4[(8 + NAT_IP4HDR_LEN + NAT_QUOTED_L4_LEN) / 4];
			__builtin_memcpy(was4, icmp, sizeof(was4));
			((__u8 *) was4)[2] = 0;
			((__u8 *) was4)[3] = 0;
			__s64 diff = bpf_csum_diff(was4, sizeof(was4), now6, sizeof(now6), 0);
			check = csum_fold_add(icmp->check, diff);
		} else {
			// csum_fold_add folds a diff into an existing checksum;
			// starting from 0xFFFF, the checksum of nothing, it folds a
			// whole sum.
			__s64 sum = bpf_csum_diff(0, 0, now6, sizeof(now6), 0);
			check = csum_fold_add(0xFFFF, sum);
		}
		__builtin_memcpy(&m[2], &check, 2);
	}

	__u8 saved_eth[sizeof(struct nat_ethhdr)];
	__builtin_memcpy(saved_eth, old_eth, sizeof(saved_eth));

	// Cut the frame to the Ethernet header plus the message's kept length --
	// which drops link padding, or the quote past the rebuilt front -- then
	// grow the front by both headers' 20 bytes. What is left is exactly the
	// result, the carried tail already where it belongs.
	int want = (int) (sizeof(struct nat_ethhdr) + kept);
	if (bpf_xdp_adjust_tail(ctx, want - cur) != 0 ||
	    bpf_xdp_adjust_head(ctx, -2 * NAT_V6_V4_DELTA) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + NAT_IP6HDR_LEN + NAT_ICMP6_ERR_FRONT > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct nat_ethhdr *eth = data;
	__builtin_memcpy(eth, saved_eth, sizeof(saved_eth));
	eth->h_proto = __builtin_bswap16(NAT_ETH_P_IPV6);

	struct nat_ip6hdr *ip6 = (void *) (eth + 1);
	__builtin_memset(ip6->vtc_flow, 0, sizeof(ip6->vtc_flow));
	ip6->vtc_flow[0] = (__u8) (0x60 | (tos >> 4));
	ip6->vtc_flow[1] = (__u8) ((tos & 0x0F) << 4);
	ip6->payload_len = __builtin_bswap16((__u16) kept);
	ip6->nexthdr = NAT_IPPROTO_ICMPV6;
	ip6->hop_limit = ttl;
	__builtin_memcpy(ip6->saddr, src6, 16);
	__builtin_memcpy(ip6->daddr, dst6, 16);
	__builtin_memcpy((void *) (ip6 + 1), msg, sizeof(msg));

	return reencap_to_tenant(ctx, cfg, ip6, usid, 0, NAT_TRAFFIC_NAT64);
}

// echo_respond4 answers an Echo Request addressed to shard_pub_addr4, when the
// operator has enabled the echo responder and this CPU's bucket can pay for it.
// The reply is built in place and leaves the way a forward leg does: this
// program resolves its own next hop and transmits from the driver.
static NAT_ALWAYS_INLINE int echo_respond4(struct xdp_md *ctx, struct shard_config *cfg,
					    struct nat_ethhdr *eth, struct nat_iphdr *ip4,
					    struct nat_icmphdr *icmp)
{
	if (!(cfg->flags & NAT_SHARD_FLAG_ECHO_RESPONDER)) {
		count_drop(DROP_REASON_NAT_ICMP_UNSOLICITED);
		return XDP_DROP;
	}
	if (!take_icmp_token()) {
		count_drop(DROP_REASON_NAT_ICMP_RATE_LIMITED);
		return XDP_DROP;
	}

	fix_icmp_type(icmp, NAT_ICMP_ECHO_REPLY);
	__be32 peer = ip4->saddr;
	ip4->saddr = ip4->daddr;
	ip4->daddr = peer;
	ip4->ttl = 64;
	ip4->check = 0;
	ip4->check = ipv4_header_csum(ip4);

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth4(ctx, ctx->ingress_ifindex, ip4->saddr, ip4->daddr,
						  __builtin_bswap16(ip4->tot_len), eth, &egress_ifindex);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}
	return leave_via(ctx, egress_ifindex);
}

// nat64_icmp_return handles every ICMPv4 message addressed to shard_pub_addr4
// that the dispatcher did not send to nat64_icmp_error: an Echo Reply to a
// tenant's ping, an Echo Request to the shard itself, or something this shard
// does not translate.
SEC("xdp")
int nat64_icmp_return(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;
	struct nat_iphdr *ip4 = (void *) (eth + 1);
	if ((void *) (ip4 + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	if (!nat64_v4_header_ok(ip4))
		return XDP_DROP;

	struct nat_icmphdr *icmp = (void *) (ip4 + 1);
	if (ip4->protocol != NAT_IPPROTO_ICMP || (void *) (icmp + 1) > data_end) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}

	__u8 type = icmp->type;
	if (type == NAT_ICMP_ECHO_REPLY) {
		struct l4_view l4v;
		if (parse_echo(icmp, data_end, 0, &l4v) != 0) {
			count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
			return XDP_DROP;
		}
		return nat64_return_leg(ctx, cfg, ip4, &l4v, DROP_REASON_NAT64_ICMP_NO_CONN, 1);
	}
	if (type == NAT_ICMP_ECHO_REQUEST) {
		// Dedicated exit addresses carry outbound flows and their replies only,
		// so a ping to one is never answered.
		if (ip4->daddr != cfg->shard_pub_addr4) {
			count_drop(DROP_REASON_NAT_ICMP_UNSOLICITED);
			return XDP_DROP;
		}
		return echo_respond4(ctx, cfg, eth, ip4, icmp);
	}

	count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
	return XDP_DROP;
}

// ---------------------------------------------------------------------
// Errors a tenant sends about a flow this shard translates.
// ---------------------------------------------------------------------
//
// An ICMPv6 error leaving a tenant is about a packet the shard delivered to it:
// a Packet Too Big from the tenant's own stack or from the fabric when the
// packet outgrew the tenant's MTU, or a Port Unreachable from a socket that is
// gone. The quoted packet is that packet as the tenant received it, source the
// internet peer, destination the tenant. Read with its two sides swapped it is
// the tenant's own forward key, so the forward row names the flow, and the row's
// shard_port is the port the peer sent to.
//
// The error leaves the way the tenant's own packets do, from the public
// address, and quotes the packet as the peer sent it: the quoted destination
// becomes the public address and port. An error about a flow with no row, or
// whose reverse row has expired, answers a packet this shard never delivered and
// is dropped as icmp_untranslatable, as before. Only TCP and UDP flows are
// matched; an error quoting anything else is dropped the same way.
//
// Both are their own tail-called programs, for the budget reason the other ICMP
// leaves are.

// tenant_error_session returns the live forward row of the flow a tenant's
// error quotes, or NULL. Nothing here refreshes the session: an error is not
// traffic on it (RFC 5508 section 3.2).
static NAT_ALWAYS_INLINE struct conn_value *tenant_error_session(struct session_scratch *ss,
								 const struct shard_config *cfg,
								 const __u8 family,
								 const struct nat_ip6hdr *quoted,
								 const __be16 *ports, __u32 tenant_arg,
								 const __u8 tenant_usid[16])
{
	struct conn_key *fwd_key = &ss->fwd;
	__builtin_memset(fwd_key, 0, sizeof(*fwd_key));
	fwd_key->family = family;
	fwd_key->proto = quoted->nexthdr;
	fwd_key->tenant_arg = (__u16) tenant_arg;
	__builtin_memcpy(fwd_key->saddr, quoted->daddr, 16);
	fwd_key->sport = ports[1];
	__builtin_memcpy(fwd_key->daddr, quoted->saddr, 16);
	fwd_key->dport = ports[0];
	__builtin_memcpy(fwd_key->encap_src, tenant_usid, 16);

	struct conn_value *fv = bpf_map_lookup_elem(&nat_conn_table, fwd_key);
	if (!fv)
		return 0;

	struct conn_key *rev_key = &ss->rev;
	__builtin_memset(rev_key, 0, sizeof(*rev_key));
	rev_key->family = family;
	rev_key->proto = fv->proto;
	if (family == NAT_FAMILY_V6) {
		__builtin_memcpy(rev_key->saddr, fv->dest_addr, 16);
		__builtin_memcpy(rev_key->daddr, cfg->shard_pub_addr6, 16);
	} else {
		v4_mapped(rev_key->saddr, *(const __be32 *) &fv->dest_addr[12]);
		v4_mapped(rev_key->daddr, cfg->shard_pub_addr4);
	}
	rev_key->sport = fv->dest_port;
	rev_key->dport = fv->shard_port;

	struct conn_value *rv = bpf_map_lookup_elem(&nat_conn_table, rev_key);
	if (!rv || !owns_session(rv, fwd_key) || session_expired(rv, now_sec()))
		return 0;
	return fv;
}

// tenant_error_exit_session is tenant_error_session for a flow that left from a
// dedicated IPv4 address: it returns the live forward row's translation, or
// NULL. The exit address is the low 32 bits of the workload address the error
// quotes, and the reverse row is found, and owned, through the same checks a
// reply gets (exit_return_lookup), so an address that is suspended or held by
// another rule translates nothing. *exit4 is the exit address. *counted is set
// when the refusal was already counted as a drop here.
static NAT_ALWAYS_INLINE struct conn_value *tenant_error_exit_session(struct session_scratch *ss,
								      const struct nat_ip6hdr *quoted,
								      const __be16 *ports, __u32 tenant_arg,
								      const __u8 tenant_usid[16], __be32 *exit4,
								      int *counted)
{
	struct conn_key *fwd_key = &ss->fwd;
	__builtin_memset(fwd_key, 0, sizeof(*fwd_key));
	fwd_key->family = NAT_FAMILY_V4;
	fwd_key->proto = quoted->nexthdr;
	fwd_key->tenant_arg = (__u16) tenant_arg;
	__builtin_memcpy(fwd_key->saddr, quoted->daddr, 16);
	fwd_key->sport = ports[1];
	__builtin_memcpy(fwd_key->daddr, quoted->saddr, 16);
	fwd_key->dport = ports[0];
	__builtin_memcpy(fwd_key->encap_src, tenant_usid, 16);

	struct exit_conn_value *fwd = bpf_map_lookup_elem(&nat_exit_conn_table, fwd_key);
	if (!fwd || !(fwd->flags & NAT_EXIT_ROW_FWD))
		return 0;

	__builtin_memcpy(exit4, &quoted->daddr[12], 4);
	struct conn_key *rev_key = &ss->rev;
	__builtin_memset(rev_key, 0, sizeof(*rev_key));
	rev_key->family = NAT_FAMILY_V4;
	rev_key->proto = fwd->val.proto;
	v4_mapped(rev_key->saddr, *(const __be32 *) &fwd->val.dest_addr[12]);
	v4_mapped(rev_key->daddr, *exit4);
	rev_key->sport = fwd->val.dest_port;
	rev_key->dport = fwd->val.shard_port;

	struct exit_conn_value *rev;
	int found = exit_return_lookup(rev_key, 0, 0, &rev);
	if (found != 0) {
		*counted = found == -2;
		return 0;
	}
	if (!owns_session(&rev->val, fwd_key))
		return 0;
	return &fwd->val;
}

// tenant_error_exit_session6 is tenant_error_session for a dedicated IPv6 flow:
// it returns the live forward row of the dedicated session a tenant's IPv6
// error quotes, or NULL. The row names the flow's exit address. *refused is 0
// when the flow has no dedicated session, 1 when it has one that translates
// nothing, and 2 when the refusal was already counted as a drop here.
static NAT_ALWAYS_INLINE struct exit_conn_value *tenant_error_exit_session6(struct session_scratch *ss,
									     const struct nat_ip6hdr *quoted,
									     const __be16 *ports, __u32 tenant_arg,
									     const __u8 tenant_usid[16],
									     int *refused)
{
	struct conn_key *fwd_key = &ss->fwd;
	__builtin_memset(fwd_key, 0, sizeof(*fwd_key));
	fwd_key->family = NAT_FAMILY_V6;
	fwd_key->proto = quoted->nexthdr;
	fwd_key->tenant_arg = (__u16) tenant_arg;
	__builtin_memcpy(fwd_key->saddr, quoted->daddr, 16);
	fwd_key->sport = ports[1];
	__builtin_memcpy(fwd_key->daddr, quoted->saddr, 16);
	fwd_key->dport = ports[0];
	__builtin_memcpy(fwd_key->encap_src, tenant_usid, 16);

	__u64 now_ns = bpf_ktime_get_ns();
	struct exit_conn_value *fv = exit_session_lookup(fwd_key, now_ns);
	if (!fv)
		return 0;

	struct conn_key *rev_key = &ss->rev;
	__builtin_memset(rev_key, 0, sizeof(*rev_key));
	rev_key->family = NAT_FAMILY_V6;
	rev_key->proto = fv->val.proto;
	__builtin_memcpy(rev_key->saddr, fv->val.dest_addr, 16);
	__builtin_memcpy(rev_key->daddr, fv->exit_addr, 16);
	rev_key->sport = fv->val.dest_port;
	rev_key->dport = fv->val.shard_port;

	// The reverse row is found, and owned, through the same checks a reply gets
	// (exit_return_lookup6), so an address that is suspended, past its deadline
	// or held by another rule translates nothing.
	struct exit_conn_value *rv;
	int found = exit_return_lookup6(rev_key, 0, 0, &rv);
	if (found != 0) {
		*refused = found == -2 ? 2 : 1;
		return 0;
	}
	if (!owns_session(&rv->val, fwd_key)) {
		*refused = 1;
		return 0;
	}
	return fv;
}

// is_icmp6_error reports whether the ICMPv6 message at icmp, if the packet
// holds one, is an error type.
static NAT_ALWAYS_INLINE int is_icmp6_error(const struct nat_icmphdr *icmp, void *data_end)
{
	if ((void *) (icmp + 1) > data_end)
		return 0;
	return icmp->type >= NAT_ICMPV6_DEST_UNREACH && icmp->type <= NAT_ICMPV6_PARAM_PROBLEM;
}

// nat66_tenant_icmp_error translates a tenant's ICMPv6 error about a NAT66
// flow. Three fields change, all under the one ICMPv6 checksum: the outer
// source, so the error comes from the public address, and the quoted
// destination address and port, so the peer matches it to the socket that sent
// the packet. The quoted packet's own transport checksum is left stale, as in
// nat66_icmp_error. A Packet Too Big reaches the peer with the MTU the tenant
// reported, raised to 1280 when it is lower, which every IPv6 link carries (RFC
// 8200 section 5).
SEC("xdp")
int nat66_tenant_icmp_error(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	// See nat66_forward_leg: a Local forward's tenant is its NAT end's
	// nat_local_pair row, and it carries no outer header.
	__u32 tenant_arg;
	__u8 tenant_usid[16];
	__u32 in_ifindex = ctx->ingress_ifindex;
	struct nat_local_pair_value *lp = bpf_map_lookup_elem(&nat_local_pair, &in_ifindex);
	const int local = lp != 0;
	if (lp) {
		__builtin_memcpy(tenant_usid, lp->tenant_sid, 16);
		tenant_arg = read_argument(tenant_usid);
	} else {
		struct nat_ip6hdr *outer = (void *) (eth + 1);
		if ((void *) (outer + 1) > data_end)
			return XDP_PASS;
		tenant_arg = read_argument(outer->daddr);
		__builtin_memcpy(tenant_usid, outer->saddr, 16);
		if (strip_outer_header(ctx, &eth) != 0) {
			count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
			return XDP_DROP;
		}
	}

	data_end = (void *) (long) ctx->data_end;
	struct nat_ip6hdr *inner = (void *) (eth + 1);
	struct nat_icmphdr *icmp = (void *) (inner + 1);
	if ((void *) (inner + 1) > data_end || inner->nexthdr != NAT_IPPROTO_ICMPV6 ||
	    (void *) (icmp + 1) > data_end) {
		count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
		return XDP_DROP;
	}

	struct nat_ip6hdr *quoted = (void *) (icmp + 1);
	__be16 *ports = (void *) (quoted + 1);
	if ((void *) (quoted + 1) > data_end || (void *) (ports + 2) > data_end) {
		count_drop(DROP_REASON_NAT66_ICMP_MALFORMED);
		return XDP_DROP;
	}
	if ((quoted->nexthdr != NAT_IPPROTO_TCP && quoted->nexthdr != NAT_IPPROTO_UDP) ||
	    !addr6_eq(inner->daddr, quoted->saddr)) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	// See nat66_forward_leg on the hop decrement.
	if (inner->hop_limit <= 1) {
		count_drop(DROP_REASON_NAT_HOP_LIMIT_EXCEEDED);
		return XDP_DROP;
	}
	inner->hop_limit--;

	struct session_scratch *ss = session_scratch_get();
	if (!ss) {
		count_drop(DROP_REASON_NAT66_PAT_EXHAUSTED);
		return XDP_DROP;
	}
	// The address the error comes from: the flow's exit address when it holds
	// a dedicated session, the shard's masquerade address otherwise.
	__u8 pub[16];
	__be16 shard_port;
	int refused = 0;
	struct exit_conn_value *xv = tenant_error_exit_session6(ss, quoted, ports, tenant_arg, tenant_usid, &refused);
	if (refused) {
		if (refused == 1)
			count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}
	if (xv) {
		__builtin_memcpy(pub, xv->exit_addr, 16);
		shard_port = xv->val.shard_port;
	} else {
		struct conn_value *fv = tenant_error_session(ss, cfg, NAT_FAMILY_V6, quoted, ports, tenant_arg,
							      tenant_usid);
		if (!fv) {
			count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
			return XDP_DROP;
		}
		__builtin_memcpy(pub, cfg->shard_pub_addr6, 16);
		shard_port = fv->shard_port;
	}
	if (!take_xlate_icmp_token(tenant_usid, quoted->daddr, NAT_XLATE_DIR_OUTBOUND)) {
		count_drop(DROP_REASON_NAT_ICMP_XLATE_RATE_LIMITED);
		return XDP_DROP;
	}

	// Two diffs rather than one, as in nat66_icmp_error: the outer source has
	// no port of its own.
	fix_l4_checksum(&icmp->check, inner->saddr, 0, pub, 0);
	fix_l4_checksum(&icmp->check, quoted->daddr, ports[1], pub, shard_port);
	floor_too_big_mtu(icmp);
	__builtin_memcpy(inner->saddr, pub, 16);
	__builtin_memcpy(quoted->daddr, pub, 16);
	ports[1] = shard_port;

	__u8 dst_addr[16];
	__builtin_memcpy(dst_addr, inner->daddr, 16);
	__u16 tot_len = (__u16) (NAT_IP6HDR_LEN + __builtin_bswap16(inner->payload_len));
	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, pub, dst_addr,
						 tot_len, eth, &egress_ifindex, 0);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}

	if (local)
		return leave_local_forward(ctx, egress_ifindex, NAT_TRAFFIC_NAT66);
	return leave_translated(ctx, egress_ifindex, NAT_TRAFFIC_NAT66, NAT_TRAFFIC_OUTBOUND);
}

// struct icmp4_err is the ICMPv4 message an ICMPv6 error translates to: its
// type, code and the four type-specific bytes, in wire order.
struct icmp4_err {
	__u8 type;
	__u8 code;
	__u8 word[4];
};

// icmp6_err_to_icmp4 maps an ICMPv6 error to its ICMPv4 counterpart, as RFC
// 7915 section 5.2 specifies, returning 0 when there is one and 1 for every
// type and code that section says to drop.
//
// A Packet Too Big becomes a Fragmentation Needed whose MTU is 20 less, because
// the peer's packet is 20 bytes smaller than the tenant's was. RFC 7915 also
// bounds it by the translator's own next-hop MTUs, which this does not, for the
// reason icmp4_err_to_icmp6 gives.
static NAT_ALWAYS_INLINE int icmp6_err_to_icmp4(const struct nat_icmphdr *icmp6, struct icmp4_err *out)
{
	__u8 code = icmp6->code;
	__u32 word = ((__u32) __builtin_bswap16(icmp6->id) << 16) | __builtin_bswap16(icmp6->seq);
	__builtin_memset(out->word, 0, sizeof(out->word));

	if (icmp6->type == NAT_ICMPV6_TIME_EXCEEDED) {
		out->type = NAT_ICMP_TIME_EXCEEDED;
		out->code = code;
		return code > 1;
	}

	if (icmp6->type == NAT_ICMPV6_DEST_UNREACH) {
		out->type = NAT_ICMP_DEST_UNREACH;
		switch (code) {
		case 0: case 2: case 3:
			out->code = 1; // host unreachable
			return 0;
		case 1:
			out->code = 10; // communication administratively prohibited
			return 0;
		case 4:
			out->code = 3; // port unreachable
			return 0;
		}
		return 1;
	}

	if (icmp6->type == NAT_ICMPV6_PACKET_TOO_BIG) {
		// Never below 1260, the IPv4 size of the smallest IPv6 MTU; a 0 would
		// read as "MTU unknown" to a sender.
		__u32 mtu = (word > NAT_IP6_MIN_MTU ? word : NAT_IP6_MIN_MTU) - NAT_V6_V4_DELTA;
		if (mtu > 0xFFFF)
			mtu = 0xFFFF;
		out->type = NAT_ICMP_DEST_UNREACH;
		out->code = 4;
		out->word[2] = (__u8) (mtu >> 8);
		out->word[3] = (__u8) mtu;
		return 0;
	}

	if (icmp6->type == NAT_ICMPV6_PARAM_PROBLEM) {
		if (code == 1) {
			// Unrecognized Next Header becomes Protocol Unreachable.
			out->type = NAT_ICMP_DEST_UNREACH;
			out->code = 2;
			return 0;
		}
		if (code != 0)
			return 1;
		// The pointer names an IPv6 header field; each one with an IPv4
		// counterpart points at it, and the rest have none.
		__u8 ptr;
		if (word == 0 || word == 1)
			ptr = (__u8) word; // Version, Traffic Class
		else if (word == 4 || word == 5)
			ptr = 2; // Payload Length -> Total Length
		else if (word == 6)
			ptr = 9; // Next Header -> Protocol
		else if (word == 7)
			ptr = 8; // Hop Limit -> Time to Live
		else if (word >= 8 && word <= 23)
			ptr = 12; // Source Address
		else if (word >= 24 && word <= 39)
			ptr = 16; // Destination Address
		else
			return 1;
		out->type = NAT_ICMP_PARAM_PROBLEM;
		out->code = 0;
		out->word[0] = ptr;
		return 0;
	}

	return 1;
}

// nat64_tenant_icmp_error translates a tenant's ICMPv6 error about a NAT64
// flow into the ICMPv4 error the IPv4 peer would have received had the path
// been IPv4 end to end (RFC 7915 section 5.2).
//
// Both the outer header and the quoted one shrink by 20 bytes. The message is
// rebuilt from fields read onto the stack: the IPv4 header, the ICMPv4 header,
// the quoted IPv4 header as the peer sent it, and the first 8 quoted transport
// bytes with the destination port put back to the masquerade one. The rest of
// the quote is cut, which is all RFC 792 guarantees an error carries and all a
// stack matches an error to a socket on. The ICMPv4 checksum covers only the
// message, so it is computed outright over those 36 bytes.
//
// The message goes from the shard's public IPv4 address to the address
// embedded in the synthesized destination the tenant used.
//
// The quoted header is rebuilt with DF set and an Identification of 0, and the
// message leaves with a TTL of 64: the shard keeps no record of the peer's own
// values, and a stack matches an error on addresses, protocol and ports.
SEC("xdp")
int nat64_tenant_icmp_error(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	__u32 tenant_arg;
	__u8 tenant_usid[16];
	__u32 in_ifindex = ctx->ingress_ifindex;
	struct nat_local_pair_value *lp = bpf_map_lookup_elem(&nat_local_pair, &in_ifindex);
	const int local = lp != 0;
	if (lp) {
		__builtin_memcpy(tenant_usid, lp->tenant_sid, 16);
		tenant_arg = read_argument(tenant_usid);
	} else {
		struct nat_ip6hdr *outer = (void *) (eth + 1);
		if ((void *) (outer + 1) > data_end)
			return XDP_PASS;
		tenant_arg = read_argument(outer->daddr);
		__builtin_memcpy(tenant_usid, outer->saddr, 16);
	}

	if (cfg->shard_pub_addr4 == 0) {
		count_drop(DROP_REASON_NAT64_SHARD_UNAVAILABLE);
		return XDP_DROP;
	}

	if (!local && strip_outer_header(ctx, &eth) != 0) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}

	data_end = (void *) (long) ctx->data_end;
	struct nat_ip6hdr *inner = (void *) (eth + 1);
	struct nat_icmphdr *icmp = (void *) (inner + 1);
	if ((void *) (inner + 1) > data_end || inner->nexthdr != NAT_IPPROTO_ICMPV6 ||
	    (void *) (icmp + 1) > data_end) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}

	struct nat_ip6hdr *quoted = (void *) (icmp + 1);
	__u8 *ql4 = (void *) (quoted + 1);
	if ((void *) (quoted + 1) > data_end || (void *) (ql4 + NAT_QUOTED_L4_LEN) > data_end) {
		count_drop(DROP_REASON_NAT64_ICMP_MALFORMED);
		return XDP_DROP;
	}
	__be16 *ports = (__be16 *) ql4;
	if ((quoted->nexthdr != NAT_IPPROTO_TCP && quoted->nexthdr != NAT_IPPROTO_UDP) ||
	    !addr6_eq(inner->daddr, quoted->saddr)) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	struct icmp4_err err4;
	if (icmp6_err_to_icmp4(icmp, &err4) != 0) {
		count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
		return XDP_DROP;
	}

	if (inner->hop_limit <= 1) {
		count_drop(DROP_REASON_NAT_HOP_LIMIT_EXCEEDED);
		return XDP_DROP;
	}

	struct session_scratch *ss = session_scratch_get();
	if (!ss) {
		count_drop(DROP_REASON_NAT64_PAT_EXHAUSTED);
		return XDP_DROP;
	}
	__be32 pub4 = cfg->shard_pub_addr4;
	struct conn_value *fv = tenant_error_session(ss, cfg, NAT_FAMILY_V4, quoted, ports, tenant_arg, tenant_usid);
	if (!fv) {
		// Not a shared flow: it may be a dedicated one, which left from its
		// exit address and answers from it.
		int counted = 0;
		fv = tenant_error_exit_session(ss, quoted, ports, tenant_arg, tenant_usid, &pub4, &counted);
		if (!fv) {
			if (!counted)
				count_drop(DROP_REASON_NAT_ICMP_UNTRANSLATABLE);
			return XDP_DROP;
		}
	}
	if (!take_xlate_icmp_token(tenant_usid, quoted->daddr, NAT_XLATE_DIR_OUTBOUND)) {
		count_drop(DROP_REASON_NAT_ICMP_XLATE_RATE_LIMITED);
		return XDP_DROP;
	}
	__be16 shard_port = fv->shard_port;
	__be32 peer4;
	__builtin_memcpy(&peer4, &fv->dest_addr[12], 4);

	// The ICMPv4 message's front: header, the quoted packet's IPv4 header as
	// the peer sent it, and the first 8 transport bytes.
	__be32 msg[(8 + NAT_IP4HDR_LEN + NAT_QUOTED_L4_LEN) / 4];
	__u8 *m = (__u8 *) msg;
	__builtin_memset(msg, 0, sizeof(msg));
	m[0] = err4.type;
	m[1] = err4.code;
	__builtin_memcpy(&m[4], err4.word, 4);

	struct nat_iphdr *q4 = (struct nat_iphdr *) &m[8];
	q4->version_ihl = 0x45;
	q4->tos = (__u8) (((quoted->vtc_flow[0] & 0x0F) << 4) | ((quoted->vtc_flow[1] & 0xF0) >> 4));
	// The quoted packet's own length, as it was sent, not as truncated here.
	q4->tot_len = __builtin_bswap16((__u16) (NAT_IP4HDR_LEN + __builtin_bswap16(quoted->payload_len)));
	q4->frag_off = __builtin_bswap16(0x4000);
	q4->ttl = quoted->hop_limit;
	q4->protocol = quoted->nexthdr;
	q4->saddr = peer4;
	q4->daddr = pub4;
	q4->check = ipv4_header_csum(q4);

	__u8 *l4 = &m[8 + NAT_IP4HDR_LEN];
	__builtin_memcpy(l4, ql4, NAT_QUOTED_L4_LEN);
	__builtin_memcpy(&l4[2], &shard_port, 2);

	{
		__s64 sum = bpf_csum_diff(0, 0, msg, sizeof(msg), 0);
		__be16 check = csum_fold_add(0xFFFF, sum);
		__builtin_memcpy(&m[2], &check, 2);
	}

	__u8 saved_eth[sizeof(struct nat_ethhdr)];
	__builtin_memcpy(saved_eth, eth, sizeof(saved_eth));
	__u8 ttl = 64;
	__u8 tos = (__u8) (((inner->vtc_flow[0] & 0x0F) << 4) | ((inner->vtc_flow[1] & 0xF0) >> 4));

	// Cut the frame to the rebuilt front's old extent, then take the 40 bytes
	// both headers save off the front; what is left is exactly the result's
	// size, with every byte of it rewritten below.
	int cur = (int) ((long) data_end - (long) eth);
	int want = (int) (sizeof(struct nat_ethhdr) + NAT_IP6HDR_LEN + 8 + NAT_IP6HDR_LEN + NAT_QUOTED_L4_LEN);
	if (cur < want || bpf_xdp_adjust_tail(ctx, want - cur) != 0 ||
	    bpf_xdp_adjust_head(ctx, 2 * NAT_V6_V4_DELTA) != 0) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct nat_ethhdr) + NAT_IP4HDR_LEN + sizeof(msg) > data_end) {
		count_drop(DROP_REASON_NAT_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct nat_ethhdr *new_eth = data;
	__builtin_memcpy(new_eth, saved_eth, sizeof(saved_eth));
	new_eth->h_proto = __builtin_bswap16(NAT_ETH_P_IP);

	struct nat_iphdr *ip4 = (void *) (new_eth + 1);
	ip4->version_ihl = 0x45;
	ip4->tos = tos;
	ip4->tot_len = __builtin_bswap16((__u16) (NAT_IP4HDR_LEN + sizeof(msg)));
	ip4->id = 0;
	ip4->frag_off = 0;
	ip4->ttl = ttl;
	ip4->protocol = NAT_IPPROTO_ICMP;
	ip4->check = 0;
	ip4->saddr = pub4;
	ip4->daddr = peer4;
	ip4->check = ipv4_header_csum(ip4);
	__builtin_memcpy((void *) (ip4 + 1), msg, sizeof(msg));

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth4(ctx, ctx->ingress_ifindex, pub4, peer4,
						  (__u16) (NAT_IP4HDR_LEN + sizeof(msg)), new_eth, &egress_ifindex);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc);
		return XDP_DROP;
	}

	if (local)
		return leave_local_forward(ctx, egress_ifindex, NAT_TRAFFIC_NAT64);
	return leave_translated(ctx, egress_ifindex, NAT_TRAFFIC_NAT64, NAT_TRAFFIC_OUTBOUND);
}

// ---------------------------------------------------------------------
// Dispatcher.
// ---------------------------------------------------------------------

// forward_slot picks the leaf for a tenant's outbound IPv6 packet: the
// TCP and UDP one, the ICMPv6 Echo one, or the one that translates an ICMPv6
// error the tenant sends about a flow.
static NAT_ALWAYS_INLINE __u32 forward_slot(const struct nat_ip6hdr *ip6, void *data_end, __u32 l4_slot,
					    __u32 echo_slot, __u32 error_slot)
{
	if (ip6->nexthdr != NAT_IPPROTO_ICMPV6)
		return l4_slot;
	return is_icmp6_error((const struct nat_icmphdr *) (ip6 + 1), data_end) ? error_slot : echo_slot;
}

// nat_ingress is the only program attached to the uplink. It reads far enough
// to classify a packet and tail-calls the matching translation leaf. It never
// modifies the packet, so a tail call that cannot be made -- an unpopulated
// prog array during startup -- falls through to XDP_PASS with the packet
// untouched rather than half-translated.
SEC("xdp")
int nat_ingress(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct nat_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return XDP_PASS;

	__u32 cfg_key = 0;
	struct shard_config *cfg = bpf_map_lookup_elem(&shard_config_table, &cfg_key);
	if (!cfg)
		return XDP_PASS;

	// A pair's NAT end carries only its VPC's tenants, bare. Nothing from it
	// may reach the host's stack, which would route a tenant packet outside
	// its VPC: anything this shard does not translate is dropped, except
	// Neighbor Discovery and other link-scoped IPv6, which stays on the pair.
	__u32 in_ifindex = ctx->ingress_ifindex;
	if (bpf_map_lookup_elem(&nat_local_pair, &in_ifindex)) {
		if (eth->h_proto != __builtin_bswap16(NAT_ETH_P_IPV6)) {
			count_local(NAT_LOCAL_STAT_FORWARD_UNCLAIMED);
			return XDP_DROP;
		}
		struct nat_ip6hdr *ip6 = (void *) (eth + 1);
		if ((void *) (ip6 + 1) > data_end) {
			count_local(NAT_LOCAL_STAT_FORWARD_UNCLAIMED);
			return XDP_DROP;
		}
		if (ip6->daddr[0] == 0xff || (ip6->daddr[0] == 0xfe && (ip6->daddr[1] & 0xc0) == 0x80))
			return XDP_PASS;
		if (cfg->serves_v4 && (nat64_prefix_matches(ip6->daddr, cfg->nat64_prefix) ||
				       ((cfg->flags & NAT_SHARD_FLAG_WKP) && wkp_matches(ip6->daddr)))) {
			bpf_tail_call(ctx, &nat_progs, forward_slot(ip6, data_end, NAT_PROG_NAT64_FORWARD,
								    NAT_PROG_NAT64_ICMP_FORWARD,
								    NAT_PROG_NAT64_TENANT_ICMP_ERROR));
		} else if (cfg->serves_v6) {
			bpf_tail_call(ctx, &nat_progs, forward_slot(ip6, data_end, NAT_PROG_NAT66_FORWARD,
								    NAT_PROG_NAT66_ICMP_FORWARD,
								    NAT_PROG_NAT66_TENANT_ICMP_ERROR));
		}
		count_local(NAT_LOCAL_STAT_FORWARD_UNCLAIMED);
		return XDP_DROP;
	}

	// An array map's lookup never misses, so an unconfigured shard reads its
	// all-zero row rather than NULL. Serving no family is what "not configured"
	// looks like, and it has to be tested here: a zero shard_sid still matches
	// every destination whose top 64 bits are zero.
	if (!cfg->serves_v6 && !cfg->serves_v4)
		return XDP_PASS; // not yet configured -- fail open, not claimed

	if (eth->h_proto == __builtin_bswap16(NAT_ETH_P_IPV6)) {
		struct nat_ip6hdr *ip6 = (void *) (eth + 1);
		if ((void *) (ip6 + 1) > data_end)
			return XDP_PASS;

		if (cfg->serves_v6 && addr6_eq(ip6->daddr, cfg->shard_pub_addr6)) {
			bpf_tail_call(ctx, &nat_progs, ip6->nexthdr == NAT_IPPROTO_ICMPV6 ?
						       NAT_PROG_NAT66_ICMP_RETURN : NAT_PROG_NAT66_RETURN);
			return XDP_PASS;
		}

		if (locator_matches(ip6->daddr, cfg->shard_sid) && ip6->nexthdr == NAT_IPPROTO_IPV6) {
			__u32 fcfg_key = 0;
			struct src_filter_config *fcfg = bpf_map_lookup_elem(&nat_src_filter_config, &fcfg_key);
			if (fcfg && fcfg->mode != NAT_SRC_FILTER_OFF) {
				__u32 verdict = src_filter_check(ctx, ip6->saddr, fcfg);
				if (verdict != NAT_SRC_STAT_ALLOWED && verdict != NAT_SRC_STAT_BYPASS_UNPOPULATED &&
				    fcfg->mode == NAT_SRC_FILTER_ENFORCE)
					return XDP_DROP;
			}

			struct nat_ip6hdr *inner = (void *) (ip6 + 1);
			if ((void *) (inner + 1) > data_end) {
				count_drop(DROP_REASON_NAT66_MALFORMED_FORWARD);
				return XDP_DROP;
			}
			// The inner destination, not the outer one, decides the family.
			// A shard not serving IPv4 skips the prefix test entirely.
			if (cfg->serves_v4 && (nat64_prefix_matches(inner->daddr, cfg->nat64_prefix) ||
					       ((cfg->flags & NAT_SHARD_FLAG_WKP) && wkp_matches(inner->daddr)))) {
				bpf_tail_call(ctx, &nat_progs, forward_slot(inner, data_end, NAT_PROG_NAT64_FORWARD,
									    NAT_PROG_NAT64_ICMP_FORWARD,
									    NAT_PROG_NAT64_TENANT_ICMP_ERROR));
				return XDP_PASS;
			}
			bpf_tail_call(ctx, &nat_progs, forward_slot(inner, data_end, NAT_PROG_NAT66_FORWARD,
								    NAT_PROG_NAT66_ICMP_FORWARD,
								    NAT_PROG_NAT66_TENANT_ICMP_ERROR));
			return XDP_PASS;
		}

		// A reply to a dedicated exit address, live or still draining, is this
		// shard's to translate; the leaf finds its session, and drops one for a
		// suspended address. Anything else is the host's.
		if (cfg->serves_v6 && exit_addr_claims6(ip6->daddr)) {
			bpf_tail_call(ctx, &nat_progs, ip6->nexthdr == NAT_IPPROTO_ICMPV6 ?
						       NAT_PROG_NAT66_ICMP_RETURN : NAT_PROG_NAT66_RETURN);
		}

		return XDP_PASS;
	}

	if (cfg->serves_v4 && eth->h_proto == __builtin_bswap16(NAT_ETH_P_IP)) {
		struct nat_iphdr *ip4 = (void *) (eth + 1);
		if ((void *) (ip4 + 1) > data_end)
			return XDP_PASS;
		// The shard's shared address, or a dedicated exit address, live or
		// draining, which the return legs tell apart by the destination.
		if (cfg->shard_pub_addr4 != 0 &&
		    (ip4->daddr == cfg->shard_pub_addr4 || exit_addr_claims((const __u8 *) &ip4->daddr))) {
			__u32 slot = NAT_PROG_NAT64_RETURN;
			if (ip4->protocol == NAT_IPPROTO_ICMP) {
				// A short header goes to the Echo leaf, which counts it.
				struct nat_icmphdr *icmp = (void *) (ip4 + 1);
				slot = NAT_PROG_NAT64_ICMP_RETURN;
				if ((void *) (icmp + 1) <= data_end &&
				    (icmp->type == NAT_ICMP_DEST_UNREACH || icmp->type == NAT_ICMP_TIME_EXCEEDED ||
				     icmp->type == NAT_ICMP_PARAM_PROBLEM))
					slot = NAT_PROG_NAT64_ICMP_ERROR;
			}
			bpf_tail_call(ctx, &nat_progs, slot);
			return XDP_PASS;
		}
	}

	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
