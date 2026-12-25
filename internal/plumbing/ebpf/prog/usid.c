//go:build ignore

// Copyright 2025 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// usid.c implements the TC-BPF ingress datapath for the uFMT 48+16 SRv6 uSID
// carrier format.
//
// Packet path. Every uSID decode lookup is an exact hash match; nothing in
// steps 2 through 6 matches looser than a full /64. The source filter at step
// 2a is the one longest-prefix match on this path:
//
//  1. Parse the outer Ethernet and IPv6 header, bounds-checked. Not IPv6, or
//     too short to parse: TC_ACT_UNSPEC, handed to the next tc filter
//     unmodified.
//  2. Exact-match the destination's top 64 bits, Block and Node-ID read with no
//     shift, against locator_table. No match: TC_ACT_UNSPEC.
//  2a. Source filter, when enabled: the outer source must fall inside an
//     allowed fabric prefix, and the packet must arrive on an uplink that
//     prefix is bound to. A rejected packet is dropped in enforce mode and
//     only counted in audit mode. See src_filter_config_table.
//  3. Read Function from the unmutated packet at its fixed offset.
//  4. Exact-match (Block, Function) against function_table. No match: drop,
//     counted, because step 2 already claimed this packet and passing it
//     through would duplicate-deliver it to the normal stack. A match whose
//     behavior is not End.DT46 is dropped and counted separately rather than
//     falling through: the two Function values are independent service
//     universes, so a DT2 entry reaching the steps below would parse an L2
//     frame as an inner IP packet.
//  5. Read Argument from the unmutated packet at its fixed offset. Argument
//     0x000 is reserved and never registered, so it always misses step 6 and
//     needs no special case.
//  6. Exact-match (Block, Argument) against vrf_table. No match: drop, counted.
//     Per-Argument counters are updated on every match reaching this step.
//     They count packets claimed, not forwarded: a claimed packet can still be
//     dropped by steps 7 through 9, which also bumps that entry's
//     dropped_packets, so packets minus dropped_packets is what left via step
//     9.
//  7. Strip the outer IPv6 header, exposing the inner IPv4 or IPv6 packet.
//  8. bpf_fib_lookup against the resolved Linux VRF table, scoped to that
//     table exactly as the kernel's own End.DT46 does. A route with no valid
//     neighbor entry goes to bpf_redirect_neigh, so the kernel resolves the
//     address instead of the packet being dropped.
//  9. Redirect to the resolved egress interface: bpf_redirect_peer for a veth
//     host-side end, which crosses straight into the peer's namespace, and
//     plain bpf_redirect otherwise. Which one comes from
//     ifindex_egress_kind_table, keyed by the egress interface itself.
//
// This file depends on no libbpf headers. It declares only the helpers it
// calls, using the enum constants from the system's <linux/bpf.h>, and defines
// its own minimal header structs. That keeps the build's only external
// dependency on the kernel headers package and keeps the wire-format
// assumptions visible in one file.
//
// Compiled with CO-RE through BTF. It reads no unstable kernel-internal struct
// fields, so it needs no vmlinux.h: every packet field it touches is stable
// wire-format bytes read through bounds-checked pointer arithmetic.
//
// The ELF license section is a kernel-required declaration that gates which
// helpers the verifier allows. bpf_fib_lookup, called below, is GPL-only, and
// the verifier accepts only a fixed whitelist of strings, which this file's own
// SPDX identifier is not on. Declaring it verbatim makes the program fail to
// load, so "GPL" is declared instead. That section governs helper access and
// says nothing about the licensing of the surrounding project.

#include <linux/bpf.h>

// The fixed-width integer types all come transitively from <linux/bpf.h>; no
// separate include or typedef is needed.

// ---------------------------------------------------------------------
// Minimal BTF-map-definition and section macros (the same idiom used by
// libbpf and every modern eBPF loader, including cilium/ebpf; reproduced
// here directly rather than vendored, since it is a few generic lines with
// no meaningful creative content of its own).
// ---------------------------------------------------------------------

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __array(name, val) typeof(val) *name[]
#define USID_ALWAYS_INLINE inline __attribute__((always_inline))
#define USID_NOINLINE __attribute__((noinline))

// USID_OFFSETOF reproduces offsetof, which is not otherwise available since
// this file includes no headers beyond <linux/bpf.h>.
#define USID_OFFSETOF(type, member) ((__u32) (unsigned long) &((type *) 0)->member)

// USID_BARRIER_VAR makes var opaque to the optimizer at this point, so clang
// cannot fold a later choice between two loaded values back into a choice
// between two pointers. Without CAP_PERFMON the verifier rejects arithmetic
// on a map value pointer whose offset depends on a branch ("tried to add from
// different maps, paths or scalars"). natprog's nat.c carries the same macro
// under its own name.
#define USID_BARRIER_VAR(var) asm volatile("" : "=r"(var) : "0"(var))

// ---------------------------------------------------------------------
// BPF helper function declarations. Only the helpers this program calls
// are declared, using the enum bpf_func_id constants from the system's
// <linux/bpf.h> (BPF_FUNC_map_lookup_elem, etc.) rather than hardcoded
// helper IDs.
// ---------------------------------------------------------------------

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) =
	(void *) BPF_FUNC_map_update_elem;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_delete_elem;

// Called once, unconditionally, at the top of usid_ingress. See its call site
// for why a defensive linearization pass runs before any direct packet read.
static long (*bpf_skb_pull_data)(struct __sk_buff *skb, __u32 len) = (void *) BPF_FUNC_skb_pull_data;

static long (*bpf_skb_adjust_room)(struct __sk_buff *skb, __s32 len_diff, __u32 mode,
				    __u64 flags) = (void *) BPF_FUNC_skb_adjust_room;

// Clears the outer transit VLAN off a decapsulated packet. A helper is needed
// rather than zeroing a field: skb->vlan_tci is not writable from BPF, and the
// tag lives there rather than in packet data whenever the NIC strips it on
// receive. See its call site in step 7.
static long (*bpf_skb_vlan_pop)(struct __sk_buff *skb) = (void *) BPF_FUNC_skb_vlan_pop;

// Used only on the IPv4-inner decap path, to retag skb->protocol. See step 7
// for why a helper is needed rather than a plain assignment.
static long (*bpf_skb_change_proto)(struct __sk_buff *skb, __be16 proto,
				     __u64 flags) = (void *) BPF_FUNC_skb_change_proto;

static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params, __s32 plen,
			       __u32 flags) = (void *) BPF_FUNC_fib_lookup;

// Step 9 calls one of these two, chosen per egress interface through
// ifindex_egress_kind_table: bpf_redirect_peer for a veth attachment, which
// crosses into the peer's namespace, and bpf_redirect for everything else.
static long (*bpf_redirect_peer)(__u32 ifindex, __u64 flags) = (void *) BPF_FUNC_redirect_peer;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *) BPF_FUNC_redirect;

// Step 8's fallback when the FIB lookup resolves the route but finds no valid
// neighbor entry for the next hop. See its call site.
static long (*bpf_redirect_neigh)(__u32 ifindex, struct bpf_redir_neigh *params, int plen,
				  __u64 flags) = (void *) BPF_FUNC_redirect_neigh;

static __u64 (*bpf_ktime_get_ns)(void) = (void *) BPF_FUNC_ktime_get_ns;
static __u64 (*bpf_ktime_get_boot_ns)(void) = (void *) BPF_FUNC_ktime_get_boot_ns;
static __u32 (*bpf_get_prandom_u32)(void) = (void *) BPF_FUNC_get_prandom_u32;

// vip_xlat_table's rewrite is a genuine address and port substitution with no
// checksum-neutral shortcut, so it needs the incremental L4 checksum update any
// stateful NAT uses. Available here because both programs are TC-BPF with a
// real sk_buff, unlike an XDP context, which needs the heavier checksum-diff
// approach.
static long (*bpf_l4_csum_replace)(struct __sk_buff *skb, __u32 offset, __u64 from, __u64 to,
				    __u64 flags) = (void *) BPF_FUNC_l4_csum_replace;
static long (*bpf_l3_csum_replace)(struct __sk_buff *skb, __u32 offset, __u64 from, __u64 to,
				    __u64 flags) = (void *) BPF_FUNC_l3_csum_replace;
static long (*bpf_skb_load_bytes)(const struct __sk_buff *skb, __u32 offset, void *to,
				__u32 len) = (void *) BPF_FUNC_skb_load_bytes;
static long (*bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 offset, const void *from, __u32 len,
				    __u64 flags) = (void *) BPF_FUNC_skb_store_bytes;

// The IPv4-IPv6 translation of an IPv4 VIP's flows swaps the addresses the L4
// checksum's pseudo-header covers, 8 bytes for 32 or back, and passes the
// difference to bpf_l4_csum_replace.
static __s64 (*bpf_csum_diff)(__be32 *from, __u32 from_size, __be32 *to, __u32 to_size,
			      __u32 seed) = (void *) BPF_FUNC_csum_diff;

// send_too_big resizes a packet too big for the fabric into the ICMP error it
// sends back: change_tail cuts it, change_head pushes room at the front.
static long (*bpf_skb_change_tail)(struct __sk_buff *skb, __u32 len, __u64 flags) = (void *) BPF_FUNC_skb_change_tail;
static long (*bpf_skb_change_head)(struct __sk_buff *skb, __u32 len, __u64 flags) = (void *) BPF_FUNC_skb_change_head;

// outer_flow_label clears the skb's hash and recomputes it, so the outer
// header's flow label comes from the inner packet; see outer_flow_label below.
static void (*bpf_set_hash_invalid)(struct __sk_buff *skb) = (void *) BPF_FUNC_set_hash_invalid;
static __u32 (*bpf_get_hash_recalc)(struct __sk_buff *skb) = (void *) BPF_FUNC_get_hash_recalc;

// Two checksum flags reproduced as plain constants, for the same reason as the
// TC verdict and address-family constants below: avoiding a second header
// dependency.
#define USID_BPF_F_PSEUDO_HDR (1U << 4)
#define USID_BPF_F_MARK_MANGLED_0 (1U << 5)

// ---------------------------------------------------------------------
// TC verdicts, reproduced as plain constants to avoid pulling in that header's
// transitive netlink dependencies for three integers.
// ---------------------------------------------------------------------

#define TC_ACT_UNSPEC (-1)
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#define TC_ACT_REDIRECT 7

// ---------------------------------------------------------------------
// Address-family constants. Fixed kernel ABI.
// ---------------------------------------------------------------------

#define USID_AF_INET 2
#define USID_AF_INET6 10

#define USID_ETH_P_IP 0x0800
#define USID_ETH_P_IPV6 0x86DD
#define USID_ETH_P_8021Q 0x8100

// IPv6 Next Header values naming an inner IPv4 or IPv6 packet directly, that
// is, with no extension header between the outer uSID header and the real inner
// packet. Fixed kernel ABI.
#define USID_IPPROTO_IPIP 4
#define USID_IPPROTO_IPV6 41
#define USID_IPPROTO_SERVICE 253

// Transport protocol numbers, needed for the vip_xlat_table lookup. TCP and UDP
// place source and destination port at the same offset, so one struct covers
// both for the fields this file touches.
#define USID_IPPROTO_TCP 6
#define USID_IPPROTO_UDP 17
#define USID_IPPROTO_ICMP 1
#define USID_IPPROTO_AH 51

// ICMPv6, needed to recognize Neighbor Discovery messages regardless of their
// destination address. See usid_egress's NDP carve-out.
#define USID_IPPROTO_ICMPV6 58

// ICMPv6 types that are Neighbor Discovery (RFC 4861): Router Solicitation,
// Router Advertisement, Neighbor Solicitation, Neighbor Advertisement, and
// Redirect. usid_egress must never route any of these into
// egress_route_table, whatever their destination.
#define USID_ICMPV6_TYPE_RS 133
#define USID_ICMPV6_TYPE_REDIRECT 137

// TCP checksum field offset (bytes 16-17 of a TCP header); UDP's is at
// bytes 6-7. Used only by apply_vip_xlat's bpf_l4_csum_replace calls.
#define USID_TCP_CSUM_OFFSET 16
#define USID_UDP_CSUM_OFFSET 6

// USID_EGRESS_HOP_LIMIT is the hop limit usid_egress writes into the outer
// header it pushes. A fixed default rather than a copy of the inner packet's
// own: the outer header only needs to survive the underlay's hop count, not
// mirror whatever budget the original sender chose.
#define USID_EGRESS_HOP_LIMIT 64

// BPF_F_ADJ_ROOM_ENCAP_L3_IPV6 from the kernel's UAPI. It marks the room
// usid_egress opens as an outer IPv6 tunnel header, so a GSO packet the tenant
// handed over is still segmented after encapsulation; without it the kernel
// cannot segment the packet on the uplink and drops it.
#define USID_BPF_F_ADJ_ROOM_ENCAP_L3_IPV6 (1ULL << 2)

// The kernel UAPI flags usid_ingress passes when it strips the outer header.
// FIXED_GSO keeps a merged packet's segment size at what the sender chose;
// without it the kernel grows the segment size by the stripped header length,
// so the forwarded segments no longer match the ones that arrived. The DECAP
// flags name the inner header the packet is left with.
#define USID_BPF_F_ADJ_ROOM_FIXED_GSO (1ULL << 0)
#define USID_BPF_F_ADJ_ROOM_DECAP_L3_IPV4 (1ULL << 7)
#define USID_BPF_F_ADJ_ROOM_DECAP_L3_IPV6 (1ULL << 8)

// Transport header facts the FIB length computation needs: where the TCP data
// offset lives, and the UDP header's fixed size.
#define USID_TCP_DOFF_OFFSET 12
#define USID_TCP_MIN_HDR_LEN 20
#define USID_UDP_HDR_LEN 8

// TCP header and option facts clamp_tcp_mss needs. Options occupy at most 40
// bytes, the space a 4-bit data offset leaves after the 20-byte fixed header.
#define USID_TCP_FLAGS_OFFSET 13
#define USID_TCP_FLAG_SYN 0x02
#define USID_TCP_FLAG_ACK 0x10
#define USID_TCP_MAX_OPTIONS_LEN 40
// How many options clamp_tcp_mss walks before giving up, NOPs included. The
// verifier's cost for the walk grows linearly up to about 20 steps and then
// explodes past its 1M-instruction budget, since it can no longer prune the
// paths through the end-of-options comparison. Sixteen covers every SYN a
// real stack sends: Linux, Windows, macOS and FreeBSD all put MSS first, and
// a full Linux SYN (MSS, SACK permitted, timestamps, NOP, window scale) is five
// steps. A SYN whose MSS sits beyond it goes out unclamped and is counted.
#define USID_TCP_MSS_WALK_LIMIT 16
#define USID_TCPOPT_EOL 0
#define USID_TCPOPT_NOP 1
#define USID_TCPOPT_MSS 2
#define USID_TCPOLEN_MSS 4

// The IPv4 fragment offset, the low 13 bits of frag_off. Nonzero means a
// non-first fragment, which carries no TCP header to read.
#define USID_IPV4_FRAG_OFFSET_MASK 0x1FFF
#define USID_IPV4_MORE_FRAGMENTS 0x2000
#define USID_IPV4_DONT_FRAGMENT 0x4000
#define USID_IPV4_MIN_HDR_LEN 20

// USID_NAT64_WKP_W0 is the first 32 bits of the RFC 6052 well-known prefix,
// 64:ff9b::/96, in host order; the next 64 bits are zero. An IPv4 VIP's
// backend sees each IPv4 client as 64:ff9b::<client address>.
#define USID_NAT64_WKP_W0 0x0064FF9B

// The outcomes of vip_siit_ingress and vip_siit_egress. Only the failure
// leaves the packet changed.
#define USID_SIIT_TRANSLATED 1
#define USID_SIIT_PASS 0
// USID_SIIT_ICMP is vip_siit_ingress's answer for an unfragmented ICMPv4
// packet, unchanged, which its caller hands to vip_siit_icmp_ingress. The
// caller makes that call, not vip_siit_ingress, because the BPF stack cannot
// hold all three frames at once.
#define USID_SIIT_ICMP 2
#define USID_SIIT_FAILED (-1)
#define USID_SIIT_FRAGMENT (-2)
#define USID_SIIT_UDP_NO_CHECKSUM (-3)
#define USID_SIIT_IPV4_BACKEND (-4)
#define USID_SIIT_TTL_EXCEEDED (-5)

// IPv6 next-header values that are extension headers, which clamp_tcp_mss
// does not walk. Counted rather than silently skipped, so a tenant whose SYNs
// carry one shows up as unclamped instead of as mysteriously slow transfers.
#define USID_IPPROTO_HOPOPTS 0
#define USID_IPPROTO_ROUTING 43
#define USID_IPPROTO_FRAGMENT 44
#define USID_IPPROTO_DSTOPTS 60

// GSO_BY_FRAGS, a segment size that means "each fragment is one segment". Such
// a packet has no single segment length to check.
#define USID_GSO_BY_FRAGS 0xFFFF

// USID_L3_OFFSET is the fixed byte offset of the IPv6 header from skb->data, a
// compile-time constant.
//
// apply_vip_xlat's offset arguments must be constant-derived like this rather
// than computed by pointer subtraction. bpf_skb_store_bytes invalidates the
// verifier's tracked bounds on every previously derived packet pointer, and a
// scalar produced by subtracting two packet pointers loses precise range
// tracking across that boundary, which then fails the bounds check on the next
// dereference after the call.
#define USID_L3_OFFSET (sizeof(struct usid_ethhdr))

// ---------------------------------------------------------------------
// Minimal, self-contained header structs, byte-exact to the wire formats.
// Hand-rolled so this file has exactly one external header dependency.
// ---------------------------------------------------------------------

struct usid_ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__be16 h_proto;
} __attribute__((packed));

// struct usid_ip6hdr is deliberately not the kernel's bitfield-based ipv6hdr,
// whose version and traffic-class layout is endian-dependent. This program
// never reads those fields, so vtc_flow stays an opaque 4-byte blob.
struct usid_ip6hdr {
	__u8 vtc_flow[4];
	__be16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
} __attribute__((packed));

// outer_flow_label returns the flow label for the outer header about to wrap
// skb's packet, read before the header is pushed (RFC 6438). Without it every
// flow between two nodes shares one outer address pair and a zero label, and
// a fabric hash sends all of it down one link.
//
// The label is the low 20 bits of the kernel's flow-dissector hash of the
// inner packet's headers. For IPv4, and for IPv6 with a zero flow label, that
// is the addresses, protocol and ports, or addresses and protocol when there
// are no ports. For IPv6 with a nonzero label the dissector stops at the label
// and hashes addresses, protocol and that label instead of the ports. A Linux
// socket derives its IPv6 label from sk_txhash, which TCP re-randomizes after
// a retransmission timeout, so such a flow's outer label changes when its
// inner one does, the same path move the sender asked of the fabric.
//
// The stored hash is cleared first so the label depends only on the packet's
// headers. A pod socket's skb otherwise carries sk_txhash itself, and an
// IPv4 flow would move after every retransmission timeout. The hash this leaves
// on the skb is the inner flow's, which later picks the uplink's transmit
// queue.
//
// A zero label means "no label" (RFC 6437), so a hash whose low bits are zero
// becomes 1.
static USID_ALWAYS_INLINE __u32 outer_flow_label(struct __sk_buff *skb)
{
	bpf_set_hash_invalid(skb);
	__u32 label = bpf_get_hash_recalc(skb) & 0xFFFFF;
	return label ? label : 1;
}

// write_outer_vtc_flow writes version 6, traffic class 0 and label into an
// outer header's first 4 bytes.
static USID_ALWAYS_INLINE void write_outer_vtc_flow(__u8 vtc_flow[4], __u32 label)
{
	vtc_flow[0] = 0x60;
	vtc_flow[1] = (__u8) ((label >> 16) & 0x0F);
	vtc_flow[2] = (__u8) (label >> 8);
	vtc_flow[3] = (__u8) label;
}

// struct usid_l4ports mirrors the first 4 bytes a TCP and a UDP header share,
// the source and destination ports, which are the only L4 fields the rewrite
// touches directly. The checksum is updated through a helper rather than as a
// struct field, since its offset differs between the two protocols.
struct usid_l4ports {
	__be16 source;
	__be16 dest;
} __attribute__((packed));

// struct usid_icmp6hdr covers only the one field usid_egress's NDP carve-out
// needs, the message type. Code and checksum are read by nothing here.
struct usid_icmp6hdr {
	__u8 type;
	__u8 code;
	__be16 checksum;
} __attribute__((packed));

struct usid_iphdr {
	__u8 ver_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u8 saddr[4];
	__u8 daddr[4];
} __attribute__((packed));

// ---------------------------------------------------------------------
// Map value types.
// ---------------------------------------------------------------------

// struct locator_value is locator_table's value. generation is 64-bit because
// userspace stamps it with a nanosecond-resolution monotonic reading, which
// overflows 32 bits in seconds. This program never reads it: the lookup only
// tests the returned pointer for a match.
struct locator_value {
	__u64 generation;
};

// struct function_value is function_table's value. End.DT46 is the only
// behavior this program implements; End.DT2 is reserved for a future L2 path.
// Step 4 reads this field only to reject anything that is not End.DT46.
enum function_behavior {
	BEHAVIOR_END_DT46 = 1,
	BEHAVIOR_END_DT2 = 2,
};

struct function_value {
	__u32 behavior;
};

// enum egress_kind selects which redirect helper step 9 uses for a resolved
// egress interface. EGRESS_KIND_VETH uses bpf_redirect_peer; EGRESS_KIND_TAP
// uses plain bpf_redirect, since a tap device never has a namespace-crossing
// peer.
enum egress_kind {
	EGRESS_KIND_VETH = 0,
	EGRESS_KIND_TAP = 1,
};

// struct vrf_value is vrf_table's value: the Linux VRF table ID this Argument
// resolves to, per-Argument counters, a legacy egress_kind, and a generation.
//
// generation is written only by userspace, at registration time, and never read
// here. It lets the GC sweep tell "existed before this sweep's snapshot" from
// "registered after", so a registration landing mid-sweep is never reaped.
//
// bytes is bumped by skb->len as read at step 6, before the strip, so it counts
// the whole tunneled frame including the outer header and Ethernet, not the
// inner payload that reaches the egress interface.
//
// dropped_packets counts packets that matched this entry, bumping packets, but
// were then dropped by steps 7 through 9 rather than forwarded. packets alone
// is a claimed count, and packets minus dropped_packets is what actually left.
// Without it, a VRF dropping everything still shows healthy per-Argument
// counters, since drop_reasons has no Block or Argument dimension.
//
// egress_kind is no longer read here. It is still written, because a datapath
// rolled back to an older build reads it, but step 9 cannot use it: this entry
// is shared by every attachment on one VPC and node, and one VPC can hold both
// tap and veth attachments. See ifindex_egress_kind_table.
//
// egress_kind occupies what was an alignment pad, and generation and
// dropped_packets are placed last, so every other field keeps its offset.
struct vrf_value {
	__u32 vrf_table_id;
	__u32 egress_kind;
	__u64 packets;
	__u64 bytes;
	__u64 last_seen_ns;
	__u64 generation;
	__u64 dropped_packets;
};

// struct vpc_attribution_value is vpc_attribution_table's value: the
// VPC/VPCAttachment identity for this (Block, Argument), stored purely for
// userspace's byte-accounting attribution
// (datum-cloud/enhancements#878). Wholly inert to the forwarding path:
// usid_ingress and usid_egress never look this map up, so a schema change
// here can never touch a live packet's verdict.
//
// vpc and vpc_attachment are the decoded numeric form of the base62
// identifiers registerEBPFDatapath already carries at CNI ADD time (48-bit
// VPC, 16-bit VPCAttachment; see docs/cni/conflist-reference.md), stored
// fixed-width rather than as strings, since a BPF map value must be fixed
// size.
//
// generation follows the same convention as vrf_value's own field: written
// only by userspace at registration time, compared against a Reconcile
// sweep's cutoff to tell "existed before this sweep" from "registered
// after".
//
// vrf_interface is the name of the VPC's VRF device on this node, NUL
// padded to IFNAMSIZ (16), so a map dump and the per-VRF metrics name the
// kernel interface the counters belong to.
struct vpc_attribution_value {
	__u64 vpc;
	__u32 vpc_attachment;
	__u64 generation;
	__u8 vrf_interface[16];
};

// struct vrf_direction_counter is one direction's traffic for one VRF.
//
// packets and bytes count a packet once, when the program has committed to
// forwarding it: its redirect succeeded, or, for same-node delivery, it was
// handed to the kernel's VRF routing toward a local attachment. bytes is the
// tenant packet's own length, its IPv4 or IPv6 header and payload, without
// the Ethernet header or any SRv6 outer header, so the two directions measure
// the same thing. A GSO or GRO super-packet counts as one packet carrying all
// of its bytes.
//
// dropped_packets counts the packets dropped after the VRF was resolved, at
// the same points count_claimed_drop bumps vrf_value's own dropped_packets,
// split by the direction the packet was travelling. usid_service_egress's
// drops and a failed public-uplink redirect are counted in drop_reasons only.
struct vrf_direction_counter {
	__u64 packets;
	__u64 bytes;
	__u64 dropped_packets;
};

// struct vrf_traffic_value is vrf_traffic_counters' value: one VRF's
// traffic in each direction. ingress is SRv6 traffic usid_ingress
// decapsulated into the VRF, plus same-node traffic delivered to one of its
// attachments. egress is tenant traffic leaving the VRF through usid_egress
// or usid_service_egress, encapsulated onto the fabric, sent to an egress
// shard, sent unencapsulated out the public uplink, or delivered to another
// attachment on this node.
struct vrf_traffic_value {
	struct vrf_direction_counter ingress;
	struct vrf_direction_counter egress;
};

enum vrf_direction {
	VRF_DIRECTION_INGRESS = 0,
	VRF_DIRECTION_EGRESS = 1,
};

// ---------------------------------------------------------------------
// Per-VRF stateless NPTv6 and the VIP-boundary substitution. Both are consulted
// from two places: usid_ingress, inbound, after the strip and before the FIB
// lookup, using the (block, argument) steps 2 through 6 already resolved; and
// usid_egress, outbound, on a tenant's not-yet-encapsulated reply, intercepted
// per attachment. See usid_egress's header comment for why that attach point is
// the only one that can resolve the sending VRF unambiguously.
// ---------------------------------------------------------------------

// struct ifindex_vrf_value is ifindex_vrf_table's value: the (Block, Argument)
// the attachment on this ifindex belongs to. usid_egress runs on plain,
// not-yet-encapsulated traffic and has no outer destination to decode them
// from, so they are written once per attachment at CNI ADD time, keyed by that
// attachment's host-side ifindex, and removed at DEL.
struct ifindex_vrf_value {
	__u64 block;
	__u16 argument;
};

// struct nptv6_value is nptv6_table's value: one VRF's RFC 6296 mapping. The
// prefixes are zero-padded beyond prefix_len, as the control-plane side
// assumes. adjustment is the precomputed RFC 6296 value, in host-endian layout
// like every other non-wire field here, since it is never copied onto the
// wire.
struct nptv6_value {
	__u8 ula_prefix[16];
	__u8 public_prefix[16];
	__u8 prefix_len;
	__u16 adjustment;
};

// struct vip_xlat_key keys vip_xlat_table. block and argument identify the
// tenant VRF, kept as separate fields rather than pre-folded because a struct
// key has room to carry proto and port as well.
//
// port's meaning is direction-dependent: the ingress lookup keys on the
// packet's destination port, the VIP port a client dialed, and the egress
// lookup on its source port, the backend's real port. Each binding writes one
// row under each key.
//
// addr is direction-dependent the same way: the ingress lookup keys on the
// packet's destination address, the VIP, and the egress lookup on its source
// address, the backend's real address. Each binding gets its own rows keyed by
// its address and port. Both lookups run before NPTv6, so addr is always the
// untranslated address.
//
// An IPv4 VIP's rows serve an IPv6 backend through stateless translation
// (vip_siit_ingress, vip_siit_egress). Its ingress row keys on the VIP in
// IPv4-mapped form (::ffff:a.b.c.d), built from the IPv4 header, and rewrites
// to the backend's IPv6 address and port. Its egress row has the direction
// USID_VIP_XLAT_DIR_EGRESS_XLAT, keys on the backend's IPv6 address and port
// like an IPv6 VIP's egress row, and rewrites to the IPv4-mapped VIP and its
// port. usid_egress looks it up only for a reply to 64:ff9b::/96, where the
// translated client addresses live, so one backend socket can serve an IPv4
// VIP and an IPv6 VIP without their egress rows colliding. The IPv6 lookups
// skip an IPv4-mapped address, so an IPv6 packet never takes an IPv4 VIP's
// ingress row.
//
// direction disambiguates those two rows when their ports coincide, which is
// ordinary rather than rare: a binding keeping port 80 on both sides would
// otherwise collapse them into one entry, and registering the second would
// silently overwrite the first, leaving traffic correctly matched at the edge
// and undeliverable at the backend. usid_ingress always builds its key with the
// ingress direction and usid_egress with the egress one.
//
// slot names which backend of a VIP the row belongs to, so several backends of
// one VIP can share a node and VRF. galactic-gateway's Maglev picks a backend
// and writes that backend's slot into bits 81-96 of the uSID it encapsulates
// toward, and usid_ingress reads it back from the outer destination for the
// ingress lookup. Egress rows always carry slot 0: a reply's source address and
// port already identify its backend. slot sits where an always-zero pad field
// used to, so the key keeps its 32-byte size and layout.
#define USID_VIP_XLAT_DIR_INGRESS 0
#define USID_VIP_XLAT_DIR_EGRESS 1
#define USID_VIP_XLAT_DIR_EGRESS_XLAT 2

struct vip_xlat_key {
	__u64 block;
	__u16 argument;
	__u8 proto;
	__u8 direction;
	__be16 port;
	__u16 slot;
	__u8 addr[16];
};

// struct vip_xlat_value is vip_xlat_table's value. Unlike nptv6_value this is a
// genuine substitution with no reserved bits to absorb a checksum-neutral
// adjustment into, so applying it needs an incremental checksum update rather
// than a plain add or subtract. addr and port are stored in wire byte order,
// since both are copied and diffed directly against packet bytes.
struct vip_xlat_value {
	__u8 addr[16];
	__be16 port;
};

#define USID_VIP_MAX_RANGES 16
struct vip_xlat_range {
	__u16 start;
	__u16 end;
	struct vip_xlat_value rewrite;
};
struct vip_xlat_range_value {
	__u32 count;
	struct vip_xlat_range ranges[USID_VIP_MAX_RANGES];
	__u64 generation;
};

// ---------------------------------------------------------------------
// TC-BPF egress-routing extension: an in-program header push replacing kernel
// SEG6 lwtunnel encapsulation, which reuses one dst_cache per route across its
// input and output resolution paths and returns a stale cached result once
// those contexts differ, as they do under per-tenant VRFs.
//
// A plain tunnel-header prepend, not a general SRH pusher: every call site
// installs exactly one segment, and the reduced encap mode already omits the
// SRH for that case, which is the shape usid_ingress's decap side requires.
// ---------------------------------------------------------------------

// struct egress_route_key is egress_route_table's LPM trie key.
//
// Keyed on the Linux VRF table ID rather than (block, argument): every Go-side
// caller already holds the table ID, that being the identity BGP path
// processing and shard resolution are scoped by, and none of them resolves a
// uSID identity at all. This program has no direct route from its own
// per-attachment identity to a table ID either, so it takes one extra vrf_table
// lookup rather than teaching a second, redundant identity scheme to two maps.
//
// family separates an IPv4 prefix from an IPv6 one whose leading bytes
// coincide, for instance a zero-extended IPv4 /24 against an IPv6 prefix with
// the same first four bytes. It sits inside the matched region and is always
// matched in full, so two entries can compare equal on address bits only once
// table_id and family already match exactly.
//
// prefixlen is in bits, per the trie's convention: at least 40 for the fixed
// table_id and family portion, up to 168 for a full IPv6 host route or 72 for a
// full IPv4 one.
//
// Packed, unlike the structs above. A trie compares only the first prefixlen
// bits, so trailing padding could not affect a lookup either way, but packing
// makes the byte layout this comment's bit offsets depend on unambiguous rather
// than incidental.
struct egress_route_key {
	__u32 prefixlen;
	__u32 table_id;
	__u8 family;
	__u8 addr[16];
} __attribute__((packed));

// The two values egress_route_key.family takes. Deliberately not the kernel's
// real address-family constants, which are sized and spaced for a different
// purpose: this field only disambiguates two prefixes within this map and names
// no address family to any kernel API.
#define USID_EGRESS_ROUTE_FAMILY_INET6 0
#define USID_EGRESS_ROUTE_FAMILY_INET4 1

// struct egress_route_value is egress_route_table's value: the SID to
// encapsulate toward, plus the precomputed link and L2 information needed to
// deliver that encapsulated packet.
//
// The link and L2 information is resolved by the Go control plane at
// registration time rather than by a per-packet bpf_fib_lookup here. That would
// be simpler and self-healing, but it does not work: a lookup from this
// program's attach point, the tenant's VRF-enslaved veth, unconditionally
// returns BPF_FIB_LKUP_RET_BLACKHOLE for a main-table destination that resolves
// fine outside BPF. With and without the direct and table-ID flags, and with
// fib_params.ifindex set to both skb->ifindex and a neutral non-enslaved index,
// all four combinations blackhole identically. That is the kernel's VRF and
// l3mdev isolation boundary asserting itself against the attaching skb's real
// device, independent of any lookup parameter.
//
// link_ifindex == 0 is a reserved sentinel meaning local pass-through: the
// entry exists only to win the longest-prefix lookup over a shorter one, in
// practice a VRF's ::/0 NAT66 default, and not to encapsulate anything.
// usid_egress checks for it and defers to the kernel before doing any encap
// work, as it already does for multicast and link-local destinations. 0 is
// never a legitimate ifindex, so it collides with no real registration.
//
// Such an entry is installed for every attachment's IPAM-assigned prefix at CNI
// ADD time. Without it, two attachments sharing a VRF on one node have the
// connected route between them hijacked by the ::/0 default, the same shape as
// the multicast carve-out below but for ordinary unicast peers. galactic-edge
// installs one for each edge attachment's address and each prefix of a route
// the attachment holds, for the same reason. A
// pass-through entry's sid is never read here; its first byte names the
// writer that owns the entry (egressroutemap.PassThroughOwner).
struct egress_route_value {
	__u8 sid[16];
	__u32 link_ifindex;
	__u8 dmac[6];
	__u8 smac[6];
} __attribute__((packed));

// ---------------------------------------------------------------------
// ECMP groups: one tenant route toward several SIDs.
//
// Several nodes can advertise one prefix into a VPC, each with its own SID.
// galactic-router then writes the route as an ECMP sentinel: an
// egress_route_table entry whose link_ifindex is USID_EGRESS_ECMP_SENTINEL and
// whose sid carries, in its first four bytes in host byte order, the ID of an
// egress_ecmp_groups entry. usid_egress picks one of that group's paths per
// flow, by a hash of the 5-tuple and the VRF table ID, and encapsulates toward
// it exactly as toward an ordinary entry.
//
// A group is never written once published. galactic-router writes a new group
// under a fresh ID, points the route at it in one update, and then deletes the
// old one, so a packet sees either the old path set or the new one. The map is
// BPF_F_NO_PREALLOC, so a deleted group is freed only after every program
// still reading it has finished.
//
// owner is the route the group was written for. A lookup in egress_route_table
// can answer with a shorter prefix's entry, so the control plane checks owner
// before it frees a group, and the datapath never reads it.
//
// The sentinel cannot collide with a real registration: no interface has
// ifindex 0xFFFFFFFE.
// ---------------------------------------------------------------------

#define USID_EGRESS_ECMP_SENTINEL 0xFFFFFFFEu

// USID_EGRESS_ECMP_MAX_PATHS is a power of two so a path index can be masked
// into range for the verifier.
#define USID_EGRESS_ECMP_MAX_PATHS 8

struct egress_ecmp_group_value {
	__u32 count;
	struct egress_route_key owner;
	struct egress_route_value paths[USID_EGRESS_ECMP_MAX_PATHS];
} __attribute__((packed));

// ---------------------------------------------------------------------
// Egress shard groups: active/active egress across a cluster's shards.
//
// An egress_route_table entry whose link_ifindex is
// USID_EGRESS_GROUP_SENTINEL does not name one shard. It names a shard group,
// and usid_egress picks a member per packet: from a pin in egress_shard_pin
// when the tenant address already has a live one, and otherwise from the
// group's Maglev table, indexed by a hash of the tenant's source. Every compute
// node builds the same table from the same member set. The hash includes the
// node-local VRF table ID, so a given tenant address keeps one shard, and one
// public address, on the node it lives on: the paired pooling RFC 4787 REQ-2
// asks for. The same address on another node may land elsewhere.
//
// A group serves one translation class: NAT66 (the ::/0 route) or NAT64
// toward one prefix (that prefix's route). Its members are only the shards
// that can translate that class, so a packet can never be placed on a shard
// that would drop it for want of an address family or a prefix.
//
// The sentinel value's sid carries the group ID in its first four bytes, in
// host byte order, and the tenant's Argument in the low 12 bits of bytes 8 and
// 9, exactly where a shard SID carries it. Every other byte is zero. The
// datapath completes the chosen shard's base SID with it, the same splice it
// already does for the outer source.
//
// Like link_ifindex == 0 for pass-through, the sentinel can never collide with
// a real registration: no interface has ifindex 0xFFFFFFFF.
//
// Publication. A group is one immutable snapshot: its Maglev table and every
// member's SID, next hop, flags and slot generation in a single value, held in
// a one-entry inner array map. galactic-cni builds a new inner map for every
// change and swaps it into egress_shard_groups, an ARRAY_OF_MAPS, in one
// update. The swap replaces an RCU-protected pointer, so a packet sees either
// the old snapshot or the new one, never a mix; and the kernel frees the old
// inner map only after every program that could still be reading it has
// finished. No published snapshot is ever written again. An ordinary ARRAY
// value, by contrast, is updated in place, so a packet reading it during an
// update can see half of each record.
//
// None of this changes a map that predates it, so a node upgrading keeps every
// pinned row it already has (see attach.Load).
// ---------------------------------------------------------------------

#define USID_EGRESS_GROUP_SENTINEL 0xFFFFFFFFu

// USID_EGRESS_MAX_GROUPS bounds the group ID: one NAT66 group and up to three
// NAT64 prefixes.
#define USID_EGRESS_MAX_GROUPS 4

// USID_EGRESS_MAX_SHARDS is a power of two so a shard index read out of a map
// value can be masked into range for the verifier, as the gateway does with
// EDGE_MAX_BACKENDS.
#define USID_EGRESS_MAX_SHARDS 32

// USID_EGRESS_MAGLEV_SIZE is prime, as Maglev requires, and the gateway's
// table size. 1021 slots keep the disruption bound for up to ten shards.
#define USID_EGRESS_MAGLEV_SIZE 1021

// USID_EGRESS_SHARD_NONE marks a Maglev slot with no shard, which a table built
// from an empty member set is made of.
#define USID_EGRESS_SHARD_NONE 0xFF

// egress_shard_group_value.flags.
//
// ENABLED is set while the group may carry traffic. A sentinel pointing at a
// group that is missing or not enabled drops rather than guessing.
//
// HASH_FLOW selects the 5-tuple hash, which spreads one heavy tenant address
// over every shard at the cost of paired pooling. Unset is the source-address
// hash.
//
// CLOSING is control-plane state the datapath ignores: the cluster is moving
// back to ordered mode, so CNI ADD writes no new sentinel, while sentinels
// already written keep forwarding until galactic-cni has moved every one of
// them off the group.
//
// PREFER_LOCAL is control-plane state the datapath ignores: galactic-cni built
// this local view with the local member on every Maglev slot. SOLE_SHARD is
// control-plane state too: the cluster's only EgressShard runs on this node,
// which CNI ADD reads to name a group whose only member is local.
#define USID_EGRESS_GROUP_ENABLED (1u << 0)
#define USID_EGRESS_GROUP_HASH_FLOW (1u << 1)
#define USID_EGRESS_GROUP_CLOSING (1u << 2)
#define USID_EGRESS_GROUP_PREFER_LOCAL (1u << 3)
#define USID_EGRESS_GROUP_SOLE_SHARD (1u << 4)

// egress_shard_group_value.class_kind: the translation the group serves.
#define USID_EGRESS_CLASS_NAT66 1
#define USID_EGRESS_CLASS_NAT64 2

// egress_shard_member.flags.
//
// ALIVE means the shard's SID resolved to an uplink neighbor when the snapshot
// was built. Only an alive shard is encapsulated toward, whether chosen by a
// pin or by the Maglev table.
//
// DRAINING means the shard takes no new tenant addresses: it is absent from the
// Maglev table but keeps serving the pins it already holds.
//
// LOCAL means the shard runs on this node. The control plane sets it for the
// metrics alone and never sets ALIVE with it, so the datapath ignores it.
//
// STANDBY marks a NAT64 standby shard, and HELD one the control plane is
// keeping out of the class because a sibling without STANDBY is alive. Both
// are for the metrics alone: the control plane never sets ALIVE with HELD, so
// a held shard is absent from the Maglev table and its pins are stale.
#define USID_EGRESS_SHARD_ALIVE (1u << 0)
#define USID_EGRESS_SHARD_DRAINING (1u << 1)
#define USID_EGRESS_SHARD_LOCAL (1u << 2)
#define USID_EGRESS_SHARD_STANDBY (1u << 3)
#define USID_EGRESS_SHARD_HELD (1u << 4)

// struct egress_shard_member is one group member, with the link and L2
// addresses resolved ahead of time for the same reason egress_route_value
// carries them. sid is the shard's base SID, with no tenant Argument.
//
// generation identifies the shard's tenure of this slot. It is allocated from
// the group's next_slot_generation when a shard takes the slot, never reused,
// and never zero for an occupied slot. A pin records it, and is honoured only
// while the slot still carries the same value, so a slot handed to a new shard
// cannot inherit the old one's pins.
struct egress_shard_member {
	__u8 sid[16];
	__u32 link_ifindex;
	__u8 dmac[6];
	__u8 smac[6];
	__u32 flags;
	__u32 generation;
};

// struct egress_shard_group_value is one group snapshot, the only value of an
// egress_shard_groups inner map.
//
// candidates counts the shards eligible for the group's class and active the
// ones the Maglev table spreads new tenants across; a draining or unreachable
// shard is a candidate that is not active. ineligible counts the cluster's
// shards that cannot translate this class. CNI ADD and the metrics read these;
// the datapath does not: a slot holding USID_EGRESS_SHARD_NONE is its empty
// signal.
//
// pin_idle_sec is how long a pin outlives its last packet. Zero turns pins
// off, leaving selection to the Maglev table alone.
//
// generation counts publications, for observability. next_slot_generation is
// the next member generation to hand out; it only grows, and survives
// disabling and re-enabling the group.
struct egress_shard_group_value {
	__u32 flags;
	__u32 generation;
	__u32 next_slot_generation;
	__u16 candidates;
	__u16 active;
	__u16 ineligible;
	__u8 class_kind;
	__u8 pad0;
	__u32 pin_idle_sec;
	__u8 class_prefix[16];
	__u8 maglev[USID_EGRESS_MAGLEV_SIZE];
	__u8 pad1[3];
	struct egress_shard_member shards[USID_EGRESS_MAX_SHARDS];
};

// struct egress_shard_pin_key is both the input to the shard hash and
// egress_shard_pin's key. In source-hash mode only table_id, family and saddr
// are set, so every flow from one tenant address shares one pin. In flow-hash
// mode protocol, the ports and daddr are set too; the ports stay zero for a
// fragment, so every fragment of a datagram, the first included, hashes alike.
struct egress_shard_pin_key {
	__u32 table_id;
	__u8 family;
	__u8 protocol;
	__u8 group;
	__u8 pad;
	__be16 sport;
	__be16 dport;
	__u8 saddr[16];
	__u8 daddr[16];
};

// struct egress_shard_pin_value records which slot a tenant address was sent
// to, the slot's generation at the time, and when the pin last carried a
// packet, on bpf_ktime_get_boot_ns's clock.
struct egress_shard_pin_value {
	__u64 last_seen_ns;
	__u32 generation;
	__u8 shard;
	__u8 pad[3];
};

// struct egress_shard_counter is one shard slot's packet and byte count, per
// CPU, for the share each shard carries.
struct egress_shard_counter {
	__u64 packets;
	__u64 bytes;
};

// struct egress_shard_scratch_value holds what resolve_egress_group builds for
// one packet: the pin key it hashes and looks up, and the route it resolves
// the sentinel to, which usid_egress then encapsulates from exactly as it does
// from an ordinary egress_route_table entry. Per CPU, for the same reason as
// vip_xlat_key_scratch: neither fits on the stack alongside send_too_big's.
struct egress_shard_scratch_value {
	struct egress_shard_pin_key key;
	struct egress_route_value route;
};

// enum egress_shard_stat indexes egress_shard_stats. Its own map rather than
// drop_reasons slots, for the reason mss_clamp_stats is.
enum egress_shard_stat {
	// A sentinel named a group that is disabled, missing or has no shard in
	// the slot its hash chose. The packet is dropped: failing open would send
	// it untranslated into the node's main table.
	EGRESS_SHARD_STAT_GROUP_EMPTY = 0,
	// A pin named a shard that is no longer alive in that slot, or has idled
	// out. The packet was re-placed by the Maglev table.
	EGRESS_SHARD_STAT_PIN_STALE = 1,
	// The packet followed a live pin.
	EGRESS_SHARD_STAT_PIN_HIT = 2,
	// The packet was placed by the Maglev table.
	EGRESS_SHARD_STAT_MAGLEV = 3,
	// The Maglev slot named a shard that is not alive. Dropped: the installer
	// has not rebuilt the table since the shard went away.
	EGRESS_SHARD_STAT_SHARD_DEAD = 4,
	// Reading the tenant's addresses out of the packet failed. Dropped.
	EGRESS_SHARD_STAT_PARSE_FAILED = 5,
	// The packet was placed on this node's own shard, from the group's local
	// view, and handed on unencapsulated for the Local module's tc program
	// to send into the VPC's service-internal veth pair.
	EGRESS_SHARD_STAT_LOCAL = 6,
	// The packet came from a workload that holds a dedicated-egress rule and
	// was placed on that workload's own shard by egress_dedicated_place,
	// whatever the group or the ordered route would have chosen.
	EGRESS_SHARD_STAT_DEDICATED = 7,
	__EGRESS_SHARD_STAT_COUNT,
};

// egress_shard_stats is sized above __EGRESS_SHARD_STAT_COUNT, as
// mss_clamp_stats is.
#define USID_EGRESS_SHARD_STATS_SLOTS 16

// service_route_key scopes a private-service address to the exact consumer
// attachment that policy selected. Using the ingress ifindex instead of the
// shared VRF table prevents one selected attachment from granting every other
// attachment in that VPC access to the service.
struct service_route_key {
	__u32 ingress_ifindex;
	__u8 family;
	__u8 protocol;
	__be16 port;
	__u8 addr[16];
} __attribute__((packed));

struct service_route_value {
	__u32 target_ifindex;
	__u8 mode;
	__u8 pad[3];
	__u64 consumer_token;
	__u64 producer_token;
	__u8 grant_id[16];
	__u8 target_sid[16];
	__u8 backend_addr[16];
	__u64 authorization_deadline_ns;
	__s64 authorization_valid_until_ns;
};

#define SERVICE_ROUTE_MODE_LOCAL 1
#define SERVICE_ROUTE_MODE_REMOTE 2
// A LocalSet route delivers to one of the producers its
// service_producer_set_table row lists; its target_ifindex and producer_token
// are zero.
#define SERVICE_ROUTE_MODE_LOCAL_SET 3
#define SERVICE_PRODUCER_SET_MAX 16
#define SERVICE_TUNNEL_VERSION 1
#define SERVICE_TUNNEL_REQUEST 1
#define SERVICE_TUNNEL_REPLY 2
#define SERVICE_MARKER_REQUEST 1
#define SERVICE_MARKER_REPLY 2

struct service_tunnel_header {
	__u8 version;
	__u8 inner_nexthdr;
	__u8 direction;
	__u8 reserved;
	__u8 grant_id[16];
	__u8 frontend_addr[16];
} __attribute__((packed));

// service_access_key authorizes one transport endpoint on one consumer
// attachment.
// Address is always the ServiceEndpoint's exact IP, not a prefix. Port is in
// network byte order, matching the packet header read in usid_egress.
struct service_access_key {
	__u32 ingress_ifindex;
	__u8 family;
	__u8 protocol;
	__be16 port;
	__u8 addr[16];
} __attribute__((packed));

struct service_access_value {
	__u64 attachment_token;
	__u8 marker_directions;
	__u8 pad[7];
};

// service_deny_table is deliberately a small, stable ABI independent of the
// forwarding route/access value layouts. It survives an incompatible policy
// map replacement and keeps known service addresses fail closed until the
// controller has rebuilt and finalized the new generation.
struct service_deny_key {
	__u32 ingress_ifindex;
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
} __attribute__((packed));

struct service_deny_value {
	__u64 attachment_token;
	__u8 directions;
	__u8 pad[7];
};

// service_reverse_key is the exact producer reply tuple. A row is created only
// after an authorized consumer packet is observed, so producer-originated
// traffic has no route back into the consumer attachment.
struct service_reverse_key {
	__u32 ingress_ifindex;
	__u8 family;
	__u8 protocol;
	__be16 source_port;
	__be16 dest_port;
	__u8 pad[2];
	__u8 source_addr[16];
	__u8 dest_addr[16];
} __attribute__((packed));

struct service_reverse_value {
	__u32 consumer_ifindex;
	__u8 mode;
	__u8 pad[3];
	__u64 consumer_token;
	__u64 producer_token;
	__u8 grant_id[16];
	__u8 return_sid[16];
	__u8 frontend_addr[16];
	__u64 last_seen_ns;
};

// service_producer_member is one producer of a LocalSet route, fenced by its
// attachment identity token like a single-target route's producer.
struct service_producer_member {
	__u32 ifindex;
	__u8 pad[4];
	__u64 token;
};

// service_producer_set_value lists a LocalSet route's producers. eligible
// holds, in its first eligible_count bytes, the indexes into members of the
// producers that take new flows. A member left out of eligible drains: its
// pinned TCP flows and its replies still pass.
struct service_producer_set_value {
	__u32 count;
	__u32 eligible_count;
	__u8 eligible[SERVICE_PRODUCER_SET_MAX];
	struct service_producer_member members[SERVICE_PRODUCER_SET_MAX];
};

// service_flow_value pins one consumer TCP flow, keyed by its forward tuple as
// a service_reverse_key on the consumer interface, to the producer of a
// LocalSet route that took its first packet.
struct service_flow_value {
	__u32 producer_ifindex;
	__u8 pad[4];
	__u64 producer_token;
	__u64 last_seen_ns;
};

// A fragmented datagram's identity: the fragment ID with the addresses and
// protocol every fragment repeats. scope keeps two attachments, or two VRFs,
// whose overlapping addresses happen to pick one ID apart.
struct service_fragment_key {
	__u64 scope;
	__u32 id;
	__u8 family;
	__u8 protocol;
	__u8 pad[2];
	__u8 source_addr[16];
	__u8 dest_addr[16];
};

// The ports a first fragment carried, which its later fragments lack.
struct service_fragment_value {
	__u64 last_seen_ns;
	__be16 source_port;
	__be16 dest_port;
	__u8 pad[4];
};

struct service_remote_grant_key {
	__u32 producer_ifindex;
	__u8 family;
	__u8 protocol;
	__be16 port;
	__u8 grant_id[16];
	__u8 addr[16];
} __attribute__((packed));

struct service_remote_grant_value {
	__u8 consumer_sid[16];
	__u8 frontend_addr[16];
	__u64 producer_token;
	__u64 authorization_deadline_ns;
	__s64 authorization_valid_until_ns;
};

// service_remote_target_value names the producer interface of a remote grant,
// in service_remote_target_table under the grant's key with producer_ifindex
// zero.
struct service_remote_target_value {
	__u32 producer_ifindex;
};

struct service_policy_state_value {
	__u8 enabled;
};

// Flat byte-for-byte form of bpf_fib_lookup. The kernel UAPI type contains
// anonymous unions that bpf2go cannot emit when it discovers the type through
// a map definition. Keep this named shape as the map value and cast it back to
// the UAPI type at the helper call.
struct service_fib_scratch_value {
	__u8 family;
	__u8 l4_protocol;
	__be16 sport;
	__be16 dport;
	__u16 tot_len;
	__u32 ifindex;
	__u32 flowinfo;
	__u32 src[4];
	__u32 dst[4];
	__u32 tbid;
	__u8 smac[6];
	__u8 dmac[6];
	__u32 l4_offset;
	__u8 meta_family;
	__u8 protocol;
	__be16 source_port;
	__be16 dest_port;
	__u8 meta_pad[2];
	__u8 source_addr[16];
	__u8 dest_addr[16];
	struct service_route_key route;
	struct service_access_key access;
	struct service_deny_key deny;
	struct service_reverse_key reverse;
	struct service_reverse_value reverse_value;
	struct service_remote_grant_key remote_grant;
	__u8 tunnel_grant_id[16];
	__u8 tunnel_return_sid[16];
	__u8 tunnel_target_sid[16];
	__u8 tunnel_frontend_addr[16];
	__u8 tunnel_direction;
	struct bpf_redir_neigh neigh;
	__u32 fragment_id;
	__u8 fragment;
};

_Static_assert(__builtin_offsetof(struct service_fib_scratch_value, l4_offset) == sizeof(struct bpf_fib_lookup),
	       "service FIB scratch prefix must match the kernel UAPI");

union egress_lookup_key {
	struct egress_route_key route;
};

// ---------------------------------------------------------------------

// enum drop_reason indexes drop_reasons, which is observability only.
enum drop_reason {
	DROP_REASON_UNKNOWN_FUNCTION = 0,
	DROP_REASON_UNKNOWN_ARGUMENT = 1,
	DROP_REASON_MALFORMED_INNER = 2,
	DROP_REASON_UNKNOWN_INNER_VERSION = 3,
	DROP_REASON_STRIP_FAILED = 4,
	DROP_REASON_FIB_LOOKUP_FAILED = 5,
	DROP_REASON_REDIRECT_FAILED = 6,
	// The route resolved without a valid neighbor entry and the
	// bpf_redirect_neigh fallback refused the packet. Not counted when the
	// fallback takes it, which is the ordinary case.
	DROP_REASON_FIB_NO_NEIGH = 7,
	DROP_REASON_FIB_UNREACHABLE = 8,
	DROP_REASON_FIB_FRAG_NEEDED = 9,
	// The outer next header names neither IPIP nor IPv6-in-IPv6, so an
	// extension header sits between the outer header and the real inner
	// packet and byte 40 is that header, not a version nibble. Counted apart
	// from UNKNOWN_INNER_VERSION, which it would otherwise fold into.
	DROP_REASON_UNEXPECTED_NEXTHDR = 10,
	// function_table matched, but the entry's behavior is not End.DT46, that
	// is, it is the L2 behavior this program does not implement. See step 4.
	DROP_REASON_UNSUPPORTED_BEHAVIOR = 11,
	// egress_route_table matched, so a route was configured, but growing room
	// for the new outer header failed. Essentially never expected, since the
	// same helper's shrink direction is trusted unconditionally on the ingress
	// side, and kept as its own reason so it is visible if it ever fires.
	DROP_REASON_EGRESS_ROUTE_ENCAP_FAILED = 12,
	// Unused. An earlier egress path resolved the matched SID's next hop with
	// its own per-packet FIB lookup and counted that failing. That does not
	// work from this attach point at all, for the reason struct
	// egress_route_value gives, and was replaced by Go-side precomputation,
	// which has nothing left to fail at packet time. Kept rather than
	// renumbering every slot after it.
	DROP_REASON_EGRESS_ROUTE_FIB_LOOKUP_FAILED = 13,
	// The redirect out the resolved physical interface failed.
	DROP_REASON_EGRESS_ROUTE_REDIRECT_FAILED = 14,
	// public_uplink_table matched, but the redirect to the resolved
	// uplink interface failed. See struct public_uplink_value.
	DROP_REASON_PUBLIC_UPLINK_REDIRECT_FAILED = 15,
	// TEMPORARY diagnostic checkpoints, not counted drops: markers of how far
	// usid_egress's egress-routing extension got. Remove once resolved.
	DROP_REASON_TRACE_MULTICAST_LL_BAIL = 16,
	DROP_REASON_TRACE_MISS_VRF = 17,
	DROP_REASON_TRACE_MISS_ROUTE = 18,
	DROP_REASON_TRACE_PASSTHROUGH_ENTRY = 19,
	DROP_REASON_TRACE_ADJUST_ROOM_OK = 20,
	DROP_REASON_TRACE_REACHED_REDIRECT = 21,
	DROP_REASON_TRACE_REDIRECT_OK = 22,
	// bpf_trace_printk is unavailable to this program type on this kernel, so
	// this checkpoint covers the one early return in usid_egress's entry
	// sequence that the checkpoints below do not: the ifindex_vrf_table miss
	// immediately above.
	DROP_REASON_TRACE_IFINDEX_MISS = 23,
	// Full entry-sequence bracketing. usid_egress's prefix has four more early
	// returns with no counter, so these close every remaining gap and
	// "nothing incremented" can no longer mean either "never invoked" or
	// "always took an uninstrumented path".
	DROP_REASON_TRACE_ENTRY = 24,
	DROP_REASON_TRACE_PULL_DATA_FAILED = 25,
	DROP_REASON_TRACE_ETH_BOUNDS_FAILED = 26,
	DROP_REASON_TRACE_ETHERTYPE_MISMATCH = 27,
	DROP_REASON_TRACE_IFINDEX_HIT = 28,
	// TEMPORARY diagnostic checkpoints for usid_ingress's steps 8 and 9, the
	// mirror of the egress ones above. Remove once resolved.
	//
	// The ingress path has no success counter, so a packet claimed at step 6
	// and then lost looks exactly like one delivered: the per-entry packets
	// counter moves, no drop counter moves, and nothing separates the two. On
	// a live tap attachment, packets moved by the number sent, dropped_packets
	// stayed flat, and the target tap's own transmit counter stayed flat, so
	// the packet was neither dropped here nor delivered.
	//
	// Everything between step 6 and the redirect is already counted, so what
	// remains is the redirect and what the kernel does with it after this
	// program returns. That discard happens post-return with nothing here able
	// to observe it, which a zero or otherwise unusable resolved ifindex would
	// cause.
	DROP_REASON_TRACE_ING_REACHED_REDIRECT = 29,
	DROP_REASON_TRACE_ING_REDIRECT_OK = 30,
	// Not a counter: set to the ifindex the FIB lookup resolved, so the
	// redirect target is observable rather than inferred. Read as a value.
	DROP_REASON_TRACE_ING_LAST_IFINDEX = 31,
	// A real drop, not a trace: the FIB lookup returned success with an
	// ifindex that cannot be redirected to. It sits in the temporary block
	// only to avoid renumbering the slots around it, which the Go mirror and
	// the lab tool's name table both key off, and should move into the real
	// block when those slots are removed.
	DROP_REASON_FIB_NO_IFINDEX = 32,
	// TEMPORARY, the ingress mirror of the egress entry-sequence checkpoints
	// above and added for the same reason: usid_ingress's entry sequence has
	// five exits with no counter, so "nothing incremented" cannot distinguish
	// "never invoked" from "always took an uninstrumented path".
	//
	// Two of the five are live hypotheses rather than completeness for its own
	// sake. ETHERTYPE_MISMATCH is where a tag still in packet data lands. A
	// single 802.1Q tag never does: the kernel moves it into skb->vlan_tci
	// before tc ingress whatever the NIC's offload settings (measured in the
	// 2026-11-30 VLAN transport baseline). Only a second tag, or the inner
	// tag under an 802.1ad outer tag, stays in the frame, and the transport
	// contract leaves both unclaimed, which is what this exit does.
	// LOCATOR_MISS is where a Block or Node-ID not matching this node's
	// registration would land, equally silently, and it is the one miss in
	// the lookup chain with no counter of its own.
	//
	// drop_reasons is a per-CPU array, so the unconditional entry counter is a
	// per-CPU increment with no cross-CPU contention, on a program that already
	// runs for every packet arriving on the fabric NICs.
	DROP_REASON_TRACE_ING_ENTRY = 33,
	DROP_REASON_TRACE_ING_PULL_DATA_FAILED = 34,
	DROP_REASON_TRACE_ING_ETH_BOUNDS_FAILED = 35,
	DROP_REASON_TRACE_ING_ETHERTYPE_MISMATCH = 36,
	DROP_REASON_TRACE_ING_IP6_BOUNDS_FAILED = 37,
	DROP_REASON_TRACE_ING_LOCATOR_MISS = 38,
	// TEMPORARY diagnostic checkpoint: usid_egress bailed a packet out of
	// egress-routing because it is Neighbor Discovery, the fix for the gap the
	// MULTICAST_LL_BAIL carve-out left open -- an NDP message unicast to a
	// ULA gateway address is neither multicast nor link-local, so it fell
	// through to egress_route_table and, once a route matched, never reached
	// the host-side NDP handling that must answer it, and the container's
	// gateway neighbor entry went to FAILED. Remove once resolved.
	DROP_REASON_TRACE_NDP_BAIL = 39,
	DROP_REASON_SERVICE_ROUTE_DENIED = 40,
	DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED = 41,
	// A packet of an IPv4 VIP's flow could not be translated between IPv4
	// and IPv6 (vip_siit_ingress, vip_siit_egress): a helper failed after
	// the row matched, possibly partway through, so the packet fits neither
	// family. Their loads have already proved every offset they write is in
	// the packet, so this is not expected to fire.
	DROP_REASON_VIP_XLAT_FAILED = 42,
	// An IPv4 fragment arrived for a VIP backend, its outer destination
	// carrying a backend slot. galactic-gateway never sends one, and a later
	// fragment has no ports to find its row by, so none is translated.
	DROP_REASON_VIP_IPV4_FRAGMENT = 43,
	// An IPv4 UDP datagram to a VIP carried no checksum. UDP over IPv6
	// requires one, and computing it would mean summing the whole payload,
	// so it is dropped rather than translated.
	DROP_REASON_VIP_UDP_NO_CHECKSUM = 44,
	// An IPv4 VIP's ingress row names an IPv4 backend, which no IPv6-only
	// workload can receive, so the packet is dropped rather than delivered
	// untranslated. Only a router that predates IPv4-to-IPv6 translation
	// writes such a row.
	DROP_REASON_VIP_IPV4_BACKEND = 45,
	// A packet of an IPv4 VIP's flow arrived with a TTL or hop limit that
	// translating it, as a router, would take to zero.
	DROP_REASON_VIP_TTL_EXCEEDED = 46,
	// A packet from an Edge public listener attachment matched no VIP
	// translation row. A listener carries only replies to its VIPs' clients,
	// so anything else it sends is dropped rather than routed.
	DROP_REASON_LISTENER_UNMATCHED_EGRESS = 47,
	// A Router Solicitation from a workload link over its per-link allowance.
	// The host answers solicitations in its own stack, behind a node-wide
	// ICMPv6 budget that every link shares, so one guest that re-solicits
	// without end must not be allowed to spend it.
	DROP_REASON_RS_RATE_LIMITED = 48,
	// A later fragment to or from a service address whose first fragment was
	// not seen, so its ports, and with them its service route, are unknown.
	DROP_REASON_SERVICE_ROUTE_FRAGMENT = 49,
	// An ECMP sentinel named a group that is missing or has no path, or the
	// packet's flow could not be read to pick a path. galactic-router
	// publishes a group before pointing a route at it, so this is not
	// expected to fire.
	DROP_REASON_EGRESS_ECMP_GROUP_MISSING = 50,
	__DROP_REASON_MAX,
};

// ---------------------------------------------------------------------
// Maps. All three uSID lookup maps are hash maps, never LPM tries, since every
// uSID lookup is a fixed-width exact match rather than a prefix match.
//
// Keys are plain u64 exact-match keys, matching the control plane's own key
// composition:
//   locator_key  = top 8 bytes of the destination address, as-is.
//   function_key = Block << 4 | Function, 52 significant bits. Block and
//                  Function are never adjacent in the wire address, with
//                  Node-ID between them, so this is composed from two
//                  independently read values.
//   vrf_key      = Block << 12 | Argument, 60 significant bits, composed the
//                  same way.
// ---------------------------------------------------------------------

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64); // R7: more than one concurrent uSID Block.
	__type(key, __u64);
	__type(value, struct locator_value);
} locator_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128); // one entry per (active Block x defined Function).
	__type(key, __u64);
	__type(value, struct function_value);
} function_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	// One uSID Block caps at 4,095 usable Argument values, and a
	// make-before-break migration needs up to twice that per Block. 8192 covers
	// one Block's worst case with headroom, that is, roughly two Blocks' worth
	// of Argument space rather than the format's full Block range that
	// locator_table and function_table already support. A third concurrent
	// Block exhausts this map at registration time, surfacing as a failed CNI
	// ADD rather than a datapath drop.
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct vrf_value);
} vrf_table SEC(".maps");

// vpc_attribution_table: see struct vpc_attribution_value. Keyed identically
// to vrf_table (Block<<12|Argument). A separate map rather than fields on
// vrf_value, so a schema change here -- adding a billing attribute -- can
// never trigger vrf_table's own ErrMapIncompatible reload path, and this
// map's own reload never wipes vrf_table's live counters. Read only by
// userspace (internal/plumbing/ebpf/metrics), never by usid_ingress or
// usid_egress -- see the struct's own comment.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192); // sized identically to vrf_table: one row per VRF.
	__type(key, __u64);
	__type(value, struct vpc_attribution_value);
} vpc_attribution_table SEC(".maps");

// vrf_traffic_counters: see struct vrf_traffic_value. Keyed identically to
// vrf_table (Block<<12|Argument) and sized identically, one row per VRF.
//
// Per CPU: the hot path increments its own CPU's copy with no atomic
// operation and no cache line shared between CPUs, and userspace sums the
// copies.
//
// The datapath only looks rows up, and a missing row counts nothing.
// Userspace creates a row whenever it registers a vrf_table row, removes it
// with that row, and on every GC pass creates any row a vrf_table row lacks
// and removes any row without one.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 8192); // sized identically to vrf_table: one row per VRF.
	__type(key, __u64);
	__type(value, struct vrf_traffic_value);
} vrf_traffic_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, __DROP_REASON_MAX);
	__type(key, __u32);
	__type(value, __u64);
} drop_reasons SEC(".maps");

// ifindex_vrf_table: see struct ifindex_vrf_value. Sized above vrf_table
// because it holds one row per attachment, potentially several per VRF, not one
// per VRF.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // ifindex
	__type(value, struct ifindex_vrf_value);
} ifindex_vrf_table SEC(".maps");

// ifindex_egress_kind_table: the enum egress_kind of each attachment's
// host-side interface, keyed by that interface's ifindex and written and
// removed alongside its ifindex_vrf_table row. Step 9 keys on the interface the
// FIB lookup resolved rather than on vrf_table, whose single per-VPC value
// cannot describe a VPC mixing tap and veth attachments on one node.
//
// A separate map rather than a field on ifindex_vrf_value: changing a pinned
// map's layout makes the loader recreate that map empty, and ifindex_vrf_table's
// rows come back only when each attachment is re-added.
//
// A miss uses plain bpf_redirect, which delivers to either kind. Into a veth it
// transmits on the host-side end, whose xmit forwards into the peer's
// namespace, so it only forgoes bpf_redirect_peer's shortcut past the backlog
// queue. That keeps attachments registered before this map existed, or after a
// recreated pin, delivering until their next ADD.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // host-side ifindex
	__type(value, __u32); // enum egress_kind
} ifindex_egress_kind_table SEC(".maps");

// struct transport_vlan_value is transport_vlan_table's value: the transport
// VLAN context usid_ingress accepts on one interface it is attached to.
//
// A fabric or public side is either untagged or carries exactly one 802.1Q
// tag (docs/designs/vlan-transport/contract.md). By the time tc ingress runs,
// the kernel has moved a single 802.1Q tag out of the frame into
// skb->vlan_tci, on the parent and on every bond member, whatever the NIC's
// receive offload. A hook there therefore sees every VLAN of the parent, and
// without this check would claim a local SID arriving on any of them. A hook
// on the VLAN netdevice itself sees the frame after the kernel removed the tag.
//
// allowed is a bitmap over VLAN IDs. Bit n is VLAN ID n for 1 to 4094. Bit 0
// stands for a frame with no tag at all, which is safe because VLAN ID 0
// (priority-tagged) is never a transport VLAN and is never accepted. Bit 4095
// is never set: that ID is reserved.
//
// unclaimed_packets counts SRv6 frames for one of this node's locators that
// this interface's row turned away, the per-interface "unclaimed tagged
// frames" counter the contract asks for. Userspace only reads it.
struct transport_vlan_value {
	__u64 allowed[64];
	__u64 unclaimed_packets;
};

// transport_vlan_table: see struct transport_vlan_value. Keyed by the ifindex
// usid_ingress is attached to, written by the process that attaches it
// (internal/plumbing/ebpf/attach, SyncTransport) from the selected interfaces'
// netlink state, and rewritten on every start and re-evaluation. It holds no
// state worth keeping across a layout change.
//
// A miss accepts untagged frames only. That is the behaviour of a hook on an
// untagged interface or on a VLAN netdevice, so a deployment with no VLAN, or
// an interface whose row has not been written yet, keeps forwarding untagged
// traffic exactly as before this map existed.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32); // ifindex usid_ingress is attached to
	__type(value, struct transport_vlan_value);
} transport_vlan_table SEC(".maps");

// transport_vlan_accepts reports whether the frame's transport VLAN context,
// read from skb metadata, is one the receiving interface accepts. See struct
// transport_vlan_value. An 802.1ad tag, a priority tag (VLAN ID 0) and any ID
// outside the row are refused, and the frame is left to the kernel.
static __always_inline int transport_vlan_accepts(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	__u32 vid = 0;
	int usable = 1;

	if (skb->vlan_present) {
		vid = skb->vlan_tci & 0x0fff;
		usable = skb->vlan_proto == __builtin_bswap16(USID_ETH_P_8021Q) && vid != 0;
	}

	struct transport_vlan_value *row = bpf_map_lookup_elem(&transport_vlan_table, &ifindex);

	if (usable) {
		if (!row)
			return !skb->vlan_present;
		if (row->allowed[(vid >> 6) & 63] & (1ULL << (vid & 63)))
			return 1;
	}
	if (row)
		__sync_fetch_and_add(&row->unclaimed_packets, 1);
	return 0;
}

// The Galactic Edge forwarding gate. An edge attachment's host link carries
// traffic only for the attachment's own address, which it holds for its
// lifetime, and for the prefixes its provider instance currently holds a
// forwarding claim on. galactic-edge writes one edge_link_table row per host
// link and one edge_gate_table row per accepted prefix on it, holding the
// CLOCK_BOOTTIME instant the claim's lease expires. The datapath compares that
// deadline with bpf_ktime_get_boot_ns on every packet, so a gate closes on
// time with no userspace progress: a stalled provider, agent or API server
// cannot keep a prefix forwarding past its lease.
//
// The gate applies at all three places a packet crosses a host link:
// usid_egress checks the source of what the pod sends, and usid_ingress and
// tp_deliver check the destination of what reaches it, by bpf_redirect_peer
// and by the kernel respectively. Link-local and link-scope multicast
// destinations, and link-local or unspecified sources sent to them, stay on
// the link and pass.
// An interface with no edge_link_table row is not an edge link and is never
// gated.

// struct edge_link_value is an edge host link's own attachment address.
struct edge_link_value {
	__u8 addr[16];
};

// struct edge_gate_key is an LPM key over the host link's ifindex and an IPv6
// prefix: prefixlen counts the ifindex's 32 bits plus the prefix length, so a
// lookup with the full 160 bits finds the longest prefix on that link alone.
struct edge_gate_key {
	__u32 prefixlen;
	__u32 ifindex;
	__u8 addr[16];
};

// struct edge_gate_value is one accepted prefix's gate: forwarding stops at
// deadline_ns on bpf_ktime_get_boot_ns's clock. renew_start_ns is the
// renewal the deadline came from and epoch the accepted claim epoch; the
// datapath reads neither, galactic-edge uses them to extend only from a newer
// renewal than the one already applied, across its own restarts.
struct edge_gate_value {
	__u64 deadline_ns;
	__u64 renew_start_ns;
	__u64 epoch;
};

// enum edge_gate_stat indexes edge_gate_stats: packets each check dropped
// because no unexpired gate covered the address.
enum edge_gate_stat {
	EDGE_GATE_STAT_INGRESS_CLOSED = 0,
	EDGE_GATE_STAT_EGRESS_CLOSED = 1,
	EDGE_GATE_STAT_DELIVER_CLOSED = 2,
	__EDGE_GATE_STAT_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32); // host link ifindex
	__type(value, struct edge_link_value);
} edge_link_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct edge_gate_key);
	__type(value, struct edge_gate_value);
} edge_gate_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, __EDGE_GATE_STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} edge_gate_stats SEC(".maps");

// edge_listener_link_table marks an edge host link as an Edge public listener
// attachment's. usid_egress sends such a link's traffic only as a reply that
// matches a VIP translation row, and drops the rest as
// DROP_REASON_LISTENER_UNMATCHED_EGRESS. galactic-edge writes a row only for a
// link that also has an edge_link_table row, and removes it first. The flag
// is its own map so that adding it left edge_link_table's pinned layout as it
// was: recreating that map would ungate every edge link until it was written
// again.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32); // host link ifindex
	__type(value, __u8); // 1; the key's presence is the flag
} edge_listener_link_table SEC(".maps");

// service_guard_prog_table holds the kernel IDs of the usid_service_egress
// programs whose service_path refuses an edge link's private service request
// when the link is a public listener's or its edge gate is closed. The node
// daemon writes the ID of each program it pins. galactic-router grants an
// edge link a private service only while the program on that link has a row.
// A datapath older than these checks has no such map, and its loader writes
// no row, so the router refuses the grant on either. No program reads it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32); // usid_service_egress program ID
	__type(value, __u8); // 1; the key's presence is the flag
} service_guard_prog_table SEC(".maps");

// listener_link reports whether ifindex is an Edge public listener's host
// link.
static USID_ALWAYS_INLINE int listener_link(__u32 ifindex)
{
	return bpf_map_lookup_elem(&edge_listener_link_table, &ifindex) != 0;
}

// nptv6_table: one row per VRF with NPTv6 configured, keyed like vrf_table.
// usid_ingress already holds that key locally, and usid_egress resolves it
// through ifindex_vrf_table.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct nptv6_value);
} nptv6_table SEC(".maps");

// vip_xlat_table: see struct vip_xlat_key's comment above.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct vip_xlat_key);
	__type(value, struct vip_xlat_value);
} vip_xlat_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct vip_xlat_key);
	__type(value, struct vip_xlat_range_value);
} vip_xlat_range_table SEC(".maps");

// vip_xlat_key_scratch holds the key lookup_vip_xlat builds, one slot per CPU.
// The key is 32 bytes, and usid_egress's stack plus send_too_big's leaves no
// room for it under the verifier's 512-byte limit for a program and the
// functions it calls. The slot is written and read within one lookup_vip_xlat
// call, and a TC program runs to completion on its CPU, so no two packets
// share it.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vip_xlat_key);
} vip_xlat_key_scratch SEC(".maps");

// egress_route_table: see struct egress_route_key. uSID decode uses a
// fixed-width exact match, but egress routing is inherently a longest-prefix
// problem: an intra-VPC peer's specific prefix must win over a VRF's ::/0
// default. BPF_F_NO_PREALLOC is required by the kernel for this map type, not a
// tuning choice.
//
// Sized well above vrf_table because it holds routes, not VRFs: one VRF can
// have several peer entries plus a default, so entries per VRF are not 1:1.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 32768);
	__type(key, struct egress_route_key);
	__type(value, struct egress_route_value);
} egress_route_table SEC(".maps");

// egress_ecmp_groups: see struct egress_ecmp_group_value. Only galactic-router
// writes it, so it is BPF_F_NO_PREALLOC and an empty one costs only its
// buckets.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct egress_ecmp_group_value);
} egress_ecmp_groups SEC(".maps");

// egress_shard_group_inner describes one egress_shard_groups inner map: a
// single immutable struct egress_shard_group_value. galactic-cni creates a new
// one for every publication; nothing ever writes a published one.
struct egress_shard_group_inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct egress_shard_group_value);
};

// egress_shard_group_template is one instance of the inner map type, never
// read or written. It exists so the compiler emits the full BTF of struct
// egress_shard_group_value: clang before 21 emits a type reached only through
// an ARRAY_OF_MAPS inner definition as a forward declaration, which the loader
// cannot size. libbpf's own map-in-map tests declare their inner maps the same
// way. It costs one 2.4 KiB array.
struct egress_shard_group_inner egress_shard_group_template SEC(".maps");

// egress_shard_groups: one slot per group ID, each holding the group's current
// snapshot. See the publication note above struct egress_shard_member. An
// empty slot reads as a missing group, which drops.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, USID_EGRESS_MAX_GROUPS);
	__type(key, __u32);
	__array(values, struct egress_shard_group_inner);
} egress_shard_groups SEC(".maps");

// egress_shard_local_groups holds each group's local view: the same members,
// slots and generations as its egress_shard_groups snapshot, built as if this
// node's own shard resolved, so a LOCAL member is also ALIVE and has a share
// of the Maglev table. galactic-cni publishes one only while the group has a
// local member. A packet reads it only when its VRF table has an
// egress_local_shard row; every other packet reads egress_shard_groups and
// takes the path it took before local views existed.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, USID_EGRESS_MAX_GROUPS);
	__type(key, __u32);
	__array(values, struct egress_shard_group_inner);
} egress_shard_local_groups SEC(".maps");

// struct egress_local_shard_value is one egress_local_shard row: the VPC whose
// VRF table keys it has a ready service-internal veth pair into this node's own
// NAT shard. shard_sid is that shard's base SID, pair_ifindex the pair's tenant
// end. flags is reserved and zero.
struct egress_local_shard_value {
	__u8 shard_sid[16];
	__u32 pair_ifindex;
	__u32 flags;
};

// egress_local_shard: one row per VRF table whose tenants may use this node's
// own NAT shard. Galactic Worker writes a row while the VPC's pair is ready
// and removes it when it is not; usid_egress and galactic-cni's egress sweep
// only read it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct egress_local_shard_value);
} egress_local_shard SEC(".maps");

// USID_CB_LOCAL_SHARD is the marker usid_egress writes to skb->cb[0], with the
// VRF table ID in skb->cb[1], when a group placed the packet on this node's own
// shard. local_link_rx, the next filter on the same tc ingress, reads both and
// sends the packet into the VPC's pair. Nothing else in either program uses
// skb->cb.
#define USID_CB_LOCAL_SHARD 0x4c534844

// egress_shard_pin: see struct egress_shard_pin_key. An LRU, so a pin is
// evicted under pressure rather than refusing a new one. An evicted pin falls
// back to the Maglev table, which usually gives the same answer anyway. Sized
// like the shard's own nat_conn_table.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct egress_shard_pin_key);
	__type(value, struct egress_shard_pin_value);
} egress_shard_pin SEC(".maps");

// egress_shard_counters: see struct egress_shard_counter. Indexed by
// group * USID_EGRESS_MAX_SHARDS + slot.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, USID_EGRESS_MAX_GROUPS * USID_EGRESS_MAX_SHARDS);
	__type(key, __u32);
	__type(value, struct egress_shard_counter);
} egress_shard_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, USID_EGRESS_SHARD_STATS_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} egress_shard_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct egress_shard_scratch_value);
} egress_shard_scratch SEC(".maps");

// Dedicated placement: one shard for every flow of a workload that holds a
// dedicated-egress rule.
//
// Hashing a source address to a shard spreads the thousands of exit sources of
// one workload over every shard, and replies to a dedicated prefix reach only
// the shard that advertises it. galactic-cni therefore writes, for each such
// workload, one row naming the shard its flows go to, keyed by the workload's
// VRF and its private block. The key is a longest-prefix match on the packet's
// source, so one row covers every source address inside the block. The source
// check drops a packet whose source is outside its attachment's block, once that
// check is enforced for rule holders, so that a workload cannot borrow another's
// row; until then the key alone limits a row to its block. The table ID in the
// key keeps two VPCs that chose the same range apart.
//
// The row holds a base SID and its resolved next hop, as an egress_route_table
// entry does, and takes the workload's Argument from the route the packet's
// destination matched, as a shard group does. A packet whose route goes to a NAT shard, by a shard group
// sentinel or by an ordinary entry whose SID locator is in
// egress_dedicated_locators, takes the row's shard instead. Every other route
// is left alone, so a ruled workload still reaches its VPC's other prefixes. No
// row, or no matching row, leaves the packet to the group or the ordered route.
struct egress_dedicated_key {
	__u32 prefixlen;
	__u32 table_id;
	__u8 addr[16];
};

// USID_EGRESS_DEDICATED_LOCAL is the link_ifindex of an egress_dedicated_place
// row whose shard runs on this node. usid_egress does not encapsulate such a
// packet: it marks it for local_link_rx, as for a group member that is both
// LOCAL and ALIVE. galactic-cni writes it only for a VRF table that has an
// egress_local_shard row naming that shard.
#define USID_EGRESS_DEDICATED_LOCAL 0xFFFFFFFDu

struct egress_dedicated_value {
	__u8 sid[16];
	__u32 link_ifindex;
	__u8 dmac[6];
	__u8 smac[6];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 8192);
	__type(key, struct egress_dedicated_key);
	__type(value, struct egress_dedicated_value);
} egress_dedicated_place SEC(".maps");

// egress_dedicated_locators holds the top 64 bits of every NAT shard's SID. It
// lets egress_dedicated_place tell an ordered-mode route toward a shard from
// one toward another node. Only userspace writes it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} egress_dedicated_locators SEC(".maps");

// Node-local private-service routes are exact attachment/service matches. They
// remain separate from fabric routes so policy never creates a Linux route.
//
// Only userspace writes service_route_table, service_access_table,
// service_deny_table, service_remote_grant_table and attachment_identity_table,
// so they are BPF_F_NO_PREALLOC and an empty one costs only its buckets.
// service_reverse_table stays preallocated: the datapath writes it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 32768);
	__type(key, struct service_route_key);
	__type(value, struct service_route_value);
} service_route_table SEC(".maps");

// One producer set per LocalSet route, under the route's own key. Only
// userspace writes it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 32768);
	__type(key, struct service_route_key);
	__type(value, struct service_producer_set_value);
} service_producer_set_table SEC(".maps");

// TCP flow pins for LocalSet routes. Bounded LRU flow state, like
// service_reverse_table: a pin only chooses among the route's current
// members, so a stale one grants nothing. An LRU map is always preallocated,
// and galactic-cni's memory cgroup pays for it, so it holds a quarter of the
// reverse table's flows; an evicted pin's next packet keeps the producer its
// reverse row names, and only a flow with neither is placed by its hash.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct service_reverse_key);
	__type(value, struct service_flow_value);
} service_flow_table SEC(".maps");

// The ports of fragmented service datagrams, recorded from each first
// fragment so its later fragments take the same service route. A row grants
// nothing: every fragment is authorized like an unfragmented packet with those
// ports. Rows expire with the kernel's default reassembly timeout.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct service_fragment_key);
	__type(value, struct service_fragment_value);
} service_fragment_table SEC(".maps");

// attachment_identity_table binds service authorization to an interface
// incarnation, not merely its recyclable kernel ifindex. CNI ADD overwrites
// the token before attaching the service classifier.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 32768);
	__type(key, __u32);
	__type(value, __u64);
} attachment_identity_table SEC(".maps");

struct service_peer_key {
	__u32 ifindex;
	__u8 family;
	__u8 pad[3];
};

struct service_peer_value {
	__u64 token;
	__u8 address[16];
};

// One next hop per attachment and family delivers virtual service addresses
// through the guest's neighbor entry without resolving each virtual address.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 65536);
	__type(key, struct service_peer_key);
	__type(value, struct service_peer_value);
} service_peer_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 65536);
	__type(key, struct service_access_key);
	__type(value, struct service_access_value);
} service_access_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 32768);
	__type(key, struct service_deny_key);
	__type(value, struct service_deny_value);
} service_deny_table SEC(".maps");

// Reverse rows are bounded LRU flow state. Policy is checked again on every
// reply, so a stale row cannot survive policy revocation as authorization.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct service_reverse_key);
	__type(value, struct service_reverse_value);
} service_reverse_table SEC(".maps");

// Producer-side authorization. Reverse flow state is only a routing cache;
// this table is rechecked for every reply so deleting policy revokes traffic
// immediately even while an LRU row remains.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 65536);
	__type(key, struct service_remote_grant_key);
	__type(value, struct service_remote_grant_value);
} service_remote_grant_table SEC(".maps");

// The producer node delivers a tunneled request to the producer interface
// this table names, not to the interface a route lookup of the service
// address finds: the address is virtual, so the producer's VPC need not route
// it. Keyed like service_remote_grant_table with producer_ifindex zero, since
// that is what the request is looked up to find. Only userspace writes it. A
// request with no row falls back to the route lookup. The row only chooses
// where to deliver; the grant at that interface still authorizes the request.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 65536);
	__type(key, struct service_remote_grant_key);
	__type(value, struct service_remote_target_value);
} service_remote_target_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct service_policy_state_value);
} service_policy_state_table SEC(".maps");

// service_fib_scratch keeps the comparatively large bpf_fib_lookup parameter
// block out of usid_egress's stack. One value per CPU is safe because BPF
// programs do not migrate between CPUs while running.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct service_fib_scratch_value);
} service_fib_scratch SEC(".maps");

// node_src_addr_table: this node's own End.DT46 SID with the Argument field
// left zero, the base usid_egress completes per packet and writes into the
// outer header it pushes. A per-node constant rather than a per-route one,
// hence a single-entry array rather than a field on every egress_route_table
// entry, which would mean every route carrying the same 16 bytes and the Go
// writer needing this node's SID just to register an unrelated destination.
// Rewritten idempotently on every CNI ADD, since it is cheap and there is no
// once-per-node hook.
//
// A SID rather than the underlay interface's own address, which is what this
// held until #550. The outer source is not decoration: an egress shard copies
// it off a tenant's forward packet, stores it as that flow's connection state,
// and sends the translated reply back to it (internal/plumbing/ebpf/natprog/
// nat.c). An interface address fails that in two independent ways. It is a
// point-to-point link address no node originates into the fabric, so the
// shard's FIB lookup falls through to its own default and the reply is
// dropped; and even reachable it would never be decapsulated, because
// usid_ingress claims a packet only when its outer destination's high 64 bits
// match locator_table, which an interface address never does. A SID satisfies
// both by construction: it sits inside the locator this node already
// advertises, and it is the same value this attachment's BGPAdvertisement
// publishes as its own endpoint, so a shard's reply arrives exactly the way
// any other node's traffic toward this tenant does.
//
// Only the Argument, which names the tenant VRF, is missing from the stored
// value: it varies per packet and ifindex_vrf_table has already resolved it by
// the time usid_egress encapsulates. See the splice at the encap site below.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8[16]);
} node_src_addr_table SEC(".maps");

// struct public_uplink_value is public_uplink_table's value: one of the next
// hops a DSR reply leaves through, the link index to redirect out plus the
// destination and source MAC needed to reach it. A zero link_ifindex marks the
// row down. Resolved Go-side, the same resolve-at-registration,
// redirect-blindly-at-packet-time pattern egress_route_value uses and for the
// same reason: a live FIB lookup from this program's attach point
// unconditionally blackholes, so there is no way to resolve this per packet
// from inside usid_egress.
//
// Used by usid_egress's VIP-sourced-reply handling. Once apply_vip_xlat has
// rewritten a packet's source from a DSR backend's real address to its
// binding's VIP, a globally routable, BGP-advertised address needing no further
// translation, that packet must never reach egress_route_table's lookup: in a
// VRF with NAT66 configured, the ::/0 default would treat it as an ordinary
// ULA-sourced tenant packet and re-translate it through a shard, and the client
// discards the reply as unrecognised.
//
// It is redirected here instead, whatever its own destination. The neighbor
// one hop off the chosen uplink is a correct next hop for a plainly routable
// packet, the same property a host's default gateway has, and ordinary routing
// takes over from there. Go-side, when galactic-cni names a public side, the
// only live row is that side, which a tagged public side reaches by
// redirecting to its VLAN netdevice so the kernel adds its tag. Otherwise
// there is one row per fabric interface, and which live row a packet takes is
// chosen per flow (public_uplink_slot_table), so a node with a routed uplink
// to each of several routers spreads its replies across them.
struct public_uplink_value {
	__u32 link_ifindex;
	__u8 dmac[6];
	__u8 smac[6];
};

// USID_PUBLIC_UPLINK_ROWS is public_uplink_table's row count, the most uplinks
// replies are spread across. egressroutemap.PublicUplinkRows must match it.
#define USID_PUBLIC_UPLINK_ROWS 8

// public_uplink_table: see struct public_uplink_value. One row per
// SRv6/underlay-facing interface, in the order galactic-cni resolves them, with
// node_src_addr_table's per-node lifecycle. A separate map rather than a field
// on that one, since the value shape differs entirely and the two are read at
// different points for different reasons.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, USID_PUBLIC_UPLINK_ROWS);
	__type(key, __u32);
	__type(value, struct public_uplink_value);
} public_uplink_table SEC(".maps");

// fabric_uplink_table holds this node's fabric next hop, in the same shape as
// public_uplink_table. service_remote_encap sends a private-service tunnel
// packet there: it is SRv6, so it must reach the fabric even on an edge node
// whose public_uplink_table row is the public side. While its row is empty,
// as on a node whose control plane predates it, service_remote_encap falls
// back to public_uplink_table, which is the fabric next hop on every node
// without a public side. A node with a public side and no usable fabric next
// hop writes FABRIC_UPLINK_NONE instead, and the packet is dropped rather
// than sent out the public side.
#define FABRIC_UPLINK_NONE 0xFFFFFFFFu
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct public_uplink_value);
} fabric_uplink_table SEC(".maps");
// USID_PUBLIC_UPLINK_SLOTS is public_uplink_slot_table's slot count, a power
// of two. egressroutemap's slot writer must match it.
#define USID_PUBLIC_UPLINK_SLOTS 64

// public_uplink_slot_table spreads flows across public_uplink_table's live
// rows: a flow hash picks a slot, and the slot holds the row the flow leaves
// through. Go fills every slot with the live row that rendezvous hashing ranks
// first for it (prog.AssignPublicUplinkSlots), so a row going down moves only
// the flows of the slots it held. A slot never written holds row 0, so an
// empty table sends every flow to row 0, as the single row did.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, USID_PUBLIC_UPLINK_SLOTS);
	__type(key, __u32);
	__type(value, __u32);
} public_uplink_slot_table SEC(".maps");

// struct mss_clamp_value is mss_clamp_table's value: the largest TCP MSS a SYN
// crossing the fabric may advertise, per tenant address family, in host byte
// order. Zero turns clamping off for that family.
//
// The fabric carries a tenant packet inside a 40-byte outer IPv6 header with no
// SRH, so a tenant packet can be at most the uplink MTU minus 40. A tenant
// interface at the uplink's own MTU advertises an MSS sized for the full MTU,
// and every full-size segment sent to it is then 40 bytes too big once
// encapsulated. Nothing on the path fragments it. send_too_big and the egress
// shard both answer an oversized packet with a Packet Too Big, but that costs
// a TCP connection a lost segment and a retransmission at the start of every
// flow. So clamp_tcp_mss lowers the MSS in the SYN instead, which makes both
// ends size their segments to fit from the first one.
//
// The two families differ because their inner headers do: an IPv6 tenant's
// packet spends 40 bytes on its own header and an IPv4 tenant's 20. NAT64 needs
// no third value. An IPv6 tenant's 1400 is exactly a 1440-byte IPv4 packet,
// which grows back to 1460 bytes when the shard translates it, and 1500 when
// re-encapsulated.
//
// Written by galactic-cni from the uplink MTU it resolves, not compiled in. See
// internal/plumbing/ebpf/mssclamp.
struct mss_clamp_value {
	__u16 mss_ipv4;
	__u16 mss_ipv6;
};

// mss_clamp_table: see struct mss_clamp_value. A single-entry array, matching
// node_src_addr_table's per-node lifecycle. An array lookup never misses, so a
// node whose control plane has not written it yet reads zero for both
// families, which is clamping off: the datapath behaves exactly as it did
// before this map existed until galactic-cni sets a value.
//
// Its own map rather than a field on any existing one, so adding it does not
// change an existing pinned map's layout. That would make the loader recreate
// that map empty (see attach.Load).
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct mss_clamp_value);
} mss_clamp_table SEC(".maps");

// enum mss_clamp_stat indexes mss_clamp_stats, which is observability only.
// Not drop_reasons slots, for the same reason mss_clamp_table is its own map:
// growing drop_reasons' entry count would recreate it empty.
enum mss_clamp_stat {
	// A SYN's MSS was above the limit and was rewritten to it.
	MSS_CLAMP_STAT_CLAMPED_IPV4 = 0,
	MSS_CLAMP_STAT_CLAMPED_IPV6 = 1,
	// A SYN's MSS was already at or below the limit and was left alone.
	MSS_CLAMP_STAT_WITHIN_LIMIT = 2,
	// A SYN carried no MSS option. The peer then assumes the protocol default
	// (536 for IPv4, 1220 for IPv6), which already fits.
	MSS_CLAMP_STAT_NO_MSS_OPTION = 3,
	// An IPv6 packet whose first next header is an extension header. Its TCP
	// header, if any, is not walked to, so the SYN goes out unclamped.
	MSS_CLAMP_STAT_SKIPPED_EXT_HDR = 4,
	// A SYN whose TCP options could not be parsed: a data offset below the
	// fixed header, an option running past the header, a zero or one byte
	// option length, or an MSS option of the wrong length. Left unclamped.
	MSS_CLAMP_STAT_MALFORMED_OPTIONS = 5,
	// A rewrite helper failed. Before the checksum was touched the packet goes
	// on unclamped; after it, the packet is dropped, since its checksum no
	// longer matches its bytes.
	MSS_CLAMP_STAT_REWRITE_FAILED = 6,
	// A SYN whose options were not exhausted within USID_TCP_MSS_WALK_LIMIT
	// steps and had shown no MSS yet. Left unclamped.
	MSS_CLAMP_STAT_WALK_LIMIT = 7,
	__MSS_CLAMP_STAT_COUNT,
};

// mss_clamp_stats is sized above __MSS_CLAMP_STAT_COUNT on purpose. A new stat
// then fits in the existing map, rather than changing the pinned map's entry
// count and recreating it empty.
#define USID_MSS_CLAMP_STATS_SLOTS 16

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, USID_MSS_CLAMP_STATS_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} mss_clamp_stats SEC(".maps");

// encap_mtu_table holds the largest tenant packet, in bytes from its IP header
// on, that usid_egress may encapsulate: the fabric uplink MTU less the 40-byte
// outer header. A packet above it would be dropped by the uplink on transmit,
// with no error sent and nothing counted, so send_too_big answers it instead.
// Zero turns the check off.
//
// Written by galactic-cni from the same MTU and the same setting as
// mss_clamp_table, so the two cannot disagree. A single-entry array that reads
// zero until then, for the same reason as mss_clamp_table. Its own map so
// adding it changes no existing pinned map's layout.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} encap_mtu_table SEC(".maps");

// struct tenant_gw_value is tenant_gw_table's value: the gateway addresses
// IPAM gave one attachment, which send_too_big uses as the source of the
// errors it sends that attachment. The tenant then sees its own first hop
// report the smaller MTU. An all-zero address means the attachment has no
// gateway in that family.
struct tenant_gw_value {
	__u8 gw6[16];
	__u8 gw4[4];
};

// tenant_gw_table: see struct tenant_gw_value. Keyed by the host-side ifindex
// like ifindex_vrf_table, and sized and written alongside it, at CNI ADD, and
// removed at DEL.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // ifindex
	__type(value, struct tenant_gw_value);
} tenant_gw_table SEC(".maps");

// RFC 4861 section 6.3.7 has a host send at most MAX_RTR_SOLICITATIONS (3),
// RTR_SOLICITATION_INTERVAL (4 s) apart, and stop at the first advertisement.
// The allowance is well above that, so a conforming guest never meets it.
#define USID_RS_BURST 3
#define USID_RS_INTERVAL_NS 1000000000ULL

// rs_limit_value is one workload link's Router Solicitation token bucket, kept
// in nanoseconds of credit: each solicitation costs USID_RS_INTERVAL_NS, and
// credit accrues with time up to USID_RS_BURST solicitations. dropped counts the
// link's solicitations over the allowance, so a flooding guest can be named.
struct rs_limit_value {
	__u64 last_ns;
	__u64 credit_ns;
	__u64 dropped;
};

// rs_limit_table: keyed by host-side ifindex. LRU, so links that come and go
// need no cleanup; an evicted link just starts again with a full allowance.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32); // ifindex
	__type(value, struct rs_limit_value);
} rs_limit_table SEC(".maps");

#define HOST_ONLY_PORTS_MAX 4

// struct host_only_ports_value lists the TCP ports, in host byte order, that
// only the node may reach on one attachment: tp_deliver drops a packet for one
// of them unless it is addressed to the guest's link-local address, which no
// other workload can route to. Zero marks an unused slot.
struct host_only_ports_value {
	__u16 tcp[HOST_ONLY_PORTS_MAX];
};

// host_only_port_table: see struct host_only_ports_value. Keyed by the
// host-side ifindex like tenant_gw_table, written by galactic-tap at CNI ADD
// before the host side comes up, and removed at DEL.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // ifindex
	__type(value, struct host_only_ports_value);
} host_only_port_table SEC(".maps");

// host_only_port_drops counts the packets host_only_port_drop refused.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} host_only_port_drops SEC(".maps");

// enum pmtu_stat indexes pmtu_stats: what the datapath did with each packet
// too big for where it was going, the fabric (usid_egress) or a tenant
// interface (usid_ingress and Local's local_rx). Every outcome other than the
// *_SENT_* ones drops the packet with no error sent.
enum pmtu_stat {
	// An ICMPv6 Packet Too Big was sent to an IPv6 tenant.
	PMTU_STAT_TOO_BIG_SENT_IPV6 = 0,
	// An ICMPv4 Fragmentation Needed was sent to an IPv4 tenant.
	PMTU_STAT_FRAG_NEEDED_SENT_IPV4 = 1,
	// An IPv4 packet without DF. The datapath does not fragment, and RFC 1191
	// sends Fragmentation Needed only for a packet with DF set.
	PMTU_STAT_DROPPED_NO_DF = 2,
	// The packet was itself an ICMP error, which is never answered with
	// another (RFC 4443 section 2.4, RFC 1122 section 3.2.2).
	PMTU_STAT_DROPPED_ICMP_ERROR = 3,
	// pmtu_icmp_bucket had no token left on this CPU.
	PMTU_STAT_RATE_LIMITED = 4,
	// tenant_gw_table has no gateway for this attachment in this family, so
	// there is no address to send the error from.
	PMTU_STAT_NO_GATEWAY = 5,
	// A helper failed while rewriting the packet into the error.
	PMTU_STAT_BUILD_FAILED = 6,
	// An ICMPv6 Packet Too Big was sent to the sender of an IPv6 packet too
	// big for the tenant interface it was for.
	PMTU_STAT_TOO_BIG_SENT_INBOUND_IPV6 = 7,
	// An ICMPv4 Fragmentation Needed was sent to the sender of an IPv4 packet
	// too big for the tenant interface it was for.
	PMTU_STAT_FRAG_NEEDED_SENT_INBOUND_IPV4 = 8,
	__PMTU_STAT_COUNT,
};

// pmtu_stats is sized above __PMTU_STAT_COUNT for the same reason as
// mss_clamp_stats.
#define USID_PMTU_STATS_SLOTS 16

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, USID_PMTU_STATS_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} pmtu_stats SEC(".maps");

// USID_PMTU_ICMP_RATE errors a second, with bursts of USID_PMTU_ICMP_BURST,
// per CPU. The same limits as the egress shard's NAT_ICMP_RATE and
// NAT_ICMP_BURST.
#define USID_PMTU_ICMP_RATE 1000
#define USID_PMTU_ICMP_BURST 100
#define USID_PMTU_ICMP_COST_NS (1000000000ULL / USID_PMTU_ICMP_RATE)

// struct pmtu_icmp_bucket is one CPU's token bucket, held as nanoseconds of
// credit, the same scheme as natprog's struct icmp_bucket.
struct pmtu_icmp_bucket {
	__u64 last_ns;
	__u64 credit_ns;
};

// pmtu_icmp_bucket limits the errors send_too_big sends, one bucket per CPU
// with no locking. Like the shard's, the limit is per CPU, not per tenant: one
// tenant that drains a CPU's bucket suppresses errors to every other tenant
// sending on that CPU until it refills. Each refusal is counted as
// PMTU_STAT_RATE_LIMITED.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pmtu_icmp_bucket);
} pmtu_icmp_bucket SEC(".maps");

// ---------------------------------------------------------------------
// SRv6 ingress source filter, step 2b. Every map here is new rather than a
// field on an existing one, so the loader never treats an upgrade as an
// incompatible pin and recreates the uSID decode maps.
// ---------------------------------------------------------------------

// enum src_filter_mode is src_filter_config.mode. Any value other than
// SRC_FILTER_MODE_ENFORCE counts but never drops.
enum src_filter_mode {
	SRC_FILTER_MODE_OFF = 0,
	SRC_FILTER_MODE_AUDIT = 1,
	SRC_FILTER_MODE_ENFORCE = 2,
};

// SRCF_ANY_IFACE marks an allow entry that is accepted on any interface,
// skipping the uplink binding check.
#define SRCF_ANY_IFACE (1U << 0)

// SRC_FILTER_MAX_SLOTS is the number of uplink slots iface_mask can name.
#define SRC_FILTER_MAX_SLOTS 32

// struct src_allow_key keys src_allow_table. prefixlen counts only addr's
// significant bits; a packet lookup uses 128.
struct src_allow_key {
	__u32 prefixlen;
	__u8 addr[16];
};

// struct src_allow_value is one allowed source prefix: iface_mask has bit N set
// for every uplink whose uplink_slot_table slot is N, and flags holds SRCF_*.
struct src_allow_value {
	__u32 iface_mask;
	__u32 flags;
};

// struct src_filter_config is src_filter_config_table's single value.
// populated stays zero until the control plane completes its first full sync
// of src_allow_table; until then every packet passes, counted as a bypass.
// generation is written by the control plane and never read here.
struct src_filter_config {
	__u32 mode;
	__u32 populated;
	__u32 generation;
};

// enum src_filter_stat indexes src_filter_stats. Slots past
// SRC_FILTER_STAT_BYPASS_UNPOPULATED are reserved.
enum src_filter_stat {
	SRC_FILTER_STAT_CHECKED = 0,
	SRC_FILTER_STAT_ALLOWED = 1,
	SRC_FILTER_STAT_DENY_PREFIX = 2,
	SRC_FILTER_STAT_DENY_IFACE = 3,
	SRC_FILTER_STAT_BYPASS_UNPOPULATED = 4,
	__SRC_FILTER_STAT_SLOTS = 8,
};

// struct src_denied_key keys src_filter_denied: the top 64 bits of a denied
// outer source, in wire order.
struct src_denied_key {
	__u8 prefix[8];
};

// struct src_denied_value records one denied source /64 for triage. last_reason
// is the enum src_filter_stat deny slot of the most recent denial.
struct src_denied_value {
	__u64 count;
	__u64 last_ns;
	__u32 last_ifindex;
	__u32 last_reason;
};

// src_allow_table: allowed outer source prefixes. BPF_F_NO_PREALLOC is required
// by the kernel for this map type.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 4096);
	__type(key, struct src_allow_key);
	__type(value, struct src_allow_value);
} src_allow_table SEC(".maps");

// uplink_slot_table: uplink ifindex to its bit position in iface_mask.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u32);
} uplink_slot_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct src_filter_config);
} src_filter_config_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, __SRC_FILTER_STAT_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} src_filter_stats SEC(".maps");

// src_filter_denied: a bounded, least-recently-used record of denied sources.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct src_denied_key);
	__type(value, struct src_denied_value);
} src_filter_denied SEC(".maps");

// ---------------------------------------------------------------------
// Tenant source-block check, in usid_egress. A tenant interface may send only
// from the block its attachment owns. This is independent of the outer-source
// filter above: that one checks the fabric source of an SRv6 packet, this one
// checks the workload's own IPv6 source where the workload's traffic enters the
// datapath. Every map here is new, so an upgrade never recreates an existing pin.
// ---------------------------------------------------------------------

// enum tenant_src_mode is tenant_src_config.mode. Any value other than
// TENANT_SRC_MODE_ENFORCE counts but never drops.
enum tenant_src_mode {
	TENANT_SRC_MODE_OFF = 0,
	TENANT_SRC_MODE_AUDIT = 1,
	TENANT_SRC_MODE_ENFORCE = 2,
};

// struct tenant_src_config is tenant_src_config_table's single value.
// generation is written by the control plane and never read here.
struct tenant_src_config {
	__u32 mode;
	__u32 generation;
};

// enum tenant_src_stat indexes tenant_src_stats. Every IPv6 packet checked
// counts once in TENANT_SRC_STAT_CHECKED and once in exactly one of ALLOWED,
// DENY_BLOCK, EXEMPT_LOCAL and BYPASS_UNPOPULATED. DROPPED also counts the
// DENY_BLOCK packets enforce mode dropped, so audit mode leaves it at zero.
enum tenant_src_stat {
	TENANT_SRC_STAT_CHECKED = 0,
	TENANT_SRC_STAT_ALLOWED = 1,
	TENANT_SRC_STAT_DENY_BLOCK = 2,
	TENANT_SRC_STAT_DROPPED = 3,
	TENANT_SRC_STAT_BYPASS_UNPOPULATED = 4,
	TENANT_SRC_STAT_EXEMPT_LOCAL = 5,
	__TENANT_SRC_STAT_SLOTS = 8,
};

// TENANT_BLOCK_ENFORCE in tenant_block_value.flags checks the attachment in
// enforce mode whatever tenant_src_config.mode says.
#define TENANT_BLOCK_ENFORCE (1U << 0)

// struct tenant_block_value is the block one attachment owns: addr's first
// prefixlen bits. A prefixlen of zero or above 128 is not a block and reads as
// no row. flags holds TENANT_BLOCK_*.
struct tenant_block_value {
	__u8 addr[16];
	__u32 prefixlen;
	__u32 flags;
};

// struct tenant_src_denied_key keys tenant_src_denied: the denied source and
// the attachment's host-side interface it came from.
struct tenant_src_denied_key {
	__u32 ifindex;
	__u8 src[16];
};

// struct tenant_src_denied_value records one denied source. last_reason is the
// enum tenant_src_stat deny slot of the most recent denial; it is always
// TENANT_SRC_STAT_DENY_BLOCK, the only denial reason.
struct tenant_src_denied_value {
	__u64 count;
	__u64 last_ns;
	__u32 last_reason;
	__u32 pad;
};

// tenant_block_table: the block each attachment owns, keyed by the
// attachment's host-side ifindex. A missing row passes the attachment's traffic,
// counted as a bypass, so the order a node's rows are written in cannot drop
// traffic.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct tenant_block_value);
} tenant_block_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tenant_src_config);
} tenant_src_config_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, __TENANT_SRC_STAT_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} tenant_src_stats SEC(".maps");

// tenant_src_denied: a bounded, least-recently-used record of denied sources.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct tenant_src_denied_key);
	__type(value, struct tenant_src_denied_value);
} tenant_src_denied SEC(".maps");

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

static USID_ALWAYS_INLINE void count_drop(__u32 reason)
{
	__u64 *count = bpf_map_lookup_elem(&drop_reasons, &reason);

	if (count)
		__sync_fetch_and_add(count, 1);
}

// rs_over_limit charges one Router Solicitation to ifindex's bucket and reports
// whether the link has spent its allowance. Concurrent updates from several CPUs
// can lose a refill or a charge; the bucket is a guard against floods, not an
// exact meter, so that is accepted.
static USID_NOINLINE int rs_over_limit(__u32 ifindex)
{
	const __u64 cap = USID_RS_BURST * USID_RS_INTERVAL_NS;
	__u64 now = bpf_ktime_get_ns();
	struct rs_limit_value *b = bpf_map_lookup_elem(&rs_limit_table, &ifindex);

	if (!b) {
		struct rs_limit_value fresh = {
			.last_ns = now,
			.credit_ns = cap - USID_RS_INTERVAL_NS,
		};

		bpf_map_update_elem(&rs_limit_table, &ifindex, &fresh, BPF_NOEXIST);
		return 0;
	}

	__u64 credit = b->credit_ns;

	if (now > b->last_ns) {
		__u64 elapsed = now - b->last_ns;

		credit = elapsed >= cap || credit + elapsed >= cap ? cap : credit + elapsed;
	}
	b->last_ns = now;
	if (credit < USID_RS_INTERVAL_NS) {
		b->credit_ns = credit;
		__sync_fetch_and_add(&b->dropped, 1);
		return 1;
	}
	b->credit_ns = credit - USID_RS_INTERVAL_NS;
	return 0;
}

// record_value overwrites a drop_reasons slot instead of incrementing it, for
// the temporary slots documented as values rather than counts. A counter cannot
// carry an ifindex, and a second map would need its own pinning and
// control-plane wiring for a slot that exists only until this investigation
// closes.
static USID_ALWAYS_INLINE void record_value(__u32 slot, __u64 value)
{
	__u64 *cell = bpf_map_lookup_elem(&drop_reasons, &slot);

	if (cell)
		*cell = value;
}

// vrf_direction_counter_for returns this CPU's counter for direction in
// vrf_key's vrf_traffic_counters row, or 0 when the row does not exist.
// noinline keeps its key copy off the callers' stack frames, which the
// Packet-Too-Big call chain leaves little room in.
static USID_NOINLINE struct vrf_direction_counter *vrf_direction_counter_for(__u64 vrf_key, __u32 direction)
{
	struct vrf_traffic_value *v = bpf_map_lookup_elem(&vrf_traffic_counters, &vrf_key);

	if (!v)
		return 0;
	return direction == VRF_DIRECTION_EGRESS ? &v->egress : &v->ingress;
}

// count_vrf_forwarded counts one packet of bytes tenant bytes as forwarded in
// direction for vrf_key. A plain increment: the counter is this CPU's own, and
// a TC program runs to completion on its CPU.
static USID_ALWAYS_INLINE void count_vrf_forwarded(__u64 vrf_key, __u32 direction, __u64 bytes)
{
	struct vrf_direction_counter *c = vrf_direction_counter_for(vrf_key, direction);

	if (c) {
		c->packets++;
		c->bytes += bytes;
	}
}

// count_attachment_forwarded is count_vrf_forwarded for the VRF of the
// attachment whose host-side interface is ifindex, resolved through
// ifindex_vrf_table. An unregistered ifindex counts nothing.
static USID_NOINLINE void count_attachment_forwarded(__u32 ifindex, __u32 direction, __u64 bytes)
{
	struct ifindex_vrf_value *iv = bpf_map_lookup_elem(&ifindex_vrf_table, &ifindex);

	if (iv)
		count_vrf_forwarded((iv->block << 12) | iv->argument, direction, bytes);
}

// tenant_len is the length of the tenant packet in skb, its L3 header and
// payload, for an skb carrying no outer header: everything after the Ethernet
// header.
static USID_ALWAYS_INLINE __u64 tenant_len(const struct __sk_buff *skb)
{
	return skb->len > sizeof(struct usid_ethhdr) ? skb->len - sizeof(struct usid_ethhdr) : 0;
}

// is_own_gateway reports whether the destination usid_egress copied into
// service_fib_scratch's dest_addr, in family, is one of the IPAM gateway
// addresses of the attachment whose host-side interface is ifindex. An IPv4
// address occupies the first four bytes. An attachment with no
// tenant_gw_table row has no gateway. It reads the destination itself rather
// than taking a pointer to it, which keeps the verifier's cost for its
// callers flat.
static USID_NOINLINE int is_own_gateway(__u32 ifindex, __u32 family)
{
	__u32 scratch_key = 0;
	struct service_fib_scratch_value *scratch = bpf_map_lookup_elem(&service_fib_scratch, &scratch_key);
	struct tenant_gw_value *gw = bpf_map_lookup_elem(&tenant_gw_table, &ifindex);

	if (!scratch || !gw)
		return 0;

	__u8 diff = 0;

	if (family == USID_EGRESS_ROUTE_FAMILY_INET4) {
#pragma unroll
		for (int i = 0; i < 4; i++)
			diff |= scratch->dest_addr[i] ^ gw->gw4[i];
		return diff == 0;
	}

#pragma unroll
	for (int i = 0; i < 16; i++)
		diff |= scratch->dest_addr[i] ^ gw->gw6[i];
	return diff == 0;
}

// ---------------------------------------------------------------------
// Interface traffic policy. See
// docs/enhancements/networking/interface-traffic-policy for the design.
//
// Each managed interface has an ingress and an egress binding, each pointing
// at an immutable compiled snapshot: an inner array whose slot 0 is a header
// and whose slots 1..count are entries, walked in order until the first
// match. galactic-router publishes a snapshot by inserting a new inner map
// with one outer-map update, so a packet evaluates against one whole
// snapshot, old or new.
//
// tp_capture parses the packet once, at the top of a program and before any
// rewrite, into tp_scratch; tp_decide evaluates that capture at the exit the
// packet is about to take, with the forwarding path that exit implies. In
// mode off both return at once and nothing else changes.
// ---------------------------------------------------------------------

#define TP_MODE_OFF 0
#define TP_MODE_AUDIT 1
#define TP_MODE_ENFORCE 2

#define TP_DIR_INGRESS 0
#define TP_DIR_EGRESS 1

#define TP_PATH_UNKNOWN 0
#define TP_PATH_PRIVATE 1
#define TP_PATH_PUBLIC_NAT 2
#define TP_PATH_PUBLIC_SERVICE 3

#define TP_KIND_TENANT 1
#define TP_KIND_INFRA 2

// Fallback reasons, the metric's fixed reason enum.
#define TP_REASON_NO_MATCH 0
#define TP_REASON_POLICY_UNAVAILABLE 1
#define TP_REASON_PARSE_ERROR 2
#define TP_REASON_CLASSIFICATION_ERROR 3
#define TP_REASON_COUNT 4

#define TP_ACCOUNTING_MISSING_RULE_COUNTER 0

// Capture outcomes.
#define TP_CAPTURE_SKIPPED 0 // mode off: nothing captured
#define TP_CAPTURE_OK 1 // a well-formed IP packet the rules decide
#define TP_CAPTURE_PARSE_ERROR 2
#define TP_CAPTURE_LINK_OP 3 // validated ARP or neighbor discovery, outside the rules
#define TP_CAPTURE_LINK_DROP 4 // any other non-IP frame, or invalid ARP

// Compiled entry flags, the same bits as trafficpolicy.EntryFlag.
#define TP_F_ALLOW (1u << 0)
#define TP_F_PATH (1u << 1)
#define TP_F_FAMILY (1u << 2)
#define TP_F_PROTO (1u << 3)
#define TP_F_SOURCE (1u << 4)
#define TP_F_DEST (1u << 5)
#define TP_F_SPORT (1u << 6)
#define TP_F_DPORT (1u << 7)
#define TP_F_ICMP_TYPE (1u << 8)
#define TP_F_ICMP_CODE (1u << 9)

#define TP_MAX_ENTRIES 256
#define TP_RULE_COUNTER_ROWS 16384
#define TP_IPV6_MAX_EXT_HEADERS 4
#define TP_IPV6_MAX_EXT_BYTES 256
#define TP_ETH_P_ARP 0x0806

#define TP_ICMPV6_RS 133
#define TP_ICMPV6_RA 134
#define TP_ICMPV6_NS 135
#define TP_ICMPV6_NA 136
#define TP_IPPROTO_ESP 50
#define TP_IPPROTO_NONE 59
#define TP_IPPROTO_ICMP 1

// struct tp_state_value is tp_state's one slot: the enforcement mode and
// whether tp_nat_locator_table holds every shard locator yet.
struct tp_state_value {
	__u32 mode;
	__u32 nat_locators_synced;
	// mark is the bit pattern usid_ingress sets on a packet it has decided
	// and sends by bpf_redirect or bpf_redirect_neigh, both of which pass the
	// receiver's tc egress, so tp_deliver does not decide it again. Only
	// these bits are set and cleared; the rest of the mark is left alone.
	// Zero disables it.
	__u32 mark;
	// capable is set by galactic-cni when the kernel passed the traffic
	// policy preflight. CNI ADD refuses a managed interface while the mode
	// is on and this is clear.
	__u32 capable;
};

// struct tp_iface_value marks an interface Galactic manages. policy_token is
// random per interface lifetime, written at CNI ADD and never changed after,
// so a recycled ifindex never matches an old snapshot's header.
struct tp_iface_value {
	__u64 policy_token;
	__u32 kind;
	__u32 state;
};

// struct tp_iface_addr_key is one address an interface was assigned, for the
// link-operation source checks. An IPv4 address occupies the first 4 bytes.
struct tp_iface_addr_key {
	__u32 ifindex;
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct tp_binding_key {
	__u32 ifindex;
	__u32 direction;
};

// struct tp_entry is one compiled entry. Ports are host order, addresses
// network order, an IPv4 address in the first 4 bytes. Each prefix carries
// its mask, computed in user space, so matching is a branch-free masked
// compare rather than one the verifier has to explore bit length by bit
// length.
struct tp_entry {
	__u16 flags;
	__u16 rule;
	__u8 path;
	__u8 family;
	__u8 proto;
	__u8 icmp_type;
	__u8 icmp_code;
	__u8 pad[3];
	__u16 sport_lo;
	__u16 sport_hi;
	__u16 dport_lo;
	__u16 dport_hi;
	__u8 pad2[4];
	__u64 src[2];
	__u64 src_mask[2];
	__u64 dst[2];
	__u64 dst_mask[2];
};

// struct tp_header is slot 0 of a snapshot, the same size as an entry. The
// datapath reads only the token, counter_base and count; generation and
// policy_uid record which policy the snapshot was compiled from, so a
// restarted galactic-router can adopt it and its counter rows.
struct tp_header {
	__u64 policy_token;
	__u32 counter_base;
	__u32 count;
	__u64 generation;
	__u8 policy_uid[16];
	__u8 pad[48];
};

union tp_slot {
	struct tp_entry entry;
	struct tp_header header;
};

struct tp_counter {
	__u64 packets;
	__u64 bytes;
};

struct tp_fallback_key {
	__u32 ifindex;
	__u8 direction;
	__u8 reason;
	__u8 pad[2];
	__u64 policy_token;
};

// struct tp_scratch_value is one packet's capture and the evaluation state
// tp_decide and its callback share. Per-CPU, and written and read within one
// program run.
struct tp_scratch_value {
	__u8 status;
	__u8 family;
	__u8 proto;
	__u8 has_ports;
	__u8 icmp_type;
	__u8 icmp_code;
	__u8 path;
	__u8 result;
	__u16 sport;
	__u16 dport;
	__u32 count;
	__u32 rule;
	__u32 allow;
	__u64 bytes;
	__u8 src[16];
	__u8 dst[16];
};

#define TP_RESULT_NONE 0
#define TP_RESULT_MATCH 1
#define TP_RESULT_CLASSIFICATION_ERROR 2

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tp_state_value);
} tp_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); // host-side ifindex
	__type(value, struct tp_iface_value);
} tp_iface_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 65536);
	__type(key, struct tp_iface_addr_key);
	__type(value, __u8);
} tp_iface_addr_table SEC(".maps");

struct tp_snapshot_inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, TP_MAX_ENTRIES + 1);
	__type(key, __u32);
	__type(value, union tp_slot);
};

// tp_snapshot_template is never read or written; like
// egress_shard_group_template, it makes the compiler emit the full BTF of the
// inner value type.
struct tp_snapshot_inner tp_snapshot_template SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, 32768);
	__type(key, struct tp_binding_key);
	__array(values, struct tp_snapshot_inner);
} tp_binding_table SEC(".maps");

// tp_nat_locator_table holds the top 64 bits (Block and Node) of every NAT
// shard SID. The EgressShard controller keeps those disjoint from every
// BGPRouter locator, so a route or an outer source whose locator is here is
// a NAT shard's.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} tp_nat_locator_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, TP_RULE_COUNTER_ROWS);
	__type(key, __u32);
	__type(value, struct tp_counter);
} tp_rule_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC); // rows exist only for live interfaces
	__uint(max_entries, 65536);
	__type(key, struct tp_fallback_key);
	__type(value, struct tp_counter);
} tp_fallback_counters SEC(".maps");

// tp_unattributed_counters: [direction * TP_REASON_COUNT + reason], for
// policy drops whose interface or fallback row cannot be resolved.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2 * TP_REASON_COUNT);
	__type(key, __u32);
	__type(value, struct tp_counter);
} tp_unattributed_counters SEC(".maps");

// tp_accounting_errors: [direction * 2 + allow], a verdict whose rule
// counter row was missing.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} tp_accounting_errors SEC(".maps");

// tp_link_drops: [direction], non-IP frames and invalid ARP dropped outside
// the IP rules.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct tp_counter);
} tp_link_drops SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tp_scratch_value);
} tp_scratch SEC(".maps");

static long (*bpf_for_each_map_elem)(void *map, void *callback_fn, void *callback_ctx, __u64 flags) =
	(void *) BPF_FUNC_for_each_map_elem;

static USID_ALWAYS_INLINE __u32 tp_mode(void)
{
	__u32 key = 0;
	struct tp_state_value *st = bpf_map_lookup_elem(&tp_state, &key);

	return st ? st->mode : TP_MODE_OFF;
}

static USID_ALWAYS_INLINE void tp_add(struct tp_counter *c, __u64 bytes)
{
	c->packets += 1;
	c->bytes += bytes;
}

// tp_iface_has_addr reports whether addr (family 4 or 6) is one of ifindex's
// assigned addresses.
static USID_ALWAYS_INLINE int tp_iface_has_addr(__u32 ifindex, __u8 family, const __u8 *addr)
{
	struct tp_iface_addr_key k;

	__builtin_memset(&k, 0, sizeof(k));
	k.ifindex = ifindex;
	k.family = family;
	__builtin_memcpy(k.addr, addr, family == 4 ? 4 : 16);
	return bpf_map_lookup_elem(&tp_iface_addr_table, &k) != 0;
}

static USID_ALWAYS_INLINE int tp_is_zero(const __u8 *a, int n)
{
	__u8 acc = 0;

	for (int i = 0; i < 16; i++)
		if (i < n)
			acc |= a[i];
	return acc == 0;
}

static USID_ALWAYS_INLINE int tp_is_link_local6(const __u8 *a)
{
	return a[0] == 0xFE && (a[1] & 0xC0) == 0x80;
}

// tp_capture_arp validates an ARP frame for the link-operation exception.
static USID_ALWAYS_INLINE __u8 tp_capture_arp(struct __sk_buff *skb, __u32 dir, __u32 ifindex)
{
	__u8 arp[28];

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, arp, sizeof(arp)))
		return TP_CAPTURE_LINK_DROP;
	// hardware Ethernet, protocol IPv4, lengths 6 and 4, request or reply
	if (arp[0] != 0 || arp[1] != 1 || arp[2] != 0x08 || arp[3] != 0x00 || arp[4] != 6 || arp[5] != 4 ||
	    arp[6] != 0 || (arp[7] != 1 && arp[7] != 2))
		return TP_CAPTURE_LINK_DROP;
	if (dir == TP_DIR_INGRESS)
		return TP_CAPTURE_LINK_OP;

	const __u8 *sender = &arp[14];
	const __u8 *target = &arp[24];

	if (!tp_is_zero(sender, 4) && !tp_iface_has_addr(ifindex, 4, sender))
		return TP_CAPTURE_LINK_DROP;
	struct tenant_gw_value *gw = bpf_map_lookup_elem(&tenant_gw_table, &ifindex);
	__u8 to_gw = 0, to_self = 0;

	for (int i = 0; i < 4; i++) {
		to_gw |= gw ? (target[i] ^ gw->gw4[i]) : 1;
		to_self |= target[i] ^ sender[i];
	}
	// The gateway, the sender itself (gratuitous ARP), or one of the
	// interface's own addresses (an RFC 5227 probe from 0.0.0.0).
	if (to_gw == 0 || to_self == 0 || tp_iface_has_addr(ifindex, 4, target))
		return TP_CAPTURE_LINK_OP;
	return TP_CAPTURE_LINK_DROP;
}

// tp_ndp_link_op reports whether a validated IPv6 packet is a neighbor
// discovery message on the link-operation allowlist for dir. A message the
// kernel forwarded has a hop limit below 255 and is ordinary traffic.
static USID_ALWAYS_INLINE int tp_ndp_link_op(struct tp_scratch_value *s, __u8 hop_limit, __u32 payload, __u32 dir,
					     __u32 ifindex)
{
	if (s->proto != USID_IPPROTO_ICMPV6 || hop_limit != 255 || s->icmp_code != 0)
		return 0;
	__u8 t = s->icmp_type;
	__u32 min = t == TP_ICMPV6_RS ? 8 : t == TP_ICMPV6_RA ? 16 : 24;

	if (payload < min)
		return 0;
	// Toward the workload, a hop limit of 255 already proves the message was
	// sent on the link and not forwarded (RFC 4861 7.1.1). Its source is not
	// checked: the host answers a solicitation for the gateway from the
	// gateway's own address, which is not link-local.
	if (dir == TP_DIR_INGRESS)
		return t == TP_ICMPV6_RA || t == TP_ICMPV6_NS || t == TP_ICMPV6_NA;
	if (t != TP_ICMPV6_RS && t != TP_ICMPV6_NS && t != TP_ICMPV6_NA)
		return 0;
	if (!tp_is_link_local6(s->src) && !(t == TP_ICMPV6_NS && tp_is_zero(s->src, 16)) &&
	    !tp_iface_has_addr(ifindex, 6, s->src))
		return 0;
	if (tp_is_link_local6(s->dst) || (s->dst[0] == 0xFF && s->dst[1] == 0x02))
		return 1;
	struct tenant_gw_value *gw = bpf_map_lookup_elem(&tenant_gw_table, &ifindex);
	__u8 diff = 0;

	if (!gw)
		return 0;
	for (int i = 0; i < 16; i++)
		diff |= s->dst[i] ^ gw->gw6[i];
	return diff == 0;
}

// tp_capture_l4 reads the transport fields at off, which must lie inside an
// IP packet of ip_end bytes from the start of the frame.
static USID_ALWAYS_INLINE __u8 tp_capture_l4(struct __sk_buff *skb, struct tp_scratch_value *s, __u32 off,
					     __u32 ip_end)
{
	if (s->proto == USID_IPPROTO_TCP || s->proto == USID_IPPROTO_UDP) {
		__u32 need = s->proto == USID_IPPROTO_TCP ? USID_TCP_MIN_HDR_LEN : USID_UDP_HDR_LEN;
		struct usid_l4ports ports;

		if (off + need > ip_end || bpf_skb_load_bytes(skb, off, &ports, sizeof(ports)))
			return TP_CAPTURE_PARSE_ERROR;
		s->has_ports = 1;
		s->sport = __builtin_bswap16(ports.source);
		s->dport = __builtin_bswap16(ports.dest);
	} else if (s->proto == TP_IPPROTO_ICMP || s->proto == USID_IPPROTO_ICMPV6) {
		__u8 tc[2];

		if (off + 4 > ip_end || bpf_skb_load_bytes(skb, off, tc, sizeof(tc)))
			return TP_CAPTURE_PARSE_ERROR;
		s->icmp_type = tc[0];
		s->icmp_code = tc[1];
	}
	return TP_CAPTURE_OK;
}

static USID_ALWAYS_INLINE __u8 tp_capture_ip4(struct __sk_buff *skb, struct tp_scratch_value *s, __u32 frame_l3)
{
	struct usid_iphdr ip4;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip4, sizeof(ip4)))
		return TP_CAPTURE_PARSE_ERROR;
	__u32 hlen = (__u32) (ip4.ver_ihl & 0x0F) << 2;
	__u32 tot = __builtin_bswap16(ip4.tot_len);

	if ((ip4.ver_ihl >> 4) != 4 || hlen < USID_IPV4_MIN_HDR_LEN)
		return TP_CAPTURE_PARSE_ERROR;
	// A GSO super-packet may carry a total length of 0 (BIG TCP); its
	// observable length is the buffer.
	if (tot == 0 && skb->gso_segs > 1)
		tot = frame_l3;
	if (tot < hlen || tot > frame_l3)
		return TP_CAPTURE_PARSE_ERROR;
	s->bytes = tot;
	if (__builtin_bswap16(ip4.frag_off) & (USID_IPV4_MORE_FRAGMENTS | USID_IPV4_FRAG_OFFSET_MASK))
		return TP_CAPTURE_PARSE_ERROR;
	s->family = 4;
	s->proto = ip4.protocol;
	__builtin_memcpy(s->src, ip4.saddr, 4);
	__builtin_memcpy(s->dst, ip4.daddr, 4);
	return tp_capture_l4(skb, s, USID_L3_OFFSET + hlen, USID_L3_OFFSET + tot);
}

static USID_ALWAYS_INLINE __u8 tp_capture_ip6(struct __sk_buff *skb, struct tp_scratch_value *s, __u32 dir,
					      __u32 ifindex, __u32 frame_l3, __u32 tunneled)
{
	struct usid_ip6hdr ip6;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip6, sizeof(ip6)))
		return TP_CAPTURE_PARSE_ERROR;
	__u32 payload = __builtin_bswap16(ip6.payload_len);

	if ((ip6.vtc_flow[0] >> 4) != 6)
		return TP_CAPTURE_PARSE_ERROR;
	if (payload == 0 && skb->gso_segs > 1 && frame_l3 > sizeof(ip6))
		payload = frame_l3 - sizeof(ip6);
	if (sizeof(ip6) + payload > frame_l3)
		return TP_CAPTURE_PARSE_ERROR;
	s->bytes = sizeof(ip6) + payload;
	s->family = 6;
	__builtin_memcpy(s->src, ip6.saddr, 16);
	__builtin_memcpy(s->dst, ip6.daddr, 16);

	__u32 ip_end = USID_L3_OFFSET + sizeof(ip6) + payload;
	__u32 off = USID_L3_OFFSET + sizeof(ip6);
	__u8 next = ip6.nexthdr;

	int ext_seen = 0;

	for (int i = 0; i < TP_IPV6_MAX_EXT_HEADERS; i++) {
		if (next != USID_IPPROTO_HOPOPTS && next != USID_IPPROTO_DSTOPTS && next != USID_IPPROTO_ROUTING)
			break;
		if (next == USID_IPPROTO_HOPOPTS && i != 0)
			return TP_CAPTURE_PARSE_ERROR;
		__u8 ext[4];

		if (off + 8 > ip_end || bpf_skb_load_bytes(skb, off, ext, sizeof(ext)))
			return TP_CAPTURE_PARSE_ERROR;
		// A Routing header with segments left would send the packet on to a
		// destination other than the one evaluated.
		if (next == USID_IPPROTO_ROUTING && ext[3] != 0)
			return TP_CAPTURE_PARSE_ERROR;
		off += ((__u32) ext[1] + 1) * 8;
		next = ext[0];
		ext_seen = 1;
		if (off - USID_L3_OFFSET - sizeof(ip6) > TP_IPV6_MAX_EXT_BYTES)
			return TP_CAPTURE_PARSE_ERROR;
	}
	switch (next) {
	case USID_IPPROTO_HOPOPTS:
	case USID_IPPROTO_DSTOPTS:
	case USID_IPPROTO_ROUTING: // more than the bound
	case USID_IPPROTO_FRAGMENT:
	case USID_IPPROTO_AH:
	case 135: // Mobility
	case 139: // HIP
	case 140: // Shim6
	case 253: // experimental
	case 254:
		return TP_CAPTURE_PARSE_ERROR;
	}
	if (off > ip_end)
		return TP_CAPTURE_PARSE_ERROR;
	s->proto = next;
	if (next == TP_IPPROTO_ESP || next == TP_IPPROTO_NONE)
		return TP_CAPTURE_OK;
	__u8 st = tp_capture_l4(skb, s, off, ip_end);

	// Only a bare neighbor discovery message is a link operation, the same
	// shape usid_egress's own neighbor discovery bail recognizes.
	// A packet decapsulated from the fabric came from another node, however
	// its hop limit reads, so it is never a link operation.
	if (st == TP_CAPTURE_OK && !tunneled && !ext_seen && tp_ndp_link_op(s, ip6.hop_limit, ip_end - off, dir, ifindex))
		return TP_CAPTURE_LINK_OP;
	return st;
}

// tp_capture parses skb's tenant packet into tp_scratch for a later
// tp_decide. Called at the top of a program, before any rewrite, so egress
// rules see the workload's own addresses. It reads with bpf_skb_load_bytes,
// so it works on a nonlinear skb and leaves no packet pointer to invalidate.
__attribute__((noinline)) int tp_capture(struct __sk_buff *skb, __u32 dir, __u32 ifindex, __u32 tunneled)
{
	__u32 key = 0;
	struct tp_scratch_value *s = bpf_map_lookup_elem(&tp_scratch, &key);

	if (!s)
		return 0;
	if (tp_mode() == TP_MODE_OFF) {
		s->status = TP_CAPTURE_SKIPPED;
		return 0;
	}
	__builtin_memset(s, 0, sizeof(*s));

	__u32 frame_l3 = skb->len > USID_L3_OFFSET ? skb->len - USID_L3_OFFSET : 0;
	__be16 proto;

	if (bpf_skb_load_bytes(skb, 12, &proto, sizeof(proto))) {
		s->status = TP_CAPTURE_LINK_DROP;
		return 0;
	}
	if (proto == __builtin_bswap16(TP_ETH_P_ARP)) {
		s->bytes = frame_l3;
		s->status = tp_capture_arp(skb, dir, ifindex);
	}
	else if (proto == __builtin_bswap16(USID_ETH_P_IP))
		s->status = tp_capture_ip4(skb, s, frame_l3);
	else if (proto == __builtin_bswap16(USID_ETH_P_IPV6))
		s->status = tp_capture_ip6(skb, s, dir, ifindex, frame_l3, tunneled);
	else {
		s->bytes = frame_l3;
		s->status = TP_CAPTURE_LINK_DROP;
	}
	return 0;
}

static USID_ALWAYS_INLINE int tp_prefix_match(const __u64 *rule, const __u64 *mask, const __u8 *addr)
{
	__u64 a[2];

	__builtin_memcpy(a, addr, sizeof(a));
	return (((rule[0] ^ a[0]) & mask[0]) | ((rule[1] ^ a[1]) & mask[1])) == 0;
}

// tp_match_entry is the callback bpf_for_each_map_elem calls for each slot
// of a snapshot, in index order. It returns 1 to stop the walk.
static long tp_match_entry(void *map, __u32 *key, union tp_slot *slot, void *ctx)
{
	__u32 idx = *key;
	__u32 sk = 0;
	struct tp_scratch_value *s = bpf_map_lookup_elem(&tp_scratch, &sk);

	if (!s)
		return 1;
	if (idx == 0)
		return 0; // the header
	if (idx > s->count)
		return 1;
	struct tp_entry *e = &slot->entry;
	__u16 f = e->flags;

	if ((f & TP_F_FAMILY) && e->family != s->family)
		return 0;
	if ((f & TP_F_PROTO) && e->proto != s->proto)
		return 0;
	if ((f & TP_F_SOURCE) && !tp_prefix_match(e->src, e->src_mask, s->src))
		return 0;
	if ((f & TP_F_DEST) && !tp_prefix_match(e->dst, e->dst_mask, s->dst))
		return 0;
	if ((f & TP_F_SPORT) && (!s->has_ports || s->sport < e->sport_lo || s->sport > e->sport_hi))
		return 0;
	if ((f & TP_F_DPORT) && (!s->has_ports || s->dport < e->dport_lo || s->dport > e->dport_hi))
		return 0;
	if ((f & TP_F_ICMP_TYPE) && e->icmp_type != s->icmp_type)
		return 0;
	if ((f & TP_F_ICMP_CODE) && e->icmp_code != s->icmp_code)
		return 0;
	if (f & TP_F_PATH) {
		if (s->path == TP_PATH_UNKNOWN) {
			s->result = TP_RESULT_CLASSIFICATION_ERROR;
			return 1;
		}
		if (e->path != s->path)
			return 0;
	}
	s->result = TP_RESULT_MATCH;
	s->rule = e->rule;
	s->allow = (f & TP_F_ALLOW) != 0;
	return 1;
}

static USID_ALWAYS_INLINE void tp_count_unattributed(__u32 dir, __u32 reason, __u64 bytes)
{
	__u32 k = dir * TP_REASON_COUNT + reason;
	struct tp_counter *c = bpf_map_lookup_elem(&tp_unattributed_counters, &k);

	if (c)
		tp_add(c, bytes);
}

static USID_ALWAYS_INLINE void tp_count_fallback(__u32 ifindex, __u64 token, __u32 dir, __u32 reason,
						 __u64 bytes)
{
	struct tp_fallback_key k;

	__builtin_memset(&k, 0, sizeof(k));
	k.ifindex = ifindex;
	k.direction = (__u8) dir;
	k.reason = (__u8) reason;
	k.policy_token = token;
	struct tp_counter *c = bpf_map_lookup_elem(&tp_fallback_counters, &k);

	if (c)
		tp_add(c, bytes);
	else
		tp_count_unattributed(dir, reason, bytes);
}

// tp_decide is the policy verdict for the packet tp_capture last parsed,
// leaving through ifindex in dir on path. It returns 1 when the packet must
// be dropped, which only mode enforce ever asks for; mode audit counts the
// same outcome and forwards. Exactly one outcome is counted per call.
__attribute__((noinline)) int tp_decide(__u32 ifindex, __u32 dir, __u32 path)
{
	__u32 mode = tp_mode();

	if (mode == TP_MODE_OFF || dir > TP_DIR_EGRESS)
		return 0;
	int enforce = mode == TP_MODE_ENFORCE;
	__u32 sk = 0;
	struct tp_scratch_value *s = bpf_map_lookup_elem(&tp_scratch, &sk);

	if (!s)
		return enforce;
	__u64 bytes = s->bytes;
	struct tp_iface_value *iface = bpf_map_lookup_elem(&tp_iface_table, &ifindex);

	if (!iface) {
		tp_count_unattributed(dir, TP_REASON_POLICY_UNAVAILABLE, bytes);
		return enforce;
	}
	if (iface->kind == TP_KIND_INFRA)
		return 0;
	__u64 token = iface->policy_token;

	switch (s->status) {
	case TP_CAPTURE_LINK_OP:
	case TP_CAPTURE_SKIPPED: // captured while the mode was off
		return 0;
	case TP_CAPTURE_LINK_DROP: {
		struct tp_counter *c = bpf_map_lookup_elem(&tp_link_drops, &dir);

		if (c)
			tp_add(c, bytes);
		return enforce;
	}
	case TP_CAPTURE_OK:
		break;
	default:
		tp_count_fallback(ifindex, token, dir, TP_REASON_PARSE_ERROR, bytes);
		return enforce;
	}

	struct tp_binding_key bk = {.ifindex = ifindex, .direction = dir};
	void *snapshot = bpf_map_lookup_elem(&tp_binding_table, &bk);

	if (!snapshot) {
		tp_count_fallback(ifindex, token, dir, TP_REASON_POLICY_UNAVAILABLE, bytes);
		return enforce;
	}
	__u32 zero = 0;
	union tp_slot *head = bpf_map_lookup_elem(snapshot, &zero);

	if (!head || head->header.policy_token != token) {
		tp_count_fallback(ifindex, token, dir, TP_REASON_POLICY_UNAVAILABLE, bytes);
		return enforce;
	}
	__u32 counter_base = head->header.counter_base;

	s->count = head->header.count;
	s->path = (__u8) path;
	s->result = TP_RESULT_NONE;
	bpf_for_each_map_elem(snapshot, tp_match_entry, 0, 0);

	if (s->result == TP_RESULT_CLASSIFICATION_ERROR) {
		tp_count_fallback(ifindex, token, dir, TP_REASON_CLASSIFICATION_ERROR, bytes);
		return enforce;
	}
	if (s->result != TP_RESULT_MATCH) {
		tp_count_fallback(ifindex, token, dir, TP_REASON_NO_MATCH, bytes);
		return enforce;
	}
	__u32 allow = s->allow;
	__u32 row = counter_base + s->rule;
	struct tp_counter *c = bpf_map_lookup_elem(&tp_rule_counters, &row);

	if (c) {
		tp_add(c, bytes);
	} else {
		__u32 ek = dir * 2 + allow;
		__u64 *err = bpf_map_lookup_elem(&tp_accounting_errors, &ek);

		if (err)
			*err += 1;
	}
	return enforce && !allow;
}

// tp_route_path classifies an egress route: a shard group sentinel, or a
// route whose SID's locator is a NAT shard's, is PublicNAT; anything else is
// Private. An encapsulating route before the NAT locators have synced is
// unknown, since it could be either.
static USID_ALWAYS_INLINE __u32 tp_route_path(const struct egress_route_value *rv)
{
	if (rv->link_ifindex == USID_EGRESS_GROUP_SENTINEL)
		return TP_PATH_PUBLIC_NAT;
	// An ECMP group is one VPC route toward the nodes advertising it, never a
	// NAT shard.
	if (rv->link_ifindex == 0 || rv->link_ifindex == USID_EGRESS_ECMP_SENTINEL)
		return TP_PATH_PRIVATE;
	__u32 key = 0;
	struct tp_state_value *st = bpf_map_lookup_elem(&tp_state, &key);

	if (!st || st->mode == TP_MODE_OFF)
		return TP_PATH_PRIVATE; // unused: tp_decide does nothing while off
	if (!st->nat_locators_synced)
		return TP_PATH_UNKNOWN;
	__u64 locator;

	__builtin_memcpy(&locator, rv->sid, sizeof(locator));
	return bpf_map_lookup_elem(&tp_nat_locator_table, &locator) ? TP_PATH_PUBLIC_NAT : TP_PATH_PRIVATE;
}

// tp_ingress_path classifies a decapsulated packet by its outer header, read
// before the strip: a private service tunnel is Private, a gateway delivery
// (a nonzero backend slot) PublicService, and a packet whose outer source is a
// NAT shard's SID PublicNAT. Before the NAT locators have synced it is
// unknown.
static USID_ALWAYS_INLINE __u32 tp_ingress_path(const __u8 *outer_saddr, __u8 service_tunnel, __u16 backend_slot)
{
	__u32 key = 0;
	struct tp_state_value *st = bpf_map_lookup_elem(&tp_state, &key);

	if (!st || st->mode == TP_MODE_OFF)
		return TP_PATH_PRIVATE; // unused: tp_decide does nothing while off
	if (service_tunnel)
		return TP_PATH_PRIVATE;
	if (backend_slot != 0)
		return TP_PATH_PUBLIC_SERVICE;
	if (!st->nat_locators_synced)
		return TP_PATH_UNKNOWN;
	__u64 locator;

	__builtin_memcpy(&locator, outer_saddr, sizeof(locator));
	return bpf_map_lookup_elem(&tp_nat_locator_table, &locator) ? TP_PATH_PUBLIC_NAT : TP_PATH_PRIVATE;
}

// tp_ingress_mark is the mark tp_deliver skips, or zero.
static USID_ALWAYS_INLINE __u32 tp_ingress_mark(void)
{
	__u32 key = 0;
	struct tp_state_value *st = bpf_map_lookup_elem(&tp_state, &key);

	return st && st->mode != TP_MODE_OFF ? st->mark : 0;
}

// count_claimed_drop is count_drop plus the per-entry dropped_packets bump, for
// every drop after step 6's vrf_table match, that is, every drop of a packet
// already claimed by a specific tenant. It also counts the drop in direction
// for vrf_key in vrf_traffic_counters.
// edge_addr_on_link reports whether a is link-local (fe80::/10), an
// interface- or link-scope multicast group (ffx1::/16, ffx2::/16, whatever
// the flags) or unspecified: an address whose traffic never leaves the link.
static USID_ALWAYS_INLINE int edge_addr_on_link(const __u8 *a)
{
	if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
		return 1;
	if (a[0] == 0xff && ((a[1] & 0x0f) == 0x01 || (a[1] & 0x0f) == 0x02))
		return 1;
	__u64 hi, lo;

	__builtin_memcpy(&hi, a, sizeof(hi));
	__builtin_memcpy(&lo, a + 8, sizeof(lo));
	return hi == 0 && lo == 0;
}

// edge_gate_open reports whether addr may cross edge host link ifindex: the
// link's own address, or a prefix whose gate deadline is still ahead. stat is
// counted when it may not.
static USID_ALWAYS_INLINE int edge_gate_open(__u32 ifindex, struct edge_link_value *link, const __u8 *addr, __u32 stat)
{
	__u64 a_hi, a_lo, l_hi, l_lo;

	__builtin_memcpy(&a_hi, addr, sizeof(a_hi));
	__builtin_memcpy(&a_lo, addr + 8, sizeof(a_lo));
	__builtin_memcpy(&l_hi, link->addr, sizeof(l_hi));
	__builtin_memcpy(&l_lo, link->addr + 8, sizeof(l_lo));
	if (a_hi == l_hi && a_lo == l_lo)
		return 1;

	struct edge_gate_key key = { .prefixlen = 32 + 128, .ifindex = ifindex };

	__builtin_memcpy(key.addr, addr, sizeof(key.addr));
	struct edge_gate_value *gate = bpf_map_lookup_elem(&edge_gate_table, &key);

	if (gate && bpf_ktime_get_boot_ns() < gate->deadline_ns)
		return 1;
	__u64 *count = bpf_map_lookup_elem(&edge_gate_stats, &stat);

	if (count)
		*count += 1;
	return 0;
}

// edge_gate_packet reports whether the packet at data, an Ethernet frame on
// edge host link ifindex, may cross it: by its destination when dst is set,
// otherwise by its source. An IPv4 packet, or one too short to read, never
// may: an edge attachment is IPv6 only.
static USID_ALWAYS_INLINE int edge_gate_packet(__u32 ifindex, struct edge_link_value *link, void *data, void *data_end,
					       int dst, __u32 stat)
{
	struct usid_ethhdr *eth = data;
	struct usid_ip6hdr *ip6 = (void *) (eth + 1);

	if ((void *) (ip6 + 1) > data_end || eth->h_proto != __builtin_bswap16(USID_ETH_P_IPV6)) {
		__u64 *count = bpf_map_lookup_elem(&edge_gate_stats, &stat);

		if (count)
			*count += 1;
		return 0;
	}
	if (edge_addr_on_link(ip6->daddr) && (dst || edge_addr_on_link(ip6->saddr)))
		return 1;
	return edge_gate_open(ifindex, link, dst ? ip6->daddr : ip6->saddr, stat);
}

// edge_gate_skb reports whether the Ethernet frame at skb->data may cross
// host link ifindex, as edge_gate_packet decides, or 1 when ifindex is not
// an edge link. A global function rather than an inlined one: the verifier
// checks it once on its own, instead of on every path into each program that
// calls it, which the gate's branches would otherwise multiply.
__attribute__((noinline)) int edge_gate_skb(struct __sk_buff *skb, __u32 ifindex, __u32 dst, __u32 stat)
{
	struct edge_link_value *link = bpf_map_lookup_elem(&edge_link_table, &ifindex);

	if (!link)
		return 1;
	return edge_gate_packet(ifindex, link, (void *) (long) skb->data, (void *) (long) skb->data_end, dst, stat);
}

static USID_ALWAYS_INLINE void count_claimed_drop(__u32 reason, struct vrf_value *vrf, __u64 vrf_key, __u32 direction)
{
	count_drop(reason);
	__sync_fetch_and_add(&vrf->dropped_packets, 1);

	struct vrf_direction_counter *c = vrf_direction_counter_for(vrf_key, direction);

	if (c)
		c->dropped_packets++;
}

static USID_ALWAYS_INLINE void count_src_filter(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&src_filter_stats, &stat);

	if (count)
		__sync_fetch_and_add(count, 1);
}

static USID_ALWAYS_INLINE void record_src_denial(const struct src_allow_key *src, __u32 ifindex,
						 __u32 reason)
{
	struct src_denied_key key;
	__u64 now = bpf_ktime_get_ns();

	__builtin_memcpy(key.prefix, src->addr, sizeof(key.prefix));

	struct src_denied_value *seen = bpf_map_lookup_elem(&src_filter_denied, &key);

	if (seen) {
		__sync_fetch_and_add(&seen->count, 1);
		seen->last_ns = now;
		seen->last_ifindex = ifindex;
		seen->last_reason = reason;
		return;
	}

	struct src_denied_value fresh = {
		.count = 1,
		.last_ns = now,
		.last_ifindex = ifindex,
		.last_reason = reason,
	};

	bpf_map_update_elem(&src_filter_denied, &key, &fresh, BPF_NOEXIST);
}

// src_filter_allows reports whether an outer source may deliver into a tenant
// network through the uplink at ifindex, counting the decision. An unpopulated
// filter allows everything, counted as a bypass. A denial is also recorded in
// src_filter_denied.
static USID_ALWAYS_INLINE int src_filter_allows(const struct src_filter_config *cfg,
						const __u8 *saddr, __u32 ifindex)
{
	count_src_filter(SRC_FILTER_STAT_CHECKED);

	if (!cfg->populated) {
		count_src_filter(SRC_FILTER_STAT_BYPASS_UNPOPULATED);
		return 1;
	}

	struct src_allow_key key = { .prefixlen = 128 };

	__builtin_memcpy(key.addr, saddr, sizeof(key.addr));

	struct src_allow_value *allow = bpf_map_lookup_elem(&src_allow_table, &key);

	if (!allow) {
		count_src_filter(SRC_FILTER_STAT_DENY_PREFIX);
		record_src_denial(&key, ifindex, SRC_FILTER_STAT_DENY_PREFIX);
		return 0;
	}

	if (!(allow->flags & SRCF_ANY_IFACE)) {
		__u32 *slot = bpf_map_lookup_elem(&uplink_slot_table, &ifindex);

		if (!slot || *slot >= SRC_FILTER_MAX_SLOTS ||
		    !(allow->iface_mask & (1U << (*slot & (SRC_FILTER_MAX_SLOTS - 1))))) {
			count_src_filter(SRC_FILTER_STAT_DENY_IFACE);
			record_src_denial(&key, ifindex, SRC_FILTER_STAT_DENY_IFACE);
			return 0;
		}
	}

	count_src_filter(SRC_FILTER_STAT_ALLOWED);
	return 1;
}

// Verify the source-filter decision once. Its individual audit and allow paths
// return the same scalar verdict to the rest of the ingress program.
USID_NOINLINE int src_filter_drops(struct __sk_buff *skb)
{
	__u32 zero = 0;
	struct src_filter_config *cfg = bpf_map_lookup_elem(&src_filter_config_table, &zero);

	if (!cfg || cfg->mode == SRC_FILTER_MODE_OFF)
		return 0;

	// The caller has already matched the outer IPv6 locator. A global BPF
	// function must establish its own packet bounds before reading the source.
	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ip6hdr *ip6 = data + sizeof(struct usid_ethhdr);

	if ((void *) (ip6 + 1) > data_end)
		return cfg->mode == SRC_FILTER_MODE_ENFORCE;
	return !src_filter_allows(cfg, ip6->saddr, skb->ifindex) && cfg->mode == SRC_FILTER_MODE_ENFORCE;
}

static USID_ALWAYS_INLINE void count_tenant_src(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&tenant_src_stats, &stat);

	if (count)
		__sync_fetch_and_add(count, 1);
}

static USID_ALWAYS_INLINE void record_tenant_src_denial(const __u8 *src, __u32 ifindex)
{
	struct tenant_src_denied_key key = { .ifindex = ifindex };
	__u64 now = bpf_ktime_get_ns();

	__builtin_memcpy(key.src, src, sizeof(key.src));

	struct tenant_src_denied_value *seen = bpf_map_lookup_elem(&tenant_src_denied, &key);

	if (seen) {
		__sync_fetch_and_add(&seen->count, 1);
		seen->last_ns = now;
		seen->last_reason = TENANT_SRC_STAT_DENY_BLOCK;
		return;
	}

	struct tenant_src_denied_value fresh = {
		.count = 1,
		.last_ns = now,
		.last_reason = TENANT_SRC_STAT_DENY_BLOCK,
	};

	bpf_map_update_elem(&tenant_src_denied, &key, &fresh, BPF_NOEXIST);
}

// tenant_src_in_block reports whether src's first blk->prefixlen bits equal
// blk->addr's.
static USID_ALWAYS_INLINE int tenant_src_in_block(const __u8 *src, const struct tenant_block_value *blk)
{
#pragma unroll
	for (int i = 0; i < 16; i++) {
		int bits = (int) blk->prefixlen - i * 8;
		__u8 mask;

		if (bits <= 0)
			return 1;
		mask = bits >= 8 ? 0xff : (__u8) (0xff << (8 - bits));
		if ((src[i] & mask) != (blk->addr[i] & mask))
			return 0;
	}
	return 1;
}

// tenant_src_exempt reports whether a packet may carry a link-local or
// unspecified source: neighbor discovery (ICMPv6 types 133 to 136 with hop
// limit 255) and anything to a multicast or link-local destination. Traffic to
// any other destination, a global or NAT64 one included, never qualifies.
static USID_ALWAYS_INLINE int tenant_src_exempt(const struct usid_ip6hdr *ip6, void *data_end)
{
	const __u8 *dst = ip6->daddr;

	if (dst[0] == 0xff || (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80))
		return 1;
	if (ip6->nexthdr == USID_IPPROTO_ICMPV6 && ip6->hop_limit == 255) {
		const struct usid_icmp6hdr *icmp = (const void *) (ip6 + 1);

		if ((const void *) (icmp + 1) <= data_end && icmp->type >= 133 && icmp->type <= 136)
			return 1;
	}
	return 0;
}

// tenant_src_drops decides whether a workload's IPv6 packet, arriving on the
// attachment at skb->ifindex, must be dropped for a source outside the
// attachment's block, counting the decision. The effective mode is the larger
// of the global mode and the row's TENANT_BLOCK_ENFORCE flag, so a row set to
// enforce is checked in enforce mode whatever the global mode, off included.
// A link-local or unspecified source is exempt only for neighbor discovery
// (ICMPv6 types 133 to 136) and duplicate address detection, or toward a
// multicast or link-local destination; to any other destination it is checked
// like any source. An attachment with no block row is delivered, counted as a
// bypass. Other protocols are not examined.
USID_NOINLINE int tenant_src_drops(struct __sk_buff *skb)
{
	__u32 zero = 0;
	struct tenant_src_config *cfg = bpf_map_lookup_elem(&tenant_src_config_table, &zero);
	__u32 mode = cfg ? cfg->mode : TENANT_SRC_MODE_OFF;
	__u32 ifindex = skb->ifindex;
	struct tenant_block_value *blk = bpf_map_lookup_elem(&tenant_block_table, &ifindex);
	int has_block = blk && blk->prefixlen != 0 && blk->prefixlen <= 128;

	if (has_block && (blk->flags & TENANT_BLOCK_ENFORCE))
		mode = TENANT_SRC_MODE_ENFORCE;
	if (mode == TENANT_SRC_MODE_OFF)
		return 0;

	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ethhdr *eth = data;
	struct usid_ip6hdr *ip6 = (void *) (eth + 1);

	if ((void *) (ip6 + 1) > data_end || eth->h_proto != __builtin_bswap16(USID_ETH_P_IPV6))
		return 0;

	const __u8 *src = ip6->saddr;

	count_tenant_src(TENANT_SRC_STAT_CHECKED);

	__u8 any = 0;

#pragma unroll
	for (int i = 0; i < 16; i++)
		any |= src[i];

	if ((!any || (src[0] == 0xfe && (src[1] & 0xc0) == 0x80)) && tenant_src_exempt(ip6, data_end)) {
		count_tenant_src(TENANT_SRC_STAT_EXEMPT_LOCAL);
		return 0;
	}

	if (!has_block) {
		count_tenant_src(TENANT_SRC_STAT_BYPASS_UNPOPULATED);
		return 0;
	}

	if (tenant_src_in_block(src, blk)) {
		count_tenant_src(TENANT_SRC_STAT_ALLOWED);
		return 0;
	}

	count_tenant_src(TENANT_SRC_STAT_DENY_BLOCK);
	record_tenant_src_denial(src, ifindex);
	if (mode != TENANT_SRC_MODE_ENFORCE)
		return 0;
	count_tenant_src(TENANT_SRC_STAT_DROPPED);
	return 1;
}

// read_be64 composes an 8-byte big-endian buffer into a host-native u64 byte by
// byte, rather than casting: p is not guaranteed 8-byte aligned, pointing 38
// bytes into the packet, and some architectures reject unaligned wide loads at
// verification time.
static USID_ALWAYS_INLINE __u64 read_be64(const __u8 *p)
{
	return ((__u64) p[0] << 56) | ((__u64) p[1] << 48) | ((__u64) p[2] << 40) |
	       ((__u64) p[3] << 32) | ((__u64) p[4] << 24) | ((__u64) p[5] << 16) |
	       ((__u64) p[6] << 8) | (__u64) p[7];
}

// apply_nptv6 rewrites addr's first prefix_len bits to the destination prefix,
// public if outbound and ULA otherwise, then adds or subtracts the adjustment
// in the word at byte offset 6. No checksum helper is needed: that is the point
// of the RFC 6296 construction, since the adjustment already offsets the prefix
// change's contribution to the address checksum and the packet's L4 checksum
// stays valid untouched.
static USID_ALWAYS_INLINE void apply_nptv6(__u8 *addr, const struct nptv6_value *v, int outbound)
{
	const __u8 *new_prefix = outbound ? v->public_prefix : v->ula_prefix;
	__u8 full_bytes = v->prefix_len / 8;
	__u8 rem_bits = v->prefix_len % 8;

#pragma unroll
	for (int i = 0; i < 6; i++) { // prefix_len is always <= 48 (6 bytes); see nptv6.prefixLen.
		if (i < full_bytes) {
			addr[i] = new_prefix[i];
		} else if (i == full_bytes && rem_bits != 0) {
			__u8 mask = (__u8) (0xFF << (8 - rem_bits));

			addr[i] = (__u8) ((new_prefix[i] & mask) | (addr[i] & ~mask));
		}
	}

	__be16 *word = (__be16 *) &addr[6];
	__u16 cur = __builtin_bswap16(*word);
	__u32 sum = outbound ? ((__u32) cur + v->adjustment) : ((__u32) cur + (__u16) ~v->adjustment);

	if (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);
	*word = __builtin_bswap16((__u16) sum);
}

// Verify the bounded scan once, independently of each packet path. Returning
// a scalar index keeps its sixteen success branches from multiplying the
// caller's checksum and routing states. The caller checks the index before
// using it as a map-value offset; an absent match is the out-of-range sentinel.
__attribute__((noinline)) int vip_range_match(struct vip_xlat_range_value *ranges, __u32 port)
{
	if (!ranges)
		return USID_VIP_MAX_RANGES;
#pragma unroll
	for (int i = 0; i < USID_VIP_MAX_RANGES; i++) {
		if (i < ranges->count && port >= ranges->ranges[i].start && port <= ranges->ranges[i].end)
			return i;
	}
	return USID_VIP_MAX_RANGES;
}

// lookup_vip_xlat returns the vip_xlat_table row for (block, argument, slot,
// proto, direction, port, addr), or a null pointer if there is none. slot is
// the outer destination's backend slot for an ingress lookup and 0 for an
// egress lookup. addr and port
// are the packet's destination for an ingress lookup and its source for an
// egress lookup, both in wire order. See vip_xlat_key_scratch for why the key
// is not built on the stack.
static USID_ALWAYS_INLINE struct vip_xlat_value *lookup_vip_xlat(__u64 block, __u16 argument, __u16 slot,
								  __u8 proto, __u8 direction, __be16 port,
								  const __u8 *addr)
{
	__u32 zero = 0;
	struct vip_xlat_key *key = bpf_map_lookup_elem(&vip_xlat_key_scratch, &zero);

	if (!key)
		return (void *) 0;

	key->block = block;
	key->argument = argument;
	key->proto = proto;
	key->direction = direction;
	key->port = port;
	key->slot = slot;
	__builtin_memcpy(key->addr, addr, sizeof(key->addr));

	struct vip_xlat_value *exact = bpf_map_lookup_elem(&vip_xlat_table, key);
	if (exact || proto != USID_IPPROTO_UDP || direction == USID_VIP_XLAT_DIR_EGRESS_XLAT)
		return exact;
	key->port = 0;
	struct vip_xlat_range_value *ranges = bpf_map_lookup_elem(&vip_xlat_range_table, key);
	if (!ranges)
		return (void *) 0;
	__u32 match = vip_range_match(ranges, __builtin_bswap16(port));
	USID_BARRIER_VAR(match);
	if (match >= USID_VIP_MAX_RANGES)
		return (void *) 0;
	return &ranges->ranges[match].rewrite;
}

// apply_vip_xlat rewrites the 16-byte address at addr_off and the 2-byte port
// at port_off to new_val's, fixing up the L4 checksum at csum_off with
// incremental replace calls: the address as pseudo-header words, the port
// directly, since a port is a real L4 header field. Unlike apply_nptv6 this is
// a genuine substitution with no checksum-neutral shortcut.
//
// is_udp preserves a zero UDP checksum, which means "no checksum", as zero
// rather than fixing it into a spurious nonzero value. TCP has no such
// convention, so that flag is only ever passed for UDP.
static USID_ALWAYS_INLINE long apply_vip_xlat(struct __sk_buff *skb, __u32 addr_off, __u32 port_off,
					       __u32 csum_off, __u8 proto, const __u8 *old_addr,
					       __be16 old_port, const struct vip_xlat_value *new_val)
{
	// The checksum helper's field-size mask accepts only 2 or 4 bytes, with no
	// 8-byte case at all, so an 8-byte-at-a-time replace fails with EINVAL. The
	// 16-byte address is updated as four 4-byte words.
	//
	// Every packet and map read this function needs happens before the first
	// helper call, into plain scalar locals, and the calls below touch only
	// those locals. Both the checksum-replace and store helpers invalidate
	// every previously derived packet pointer, old_addr included, since it
	// points into this same packet rather than being a copy. Interleaving reads
	// and calls is rejected outright by the verifier.
	__u32 from_w[4], to_w[4];
#pragma unroll
	for (int i = 0; i < 4; i++) {
		__builtin_memcpy(&from_w[i], old_addr + i * 4, 4);
		__builtin_memcpy(&to_w[i], new_val->addr + i * 4, 4);
	}
	// The ports are passed as-is, with no byte swap. Unlike apply_nptv6's
	// arithmetic on a word, which needs host order, the checksum helper's
	// from and to are a raw "what used to be there, what is there now" pair in
	// the same wire order the address words use.
	__be16 new_port = new_val->port ? new_val->port : old_port;

	__u64 flags = USID_BPF_F_PSEUDO_HDR | 4;
	__u32 is_udp = proto == USID_IPPROTO_UDP;
	__u64 csum_flags = flags | (is_udp ? USID_BPF_F_MARK_MANGLED_0 : 0);

#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (bpf_l4_csum_replace(skb, csum_off, (__u64) from_w[i], (__u64) to_w[i], csum_flags))
			return -1;
	}
	if (bpf_l4_csum_replace(skb, csum_off, (__u64) old_port,
				 (__u64) new_port, 2 | (is_udp ? USID_BPF_F_MARK_MANGLED_0 : 0)))
		return -1;

	// Store from the locals snapshotted above rather than from new_val
	// directly. new_val is a map-value pointer, not a packet pointer, so it is
	// not subject to the same invalidation, but using the locals already in
	// hand removes any doubt.
	if (bpf_skb_store_bytes(skb, addr_off, to_w, 16, 0))
		return -1;
	if (bpf_skb_store_bytes(skb, port_off, &new_port, 2, 0))
		return -1;
	return 0;
}

// usid_is_v4_mapped reports whether the 16-byte address at a is IPv4-mapped
// (::ffff:0:0/96), the form vip_xlat_table keys an IPv4 VIP's ingress row in.
// The IPv6 rewrite paths skip such an address, so an IPv6 packet addressed to
// ::ffff:a.b.c.d can never take an IPv4 VIP's row.
static USID_ALWAYS_INLINE int usid_is_v4_mapped(const __u8 *a)
{
	__u32 w[3];

	__builtin_memcpy(w, a, sizeof(w));
	return w[0] == 0 && w[1] == 0 && w[2] == __builtin_bswap32(0x0000FFFF);
}

// usid_is_nat64_wkp reports whether the 16-byte address at a is in the RFC
// 6052 well-known prefix, 64:ff9b::/96.
static USID_ALWAYS_INLINE int usid_is_nat64_wkp(const __u8 *a)
{
	__u32 w[3];

	__builtin_memcpy(w, a, sizeof(w));
	return w[0] == __builtin_bswap32(USID_NAT64_WKP_W0) && w[1] == 0 && w[2] == 0;
}

// usid_ip4_hdr_csum returns the header checksum of the option-free IPv4 header
// in w, whose own checksum field is zero. The sum is order-independent, so the
// result is in wire order like the words.
static USID_ALWAYS_INLINE __u16 usid_ip4_hdr_csum(const __u16 *w)
{
	__u32 sum = 0;

#pragma unroll
	for (int i = 0; i < USID_IPV4_MIN_HDR_LEN / 2; i++)
		sum += w[i];
	sum = (sum & 0xFFFF) + (sum >> 16);
	sum = (sum & 0xFFFF) + (sum >> 16);
	return (__u16) ~sum;
}

// Defined with the listener ICMP errors they share their layouts with.
__attribute__((noinline)) int vip_icmp_ingress(struct __sk_buff *skb, __u64 block, __u32 argument, __u32 slot);
__attribute__((noinline)) int vip_siit_icmp_ingress(struct __sk_buff *skb, __u64 block, __u32 argument, __u32 slot);

// vip_siit_ingress translates a client's IPv4 packet to an IPv4 VIP into the
// IPv6 packet its backend receives (RFC 7915 stateless translation), for the
// decapsulated packet at USID_L3_OFFSET. The VIP's ingress row, keyed on
// (block, argument, slot, protocol, IPv4-mapped destination, destination port),
// gives the backend's IPv6 address and port. The new header's source is
// 64:ff9b:: plus the client's IPv4 address, its traffic class the TOS, its hop
// limit the TTL less one, since the translator forwards the packet as a router
// does (RFC 7915 section 4.1), and its flow label 0. IPv4 options are dropped.
// The L4 checksum is updated for the pseudo-header and port changes, and a UDP
// checksum the update would leave zero is sent as 0xFFFF, zero not being a
// valid IPv6 UDP checksum.
//
// The caller passes only a packet whose outer destination carries a backend
// slot, which only galactic-gateway's do. Such an IPv4 fragment returns
// USID_SIIT_FRAGMENT without a lookup: the gateway never sends one, and a later
// fragment has no ports to key on. A matched UDP datagram with no checksum
// returns USID_SIIT_UDP_NO_CHECKSUM, since computing one would mean summing the
// whole payload, which RFC 7915 lets a stateless translator refuse. A matched
// packet with a TTL of 1 or less returns USID_SIIT_TTL_EXCEEDED. A row whose
// value is IPv4-mapped, an IPv4 backend no IPv6-only workload can receive,
// returns USID_SIIT_IPV4_BACKEND rather than passing the packet on
// untranslated. None of these changes the packet.
//
// The skb's checksum state stays consistent: the header is stored with
// BPF_F_RECOMPUTE_CSUM, which keeps a CHECKSUM_COMPLETE sum right, and the L4
// update is pseudo-header aware, which keeps a CHECKSUM_PARTIAL one right.
// bpf_skb_change_proto moves only the bytes ahead of the IP header, so the L4
// header, and any checksum offset into it, stays where it was.
//
// Every access is a helper call at a scalar offset, as in clamp_tcp_mss. A
// global function, so the verifier checks it once.
//
// Returns USID_SIIT_TRANSLATED, USID_SIIT_PASS when no row applies and the
// packet is unchanged, USID_SIIT_ICMP for an unfragmented ICMPv4 packet, also
// unchanged, USID_SIIT_FRAGMENT, USID_SIIT_UDP_NO_CHECKSUM,
// USID_SIIT_IPV4_BACKEND, USID_SIIT_TTL_EXCEEDED, or USID_SIIT_FAILED when a
// helper failed and the packet may be half-translated. Every caller re-derives
// its packet pointers afterwards.
__attribute__((noinline)) int vip_siit_ingress(struct __sk_buff *skb, __u64 block, __u32 argument, __u32 slot)
{
	struct usid_iphdr ip4;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip4, sizeof(ip4)))
		return USID_SIIT_PASS;

	__u32 ihl_len = (__u32) (ip4.ver_ihl & 0x0F) * 4;

	if ((ip4.ver_ihl >> 4) != 4 || ihl_len < USID_IPV4_MIN_HDR_LEN)
		return USID_SIIT_PASS;
	if (__builtin_bswap16(ip4.frag_off) & (USID_IPV4_MORE_FRAGMENTS | USID_IPV4_FRAG_OFFSET_MASK))
		return USID_SIIT_FRAGMENT;
	// An ICMP error about one of the VIP's flows: the caller passes it to
	// vip_siit_icmp_ingress.
	if (ip4.protocol == USID_IPPROTO_ICMP)
		return USID_SIIT_ICMP;
	if (ip4.protocol != USID_IPPROTO_TCP && ip4.protocol != USID_IPPROTO_UDP)
		return USID_SIIT_PASS;

	__u32 is_udp = ip4.protocol == USID_IPPROTO_UDP;
	__u32 l4_min = is_udp ? USID_UDP_HDR_LEN : USID_TCP_MIN_HDR_LEN;
	__u32 tot_len = __builtin_bswap16(ip4.tot_len);

	if (tot_len < ihl_len + l4_min || tot_len > skb->len - USID_L3_OFFSET)
		return USID_SIIT_PASS;

	__u32 l4_off = USID_L3_OFFSET + ihl_len;
	struct usid_l4ports ports;
	__u16 csum;

	if (bpf_skb_load_bytes(skb, l4_off, &ports, sizeof(ports)))
		return USID_SIIT_PASS;
	if (bpf_skb_load_bytes(skb, l4_off + (is_udp ? USID_UDP_CSUM_OFFSET : USID_TCP_CSUM_OFFSET), &csum,
			       sizeof(csum)))
		return USID_SIIT_PASS;

	__u8 key_addr[16] = {0};

	key_addr[10] = 0xFF;
	key_addr[11] = 0xFF;
	__builtin_memcpy(&key_addr[12], ip4.daddr, 4);

	struct vip_xlat_value *vv = lookup_vip_xlat(block, (__u16) argument, (__u16) slot, ip4.protocol,
						    USID_VIP_XLAT_DIR_INGRESS, ports.dest, key_addr);

	if (!vv)
		return USID_SIIT_PASS;
	if (usid_is_v4_mapped(vv->addr))
		return USID_SIIT_IPV4_BACKEND;
	if (is_udp && csum == 0)
		return USID_SIIT_UDP_NO_CHECKSUM;
	if (ip4.ttl <= 1)
		return USID_SIIT_TTL_EXCEEDED;

	struct usid_ip6hdr ip6;

	ip6.vtc_flow[0] = 0x60 | (ip4.tos >> 4);
	ip6.vtc_flow[1] = (__u8) (ip4.tos << 4);
	ip6.vtc_flow[2] = 0;
	ip6.vtc_flow[3] = 0;
	ip6.payload_len = __builtin_bswap16((__u16) (tot_len - ihl_len));
	ip6.nexthdr = ip4.protocol;
	ip6.hop_limit = ip4.ttl - 1;
	__builtin_memset(ip6.saddr, 0, sizeof(ip6.saddr));
	ip6.saddr[1] = 0x64;
	ip6.saddr[2] = 0xFF;
	ip6.saddr[3] = 0x9B;
	__builtin_memcpy(&ip6.saddr[12], ip4.saddr, 4);
	__builtin_memcpy(ip6.daddr, vv->addr, sizeof(ip6.daddr));
	__be16 new_port = vv->port;

	// The pseudo-header's length and protocol are the same in both families,
	// so only the addresses change it. Each header holds its source and
	// destination back to back.
	__s64 diff = bpf_csum_diff((__be32 *) ((__u8 *) &ip4 + USID_OFFSETOF(struct usid_iphdr, saddr)), 8,
				   (__be32 *) ((__u8 *) &ip6 + USID_OFFSETOF(struct usid_ip6hdr, saddr)), 32, 0);

	if (diff < 0)
		return USID_SIIT_FAILED;
	if (bpf_skb_change_proto(skb, __builtin_bswap16(USID_ETH_P_IPV6), 0))
		return USID_SIIT_FAILED;
	// change_proto made room for a 40-byte header in front of the L4 header
	// only when there were no options. The options sit between that room
	// and the L4 header; this removes them.
	if (ihl_len > USID_IPV4_MIN_HDR_LEN &&
	    bpf_skb_adjust_room(skb, -(__s32) (ihl_len - USID_IPV4_MIN_HDR_LEN), BPF_ADJ_ROOM_NET, 0))
		return USID_SIIT_FAILED;
	if (bpf_skb_store_bytes(skb, USID_L3_OFFSET, &ip6, sizeof(ip6), BPF_F_RECOMPUTE_CSUM))
		return USID_SIIT_FAILED;

	__u32 l6_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr);
	__u32 csum_off = l6_off + (is_udp ? USID_UDP_CSUM_OFFSET : USID_TCP_CSUM_OFFSET);
	__u64 mangled = is_udp ? USID_BPF_F_MARK_MANGLED_0 : 0;

	if (bpf_l4_csum_replace(skb, csum_off, 0, (__u64) diff, USID_BPF_F_PSEUDO_HDR | mangled))
		return USID_SIIT_FAILED;
	if (bpf_l4_csum_replace(skb, csum_off, (__u64) ports.dest, (__u64) new_port, mangled | 2))
		return USID_SIIT_FAILED;
	if (bpf_skb_store_bytes(skb, l6_off + USID_OFFSETOF(struct usid_l4ports, dest), &new_port, 2, 0))
		return USID_SIIT_FAILED;
	return USID_SIIT_TRANSLATED;
}

// vip_siit_egress translates an IPv6 backend's reply to an IPv4 client of an
// IPv4 VIP back into the IPv4 packet the client expects, for the packet at
// USID_L3_OFFSET. Only a TCP or UDP packet with no extension header whose
// destination is in 64:ff9b::/96 is looked up, in the VIP's egress row keyed on
// (block, argument, protocol, USID_VIP_XLAT_DIR_EGRESS_XLAT, source address,
// source port). The new header's source is the row's IPv4 VIP and its
// destination the client address embedded in the IPv6 destination; the source
// port becomes the VIP's. TTL is the hop limit less one, as on ingress, and TOS
// comes from the traffic class. The header has no options, ID 0 and Don't
// Fragment set: a stateless translator has no way to pick IDs unique enough for
// fragments to reassemble, and with DF set the ID is unused (RFC 6864). The
// header checksum is computed and the L4 checksum updated for the pseudo-header
// and port changes; a UDP checksum of zero stays zero, which IPv4 reads as
// none.
//
// Checksum state is kept consistent as in vip_siit_ingress.
//
// Returns USID_SIIT_TRANSLATED, USID_SIIT_PASS when no row applies and the
// packet is unchanged, USID_SIIT_TTL_EXCEEDED for a matched reply with a hop
// limit of 1 or less, also unchanged, or USID_SIIT_FAILED when a helper failed
// and the packet may be half-translated. Every caller re-derives its packet
// pointers afterwards.
__attribute__((noinline)) int vip_siit_egress(struct __sk_buff *skb, __u64 block, __u32 argument)
{
	struct usid_ip6hdr ip6;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip6, sizeof(ip6)))
		return USID_SIIT_PASS;
	if ((ip6.vtc_flow[0] >> 4) != 6 || !usid_is_nat64_wkp(ip6.daddr) || usid_is_v4_mapped(ip6.saddr))
		return USID_SIIT_PASS;
	if (ip6.nexthdr != USID_IPPROTO_TCP && ip6.nexthdr != USID_IPPROTO_UDP)
		return USID_SIIT_PASS;

	__u32 is_udp = ip6.nexthdr == USID_IPPROTO_UDP;
	__u32 l4_min = is_udp ? USID_UDP_HDR_LEN : USID_TCP_MIN_HDR_LEN;
	__u32 payload_len = __builtin_bswap16(ip6.payload_len);

	if (payload_len < l4_min || payload_len > 0xFFFF - USID_IPV4_MIN_HDR_LEN ||
	    payload_len > skb->len - USID_L3_OFFSET - (__u32) sizeof(struct usid_ip6hdr))
		return USID_SIIT_PASS;

	__u32 l6_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr);
	struct usid_l4ports ports;

	if (bpf_skb_load_bytes(skb, l6_off, &ports, sizeof(ports)))
		return USID_SIIT_PASS;

	struct vip_xlat_value *vv = lookup_vip_xlat(block, (__u16) argument, 0, ip6.nexthdr,
						    USID_VIP_XLAT_DIR_EGRESS_XLAT, ports.source, ip6.saddr);

	if (!vv || !usid_is_v4_mapped(vv->addr))
		return USID_SIIT_PASS;
	if (ip6.hop_limit <= 1)
		return USID_SIIT_TTL_EXCEEDED;

	// A union so the header checksum can sum it as aligned 16-bit words.
	union {
		struct usid_iphdr h;
		__u16 w[USID_IPV4_MIN_HDR_LEN / 2];
	} ip4;

	ip4.h.ver_ihl = 0x45;
	ip4.h.tos = (__u8) ((ip6.vtc_flow[0] << 4) | (ip6.vtc_flow[1] >> 4));
	ip4.h.tot_len = __builtin_bswap16((__u16) (payload_len + USID_IPV4_MIN_HDR_LEN));
	ip4.h.id = 0;
	ip4.h.frag_off = __builtin_bswap16(USID_IPV4_DONT_FRAGMENT);
	ip4.h.ttl = ip6.hop_limit - 1;
	ip4.h.protocol = ip6.nexthdr;
	ip4.h.check = 0;
	__builtin_memcpy(ip4.h.saddr, &vv->addr[12], 4);
	__builtin_memcpy(ip4.h.daddr, &ip6.daddr[12], 4);
	ip4.h.check = usid_ip4_hdr_csum(ip4.w);
	__be16 new_port = vv->port;

	__s64 diff = bpf_csum_diff((__be32 *) ((__u8 *) &ip6 + USID_OFFSETOF(struct usid_ip6hdr, saddr)), 32,
				   (__be32 *) ((__u8 *) &ip4 + USID_OFFSETOF(struct usid_iphdr, saddr)), 8, 0);

	if (diff < 0)
		return USID_SIIT_FAILED;
	if (bpf_skb_change_proto(skb, __builtin_bswap16(USID_ETH_P_IP), 0))
		return USID_SIIT_FAILED;
	if (bpf_skb_store_bytes(skb, USID_L3_OFFSET, &ip4.h, sizeof(ip4.h), BPF_F_RECOMPUTE_CSUM))
		return USID_SIIT_FAILED;

	__be16 eth_proto = __builtin_bswap16(USID_ETH_P_IP);

	if (bpf_skb_store_bytes(skb, USID_OFFSETOF(struct usid_ethhdr, h_proto), &eth_proto, sizeof(eth_proto), 0))
		return USID_SIIT_FAILED;

	__u32 l4_off = USID_L3_OFFSET + USID_IPV4_MIN_HDR_LEN;
	__u32 csum_off = l4_off + (is_udp ? USID_UDP_CSUM_OFFSET : USID_TCP_CSUM_OFFSET);
	__u64 mangled = is_udp ? USID_BPF_F_MARK_MANGLED_0 : 0;

	if (bpf_l4_csum_replace(skb, csum_off, 0, (__u64) diff, USID_BPF_F_PSEUDO_HDR | mangled))
		return USID_SIIT_FAILED;
	if (bpf_l4_csum_replace(skb, csum_off, (__u64) ports.source, (__u64) new_port, mangled | 2))
		return USID_SIIT_FAILED;
	if (bpf_skb_store_bytes(skb, l4_off + USID_OFFSETOF(struct usid_l4ports, source), &new_port, 2, 0))
		return USID_SIIT_FAILED;
	return USID_SIIT_TRANSLATED;
}

static USID_ALWAYS_INLINE void count_mss_clamp_stat(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&mss_clamp_stats, &stat);

	if (count)
		__sync_fetch_and_add(count, 1);
}

// clamp_tcp_mss lowers the MSS option of a TCP SYN to mss_clamp_table's limit
// for its family, if it advertises more. ip_version is the family of the IP
// header at USID_L3_OFFSET, which callers already know. Every other packet,
// and every SYN it cannot parse, is left untouched: a SYN that goes out
// unclamped costs that one connection its full-size segments, while a SYN
// rewritten wrongly costs it the connection.
//
// Bytes are read and written through helpers at scalar offsets, never through
// packet pointers. The TCP header's position depends on IPv4's IHL and the
// option walk's position on each option's length, and the verifier rejects a
// variable offset added to a packet pointer unless the loader holds
// CAP_PERFMON, which galactic-cni does not (see usid_fib_tot_len). The helpers
// also handle a non-linear skb with no pull.
//
// The checksum is updated before the MSS bytes are stored. If that update
// fails, nothing has changed and the SYN goes on unclamped. If the store fails
// after it, the checksum no longer matches the packet, so this returns -1 and
// the caller drops it. Both are counted as MSS_CLAMP_STAT_REWRITE_FAILED.
//
// The update is a plain, not pseudo-header, replace, since the MSS is TCP
// payload of the checksum, not part of the pseudo-header. On a packet whose
// checksum is still to be completed by offload (CHECKSUM_PARTIAL, the norm for
// traffic a pod sends), the helper correctly leaves the field alone: the final
// checksum is computed from these bytes later. On one whose checksum the NIC
// already summed (CHECKSUM_COMPLETE), the MSS and checksum fields change by
// equal and opposite amounts, so the packet's total sum stays valid.
//
// Every caller invalidates its packet pointers across this call, since the
// helpers do, and re-derives any it still needs.
//
// A global function, not inlined like this file's other helpers, so the
// verifier checks it once on its own instead of again inside every path that
// reaches each of its three call sites. Global functions taking the program
// context need nothing newer than the kernel preflight already requires.
__attribute__((noinline)) int clamp_tcp_mss(struct __sk_buff *skb, __u32 ip_version, __u32 extra_overhead)
{
	__u32 cfg_key = 0;
	struct mss_clamp_value *cfg = bpf_map_lookup_elem(&mss_clamp_table, &cfg_key);

	if (!cfg)
		return 0;

	// Both fields are read before choosing between them. See USID_BARRIER_VAR.
	__u16 limit_v4 = cfg->mss_ipv4;
	__u16 limit_v6 = cfg->mss_ipv6;

	USID_BARRIER_VAR(limit_v4);
	USID_BARRIER_VAR(limit_v6);

	__u16 limit = ip_version == 4 ? limit_v4 : limit_v6;
	limit = limit > extra_overhead ? limit - (__u16) extra_overhead : 0;

	if (limit == 0)
		return 0; // clamping off for this family, or not configured yet

	__u32 l4_off;
	__u8 proto;

	if (ip_version == 6) {
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, nexthdr), &proto, 1))
			return 0;
		if (proto == USID_IPPROTO_HOPOPTS || proto == USID_IPPROTO_ROUTING ||
		    proto == USID_IPPROTO_FRAGMENT || proto == USID_IPPROTO_DSTOPTS) {
			count_mss_clamp_stat(MSS_CLAMP_STAT_SKIPPED_EXT_HDR);
			return 0;
		}
		l4_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr);
	} else {
		__u8 ver_ihl;
		__be16 frag_off;

		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ver_ihl, 1))
			return 0;
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, frag_off), &frag_off, 2))
			return 0;
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, protocol), &proto, 1))
			return 0;

		__u32 ihl_len = (__u32) (ver_ihl & 0x0F) * 4;

		if (ihl_len < USID_IPV4_MIN_HDR_LEN)
			return 0;
		if (__builtin_bswap16(frag_off) & USID_IPV4_FRAG_OFFSET_MASK)
			return 0; // a non-first fragment carries no TCP header
		l4_off = USID_L3_OFFSET + ihl_len;
	}

	if (proto != USID_IPPROTO_TCP)
		return 0;

	// Data offset (high nibble of byte 12) and flags (byte 13), together.
	__u8 doff_flags[2];

	if (bpf_skb_load_bytes(skb, l4_off + USID_TCP_DOFF_OFFSET, doff_flags, sizeof(doff_flags)))
		return 0;
	if (!(doff_flags[1] & USID_TCP_FLAG_SYN))
		return 0;

	__u32 tcp_hdr_len = (__u32) (doff_flags[0] >> 4) * 4;

	if (tcp_hdr_len < USID_TCP_MIN_HDR_LEN) {
		count_mss_clamp_stat(MSS_CLAMP_STAT_MALFORMED_OPTIONS);
		return 0;
	}

	__u32 opt_end = l4_off + tcp_hdr_len;

	// A header claiming more bytes than the packet holds is not a SYN to
	// trust, even when the bytes the walk would read happen to be present.
	if (opt_end > skb->len) {
		count_mss_clamp_stat(MSS_CLAMP_STAT_MALFORMED_OPTIONS);
		return 0;
	}

	__u32 off = l4_off + USID_TCP_MIN_HDR_LEN;
	int reached_eol = 0;

	// Bounded, not by the 40 option bytes, but by USID_TCP_MSS_WALK_LIMIT
	// steps. See that constant for why.
	for (int i = 0; i < USID_TCP_MSS_WALK_LIMIT; i++) {
		if (off >= opt_end)
			break;

		__u8 kind;

		if (bpf_skb_load_bytes(skb, off, &kind, 1)) {
			count_mss_clamp_stat(MSS_CLAMP_STAT_MALFORMED_OPTIONS);
			return 0;
		}
		if (kind == USID_TCPOPT_EOL) {
			reached_eol = 1;
			break;
		}
		if (kind == USID_TCPOPT_NOP) {
			off++;
			continue;
		}

		__u8 len;

		if (off + 1 >= opt_end || bpf_skb_load_bytes(skb, off + 1, &len, 1)) {
			count_mss_clamp_stat(MSS_CLAMP_STAT_MALFORMED_OPTIONS);
			return 0;
		}
		if (len < 2 || off + len > opt_end) {
			count_mss_clamp_stat(MSS_CLAMP_STAT_MALFORMED_OPTIONS);
			return 0;
		}

		if (kind == USID_TCPOPT_MSS) {
			__be16 old_mss;

			if (len != USID_TCPOLEN_MSS || bpf_skb_load_bytes(skb, off + 2, &old_mss, sizeof(old_mss))) {
				count_mss_clamp_stat(MSS_CLAMP_STAT_MALFORMED_OPTIONS);
				return 0;
			}
			if (__builtin_bswap16(old_mss) <= limit) {
				count_mss_clamp_stat(MSS_CLAMP_STAT_WITHIN_LIMIT);
				return 0;
			}

			__be16 new_mss = __builtin_bswap16(limit);

			if (bpf_l4_csum_replace(skb, l4_off + USID_TCP_CSUM_OFFSET, (__u64) old_mss, (__u64) new_mss,
						sizeof(new_mss))) {
				count_mss_clamp_stat(MSS_CLAMP_STAT_REWRITE_FAILED);
				return 0;
			}
			if (bpf_skb_store_bytes(skb, off + 2, &new_mss, sizeof(new_mss), 0)) {
				count_mss_clamp_stat(MSS_CLAMP_STAT_REWRITE_FAILED);
				return -1;
			}
			count_mss_clamp_stat(ip_version == 4 ? MSS_CLAMP_STAT_CLAMPED_IPV4 : MSS_CLAMP_STAT_CLAMPED_IPV6);
			return 0;
		}

		off += len;
	}

	// The loop exits early, by break, only on the end of the options or an EOL
	// option. Falling out of it with options left means the step limit ran
	// out first.
	if (off < opt_end && !reached_eol) {
		count_mss_clamp_stat(MSS_CLAMP_STAT_WALK_LIMIT);
		return 0;
	}

	count_mss_clamp_stat(MSS_CLAMP_STAT_NO_MSS_OPTION);
	return 0;
}

// ---------------------------------------------------------------------
// Program
// ---------------------------------------------------------------------

// usid_fib_tot_len returns the L3 length step 8's FIB lookup checks against the
// route MTU: the packet's own length for a single packet, and the length of one
// segment for a packet the NIC merged with GRO.
//
// The lookup compares any nonzero length strictly against the MTU, so passing a
// merged packet's total length drops return traffic whose every segment fits.
// Passing zero is no better: the kernel then accepts any GSO packet without
// checking its segments at all. One segment's length keeps path-MTU enforcement
// for both cases, matching what the kernel's own IPv4 and IPv6 forwarding check.
//
// A GSO packet whose transport header can't be read falls back to the total
// length, which can only over-reject.
//
// The transport header is read with bpf_skb_load_bytes at a scalar offset
// rather than through a packet pointer. IPv4 options make the header's position
// variable, and the verifier rejects adding a variable offset to a packet
// pointer unless the loader holds CAP_PERFMON, which galactic-cni does not.
static USID_ALWAYS_INLINE __u16 usid_fib_tot_len(struct __sk_buff *skb, __u16 l3_len, __u32 l3_hdr_len,
						__u8 l4proto)
{
	__u32 gso_size = skb->gso_size;
	__u32 l4_hdr_len;

	if (gso_size == 0)
		return l3_len;
	if (gso_size == USID_GSO_BY_FRAGS || l3_hdr_len < sizeof(struct usid_iphdr))
		return l3_len;

	if (l4proto == USID_IPPROTO_TCP) {
		__u8 doff;

		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + l3_hdr_len + USID_TCP_DOFF_OFFSET, &doff, sizeof(doff)))
			return l3_len;
		l4_hdr_len = (__u32) (doff >> 4) * 4;
		if (l4_hdr_len < USID_TCP_MIN_HDR_LEN)
			return l3_len;
	} else if (l4proto == USID_IPPROTO_UDP) {
		l4_hdr_len = USID_UDP_HDR_LEN;
	} else {
		return l3_len;
	}

	__u32 seg_len = l3_hdr_len + l4_hdr_len + gso_size;

	return seg_len < l3_len ? (__u16) seg_len : l3_len;
}

// ---------------------------------------------------------------------
// Path MTU errors
// ---------------------------------------------------------------------

#define USID_ICMPV6_PACKET_TOO_BIG 2
#define USID_ICMP_DEST_UNREACH 3
#define USID_ICMP_FRAG_NEEDED 4
#define USID_IPV4_DF 0x4000
#define USID_PMTU_HOP_LIMIT 64

// The ICMP message send_too_big builds, in bytes:
//
//   [0, 8)    type, code, checksum, and the MTU
//   [8, 76)   the start of the offending packet, as the tenant sent it
//   [76, 78)  USID_PMTU_SLOT_VALUE
//   [78, 80)  a pad word, chosen so the slot is a checksum fixed point
//
// The quote is 68 bytes, an IPv4 header with every option plus 8 transport
// bytes, and at least the 48 an IPv6 sender needs to match the error to a
// socket. The same length serves both families.
#define USID_PMTU_QUOTE_LEN 68
#define USID_PMTU_MSG_LEN 80
#define USID_PMTU_MSG_WORDS (USID_PMTU_MSG_LEN / 2)
#define USID_PMTU_SLOT_OFF 76
#define USID_PMTU_SLOT_WORD (USID_PMTU_SLOT_OFF / 2)
#define USID_PMTU_PAD_WORD (USID_PMTU_SLOT_WORD + 1)
// Any value other than 0x0000 and 0xFFFF works. Zero would be written back as
// 0xFFFF by a finalizer that treats a zero result as "no checksum".
#define USID_PMTU_SLOT_VALUE 0x0001

// Where a TCP and a UDP checksum sit in their headers, which is where the
// kernel finishes an offloaded checksum. See send_too_big.
#define USID_PMTU_TCP_CSUM_OFF 16
#define USID_PMTU_UDP_CSUM_OFF 6

// What send_too_big did. PMTU_FITS means the packet is not too big, and
// usid_egress goes on to encapsulate it.
enum pmtu_verdict {
	PMTU_FITS = 0,
	PMTU_SENT = 1,
	PMTU_DROPPED = 2,
};

static USID_ALWAYS_INLINE void count_pmtu_stat(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&pmtu_stats, &stat);

	if (count)
		__sync_fetch_and_add(count, 1);
}

// take_pmtu_token reports whether this CPU's bucket can pay for one more
// error, and spends it if so. A clock reading behind last_ns earns nothing,
// which can never over-admit. natprog's take_icmp_token is the same.
static USID_ALWAYS_INLINE int take_pmtu_token(void)
{
	__u32 key = 0;
	struct pmtu_icmp_bucket *b = bpf_map_lookup_elem(&pmtu_icmp_bucket, &key);

	if (!b)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 credit = b->credit_ns + (now > b->last_ns ? now - b->last_ns : 0);

	if (credit > USID_PMTU_ICMP_BURST * USID_PMTU_ICMP_COST_NS)
		credit = USID_PMTU_ICMP_BURST * USID_PMTU_ICMP_COST_NS;
	if (now > b->last_ns)
		b->last_ns = now;

	if (credit < USID_PMTU_ICMP_COST_NS) {
		b->credit_ns = credit;
		return 0;
	}
	b->credit_ns = credit - USID_PMTU_ICMP_COST_NS;
	return 1;
}

// csum_fold16 folds a 32-bit sum of 16-bit words into 16 bits. Two rounds are
// enough for any sum of fewer than 65536 words.
static USID_ALWAYS_INLINE __u16 csum_fold16(__u32 sum)
{
	sum = (sum & 0xFFFF) + (sum >> 16);
	sum = (sum & 0xFFFF) + (sum >> 16);
	return (__u16) sum;
}

// Every checksum below is summed over 16-bit words as they sit in memory and
// stored the same way. The Internet checksum is byte-order independent (RFC
// 1071), so this needs no swapping on either endianness.
static USID_ALWAYS_INLINE __u32 sum_words(const __u16 *w, int n)
{
	__u32 sum = 0;

	// Unrolled so every index is a constant. Without CAP_PERFMON the verifier
	// rejects a stack pointer offset by a loop counter.
#pragma unroll
	for (int i = 0; i < n; i++)
		sum += w[i];
	return sum;
}

// How pmtu_build rewrites an address inside the quote, so the quote shows the
// packet as its sender sent it. NPTv6 is checksum-neutral (RFC 6296), so the
// quoted checksum stays consistent either way.
#define PMTU_NPT_NONE 0
// The quote's source is the tenant's, already rewritten to the public prefix
// on its way out: rewrite it back to the tenant's own address.
#define PMTU_NPT_SRC_TO_ULA 1
// The quote's destination is the tenant's, rewritten from the public prefix on
// its way in: rewrite it back to the public address the sender used.
#define PMTU_NPT_DST_TO_PUBLIC 2

// pmtu_parse reads where the transport header of the packet at
// USID_L3_OFFSET starts, relative to the IP header, its protocol and, for
// IPv4, the fragment field. It returns -1 when those cannot be read.
static USID_ALWAYS_INLINE int pmtu_parse(struct __sk_buff *skb, __u32 ip_version, __u32 *l4_off, __u8 *proto,
					 __be16 *frag_off)
{
	*frag_off = 0;
	if (ip_version == 6) {
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, nexthdr), proto, 1))
			return -1;
		*l4_off = sizeof(struct usid_ip6hdr);
		return 0;
	}

	__u8 ver_ihl;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ver_ihl, 1) ||
	    bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, frag_off), frag_off, 2) ||
	    bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, protocol), proto, 1))
		return -1;
	*l4_off = (__u32) (ver_ihl & 0x0F) * 4;
	return *l4_off < USID_IPV4_MIN_HDR_LEN ? -1 : 0;
}

// pmtu_refuse reports whether a packet too big for where it is going must be
// dropped without an error: an IPv4 packet without DF, which this datapath
// does not fragment and RFC 1191 sends no error for, and an ICMP error, which
// is never answered with another (RFC 4443 section 2.4, RFC 1122 section
// 3.2.2). It counts the reason and returns PMTU_DROPPED, or PMTU_FITS when an
// error may be sent.
static USID_ALWAYS_INLINE int pmtu_refuse(struct __sk_buff *skb, __u32 ip_version, __u32 l4_off, __u8 proto,
					  __be16 frag_off)
{
	if (ip_version == 4 && !(__builtin_bswap16(frag_off) & USID_IPV4_DF)) {
		count_pmtu_stat(PMTU_STAT_DROPPED_NO_DF);
		return PMTU_DROPPED;
	}

	// An ICMPv6 type below 128 is an error. ICMPv4's errors are Destination
	// Unreachable, Source Quench, Redirect, Time Exceeded and Parameter
	// Problem. A non-first IPv4 fragment carries no ICMP header to read.
	if ((ip_version == 6 && proto == USID_IPPROTO_ICMPV6) ||
	    (ip_version == 4 && proto == USID_IPPROTO_ICMP &&
	     !(__builtin_bswap16(frag_off) & USID_IPV4_FRAG_OFFSET_MASK))) {
		__u8 icmp_type;

		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + l4_off, &icmp_type, 1)) {
			count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
			return PMTU_DROPPED;
		}
		if ((ip_version == 6 && icmp_type < 128) ||
		    (ip_version == 4 && (icmp_type == 3 || icmp_type == 4 || icmp_type == 5 || icmp_type == 11 ||
					 icmp_type == 12))) {
			count_pmtu_stat(PMTU_STAT_DROPPED_ICMP_ERROR);
			return PMTU_DROPPED;
		}
	}
	return PMTU_FITS;
}

// pmtu_scratch holds pmtu_build's buffers, off the stack: usid_ingress calls
// send_too_big_inbound with a large frame of its own, and the two together
// must fit the verifier's 512-byte limit.
struct pmtu_scratch {
	__u16 msg[USID_PMTU_MSG_WORDS];
	__u16 words[10];
	__u32 src[5];
	__u8 macs[12];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pmtu_scratch);
} pmtu_scratch SEC(".maps");

// pmtu_build rewrites the packet at USID_L3_OFFSET, in place, into an ICMPv6
// Packet Too Big or an ICMPv4 Fragmentation Needed carrying mtu, addressed to
// the packet's source. The error comes from src, gw6 in src[0..3] and gw4 in
// src[4], or, with from_dst set, from the packet's own destination, which
// pmtu_build writes into src. npt_mode rewrites the quote first (PMTU_NPT_*,
// with vrf_key naming the tenant VRF). The Ethernet header gets the packet's
// two MAC addresses swapped; a caller that sends the error anywhere but back
// out the device it arrived on writes its own.
//
// It takes a token from pmtu_icmp_bucket first. It returns 0 with the packet
// rewritten, or PMTU_DROPPED after counting why, with the packet possibly
// half-rewritten when a helper failed.
//
// The packet is rewritten in place, so it keeps the checksum offload state its
// sender gave it. A TCP or UDP packet from a pod or a guest usually arrives as
// CHECKSUM_PARTIAL, a checksum still to be finished at csum_start +
// csum_offset, and a helper cannot clear that. A device without checksum
// offload, such as a tap whose guest did not negotiate it, finishes it on
// transmit and would write a sum into the middle of the error. So the error is
// laid out for that: room is pushed at the front until the spot the kernel
// would write lands on the slot word, and the pad word beside it is chosen so
// the sum the kernel writes there is exactly the value already there. The
// error is then correct whether or not anything finishes the checksum. The
// spot is the transport header's offset plus 16 for TCP and 6 for UDP, which
// is where the kernel puts csum_start and csum_offset for either, and which
// usid_pmtu_tap_test.go checks against the kernel. Every other packet gets the
// UDP layout. That is right for UDP-Lite, whose checksum sits where UDP's does,
// and costs nothing for a packet with no partial checksum. It is not proven
// for SCTP, whose offloaded CRC32c is finished differently, or for an IPv6
// packet whose transport header follows extension headers, since the spot is
// then further in. Either could reach the tenant with a corrupted error through
// a device without checksum offload.
static USID_ALWAYS_INLINE int pmtu_build(struct __sk_buff *skb, __u32 ip_version, __u32 l4_off, __u8 proto,
					 __u32 mtu, __u32 *src, int from_dst, __u64 vrf_key, int npt_mode)
{
	__u32 zero = 0;
	struct pmtu_scratch *sc = bpf_map_lookup_elem(&pmtu_scratch, &zero);

	if (!sc) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}
	if (!take_pmtu_token()) {
		count_pmtu_stat(PMTU_STAT_RATE_LIMITED);
		return PMTU_DROPPED;
	}

	// Everything needed from the original packet is read before it is resized:
	// its two MAC addresses, and the quote.
	__u8 *macs = sc->macs;
	__u16 *msg = sc->msg;

	__builtin_memset(sc->msg, 0, sizeof(sc->msg));
	if (bpf_skb_load_bytes(skb, 0, macs, sizeof(sc->macs)) ||
	    bpf_skb_load_bytes(skb, USID_L3_OFFSET, &msg[4], USID_PMTU_QUOTE_LEN)) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}

	__u8 *quote = (__u8 *) &msg[4];

	if (from_dst) {
		if (ip_version == 6)
			__builtin_memcpy(src, &quote[USID_OFFSETOF(struct usid_ip6hdr, daddr)], 16);
		else
			__builtin_memcpy(&src[4], &quote[USID_OFFSETOF(struct usid_iphdr, daddr)], 4);
	}

	if (ip_version == 6 && npt_mode != PMTU_NPT_NONE) {
		struct nptv6_value *npt = bpf_map_lookup_elem(&nptv6_table, &vrf_key);

		if (npt && npt_mode == PMTU_NPT_SRC_TO_ULA)
			apply_nptv6(&quote[USID_OFFSETOF(struct usid_ip6hdr, saddr)], npt, 0 /* inbound: public -> ULA */);
		else if (npt)
			apply_nptv6(&quote[USID_OFFSETOF(struct usid_ip6hdr, daddr)], npt, 1 /* outbound: ULA -> public */);
	}

	// Lay the error out so the kernel's checksum spot, if it has one, lands on
	// the slot word. The spot is l4_off + csum_off past the original IP
	// header. The slot is ip_hdr_len + USID_PMTU_SLOT_OFF past the error's IP
	// header. So the error's IP header starts push bytes before the original
	// one, and the packet is first cut to end 4 bytes past the spot, which
	// after the push is exactly the end of the error.
	__u32 csum_off = proto == USID_IPPROTO_TCP ? USID_PMTU_TCP_CSUM_OFF : USID_PMTU_UDP_CSUM_OFF;
	__u32 ip_hdr_len = ip_version == 6 ? sizeof(struct usid_ip6hdr) : sizeof(struct usid_iphdr);
	__u32 push = ip_hdr_len + USID_PMTU_SLOT_OFF - l4_off - csum_off;
	__u32 cut_len = USID_L3_OFFSET + l4_off + csum_off + 4;

	// The words the kernel would sum: from the spot's transport header start,
	// csum_off bytes before the slot, through the end.
	__u32 region_start = (USID_PMTU_SLOT_OFF - csum_off) / 2;
	__u32 region = 0;

#pragma unroll
	for (int i = (USID_PMTU_SLOT_OFF - USID_PMTU_TCP_CSUM_OFF) / 2; i < USID_PMTU_SLOT_WORD; i++)
		if (i >= region_start)
			region += msg[i];

	// The kernel writes ~fold(sum) over the region. Choosing pad so the region
	// sums to ~slot makes that write put back the slot's own value.
	__u16 slot = USID_PMTU_SLOT_VALUE;

	msg[USID_PMTU_SLOT_WORD] = slot;
	msg[USID_PMTU_PAD_WORD] = csum_fold16((__u32) (__u16) ~slot + (__u16) ~csum_fold16(region + slot));

	__u8 *hdr = (__u8 *) msg;
	__u32 pseudo_sum = 0;

	if (ip_version == 6) {
		hdr[0] = USID_ICMPV6_PACKET_TOO_BIG;
		__u32 mtu_be = __builtin_bswap32(mtu);
		__builtin_memcpy(&hdr[4], &mtu_be, 4);

		// The pseudo-header: source, destination, upper-layer length, next
		// header, the last two as 32-bit words.
		pseudo_sum = sum_words((const __u16 *) src, 8) +
			     sum_words((const __u16 *) &quote[USID_OFFSETOF(struct usid_ip6hdr, saddr)], 8);
		__u32 tail[2] = {__builtin_bswap32(USID_PMTU_MSG_LEN), __builtin_bswap32(USID_IPPROTO_ICMPV6)};
		pseudo_sum += sum_words((const __u16 *) tail, 4);
	} else {
		hdr[0] = USID_ICMP_DEST_UNREACH;
		hdr[1] = USID_ICMP_FRAG_NEEDED;
		__u16 mtu_be = __builtin_bswap16((__u16) mtu);
		__builtin_memcpy(&hdr[6], &mtu_be, 2);
	}
	msg[1] = (__u16) ~csum_fold16(pseudo_sum + sum_words(msg, USID_PMTU_MSG_WORDS));

	if (bpf_skb_change_tail(skb, cut_len, 0) || bpf_skb_change_head(skb, push, 0)) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}

	// The headers are written straight into the packet, which is now exactly
	// as long as the error.
	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ethhdr *eth = data;

	if ((void *) (eth + 1) > data_end) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}
	__builtin_memcpy(eth->h_dest, &macs[6], 6);
	__builtin_memcpy(eth->h_source, &macs[0], 6);
	eth->h_proto = __builtin_bswap16(ip_version == 6 ? USID_ETH_P_IPV6 : USID_ETH_P_IP);

	if (ip_version == 6) {
		struct usid_ip6hdr *ip6 = (void *) (eth + 1);
		__u8 *icmp = (void *) (ip6 + 1);

		if ((void *) (icmp + USID_PMTU_MSG_LEN) > data_end) {
			count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
			return PMTU_DROPPED;
		}
		__builtin_memset(ip6->vtc_flow, 0, sizeof(ip6->vtc_flow));
		ip6->vtc_flow[0] = 0x60;
		ip6->payload_len = __builtin_bswap16(USID_PMTU_MSG_LEN);
		ip6->nexthdr = USID_IPPROTO_ICMPV6;
		ip6->hop_limit = USID_PMTU_HOP_LIMIT;
		__builtin_memcpy(ip6->saddr, src, 16);
		__builtin_memcpy(ip6->daddr, &quote[USID_OFFSETOF(struct usid_ip6hdr, saddr)], 16);
		__builtin_memcpy(icmp, msg, USID_PMTU_MSG_LEN);
	} else {
		struct usid_iphdr *ip4 = (void *) (eth + 1);
		__u8 *icmp = (void *) (ip4 + 1);

		if ((void *) (icmp + USID_PMTU_MSG_LEN) > data_end) {
			count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
			return PMTU_DROPPED;
		}
		ip4->ver_ihl = 0x45;
		ip4->tos = 0;
		ip4->tot_len = __builtin_bswap16(sizeof(struct usid_iphdr) + USID_PMTU_MSG_LEN);
		ip4->id = 0;
		ip4->frag_off = 0;
		ip4->ttl = USID_PMTU_HOP_LIMIT;
		ip4->protocol = USID_IPPROTO_ICMP;
		ip4->check = 0;
		__builtin_memcpy(ip4->saddr, &src[4], 4);
		__builtin_memcpy(ip4->daddr, &quote[USID_OFFSETOF(struct usid_iphdr, saddr)], 4);

		// Summed from a stack copy, since the header in the packet is only
		// 2-byte aligned.
		__u16 *words = sc->words;

		__builtin_memcpy(words, ip4, sizeof(sc->words));
		ip4->check = (__u16) ~csum_fold16(sum_words(words, 10));
		__builtin_memcpy(icmp, msg, USID_PMTU_MSG_LEN);
	}
	return 0;
}

// send_too_big checks whether a tenant packet about to be encapsulated still
// fits the fabric, and when it does not, rewrites it into an ICMPv6 Packet Too
// Big or an ICMPv4 Fragmentation Needed (pmtu_build) and sends that back to
// the tenant. The error carries encap_mtu_table's limit, the largest packet
// that fits once encapsulated, so the tenant's path MTU discovery adapts and
// its next packets get through. Without it, the uplink drops the packet on
// transmit and nobody learns why. ip_version is the tenant packet's family.
// vrf_key names the tenant VRF, for undoing NPTv6 in the quote.
//
// A packet the NIC merged with GSO is checked by its segment length, the same
// rule usid_ingress's FIB lookup uses (usid_fib_tot_len). A merged TCP packet
// whose segments fit goes on; one whose segments do not gets the error, which
// makes the tenant's stack resegment.
//
// The error's source is the tenant's own gateway, from tenant_gw_table, and
// its destination is the packet's source. NPTv6 has already rewritten that
// source to the public prefix by the time this runs, so the quote and the
// destination are translated back to the tenant's own address first.
//
// Never sent: an error about an ICMP error, an error past the rate limit, and
// an error for an attachment with no gateway in the packet's family. IPv4
// without DF is dropped too, since this datapath does not fragment. Each is
// counted in pmtu_stats.
//
// A global function, for the same reason as clamp_tcp_mss.
__attribute__((noinline)) int send_too_big(struct __sk_buff *skb, __u32 ip_version, __u64 vrf_key,
					   __u32 extra_overhead)
{
	__u32 cfg_key = 0;
	__u32 *limit_p = bpf_map_lookup_elem(&encap_mtu_table, &cfg_key);

	if (!limit_p)
		return PMTU_FITS;

	__u32 limit = *limit_p;
	limit = limit > extra_overhead ? limit - extra_overhead : 0;

	if (limit == 0)
		return PMTU_FITS; // check off, or not configured yet
	if (skb->len <= USID_L3_OFFSET)
		return PMTU_FITS;

	__u32 l3_len = skb->len - USID_L3_OFFSET;

	if (l3_len <= limit)
		return PMTU_FITS;

	__u32 l4_off;
	__u8 proto;
	__be16 frag_off;

	if (pmtu_parse(skb, ip_version, &l4_off, &proto, &frag_off))
		return PMTU_FITS;
	if (usid_fib_tot_len(skb, l3_len > 0xFFFF ? 0xFFFF : (__u16) l3_len, l4_off, proto) <= limit)
		return PMTU_FITS;
	if (pmtu_refuse(skb, ip_version, l4_off, proto, frag_off))
		return PMTU_DROPPED;

	__u32 ifindex = skb->ifindex;
	struct tenant_gw_value *gw = bpf_map_lookup_elem(&tenant_gw_table, &ifindex);

	if (!gw) {
		count_pmtu_stat(PMTU_STAT_NO_GATEWAY);
		return PMTU_DROPPED;
	}

	// Copied to the stack as whole words: gw6 in src[0..3], gw4 in src[4].
	__u32 src[5];

	__builtin_memcpy(src, gw, sizeof(src));
	if ((ip_version == 6 ? (src[0] | src[1] | src[2] | src[3]) : src[4]) == 0) {
		count_pmtu_stat(PMTU_STAT_NO_GATEWAY);
		return PMTU_DROPPED;
	}

	if (pmtu_build(skb, ip_version, l4_off, proto, limit, src, 0, vrf_key, PMTU_NPT_SRC_TO_ULA))
		return PMTU_DROPPED;

	// Back out the interface it came in on, toward the tenant.
	if (bpf_redirect(ifindex, 0) != TC_ACT_REDIRECT) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}
	count_pmtu_stat(ip_version == 6 ? PMTU_STAT_TOO_BIG_SENT_IPV6 : PMTU_STAT_FRAG_NEEDED_SENT_IPV4);
	return PMTU_SENT;
}

// send_too_big_inbound rewrites a packet too big for the tenant interface it
// is being delivered to into an ICMPv6 Packet Too Big or an ICMPv4
// Fragmentation Needed carrying that interface's mtu, from the packet's own
// destination to its source (pmtu_build). The caller sends it. With
// npt_applied set, the destination was rewritten from the public prefix on
// the way in, and the quote is rewritten back so the sender can match it.
//
// Never built: an error about an ICMP error, an error past the rate limit,
// and one for IPv4 without DF. Each is counted in pmtu_stats. It returns
// PMTU_SENT with the error built, or PMTU_DROPPED, with the packet possibly
// half-rewritten.
//
// A global function, for the same reason as clamp_tcp_mss.
__attribute__((noinline)) int send_too_big_inbound(struct __sk_buff *skb, __u32 ip_version, __u32 mtu, __u64 vrf_key,
						   __u32 npt_applied)
{
	__u32 l4_off;
	__u8 proto;
	__be16 frag_off;

	if (skb->len <= USID_L3_OFFSET || pmtu_parse(skb, ip_version, &l4_off, &proto, &frag_off)) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}
	if (pmtu_refuse(skb, ip_version, l4_off, proto, frag_off))
		return PMTU_DROPPED;

	// pmtu_build writes the source, the packet's destination, here.
	__u32 zero = 0;
	struct pmtu_scratch *sc = bpf_map_lookup_elem(&pmtu_scratch, &zero);

	if (!sc) {
		count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
		return PMTU_DROPPED;
	}
	__builtin_memset(sc->src, 0, sizeof(sc->src));
	if (pmtu_build(skb, ip_version, l4_off, proto, mtu, sc->src, 1, vrf_key,
		       npt_applied ? PMTU_NPT_DST_TO_PUBLIC : PMTU_NPT_NONE))
		return PMTU_DROPPED;
	return PMTU_SENT;
}

// ---------------------------------------------------------------------
// Edge public listener ICMPv6 errors
// ---------------------------------------------------------------------

#define USID_ICMPV6_DEST_UNREACH 1
#define USID_ICMPV6_TIME_EXCEEDED 3
#define USID_ICMPV6_PARAM_PROBLEM 4
#define USID_ICMP_TIME_EXCEEDED 11
#define USID_ICMP_PARAM_PROBLEM 12
// RFC 791: every IPv4 module forwards a 68-byte datagram unfragmented, so no
// Fragmentation Needed reports a smaller MTU.
#define USID_ICMP_MIN_MTU 68
#define USID_V6_V4_HDR_DELTA 20

// What listener_icmp_error did.
#define USID_LISTENER_ICMP_DROP 0
#define USID_LISTENER_ICMP_SENT 1
#define USID_LISTENER_ICMP_TTL_EXCEEDED (-1)
#define USID_LISTENER_ICMP_FAILED (-2)

// struct listener_icmp_front is the start of a listener's ICMPv6 error: the
// outer header, the 8-byte ICMPv6 header, the quoted IPv6 header and the
// first 8 quoted transport bytes, which hold the ports and a UDP checksum.
struct listener_icmp_front {
	struct usid_ip6hdr ip6;
	__u8 icmp[8];
	struct usid_ip6hdr q6;
	__u8 ql4[8];
} __attribute__((packed));

// The quoted transport header's offset from the outer IPv6 header.
#define USID_LISTENER_ICMP_QL4_OFF (2 * sizeof(struct usid_ip6hdr) + 8)

// struct listener_icmp4_front is the same front translated to IPv4.
struct listener_icmp4_front {
	struct usid_iphdr ip4;
	__u8 icmp[8];
	struct usid_iphdr q4;
	__u8 ql4[8];
} __attribute__((packed));

// A union so each IPv4 header checksum sums aligned 16-bit words.
union listener_icmp4_buf {
	struct listener_icmp4_front h;
	__u16 w[sizeof(struct listener_icmp4_front) / 2];
};

// struct listener_icmp_scratch holds listener_icmp_error's buffers, which
// together outgrow the BPF stack: the error's front as read, its IPv4
// translation, and the old pseudo-header and front a checksum diff takes out.
struct listener_icmp_scratch {
	struct listener_icmp_front f;
	union listener_icmp4_buf n;
	__be32 was[10 + (sizeof(struct listener_icmp_front) - sizeof(struct usid_ip6hdr)) / 4];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct listener_icmp_scratch);
} listener_icmp_scratch SEC(".maps");

// csum_adjust folds a bpf_csum_diff result into the Internet checksum check
// (RFC 1624), both in wire order.
static USID_ALWAYS_INLINE __u16 csum_adjust(__u16 check, __s64 diff)
{
	__u64 sum = (__u64) (__u16) ~check + (__u64) (__u32) diff;

	sum = (sum & 0xFFFFFFFF) + (sum >> 32);
	return (__u16) ~csum_fold16((__u32) sum);
}

static USID_ALWAYS_INLINE int usid_addr_eq(const __u8 *a, const __u8 *b)
{
	__u64 a_hi, a_lo, b_hi, b_lo;

	__builtin_memcpy(&a_hi, a, sizeof(a_hi));
	__builtin_memcpy(&a_lo, a + 8, sizeof(a_lo));
	__builtin_memcpy(&b_hi, b, sizeof(b_hi));
	__builtin_memcpy(&b_lo, b + 8, sizeof(b_lo));
	return a_hi == b_hi && a_lo == b_lo;
}

// icmp6_err_to_icmp4 writes into out the ICMPv4 header (checksum zero) that
// RFC 7915 section 5.2 translates the ICMPv6 error header in to, and returns
// 0, or 1 for an error the RFC drops. A Packet Too Big becomes Fragmentation
// Needed, its MTU lowered by the 20 bytes the IPv4 header saves, never below
// USID_ICMP_MIN_MTU and at most what the 16-bit field holds.
static USID_ALWAYS_INLINE int icmp6_err_to_icmp4(const __u8 *in, __u8 *out)
{
	__u8 code = in[1];

	__builtin_memset(out, 0, 8);
	switch (in[0]) {
	case USID_ICMPV6_DEST_UNREACH:
		out[0] = USID_ICMP_DEST_UNREACH;
		switch (code) {
		case 0: // no route to destination
		case 2: // beyond scope of source address
		case 3: // address unreachable
			out[1] = 1; // host unreachable
			return 0;
		case 1: // administratively prohibited
			out[1] = 10; // communication with host administratively prohibited
			return 0;
		case 4: // port unreachable
			out[1] = 3;
			return 0;
		}
		return 1;
	case USID_ICMPV6_PACKET_TOO_BIG: {
		__u32 mtu = ((__u32) in[4] << 24) | ((__u32) in[5] << 16) | ((__u32) in[6] << 8) | in[7];

		mtu = mtu > USID_V6_V4_HDR_DELTA ? mtu - USID_V6_V4_HDR_DELTA : 0;
		if (mtu < USID_ICMP_MIN_MTU)
			mtu = USID_ICMP_MIN_MTU;
		if (mtu > 0xFFFF)
			mtu = 0xFFFF;
		out[0] = USID_ICMP_DEST_UNREACH;
		out[1] = USID_ICMP_FRAG_NEEDED;
		out[6] = (__u8) (mtu >> 8);
		out[7] = (__u8) mtu;
		return 0;
	}
	case USID_ICMPV6_TIME_EXCEEDED:
		out[0] = USID_ICMP_TIME_EXCEEDED;
		out[1] = code;
		return 0;
	case USID_ICMPV6_PARAM_PROBLEM:
		if (code == 1) {
			// Unrecognized Next Header becomes Protocol Unreachable.
			out[0] = USID_ICMP_DEST_UNREACH;
			out[1] = 2;
			return 0;
		}
		if (code != 0 || in[4] | in[5] | in[6])
			return 1;
		// Erroneous header field: the pointer moves to the IPv4 field
		// that holds the same thing (RFC 7915 figure 6). The rest have
		// none, and the error is dropped.
		__u8 ptr = in[7];

		out[0] = USID_ICMP_PARAM_PROBLEM;
		if (ptr == 0 || ptr == 1)
			out[4] = ptr; // Version and Traffic Class: Version/IHL, Type of Service
		else if (ptr == 4 || ptr == 5)
			out[4] = 2; // Payload Length: Total Length
		else if (ptr == 6)
			out[4] = 9; // Next Header: Protocol
		else if (ptr == 7)
			out[4] = 8; // Hop Limit: Time to Live
		else if (ptr >= 8 && ptr <= 23)
			out[4] = 12; // Source Address
		else if (ptr >= 24 && ptr <= 39)
			out[4] = 16; // Destination Address
		else
			return 1;
		return 0;
	}
	return 1;
}

// listener_icmp_error turns an ICMPv6 error an Edge public listener sends about
// one of its VIP flows into the error the flow's client expects from the VIP,
// for the packet at USID_L3_OFFSET from listener host link ifindex. The caller
// sends it out the public uplink as it does a VIP reply. An ifindex of 0 is
// any other tenant link, a VIP's backend: it has no listener address to
// check, so the error must come from the address the quoted packet was sent
// to, which is the backend's own.
//
// The error is matched through the packet it quotes, which is the client's
// packet as the listener received it: from the client to the link's own
// address and port. The quote's destination must be the link's own address,
// so no error uses another link's row in the same VRF, and its source the
// error's destination, the client. The VIP row is the one the listener's
// replies from that address and port take: the IPv4 translation row when the
// error goes to 64:ff9b::/96, otherwise the IPv6 one. Only an error with no
// extension header that quotes TCP or UDP with at least its first 8 bytes can
// match.
//
// For an IPv6 VIP, the error's source and the quote's destination become the
// VIP and the quoted destination port the VIP's. For an IPv4 VIP, the error
// becomes ICMPv4 as RFC 7915 section 5.2 specifies (icmp6_err_to_icmp4), and
// the quote becomes the client's IPv4 packet to the VIP: from the address the
// 64:ff9b:: source embeds, with the VIP's port. Both IPv4 headers are built
// as vip_siit_egress builds one, the outer TTL from the hop limit less one,
// and the whole quote is kept: an IPv6 error is at most 1280 bytes. Every
// checksum is updated: the quoted transport checksum when the quote holds it,
// a zero UDP checksum staying zero, and the ICMP one. The ICMPv4 checksum is
// the ICMPv6 one less its pseudo-header and with the rebuilt front swapped in,
// which holds because the bytes after the front keep their parity.
//
// The header pair shrinks by 40 bytes, 20 each, so bpf_skb_change_proto and a
// 20-byte bpf_skb_adjust_room remove 40 bytes inside the front, and the front
// is then written whole from the stack. The bytes after it are already in
// place.
//
// Returns USID_LISTENER_ICMP_SENT, USID_LISTENER_ICMP_DROP for an error that
// matches no row or that RFC 7915 does not translate, with the packet
// unchanged, USID_LISTENER_ICMP_TTL_EXCEEDED for an IPv4 VIP's error with a
// hop limit of 1 or less, also unchanged, or USID_LISTENER_ICMP_FAILED when a
// helper failed and the packet may be half-rewritten. Every caller re-derives
// its packet pointers afterwards.
//
// A global function, for the same reason as clamp_tcp_mss.
__attribute__((noinline)) int listener_icmp_error(struct __sk_buff *skb, __u64 block, __u32 argument, __u32 ifindex)
{
	__u32 zero = 0;
	struct listener_icmp_scratch *s = bpf_map_lookup_elem(&listener_icmp_scratch, &zero);

	if (!s)
		return USID_LISTENER_ICMP_DROP;

	struct listener_icmp_front *f = &s->f;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, f, sizeof(*f)))
		return USID_LISTENER_ICMP_DROP;
	if ((f->ip6.vtc_flow[0] >> 4) != 6 || f->ip6.nexthdr != USID_IPPROTO_ICMPV6 ||
	    f->icmp[0] < USID_ICMPV6_DEST_UNREACH || f->icmp[0] > USID_ICMPV6_PARAM_PROBLEM)
		return USID_LISTENER_ICMP_DROP;
	if ((f->q6.vtc_flow[0] >> 4) != 6 || (f->q6.nexthdr != USID_IPPROTO_TCP && f->q6.nexthdr != USID_IPPROTO_UDP))
		return USID_LISTENER_ICMP_DROP;

	__u32 payload_len = __builtin_bswap16(f->ip6.payload_len);
	__u32 q_payload_len = __builtin_bswap16(f->q6.payload_len);

	if (payload_len < sizeof(*f) - sizeof(f->ip6) ||
	    payload_len > skb->len - USID_L3_OFFSET - (__u32) sizeof(struct usid_ip6hdr))
		return USID_LISTENER_ICMP_DROP;

	if (!usid_addr_eq(f->q6.saddr, f->ip6.daddr))
		return USID_LISTENER_ICMP_DROP;
	if (ifindex) {
		struct edge_link_value *link = bpf_map_lookup_elem(&edge_link_table, &ifindex);

		if (!link || !usid_addr_eq(f->q6.daddr, link->addr))
			return USID_LISTENER_ICMP_DROP;
	} else if (!usid_addr_eq(f->q6.daddr, f->ip6.saddr)) {
		return USID_LISTENER_ICMP_DROP;
	}

	__be16 qdport;

	__builtin_memcpy(&qdport, &f->ql4[2], sizeof(qdport));

	struct vip_xlat_value *vv = (void *) 0;
	int v4 = 0;

	if (usid_is_nat64_wkp(f->ip6.daddr)) {
		vv = lookup_vip_xlat(block, (__u16) argument, 0, f->q6.nexthdr, USID_VIP_XLAT_DIR_EGRESS_XLAT, qdport,
				     f->q6.daddr);
		if (vv && usid_is_v4_mapped(vv->addr))
			v4 = 1;
		else
			vv = (void *) 0;
	}
	if (!vv) {
		vv = lookup_vip_xlat(block, (__u16) argument, 0, f->q6.nexthdr, USID_VIP_XLAT_DIR_EGRESS, qdport,
				     f->q6.daddr);
		if (!vv || usid_is_v4_mapped(vv->addr))
			return USID_LISTENER_ICMP_DROP;
	}

	__u8 vip[16];
	__be16 vport = vv->port ? vv->port : qdport;

	__builtin_memcpy(vip, vv->addr, sizeof(vip));

	// The quoted transport checksum: UDP's is in the front, TCP's further in,
	// where only a long enough quote holds it.
	__u32 is_udp = f->q6.nexthdr == USID_IPPROTO_UDP;
	__u32 qcsum_off = USID_L3_OFFSET + USID_LISTENER_ICMP_QL4_OFF + (is_udp ? USID_UDP_CSUM_OFFSET : USID_TCP_CSUM_OFFSET);
	__u16 qcsum = 0;
	int have_qcsum = 0;

	if (is_udp) {
		__builtin_memcpy(&qcsum, &f->ql4[USID_UDP_CSUM_OFFSET], sizeof(qcsum));
		have_qcsum = qcsum != 0;
	} else if (payload_len >= USID_LISTENER_ICMP_QL4_OFF - sizeof(struct usid_ip6hdr) + USID_TCP_CSUM_OFFSET + 2 &&
		   !bpf_skb_load_bytes(skb, qcsum_off, &qcsum, sizeof(qcsum))) {
		have_qcsum = 1;
	}

	__u16 icsum;

	__builtin_memcpy(&icsum, &f->icmp[2], sizeof(icsum));

	if (!v4) {
		// The quoted pseudo-header's destination and the destination port.
		__be32 from[5] = {0}, to[5] = {0};

		__builtin_memcpy(from, f->q6.daddr, 16);
		__builtin_memcpy(&from[4], &qdport, 2);
		__builtin_memcpy(to, vip, 16);
		__builtin_memcpy(&to[4], &vport, 2);

		__s64 qdiff = bpf_csum_diff(from, sizeof(from), to, sizeof(to), 0);

		if (qdiff < 0)
			return USID_LISTENER_ICMP_DROP;

		__u16 new_qcsum = have_qcsum ? csum_adjust(qcsum, qdiff) : qcsum;

		// The ICMPv6 checksum covers the pseudo-header's source and the
		// whole quote, so it moves by the same fields plus the outer
		// source and the quoted checksum.
		__be32 ifrom[10] = {0}, ito[10] = {0};

		__builtin_memcpy(ifrom, f->ip6.saddr, 16);
		__builtin_memcpy(&ifrom[4], from, 20);
		__builtin_memcpy(&ifrom[9], &qcsum, 2);
		__builtin_memcpy(ito, vip, 16);
		__builtin_memcpy(&ito[4], to, 20);
		__builtin_memcpy(&ito[9], &new_qcsum, 2);

		__s64 idiff = bpf_csum_diff(ifrom, sizeof(ifrom), ito, sizeof(ito), 0);

		if (idiff < 0)
			return USID_LISTENER_ICMP_DROP;

		__u16 new_icsum = csum_adjust(icsum, idiff);
		__u32 q6_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr) + 8;

		if (bpf_skb_store_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, saddr), vip, 16,
					BPF_F_RECOMPUTE_CSUM) ||
		    bpf_skb_store_bytes(skb, q6_off + USID_OFFSETOF(struct usid_ip6hdr, daddr), vip, 16,
					BPF_F_RECOMPUTE_CSUM) ||
		    bpf_skb_store_bytes(skb, USID_L3_OFFSET + USID_LISTENER_ICMP_QL4_OFF + 2, &vport, 2,
					BPF_F_RECOMPUTE_CSUM) ||
		    (have_qcsum && bpf_skb_store_bytes(skb, qcsum_off, &new_qcsum, 2, BPF_F_RECOMPUTE_CSUM)) ||
		    bpf_skb_store_bytes(skb, USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr) + 2, &new_icsum, 2,
					BPF_F_RECOMPUTE_CSUM))
			return USID_LISTENER_ICMP_FAILED;
		return USID_LISTENER_ICMP_SENT;
	}

	if (q_payload_len > 0xFFFF - USID_IPV4_MIN_HDR_LEN)
		return USID_LISTENER_ICMP_DROP;

	union listener_icmp4_buf *n = &s->n;

	if (icmp6_err_to_icmp4(f->icmp, n->h.icmp))
		return USID_LISTENER_ICMP_DROP;
	if (f->ip6.hop_limit <= 1)
		return USID_LISTENER_ICMP_TTL_EXCEEDED;

	n->h.q4.ver_ihl = 0x45;
	n->h.q4.tos = (__u8) ((f->q6.vtc_flow[0] << 4) | (f->q6.vtc_flow[1] >> 4));
	n->h.q4.tot_len = __builtin_bswap16((__u16) (q_payload_len + USID_IPV4_MIN_HDR_LEN));
	n->h.q4.id = 0;
	n->h.q4.frag_off = __builtin_bswap16(USID_IPV4_DONT_FRAGMENT);
	n->h.q4.ttl = f->q6.hop_limit;
	n->h.q4.protocol = f->q6.nexthdr;
	n->h.q4.check = 0;
	__builtin_memcpy(n->h.q4.saddr, &f->q6.saddr[12], 4);
	__builtin_memcpy(n->h.q4.daddr, &vip[12], 4);
	n->h.q4.check = usid_ip4_hdr_csum(&n->w[(sizeof(struct usid_iphdr) + 8) / 2]);

	// The quoted pseudo-header loses its 64:ff9b:: and attachment addresses
	// for the client's and the VIP's IPv4 ones, and the destination port
	// becomes the VIP's.
	__u16 new_qcsum = qcsum;
	{
		__be32 from[9] = {0}, to[3] = {0};

		__builtin_memcpy(from, f->q6.saddr, 16);
		__builtin_memcpy(&from[4], f->q6.daddr, 16);
		__builtin_memcpy(&from[8], &qdport, 2);
		__builtin_memcpy(&to[0], n->h.q4.saddr, 4);
		__builtin_memcpy(&to[1], n->h.q4.daddr, 4);
		__builtin_memcpy(&to[2], &vport, 2);

		__s64 qdiff = bpf_csum_diff(from, sizeof(from), to, sizeof(to), 0);

		if (qdiff < 0)
			return USID_LISTENER_ICMP_DROP;
		if (have_qcsum)
			new_qcsum = csum_adjust(qcsum, qdiff);
	}
	__builtin_memcpy(n->h.ql4, f->ql4, sizeof(n->h.ql4));
	__builtin_memcpy(&n->h.ql4[2], &vport, 2);
	if (is_udp)
		__builtin_memcpy(&n->h.ql4[USID_UDP_CSUM_OFFSET], &new_qcsum, 2);

	// The ICMPv4 checksum: the ICMPv6 one, less the pseudo-header and the
	// old front, plus the new front, and a TCP checksum's change past it.
	{
		// The pseudo-header (both addresses, the length and next header
		// as 32-bit words), then the ICMPv6 message's front.
		__be32 *was = s->was;

		__builtin_memcpy(was, f->ip6.saddr, 32);
		was[8] = __builtin_bswap32(payload_len);
		was[9] = __builtin_bswap32(USID_IPPROTO_ICMPV6);
		__builtin_memcpy(&was[10], f->icmp, sizeof(*f) - sizeof(f->ip6));
		((__u8 *) &was[10])[2] = 0;
		((__u8 *) &was[10])[3] = 0;

		__s64 idiff = bpf_csum_diff(was, sizeof(s->was), (__be32 *) &n->w[sizeof(struct usid_iphdr) / 2],
					    sizeof(*n) - sizeof(struct usid_iphdr), 0);

		if (idiff < 0)
			return USID_LISTENER_ICMP_DROP;

		__u16 check = csum_adjust(icsum, idiff);

		if (!is_udp && have_qcsum) {
			__be32 a = 0, b = 0;

			__builtin_memcpy(&a, &qcsum, 2);
			__builtin_memcpy(&b, &new_qcsum, 2);
			__s64 tdiff = bpf_csum_diff(&a, sizeof(a), &b, sizeof(b), 0);

			if (tdiff < 0)
				return USID_LISTENER_ICMP_DROP;
			check = csum_adjust(check, tdiff);
		}
		__builtin_memcpy(&n->h.icmp[2], &check, 2);
	}

	n->h.ip4.ver_ihl = 0x45;
	n->h.ip4.tos = (__u8) ((f->ip6.vtc_flow[0] << 4) | (f->ip6.vtc_flow[1] >> 4));
	// The ICMP message loses the quoted header's 20 bytes and the packet the
	// outer header's 20, then gains the IPv4 header's 20.
	n->h.ip4.tot_len = __builtin_bswap16((__u16) payload_len);
	n->h.ip4.id = 0;
	n->h.ip4.frag_off = __builtin_bswap16(USID_IPV4_DONT_FRAGMENT);
	n->h.ip4.ttl = f->ip6.hop_limit - 1;
	n->h.ip4.protocol = USID_IPPROTO_ICMP;
	n->h.ip4.check = 0;
	__builtin_memcpy(n->h.ip4.saddr, &vip[12], 4);
	__builtin_memcpy(n->h.ip4.daddr, &f->ip6.daddr[12], 4);
	n->h.ip4.check = usid_ip4_hdr_csum(n->w);

	// A TCP checksum past the front changes in place, before the shrink
	// moves it.
	if (!is_udp && have_qcsum && bpf_skb_store_bytes(skb, qcsum_off, &new_qcsum, 2, BPF_F_RECOMPUTE_CSUM))
		return USID_LISTENER_ICMP_FAILED;
	if (bpf_skb_change_proto(skb, __builtin_bswap16(USID_ETH_P_IP), 0))
		return USID_LISTENER_ICMP_FAILED;
	if (bpf_skb_adjust_room(skb, -(__s32) USID_V6_V4_HDR_DELTA, BPF_ADJ_ROOM_NET, 0))
		return USID_LISTENER_ICMP_FAILED;
	if (bpf_skb_store_bytes(skb, USID_L3_OFFSET, &n->h, sizeof(n->h), BPF_F_RECOMPUTE_CSUM))
		return USID_LISTENER_ICMP_FAILED;

	__be16 eth_proto = __builtin_bswap16(USID_ETH_P_IP);

	if (bpf_skb_store_bytes(skb, USID_OFFSETOF(struct usid_ethhdr, h_proto), &eth_proto, sizeof(eth_proto), 0))
		return USID_LISTENER_ICMP_FAILED;
	return USID_LISTENER_ICMP_SENT;
}

// ---------------------------------------------------------------------
// Inbound ICMP errors about VIP flows
// ---------------------------------------------------------------------

// A backend replies to a VIP's client from the VIP, so an ICMP error a router
// sends about that reply, a Packet Too Big from a link narrower than the
// client's above all, is addressed to the VIP. galactic-gateway forwards it,
// unmodified, to the backend's node, the way it forwards a request. Untouched,
// its destination would be the VIP and its quote a packet from the VIP's
// address and port, which no socket on the backend holds, so the backend would
// never lower its path MTU. vip_icmp_ingress and vip_siit_icmp_ingress
// translate it to the backend the way vip_xlat_table translates a request,
// the reverse of what listener_icmp_error does for an error a listener sends.
//
// The VIP row is found through the quote, a reply from the VIP's port to the
// client: the ingress row for the error's destination, the quoted protocol and
// the quoted source port. Only an error whose quote is TCP or UDP from that
// VIP, with at least its first 8 transport bytes, can match.

// struct vip_icmp_scratch holds the buffers of vip_siit_icmp_ingress and
// vip_icmp_ingress, which on top of usid_ingress's frame outgrow the BPF
// stack. vip_siit_icmp_ingress uses v4, v6 and to: the IPv4 error's front as
// read, its IPv6 translation, and the IPv6 pseudo-header and message front a
// checksum diff puts in. vip_icmp_ingress uses v6 for the error's front as
// read and d6 for the backend's address and its two checksum diffs;
// vip_siit_icmp_ingress also uses d4 for its lookup key and quote diff.
struct vip_icmp_scratch {
	union listener_icmp4_buf v4;
	struct listener_icmp_front v6;
	__be32 to[10 + (sizeof(struct listener_icmp_front) - sizeof(struct usid_ip6hdr)) / 4];
	struct {
		__u8 backend[16];
		__be32 from[5], to[5];
		__be32 ifrom[10], ito[10];
	} d6;
	struct {
		__u8 key[16];
		__be32 qfrom[3], qto[9];
	} d4;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vip_icmp_scratch);
} vip_icmp_scratch SEC(".maps");

// icmp4_err_to_icmp6 writes into out the ICMPv6 header (checksum zero) that
// RFC 7915 section 4.2 translates the ICMPv4 error header in to, and returns
// 0, or 1 for an error the RFC drops or this translator does not carry.
// Fragmentation Needed becomes Packet Too Big, its MTU raised by the 20 bytes
// the IPv6 header adds; one reporting no MTU, from a router predating RFC
// 1191, is not translated.
static USID_ALWAYS_INLINE int icmp4_err_to_icmp6(const __u8 *in, __u8 *out)
{
	__u8 code = in[1];

	__builtin_memset(out, 0, 8);
	if (in[0] == USID_ICMP_TIME_EXCEEDED) {
		out[0] = USID_ICMPV6_TIME_EXCEEDED;
		out[1] = code;
		return 0;
	}
	if (in[0] != USID_ICMP_DEST_UNREACH)
		return 1;

	out[0] = USID_ICMPV6_DEST_UNREACH;
	switch (code) {
	case 0: // net unreachable
	case 1: // host unreachable
	case 5: // source route failed
	case 6: // destination network unknown
	case 7: // destination host unknown
	case 8: // source host isolated
	case 11: // network unreachable for TOS
	case 12: // host unreachable for TOS
		out[1] = 0; // no route to destination
		return 0;
	case 9: // network administratively prohibited
	case 10: // host administratively prohibited
	case 13: // communication administratively prohibited
	case 15: // precedence cutoff in effect
		out[1] = 1; // communication administratively prohibited
		return 0;
	case 3: // port unreachable
		out[1] = 4;
		return 0;
	case 2: // protocol unreachable: Unrecognized Next Header, at Next Header
		out[0] = USID_ICMPV6_PARAM_PROBLEM;
		out[1] = 1;
		out[7] = 6;
		return 0;
	case USID_ICMP_FRAG_NEEDED: {
		__u32 mtu = ((__u32) in[6] << 8) | in[7];

		if (mtu == 0)
			return 1;
		mtu += USID_V6_V4_HDR_DELTA;
		out[0] = USID_ICMPV6_PACKET_TOO_BIG;
		out[1] = 0;
		out[4] = (__u8) (mtu >> 24);
		out[5] = (__u8) (mtu >> 16);
		out[6] = (__u8) (mtu >> 8);
		out[7] = (__u8) mtu;
		return 0;
	}
	}
	return 1;
}

// vip_icmp_ingress translates an ICMPv6 Destination Unreachable, Packet Too
// Big or Time Exceeded about an IPv6 VIP's flow to its backend, for the
// decapsulated packet at USID_L3_OFFSET: the error's destination and the
// quote's source become the backend's address, and the quoted source port the
// backend's port. The quoted transport checksum moves with them when the quote
// holds it, a zero UDP checksum staying zero, and the ICMPv6 checksum moves by
// its pseudo-header's destination and the quote's changes.
//
// Returns USID_SIIT_TRANSLATED, USID_SIIT_PASS for a packet that is not such
// an error or matches no row, unchanged, or USID_SIIT_FAILED when a helper
// failed and the packet may be half-rewritten. Every caller re-derives its
// packet pointers afterwards.
//
// A global function, so the verifier checks it once.
__attribute__((noinline)) int vip_icmp_ingress(struct __sk_buff *skb, __u64 block, __u32 argument, __u32 slot)
{
	__u32 zero = 0;
	struct vip_icmp_scratch *s = bpf_map_lookup_elem(&vip_icmp_scratch, &zero);

	if (!s)
		return USID_SIIT_PASS;

	struct listener_icmp_front *f = &s->v6;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, f, sizeof(*f)))
		return USID_SIIT_PASS;
	if ((f->ip6.vtc_flow[0] >> 4) != 6 || f->ip6.nexthdr != USID_IPPROTO_ICMPV6 ||
	    f->icmp[0] < USID_ICMPV6_DEST_UNREACH || f->icmp[0] > USID_ICMPV6_TIME_EXCEEDED)
		return USID_SIIT_PASS;
	if ((f->q6.vtc_flow[0] >> 4) != 6 || (f->q6.nexthdr != USID_IPPROTO_TCP && f->q6.nexthdr != USID_IPPROTO_UDP) ||
	    !usid_addr_eq(f->q6.saddr, f->ip6.daddr))
		return USID_SIIT_PASS;

	__u32 payload_len = __builtin_bswap16(f->ip6.payload_len);

	if (payload_len < sizeof(*f) - sizeof(f->ip6) ||
	    payload_len > skb->len - USID_L3_OFFSET - (__u32) sizeof(struct usid_ip6hdr))
		return USID_SIIT_PASS;

	__be16 qsport;

	__builtin_memcpy(&qsport, &f->ql4[0], sizeof(qsport));

	__u8 qproto = f->q6.nexthdr;
	struct vip_xlat_value *vv = lookup_vip_xlat(block, (__u16) argument, (__u16) slot, qproto,
						    USID_VIP_XLAT_DIR_INGRESS, qsport, f->ip6.daddr);

	if (!vv || usid_is_v4_mapped(vv->addr))
		return USID_SIIT_PASS;

	__u8 *backend = s->d6.backend;
	__be16 bport = vv->port ? vv->port : qsport;

	__builtin_memcpy(backend, vv->addr, 16);

	__u32 is_udp = qproto == USID_IPPROTO_UDP;
	__u32 qcsum_off = USID_L3_OFFSET + USID_LISTENER_ICMP_QL4_OFF + (is_udp ? USID_UDP_CSUM_OFFSET : USID_TCP_CSUM_OFFSET);
	__u16 qcsum = 0;
	int have_qcsum = 0;

	if (is_udp) {
		__builtin_memcpy(&qcsum, &f->ql4[USID_UDP_CSUM_OFFSET], sizeof(qcsum));
		have_qcsum = qcsum != 0;
	} else if (payload_len >= USID_LISTENER_ICMP_QL4_OFF - sizeof(struct usid_ip6hdr) + USID_TCP_CSUM_OFFSET + 2 &&
		   !bpf_skb_load_bytes(skb, qcsum_off, &qcsum, sizeof(qcsum))) {
		have_qcsum = 1;
	}

	__u16 icsum;

	__builtin_memcpy(&icsum, &f->icmp[2], sizeof(icsum));

	// The quoted pseudo-header's source and the source port.
	__be32 *from = s->d6.from, *to = s->d6.to;

	__builtin_memset(from, 0, sizeof(s->d6.from));
	__builtin_memset(to, 0, sizeof(s->d6.to));
	__builtin_memcpy(from, f->q6.saddr, 16);
	__builtin_memcpy(&from[4], &qsport, 2);
	__builtin_memcpy(to, backend, 16);
	__builtin_memcpy(&to[4], &bport, 2);

	__s64 qdiff = bpf_csum_diff(from, sizeof(s->d6.from), to, sizeof(s->d6.to), 0);

	if (qdiff < 0)
		return USID_SIIT_PASS;

	__u16 new_qcsum = have_qcsum ? csum_adjust(qcsum, qdiff) : qcsum;

	// The ICMPv6 checksum covers the pseudo-header's destination and the
	// whole quote, so it moves by the same fields plus the outer destination
	// and the quoted checksum.
	__be32 *ifrom = s->d6.ifrom, *ito = s->d6.ito;

	__builtin_memset(ifrom, 0, sizeof(s->d6.ifrom));
	__builtin_memset(ito, 0, sizeof(s->d6.ito));
	__builtin_memcpy(ifrom, f->ip6.daddr, 16);
	__builtin_memcpy(&ifrom[4], from, 20);
	__builtin_memcpy(&ifrom[9], &qcsum, 2);
	__builtin_memcpy(ito, backend, 16);
	__builtin_memcpy(&ito[4], to, 20);
	__builtin_memcpy(&ito[9], &new_qcsum, 2);

	__s64 idiff = bpf_csum_diff(ifrom, sizeof(s->d6.ifrom), ito, sizeof(s->d6.ito), 0);

	if (idiff < 0)
		return USID_SIIT_PASS;

	__u16 new_icsum = csum_adjust(icsum, idiff);
	__u32 q6_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr) + 8;

	if (bpf_skb_store_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, daddr), backend, 16,
				BPF_F_RECOMPUTE_CSUM) ||
	    bpf_skb_store_bytes(skb, q6_off + USID_OFFSETOF(struct usid_ip6hdr, saddr), backend, 16,
				BPF_F_RECOMPUTE_CSUM) ||
	    bpf_skb_store_bytes(skb, USID_L3_OFFSET + USID_LISTENER_ICMP_QL4_OFF, &bport, 2, BPF_F_RECOMPUTE_CSUM) ||
	    (have_qcsum && bpf_skb_store_bytes(skb, qcsum_off, &new_qcsum, 2, BPF_F_RECOMPUTE_CSUM)) ||
	    bpf_skb_store_bytes(skb, USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr) + 2, &new_icsum, 2,
				BPF_F_RECOMPUTE_CSUM))
		return USID_SIIT_FAILED;
	return USID_SIIT_TRANSLATED;
}

// vip_siit_icmp_ingress is vip_icmp_ingress for an IPv4 VIP, whose IPv6-only
// backend needs the error as ICMPv6: an ICMPv4 Destination Unreachable or Time
// Exceeded, translated as RFC 7915 section 4.2 specifies
// (icmp4_err_to_icmp6), from the router's 64:ff9b:: address to the backend.
// The quote becomes the backend's IPv6 reply: from the backend's address and
// port to the client's 64:ff9b:: address. The IPv6 headers are built as
// vip_siit_ingress builds one, the outer hop limit from the TTL less one, and
// the whole quote is kept. The quoted transport checksum is updated when the
// quote holds it, a zero UDP checksum staying zero, and the ICMPv6 checksum
// is the ICMPv4 one plus the pseudo-header and with the rebuilt front swapped
// in, which holds because the bytes after the front keep their parity.
//
// Only an error and a quote without IPv4 options are translated. The caller
// has already refused a fragment.
//
// The header pair grows by 40 bytes, 20 each, so bpf_skb_change_proto and a
// 20-byte bpf_skb_adjust_room insert 40 bytes inside the front, which is then
// written whole from the scratch buffer. The bytes after it are already in
// place.
//
// Returns USID_SIIT_TRANSLATED, USID_SIIT_PASS for a packet that is not such
// an error, matches no row or is one RFC 7915 does not translate, unchanged,
// USID_SIIT_TTL_EXCEEDED for a matched error with a TTL of 1 or less, also
// unchanged, or USID_SIIT_FAILED when a helper failed and the packet may be
// half-translated. Every caller re-derives its packet pointers afterwards.
//
// A global function, so the verifier checks it once.
__attribute__((noinline)) int vip_siit_icmp_ingress(struct __sk_buff *skb, __u64 block, __u32 argument, __u32 slot)
{
	__u32 zero = 0;
	struct vip_icmp_scratch *s = bpf_map_lookup_elem(&vip_icmp_scratch, &zero);

	if (!s)
		return USID_SIIT_PASS;

	struct listener_icmp4_front *o = &s->v4.h;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, o, sizeof(*o)))
		return USID_SIIT_PASS;
	if (o->ip4.ver_ihl != 0x45 || o->ip4.protocol != USID_IPPROTO_ICMP)
		return USID_SIIT_PASS;
	__u32 qsaddr, vip4;

	__builtin_memcpy(&qsaddr, o->q4.saddr, 4);
	__builtin_memcpy(&vip4, o->ip4.daddr, 4);
	if (o->q4.ver_ihl != 0x45 || (o->q4.protocol != USID_IPPROTO_TCP && o->q4.protocol != USID_IPPROTO_UDP) ||
	    (__builtin_bswap16(o->q4.frag_off) & USID_IPV4_FRAG_OFFSET_MASK) || qsaddr != vip4)
		return USID_SIIT_PASS;

	__u32 tot_len = __builtin_bswap16(o->ip4.tot_len);
	__u32 q_tot_len = __builtin_bswap16(o->q4.tot_len);

	if (tot_len < sizeof(*o) || tot_len > skb->len - USID_L3_OFFSET || q_tot_len < USID_IPV4_MIN_HDR_LEN)
		return USID_SIIT_PASS;

	struct listener_icmp_front *n = &s->v6;

	if (icmp4_err_to_icmp6(o->icmp, n->icmp))
		return USID_SIIT_PASS;

	__u8 *key_addr = s->d4.key;
	__be16 qsport;

	__builtin_memset(key_addr, 0, sizeof(s->d4.key));
	key_addr[10] = 0xFF;
	key_addr[11] = 0xFF;
	__builtin_memcpy(&key_addr[12], o->ip4.daddr, 4);
	__builtin_memcpy(&qsport, &o->ql4[0], sizeof(qsport));

	struct vip_xlat_value *vv = lookup_vip_xlat(block, (__u16) argument, (__u16) slot, o->q4.protocol,
						    USID_VIP_XLAT_DIR_INGRESS, qsport, key_addr);

	if (!vv || usid_is_v4_mapped(vv->addr))
		return USID_SIIT_PASS;
	if (o->ip4.ttl <= 1)
		return USID_SIIT_TTL_EXCEEDED;

	__be16 bport = vv->port ? vv->port : qsport;

	n->q6.vtc_flow[0] = 0x60 | (o->q4.tos >> 4);
	n->q6.vtc_flow[1] = (__u8) (o->q4.tos << 4);
	n->q6.vtc_flow[2] = 0;
	n->q6.vtc_flow[3] = 0;
	n->q6.payload_len = __builtin_bswap16((__u16) (q_tot_len - USID_IPV4_MIN_HDR_LEN));
	n->q6.nexthdr = o->q4.protocol;
	n->q6.hop_limit = o->q4.ttl;
	__builtin_memcpy(n->q6.saddr, vv->addr, 16);
	__builtin_memset(n->q6.daddr, 0, 16);
	n->q6.daddr[1] = 0x64;
	n->q6.daddr[2] = 0xFF;
	n->q6.daddr[3] = 0x9B;
	__builtin_memcpy(&n->q6.daddr[12], o->q4.daddr, 4);

	// The quoted transport checksum: UDP's is in the front, TCP's further in,
	// where only a long enough quote holds it.
	__u32 is_udp = o->q4.protocol == USID_IPPROTO_UDP;
	__u32 qcsum_off = USID_L3_OFFSET + (__u32) (2 * sizeof(struct usid_iphdr) + 8) +
			  (is_udp ? USID_UDP_CSUM_OFFSET : USID_TCP_CSUM_OFFSET);
	__u16 qcsum = 0;
	int have_qcsum = 0;

	if (is_udp) {
		__builtin_memcpy(&qcsum, &o->ql4[USID_UDP_CSUM_OFFSET], sizeof(qcsum));
		have_qcsum = qcsum != 0;
	} else if (tot_len >= 2 * sizeof(struct usid_iphdr) + 8 + USID_TCP_CSUM_OFFSET + 2 &&
		   !bpf_skb_load_bytes(skb, qcsum_off, &qcsum, sizeof(qcsum))) {
		have_qcsum = 1;
	}

	// The quoted pseudo-header loses the VIP's and the client's IPv4
	// addresses for the backend's and the client's 64:ff9b:: ones, and the
	// source port becomes the backend's.
	__u16 new_qcsum = qcsum;
	{
		__be32 *from = s->d4.qfrom, *to = s->d4.qto;

		__builtin_memset(from, 0, sizeof(s->d4.qfrom));
		__builtin_memset(to, 0, sizeof(s->d4.qto));
		__builtin_memcpy(&from[0], o->q4.saddr, 4);
		__builtin_memcpy(&from[1], o->q4.daddr, 4);
		__builtin_memcpy(&from[2], &qsport, 2);
		__builtin_memcpy(to, n->q6.saddr, 32);
		__builtin_memcpy(&to[8], &bport, 2);

		__s64 qdiff = bpf_csum_diff(from, sizeof(s->d4.qfrom), to, sizeof(s->d4.qto), 0);

		if (qdiff < 0)
			return USID_SIIT_PASS;
		if (have_qcsum)
			new_qcsum = csum_adjust(qcsum, qdiff);
	}
	__builtin_memcpy(n->ql4, o->ql4, sizeof(n->ql4));
	__builtin_memcpy(&n->ql4[0], &bport, 2);
	if (is_udp)
		__builtin_memcpy(&n->ql4[USID_UDP_CSUM_OFFSET], &new_qcsum, 2);

	// The message grows by the quoted header's 20 bytes.
	__u32 payload_len = tot_len;

	n->ip6.vtc_flow[0] = 0x60 | (o->ip4.tos >> 4);
	n->ip6.vtc_flow[1] = (__u8) (o->ip4.tos << 4);
	n->ip6.vtc_flow[2] = 0;
	n->ip6.vtc_flow[3] = 0;
	n->ip6.payload_len = __builtin_bswap16((__u16) payload_len);
	n->ip6.nexthdr = USID_IPPROTO_ICMPV6;
	n->ip6.hop_limit = o->ip4.ttl - 1;
	__builtin_memset(n->ip6.saddr, 0, 16);
	n->ip6.saddr[1] = 0x64;
	n->ip6.saddr[2] = 0xFF;
	n->ip6.saddr[3] = 0x9B;
	__builtin_memcpy(&n->ip6.saddr[12], o->ip4.saddr, 4);
	__builtin_memcpy(n->ip6.daddr, vv->addr, 16);

	// The ICMPv6 checksum: the ICMPv4 one, less the old front, plus the
	// pseudo-header and the new front, and a TCP checksum's change past it.
	{
		__u16 icsum;

		__builtin_memcpy(&icsum, &o->icmp[2], sizeof(icsum));
		o->icmp[2] = 0;
		o->icmp[3] = 0;

		__be32 *to = s->to;

		__builtin_memcpy(to, n->ip6.saddr, 32);
		to[8] = __builtin_bswap32(payload_len);
		to[9] = __builtin_bswap32(USID_IPPROTO_ICMPV6);
		__builtin_memcpy(&to[10], n->icmp, sizeof(*n) - sizeof(n->ip6));

		__s64 idiff = bpf_csum_diff((__be32 *) o->icmp, sizeof(*o) - sizeof(o->ip4), to, sizeof(s->to), 0);

		if (idiff < 0)
			return USID_SIIT_PASS;

		__u16 check = csum_adjust(icsum, idiff);

		if (!is_udp && have_qcsum) {
			__be32 a = 0, b = 0;

			__builtin_memcpy(&a, &qcsum, 2);
			__builtin_memcpy(&b, &new_qcsum, 2);
			__s64 tdiff = bpf_csum_diff(&a, sizeof(a), &b, sizeof(b), 0);

			if (tdiff < 0)
				return USID_SIIT_PASS;
			check = csum_adjust(check, tdiff);
		}
		__builtin_memcpy(&n->icmp[2], &check, 2);
	}

	// A TCP checksum past the front changes in place, before the growth
	// moves it.
	if (!is_udp && have_qcsum && bpf_skb_store_bytes(skb, qcsum_off, &new_qcsum, 2, BPF_F_RECOMPUTE_CSUM))
		return USID_SIIT_FAILED;
	if (bpf_skb_change_proto(skb, __builtin_bswap16(USID_ETH_P_IPV6), 0))
		return USID_SIIT_FAILED;
	if (bpf_skb_adjust_room(skb, (__s32) USID_V6_V4_HDR_DELTA, BPF_ADJ_ROOM_NET, 0))
		return USID_SIIT_FAILED;
	if (bpf_skb_store_bytes(skb, USID_L3_OFFSET, n, sizeof(*n), BPF_F_RECOMPUTE_CSUM))
		return USID_SIIT_FAILED;
	return USID_SIIT_TRANSLATED;
}

__attribute__((noinline)) int parse_service_packet(struct __sk_buff *skb, __u32 h_proto,
						   struct service_fib_scratch_value *scratch, __u64 scope, __u32 record);
__attribute__((noinline)) int service_fragment_ports(struct service_fib_scratch_value *s, __u64 scope);
static USID_NOINLINE int service_install_reverse(struct service_fib_scratch_value *s);
static USID_NOINLINE int service_select_producer(struct service_fib_scratch_value *s, __u32 ifindex,
						 __u32 *target_ifindex, __u64 *producer_token, int opening);
static USID_ALWAYS_INLINE int service_local_route_has_producer(const struct service_route_key *key,
							       const struct service_route_value *route,
							       __u32 producer_ifindex, __u64 producer_token);
static USID_ALWAYS_INLINE int service_identity_matches(__u32 ifindex, __u64 expected);
static USID_ALWAYS_INLINE int service_policy_enabled(void);
static USID_ALWAYS_INLINE int service_id_equal(const __u8 a[16], const __u8 b[16])
{
	__u8 diff = 0;
#pragma unroll
	for (int i = 0; i < 16; i++)
		diff |= a[i] ^ b[i];
	return diff == 0;
}

// Validate a decapsulated service tunnel at its resolved attachment. Keeping
// this branch in a BPF subprogram prevents its request/reply states from being
// multiplied through the legacy ingress redirect path. Return 1 when request
// reverse state was installed, 0 for an authorized reply, and -1 on denial.
// service_remote_target returns the producer interface that a tunneled
// service request's grant names, or zero when there is none, and sets *nh to
// that producer's next hop. It reads the request's tuple into the service
// scratch. A global function, so the verifier checks it once rather than on
// every path that reaches the call.
__attribute__((noinline)) __u32 service_remote_target(struct __sk_buff *skb, __u32 h_proto, __u64 vrf_key,
						       struct bpf_redir_neigh *nh)
{
	__u32 scratch_key = 0;
	struct service_fib_scratch_value *s = bpf_map_lookup_elem(&service_fib_scratch, &scratch_key);
	if (!skb || !nh || !s || parse_service_packet(skb, h_proto, s, vrf_key, 1))
		return 0;
	__builtin_memset(&s->remote_grant, 0, sizeof(s->remote_grant));
	s->remote_grant.family = s->meta_family;
	s->remote_grant.protocol = s->protocol;
	s->remote_grant.port = s->dest_port;
	__builtin_memcpy(s->remote_grant.grant_id, s->tunnel_grant_id, 16);
	__builtin_memcpy(s->remote_grant.addr, s->dest_addr, 16);
	struct service_remote_target_value *target =
		bpf_map_lookup_elem(&service_remote_target_table, &s->remote_grant);
	if (!target || !target->producer_ifindex)
		return 0;
	__u32 ifindex = target->producer_ifindex;
	// Only a producer in the VRF the tunnel's SID names, as the route lookup
	// it replaces is scoped to that VRF.
	struct ifindex_vrf_value *iv = bpf_map_lookup_elem(&ifindex_vrf_table, &ifindex);
	if (!iv || ((iv->block << 12) | iv->argument) != vrf_key)
		return 0;
	// The producer's own address, as the local path delivers through it. A
	// producer with no recorded next hop takes the service address itself; one
	// whose next hop belongs to an earlier incarnation of its interface takes
	// the route lookup.
	struct service_peer_key key = {.ifindex = ifindex, .family = s->meta_family};
	struct service_peer_value *peer = bpf_map_lookup_elem(&service_peer_table, &key);
	if (peer && !service_identity_matches(ifindex, peer->token))
		return 0;
	__builtin_memset(nh, 0, sizeof(*nh));
	if (s->meta_family == USID_EGRESS_ROUTE_FAMILY_INET6) {
		nh->nh_family = USID_AF_INET6;
		__builtin_memcpy(nh->ipv6_nh, peer ? peer->address : s->dest_addr, 16);
	} else {
		nh->nh_family = USID_AF_INET;
		__builtin_memcpy(&nh->ipv4_nh, peer ? peer->address : s->dest_addr, 4);
	}
	return ifindex;
}

static USID_NOINLINE int service_ingress_authorize(struct __sk_buff *skb, __be16 h_proto,
						    __u32 ifindex, struct service_fib_scratch_value *s)
{
	if (!s || parse_service_packet(skb, h_proto, s, ifindex, 1))
		return -1;
	if (s->tunnel_direction == SERVICE_TUNNEL_REQUEST) {
		__builtin_memset(&s->remote_grant, 0, sizeof(s->remote_grant));
		s->remote_grant.producer_ifindex = ifindex;
		s->remote_grant.family = s->meta_family;
		s->remote_grant.protocol = s->protocol;
		s->remote_grant.port = s->dest_port;
		__builtin_memcpy(s->remote_grant.grant_id, s->tunnel_grant_id, 16);
		__builtin_memcpy(s->remote_grant.addr, s->dest_addr, 16);
		struct service_remote_grant_value *grant =
			bpf_map_lookup_elem(&service_remote_grant_table, &s->remote_grant);
		if (!grant || (grant->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= grant->authorization_deadline_ns) ||
            !service_id_equal(grant->consumer_sid, s->tunnel_return_sid) ||
		    !service_id_equal(grant->frontend_addr, s->tunnel_frontend_addr) ||
		    !service_identity_matches(ifindex, grant->producer_token))
			return -1;
		__builtin_memset(&s->reverse, 0, sizeof(s->reverse));
		s->reverse.ingress_ifindex = ifindex;
		s->reverse.family = s->meta_family;
		s->reverse.protocol = s->protocol;
		s->reverse.source_port = s->dest_port;
		s->reverse.dest_port = s->source_port;
		__builtin_memcpy(s->reverse.source_addr, s->dest_addr, 16);
		__builtin_memcpy(s->reverse.dest_addr, s->source_addr, 16);
		__builtin_memset(&s->reverse_value, 0, sizeof(s->reverse_value));
		s->reverse_value.mode = SERVICE_ROUTE_MODE_REMOTE;
		s->reverse_value.producer_token = grant->producer_token;
		__builtin_memcpy(s->reverse_value.grant_id, s->tunnel_grant_id, 16);
		__builtin_memcpy(s->reverse_value.return_sid, s->tunnel_return_sid, 16);
		__builtin_memcpy(s->reverse_value.frontend_addr, s->tunnel_frontend_addr, 16);
		return service_install_reverse(s) ? -1 : 1;
	}

	__builtin_memset(&s->route, 0, sizeof(s->route));
	s->route.ingress_ifindex = ifindex;
	s->route.family = s->meta_family;
	s->route.protocol = s->protocol;
	s->route.port = s->source_port;
	__builtin_memcpy(s->route.addr, s->source_addr, 16);
	struct service_route_value *route = bpf_map_lookup_elem(&service_route_table, &s->route);
	__builtin_memset(&s->access, 0, sizeof(s->access));
	s->access.ingress_ifindex = ifindex;
	s->access.family = s->meta_family;
	s->access.protocol = s->protocol;
	s->access.port = s->source_port;
	__builtin_memcpy(s->access.addr, s->source_addr, 16);
	struct service_access_value *access = bpf_map_lookup_elem(&service_access_table, &s->access);
	if (!route || (route->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= route->authorization_deadline_ns) ||
            route->mode != SERVICE_ROUTE_MODE_REMOTE ||
	    !service_id_equal(route->grant_id, s->tunnel_grant_id) ||
	    !service_id_equal(route->target_sid, s->tunnel_return_sid) ||
	    !access || access->attachment_token != route->consumer_token ||
	    !service_identity_matches(ifindex, route->consumer_token))
		return -1;
	return 0;
}

SEC("tc")
int usid_ingress(struct __sk_buff *skb)
{
	// Defensive linearization. Every read below is a direct data pointer
	// access, so a non-linear skb would fail its bounds check and misreport as
	// a malformed inner packet instead of actually being malformed. Pulling the
	// whole packet into the linear area up front makes every read below safe
	// whatever the arriving layout.
	//
	// A failure is treated as "not applicable to us": hand off to the next tc
	// filter unmodified rather than drop traffic this program has not yet
	// determined is a uSID packet. TC_ACT_UNSPEC, not TC_ACT_OK; see the note
	// below step 2.
	count_drop(DROP_REASON_TRACE_ING_ENTRY); // TEMPORARY

	if (bpf_skb_pull_data(skb, 0)) {
		count_drop(DROP_REASON_TRACE_ING_PULL_DATA_FAILED); // TEMPORARY
		return TC_ACT_UNSPEC;
	}

	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;

	// Step 1: parse the outer Ethernet and IPv6 header, bounds-checked. Not a
	// match: hand off unmodified. See the note below step 2.
	struct usid_ethhdr *eth = data;

	if ((void *) (eth + 1) > data_end) {
		count_drop(DROP_REASON_TRACE_ING_ETH_BOUNDS_FAILED); // TEMPORARY
		return TC_ACT_UNSPEC;
	}

	if (eth->h_proto != __builtin_bswap16(USID_ETH_P_IPV6)) {
		count_drop(DROP_REASON_TRACE_ING_ETHERTYPE_MISMATCH); // TEMPORARY
		return TC_ACT_UNSPEC;
	}

	struct usid_ip6hdr *ip6 = (void *) (eth + 1);

	if ((void *) (ip6 + 1) > data_end) {
		count_drop(DROP_REASON_TRACE_ING_IP6_BOUNDS_FAILED); // TEMPORARY
		return TC_ACT_UNSPEC;
	}

	// Step 2: exact-match the destination's top 64 bits, Block and Node-ID read
	// with no shift, against locator_table. No match: hand off unmodified.
	//
	// TC_ACT_UNSPEC, not TC_ACT_OK, on every fail-open path through this point.
	// This filter attaches direct-action at a fixed priority, and a cluster CNI
	// may attach its own programs to the same hook. In direct-action mode
	// TC_ACT_OK is a final verdict that ends the filter chain, so a packet this
	// program does not claim would never reach a filter at a later priority.
	// TC_ACT_UNSPEC instead means "not matched here", letting the next filter
	// run as if this program were not attached.
	//
	// Every fail-open path is before this locator match, that is, before the
	// packet has been claimed as one of this node's Blocks. Once claimed, every
	// later failure is TC_ACT_SHOT: this program is the packet's only intended
	// handler past that point, so falling through would misdeliver it rather
	// than merely fail to accelerate it.
	__u64 locator_key = read_be64(&ip6->daddr[0]);

	struct locator_value *loc = bpf_map_lookup_elem(&locator_table, &locator_key);

	if (!loc) {
		count_drop(DROP_REASON_TRACE_ING_LOCATOR_MISS); // TEMPORARY
		return TC_ACT_UNSPEC;
	}

	// Step 2a: claim only frames that arrived in this interface's transport
	// VLAN context. On a parent or bond member the kernel has already moved a
	// single 802.1Q tag into skb->vlan_tci, so the checks above see every VLAN
	// of that parent alike; see struct transport_vlan_value. Placed after the
	// locator match so traffic for other destinations pays no extra lookup,
	// and still before the claim: a refused frame goes to the kernel unchanged.
	if (!transport_vlan_accepts(skb))
		return TC_ACT_UNSPEC;

	// Step 2b: source filter. Only packets already claimed by step 2 and
	// accepted by step 2a reach it, so traffic for any other destination or
	// VLAN is untouched. With the filter off this is a single array read.
	if (src_filter_drops(skb))
		return TC_ACT_SHOT;

	__u64 block = locator_key >> 16;

	// Step 3: read Function from the unmutated packet at its fixed offset, the
	// high nibble of destination byte 8.
	__u8 fn_arg_byte = ip6->daddr[8];
	__u8 function = fn_arg_byte >> 4;

	// Step 4: exact-match (Block, Function) against function_table. No match:
	// drop, counted, since step 2 already claimed this packet and passing it
	// through would duplicate-deliver it to the normal stack.
	__u64 function_key = (block << 4) | function;

	struct function_value *fn = bpf_map_lookup_elem(&function_table, &function_key);

	if (!fn) {
		count_drop(DROP_REASON_UNKNOWN_FUNCTION);
		return TC_ACT_SHOT;
	}

		// Function 0xE and 0xF are fully independent service universes: an
		// L3 route lookup and an L2 bridge-domain lookup. This program
		// implements only the former, and a DT2 entry falling through would
		// parse an L2 frame as an inner IP packet against the wrong table
		// entirely, so it is rejected here.
	if (fn->behavior != BEHAVIOR_END_DT46) {
		count_drop(DROP_REASON_UNSUPPORTED_BEHAVIOR);
		return TC_ACT_SHOT;
	}

	// Step 5: read Argument from the unmutated packet at its fixed offset, the
	// low nibble of destination byte 8 plus byte 9.
	__u16 argument = ((__u16) (fn_arg_byte & 0x0F) << 8) | ip6->daddr[9];

	// The backend slot, bytes 10-11, read now for the same reason: the outer
	// header is gone by the time the VIP lookup below needs it. Zero on every
	// destination except galactic-gateway's, which names one backend of a VIP.
	__u16 backend_slot = ((__u16) ip6->daddr[10] << 8) | ip6->daddr[11];

	// Step 6: exact-match (Block, Argument) against vrf_table. Argument 0x000
	// is reserved and never registered, so it always misses here and needs no
	// special case.
	__u64 vrf_key = (block << 12) | argument;

	struct vrf_value *vrf = bpf_map_lookup_elem(&vrf_table, &vrf_key);

	if (!vrf) {
		count_drop(DROP_REASON_UNKNOWN_ARGUMENT);
		return TC_ACT_SHOT;
	}

	__sync_fetch_and_add(&vrf->packets, 1);
	__sync_fetch_and_add(&vrf->bytes, skb->len);
	vrf->last_seen_ns = bpf_ktime_get_ns();

	__u32 vrf_table_id = vrf->vrf_table_id;

	// The packet is claimed past this point: every failure from here is a drop,
	// never a silent pass-through.
	//
	// The outer next header must name the inner packet's family directly for
	// byte 40 to be the inner version nibble. Any other value means an
	// extension header sits between them, so byte 40 is that header's first
	// byte. Reading it as a version nibble would fold every such packet into
	// UNKNOWN_INNER_VERSION and mask a distinct, actionable failure, so it is
	// checked and counted apart before that peek. The field is already covered
	// by the bounds check above.
	__u8 service_tunnel = ip6->nexthdr == USID_IPPROTO_SERVICE;
	__u8 service_reverse_installed = 0;
	// The forwarding path for the receiver's traffic policy, read from the
	// outer header before the strip below removes it.
	__u32 tp_path = tp_ingress_path(ip6->saddr, service_tunnel, backend_slot);
	__u32 service_scratch_key = 0;
	struct service_fib_scratch_value *service_scratch = 0;
	if (service_tunnel) {
		service_scratch = bpf_map_lookup_elem(&service_fib_scratch, &service_scratch_key);
		struct service_tunnel_header *tunnel = (void *) (ip6 + 1);
		if (!service_scratch || (void *) (tunnel + 1) > data_end ||
		    tunnel->version != SERVICE_TUNNEL_VERSION || tunnel->reserved != 0 ||
		    (tunnel->direction != SERVICE_TUNNEL_REQUEST && tunnel->direction != SERVICE_TUNNEL_REPLY) ||
		    (tunnel->inner_nexthdr != USID_IPPROTO_IPIP && tunnel->inner_nexthdr != USID_IPPROTO_IPV6)) {
			count_claimed_drop(DROP_REASON_UNEXPECTED_NEXTHDR, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		if (!service_policy_enabled()) {
			count_claimed_drop(DROP_REASON_SERVICE_ROUTE_DENIED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		__builtin_memcpy(service_scratch->tunnel_grant_id, tunnel->grant_id, 16);
		__builtin_memcpy(service_scratch->tunnel_frontend_addr, tunnel->frontend_addr, 16);
		__builtin_memcpy(service_scratch->tunnel_return_sid, ip6->saddr, 16);
		service_scratch->tunnel_direction = tunnel->direction;
	}
	if (!service_tunnel && ip6->nexthdr != USID_IPPROTO_IPIP && ip6->nexthdr != USID_IPPROTO_IPV6) {
		count_claimed_drop(DROP_REASON_UNEXPECTED_NEXTHDR, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// Peek the inner version nibble now, on the still-unmutated outer header:
	// step 7 needs to know the family before it decides how to strip, not
	// after.
	__u8 *inner_peek = (__u8 *) (ip6 + 1) + (service_tunnel ? sizeof(struct service_tunnel_header) : 0);
	if ((void *) inner_peek + 1 > data_end) {
		count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	__u8 inner_version = (*inner_peek) >> 4;

	if (inner_version != 4 && inner_version != 6) {
		count_claimed_drop(DROP_REASON_UNKNOWN_INNER_VERSION, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// Step 7: strip the outer IPv6 header, exposing the inner IPv4 or IPv6
	// packet.
	//
	// An IPv6 inner packet is a plain 40-byte carve, since outer and inner share
	// skb->protocol.
	//
	// An IPv4 inner packet needs skb->protocol changed, and there is no direct
	// way to do that: the field is not in the context's write whitelist, and a
	// plain assignment is rejected at load. Left stale, step 9's peer redirect
	// hands the skb to the peer namespace through a path that only reassigns
	// the device and scrubs the packet, with no call to re-derive protocol from
	// the Ethernet header this function rewrites. The peer's stack then
	// dispatches an IPv4 payload to the IPv6 receive path, which drops it on
	// the version mismatch, invisibly to every counter here because the packet
	// already left through a successful redirect. The signature is a peer
	// device whose receive counters advance and whose capture shows a
	// well-formed IPv4 frame, while that namespace's IPv6 receive and header
	// error counters advance by the same amount and the pod never sees it.
	//
	// bpf_skb_change_proto is the one legal way to update the field, but it is
	// built for in-place v4/v6 header translation rather than decap. Called
	// here, before any stripping, it removes 20 bytes from the front of the
	// current L3 header, shifts everything after it up to fill the gap, and
	// sets the protocol. That leaves exactly 20 bytes of outer-header remnant
	// in front of the real inner header, which the plain carve below removes,
	// exposing it at offset 0 as in the IPv6 case. Net bytes removed is 40
	// either way; only the protocol side effect differs.
	//
	// A packet the NIC merged with GRO keeps its sender's segment size, and
	// the DECAP flag names the inner header it is left with. A kernel that
	// predates the DECAP flags rejects them, so the strip retries without.
	__s32 strip_len = (__s32) sizeof(struct usid_ip6hdr) + (service_tunnel ? (__s32) sizeof(struct service_tunnel_header) : 0);
	__u64 strip_flags = USID_BPF_F_ADJ_ROOM_FIXED_GSO;
	__u64 decap_flag = USID_BPF_F_ADJ_ROOM_DECAP_L3_IPV6;

	if (inner_version == 4) {
		if (bpf_skb_change_proto(skb, __builtin_bswap16(USID_ETH_P_IP), 0)) {
			count_claimed_drop(DROP_REASON_STRIP_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		strip_len = (__s32) sizeof(struct usid_iphdr) + (service_tunnel ? (__s32) sizeof(struct service_tunnel_header) : 0);
		decap_flag = USID_BPF_F_ADJ_ROOM_DECAP_L3_IPV4;
	}

	if (bpf_skb_adjust_room(skb, -strip_len, BPF_ADJ_ROOM_MAC, strip_flags | decap_flag) &&
	    bpf_skb_adjust_room(skb, -strip_len, BPF_ADJ_ROOM_MAC, strip_flags)) {
		count_claimed_drop(DROP_REASON_STRIP_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// Drop the outer transit VLAN, which the decapsulated inner packet must not
	// inherit.
	//
	// When the packet arrives on a parent or bond member of a tagged side, the
	// kernel has moved the tag into skb->vlan_tci before tc runs, so the
	// ethertype check above sees IPv6 and the carve never touches it. Step 2a
	// already checked that the tag is this side's. Stripping the outer header then leaves the tag on a packet it
	// has nothing to do with: it describes the segment the outer packet
	// crossed, while the inner packet is addressed inside a tenant VRF and
	// never belonged to that segment.
	//
	// Carrying it forward breaks step 9 two ways. A tap re-inserts a metadata
	// tag on transmit, so the guest receives a tagged frame it has no VLAN
	// interface to accept; and any other egress program on the resolved
	// interface that filters by VLAN id sees a tag from a segment that
	// interface is not on and may drop the packet, after this program has
	// already returned a redirect verdict and with no counter here to see it.
	//
	// Unconditional and idempotent: with no tag present it is a no-op returning
	// success. Placed immediately after the carve so the pointer re-read below
	// covers this helper's invalidation too.
	//
	// A failure counts as STRIP_FAILED rather than earning its own reason:
	// removing the tag is part of the same carve step, and the only way it
	// fails is the allocation the carve can equally fail on.
	if (bpf_skb_vlan_pop(skb)) {
		count_claimed_drop(DROP_REASON_STRIP_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// Clamp the decapsulated packet's MSS if it is a SYN, so the tenant it is
	// delivered to sizes its own segments to fit the fabric. This is what fixes
	// a connection the tenant opened through an egress shard: the peer's
	// SYN-ACK only ever crosses an encapsulation point at the shard, which does
	// not clamp, so this is its one chance. A SYN from another tenant node was
	// already clamped by that node's usid_egress, and clamping it again is a
	// no-op.
	//
	// Placed before the pointer re-read below, which covers the rewrite
	// helpers' invalidation too, and before the NPTv6 and VIP rewrites, whose
	// checksum updates are incremental and so independent of this one.
	if (clamp_tcp_mss(skb, inner_version, 0)) {
		count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// All of the helpers above can change the underlying packet buffer, so
	// every previously derived pointer is invalid and must be re-read.
	data = (void *) (long) skb->data;
	data_end = (void *) (long) skb->data_end;

	struct usid_ethhdr *new_eth = data;

	if ((void *) (new_eth + 1) > data_end) {
		count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// An IPv4 client's packet to an IPv4 VIP becomes the IPv6 packet its
	// IPv6-only backend receives, before the FIB lookup, so the rest of this
	// program delivers it like any IPv6 packet. Only a packet sent to a
	// backend slot, which only galactic-gateway's are, can be one, so every
	// other IPv4 packet skips the lookup. A translated packet takes neither
	// the IPv6 VIP lookup nor NPTv6 below: its destination is already the
	// backend's real address.
	__u8 siit = 0;
	// Whether NPTv6 rewrote this packet's destination, so a Packet Too Big
	// about it must quote the public address again.
	__u8 npt_applied = 0;

	if (inner_version == 4 && !service_tunnel && backend_slot != 0) {
		int siit_rc = vip_siit_ingress(skb, block, argument, backend_slot);

		if (siit_rc == USID_SIIT_ICMP)
			siit_rc = vip_siit_icmp_ingress(skb, block, argument, backend_slot);
		if (siit_rc == USID_SIIT_FRAGMENT) {
			count_claimed_drop(DROP_REASON_VIP_IPV4_FRAGMENT, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc == USID_SIIT_UDP_NO_CHECKSUM) {
			count_claimed_drop(DROP_REASON_VIP_UDP_NO_CHECKSUM, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc == USID_SIIT_IPV4_BACKEND) {
			count_claimed_drop(DROP_REASON_VIP_IPV4_BACKEND, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc == USID_SIIT_TTL_EXCEEDED) {
			count_claimed_drop(DROP_REASON_VIP_TTL_EXCEEDED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc < 0) {
			count_claimed_drop(DROP_REASON_VIP_XLAT_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc == USID_SIIT_TRANSLATED) {
			siit = 1;
			inner_version = 6;
		}
		data = (void *) (long) skb->data;
		data_end = (void *) (long) skb->data_end;
		new_eth = data;
		if ((void *) (new_eth + 1) > data_end) {
			count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
	}

	__u8 *inner = (__u8 *) (new_eth + 1);
	struct bpf_fib_lookup fib_params;

	__builtin_memset(&fib_params, 0, sizeof(fib_params));

	if (inner_version == 6) {
		struct usid_ip6hdr *inner6 = (void *) inner;

		if ((void *) (inner6 + 1) > data_end) {
			count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}

		// Translate the inner packet's destination before the FIB lookup
		// below, so the lookup resolves against the tenant's real, routed
		// address rather than the public or VIP address the client addressed.
		// Both lookups key on (block, argument), already resolved by steps 2
		// through 6, so no per-packet identity resolution is needed here.
		//
		// The VIP lookup runs first, keyed on the destination exactly as the
		// client addressed it. A VIP hit replaces the destination outright
		// and skips NPTv6; everything else gets NPTv6 as before.
		struct nptv6_value *npt = bpf_map_lookup_elem(&nptv6_table, &vrf_key);
		int vip_hit = 0;

		// The VIP substitution needs the inner L4 destination port to key
		// vip_xlat_table, read now, before the strip-relative offsets below
		// are computed. TCP and UDP only; anything else has no port to
		// substitute on. An IPv4-mapped destination is skipped: that key
		// form belongs to IPv4 VIPs (vip_siit_ingress).
		//
		// This is the freshly stripped inner header's next-header field, not
		// the outer one checked above, which only ever names the encap format.
		// The outer pointer is invalid here regardless, since the strip can
		// relocate the buffer.
		if (!service_tunnel && !siit &&
		    (inner6->nexthdr == USID_IPPROTO_TCP || inner6->nexthdr == USID_IPPROTO_UDP) &&
		    !usid_is_v4_mapped(inner6->daddr)) {
			struct usid_l4ports *ports = (void *) (inner6 + 1);

			if ((void *) (ports + 1) <= data_end) {
				struct vip_xlat_value *vv = lookup_vip_xlat(block, argument, backend_slot,
									    inner6->nexthdr, USID_VIP_XLAT_DIR_INGRESS,
									    ports->dest, inner6->daddr);

				if (vv) {
					vip_hit = 1;
					// USID_L3_OFFSET, not a runtime pointer
					// subtraction -- see its own comment for why.
					__u32 csum_off = USID_L3_OFFSET + (inner6->nexthdr == USID_IPPROTO_TCP
									     ? sizeof(struct usid_ip6hdr) + USID_TCP_CSUM_OFFSET
									     : sizeof(struct usid_ip6hdr) + USID_UDP_CSUM_OFFSET);
					__u32 addr_off = USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, daddr);
					__u32 port_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr) +
							  USID_OFFSETOF(struct usid_l4ports, dest);

					if (apply_vip_xlat(skb, addr_off, port_off, csum_off, inner6->nexthdr,
							    inner6->daddr, ports->dest, vv)) {
						count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
						return TC_ACT_SHOT;
					}
					// The store calls invalidate every previously derived
					// packet pointer, so re-read and re-derive the inner
					// header the same fixed-offset way it was originally
					// computed rather than through the stale pointer.
					data = (void *) (long) skb->data;
					data_end = (void *) (long) skb->data_end;
					new_eth = data;
					inner6 = (void *) (new_eth + 1);
					if ((void *) (inner6 + 1) > data_end) {
						count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
						return TC_ACT_SHOT;
					}
				}
			}
		} else if (!service_tunnel && !siit && inner6->nexthdr == USID_IPPROTO_ICMPV6 &&
			   !usid_is_v4_mapped(inner6->daddr)) {
			// An ICMPv6 error about one of a VIP's flows, which the gateway
			// forwarded here: see vip_icmp_ingress. Anything else, a VIP
			// miss included, goes on unchanged.
			int icmp_rc = vip_icmp_ingress(skb, block, argument, backend_slot);

			if (icmp_rc == USID_SIIT_FAILED) {
				count_claimed_drop(DROP_REASON_VIP_XLAT_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
				return TC_ACT_SHOT;
			}
			if (icmp_rc == USID_SIIT_TRANSLATED)
				vip_hit = 1;
			// The call invalidates every packet pointer, whatever it
			// returned, so re-derive the inner header on every path.
			data = (void *) (long) skb->data;
			data_end = (void *) (long) skb->data_end;
			new_eth = data;
			inner6 = (void *) (new_eth + 1);
			if ((void *) (inner6 + 1) > data_end) {
				count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
				return TC_ACT_SHOT;
			}
		}

		if (!service_tunnel && npt && !vip_hit && !siit) {
			apply_nptv6(inner6->daddr, npt, 0 /* inbound: public -> ULA */);
			npt_applied = 1;
		}

		fib_params.family = USID_AF_INET6;
		__builtin_memcpy(fib_params.ipv6_src, inner6->saddr, sizeof(fib_params.ipv6_src));
		__builtin_memcpy(fib_params.ipv6_dst, inner6->daddr, sizeof(fib_params.ipv6_dst));
		new_eth->h_proto = __builtin_bswap16(USID_ETH_P_IPV6);

		// IPv6 has no total-length field, so the packet's L3 length is the
		// fixed 40-byte header plus payload_len, in host order.
		__u16 l3_len = (__u16) sizeof(struct usid_ip6hdr) + __builtin_bswap16(inner6->payload_len);

		fib_params.tot_len = usid_fib_tot_len(skb, l3_len, sizeof(struct usid_ip6hdr), inner6->nexthdr);
	} else {
		struct usid_iphdr *inner4 = (void *) inner;

		if ((void *) (inner4 + 1) > data_end) {
			count_claimed_drop(DROP_REASON_MALFORMED_INNER, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}

		fib_params.family = USID_AF_INET;
		__builtin_memcpy(&fib_params.ipv4_src, inner4->saddr, sizeof(fib_params.ipv4_src));
		__builtin_memcpy(&fib_params.ipv4_dst, inner4->daddr, sizeof(fib_params.ipv4_dst));
		new_eth->h_proto = __builtin_bswap16(USID_ETH_P_IP);

		// IPv4 carries its own total-length field. The header length comes from
		// IHL, since options move the transport header.
		__u32 ihl_len = (__u32) (inner4->ver_ihl & 0x0F) * 4;

		fib_params.tot_len = usid_fib_tot_len(skb, __builtin_bswap16(inner4->tot_len), ihl_len, inner4->protocol);
	}

	fib_params.ifindex = skb->ingress_ifindex;
	fib_params.tbid = vrf_table_id;

	// Step 8: bpf_fib_lookup against the resolved Linux VRF table, an ordinary
	// FIB lookup scoped to that table exactly as the kernel's stock End.DT46
	// does, reached through a dynamic Argument-keyed lookup rather than a
	// static per-address route.
	//
	// A tunneled service request is the exception: its destination is the
	// endpoint's virtual address, which the producer's VPC does not route, so
	// it goes to the producer its grant names, through that producer's next
	// hop, the way the local path delivers. Authorization below still checks
	// the grant at that interface. Without a row, as from a router older than
	// the table, the lookup runs as for any packet.
	struct bpf_redir_neigh service_nh;
	__u32 service_target = 0;
	long fib_rc;
	// The MTU of the tenant interface a packet is too big for, or 0.
	__u32 too_big_mtu = 0;

	__builtin_memset(&service_nh, 0, sizeof(service_nh));
	if (service_tunnel && service_scratch && service_scratch->tunnel_direction == SERVICE_TUNNEL_REQUEST)
		service_target = service_remote_target(skb, new_eth->h_proto, vrf_key, &service_nh);
	if (service_target) {
		fib_params.ifindex = service_target;
		fib_rc = BPF_FIB_LKUP_RET_NO_NEIGH;
	} else {
		fib_rc = bpf_fib_lookup(skb, &fib_params, sizeof(fib_params),
					BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID);
		// A packet too big for the tenant interface it is for. The lookup
		// stops at the MTU check and leaves the interface unset, so it runs
		// again for a packet of the bare header's length, which every
		// interface takes, to learn it. The packet then goes through every
		// check a delivered one does and is answered with a Packet Too Big
		// instead of being delivered (send_too_big_inbound, below). The
		// first lookup left the destination and the input interface as they
		// were, since the kernel writes both only past its MTU check, but it
		// zeroed tbid, which BPF_FIB_LOOKUP_TBID reads, and mtu_result shares
		// tot_len's storage.
		if (fib_rc == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
			too_big_mtu = fib_params.mtu_result;
			fib_params.tbid = vrf_table_id;
			fib_params.tot_len = inner_version == 6 ? sizeof(struct usid_ip6hdr) : USID_IPV4_MIN_HDR_LEN;
			fib_rc = bpf_fib_lookup(skb, &fib_params, sizeof(fib_params),
						BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID);
			if (fib_rc == BPF_FIB_LKUP_RET_FRAG_NEEDED)
				too_big_mtu = 0;
		}
		// The next hop the cold-neighbor redirect below takes, set on both
		// paths so they reach it in the same shape.
		if (inner_version == 6) {
			service_nh.nh_family = USID_AF_INET6;
			__builtin_memcpy(service_nh.ipv6_nh, fib_params.ipv6_dst, sizeof(service_nh.ipv6_nh));
		} else {
			service_nh.nh_family = USID_AF_INET;
			service_nh.ipv4_nh = fib_params.ipv4_dst;
		}
	}

	// The route resolved, but the attachment's neighbor entry is missing or
	// not yet valid, so there is no MAC to write. The kernel garbage-collects
	// a STALE entry nothing has used, and the redirect below never makes the
	// kernel resolve one, since it bypasses the neighbor subsystem. Dropping
	// here would therefore drop every packet to that attachment until it
	// happens to send its own Neighbor Solicitation or ARP request, which on
	// a busy node is a blackout of up to half a minute every few minutes.
	//
	// bpf_redirect_neigh hands the packet to the kernel's neighbor output on
	// the interface the VRF lookup already chose: the kernel queues it,
	// resolves the address on that link, and transmits it, recreating the
	// entry so the next packet takes the fast path again. The next hop is
	// passed explicitly, because without one the helper does its own FIB
	// lookup in the main table rather than the VRF's. A NO_NEIGH lookup has
	// already filled in the egress ifindex and next hop.
	//
	// This sends through the host-side end of a veth, not straight into its
	// peer the way step 9 does, which works for a veth and a tap alike.
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS && fib_rc != BPF_FIB_LKUP_RET_NO_NEIGH) {
		if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH)
			count_claimed_drop(DROP_REASON_FIB_NO_NEIGH, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		else if (fib_rc == BPF_FIB_LKUP_RET_UNREACHABLE || fib_rc == BPF_FIB_LKUP_RET_BLACKHOLE || fib_rc == BPF_FIB_LKUP_RET_PROHIBIT)
			count_claimed_drop(DROP_REASON_FIB_UNREACHABLE, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		else if (fib_rc == BPF_FIB_LKUP_RET_FRAG_NEEDED)
			// Too big even at the bare header's length: no interface MTU to
			// report.
			count_claimed_drop(DROP_REASON_FIB_FRAG_NEEDED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		else
			count_claimed_drop(DROP_REASON_FIB_LOOKUP_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// TEMPORARY: record the resolved redirect target before using it. A lookup
	// returning success is not required to hand back a usable ifindex, and
	// redirecting to a zero one is a silent post-return discard.
	record_value(DROP_REASON_TRACE_ING_LAST_IFINDEX, (__u64) fib_params.ifindex);

	if (fib_params.ifindex <= 0) {
		count_claimed_drop(DROP_REASON_FIB_NO_IFINDEX, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	// An edge host link takes only its own address and its open gates. The
	// destination is read from the packet, translated already: the lookup
	// above replaced fib_params' with the next hop, and a prefix behind an
	// edge attachment is routed via the attachment's own address, which the
	// gate always passes.
	if (!edge_gate_skb(skb, fib_params.ifindex, 1, EDGE_GATE_STAT_INGRESS_CLOSED)) {
		__sync_fetch_and_add(&vrf->dropped_packets, 1);
		return TC_ACT_SHOT;
	}

	if (service_tunnel) {
		int authorization = service_ingress_authorize(skb, new_eth->h_proto, fib_params.ifindex,
							      service_scratch);
		if (authorization < 0) {
			count_claimed_drop(DROP_REASON_SERVICE_ROUTE_DENIED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}
		service_reverse_installed = authorization;
	}

	// The receiving workload's ingress traffic policy, decided on the packet
	// as it will be delivered, after decapsulation and translation, and
	// before any of the three delivery helpers below. bpf_redirect_peer skips
	// the receiver's tc egress, so this is its only check; the other two pass
	// it, so the packet is marked decided for tp_deliver.
	tp_capture(skb, TP_DIR_INGRESS, fib_params.ifindex, 1);
	if (tp_decide(fib_params.ifindex, TP_DIR_INGRESS, tp_path)) {
		if (service_reverse_installed && service_scratch)
			bpf_map_delete_elem(&service_reverse_table, &service_scratch->reverse);
		return TC_ACT_SHOT;
	}
	__u32 tp_mark = tp_ingress_mark();

	// A packet too big for the tenant interface, which passed every check a
	// delivered packet does, is dropped and answered with a Packet Too Big, or
	// a Fragmentation Needed for IPv4 with DF, carrying the interface's MTU,
	// from the packet's own destination to its sender.
	//
	// The error enters the tenant interface's host side as though the tenant
	// had sent it, so usid_egress sends it back as it would the tenant's own
	// traffic. An error about a VIP flow is translated there to come from the
	// VIP, quoting the packet the client sent it, and leaves through the
	// public uplink; any other is routed and encapsulated toward the sender.
	// Its Ethernet header names the host side as receiver when the lookup gave
	// that address, and is otherwise left as it is: nothing on that path
	// reads it.
	//
	// A service tunnel's packet gets no error. It is dropped and counted here,
	// once its lookup has found the interface, with any reverse row its
	// authorization just installed removed again, as a policy refusal does.
	if (too_big_mtu) {
		if (service_tunnel) {
			if (service_reverse_installed && service_scratch)
				bpf_map_delete_elem(&service_reverse_table, &service_scratch->reverse);
			count_claimed_drop(DROP_REASON_FIB_FRAG_NEEDED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
			return TC_ACT_SHOT;
		}

		__u32 target = fib_params.ifindex;
		int have_macs = fib_rc == BPF_FIB_LKUP_RET_SUCCESS;
		__u8 macs[12];

		__builtin_memcpy(macs, fib_params.smac, 6);
		__builtin_memcpy(&macs[6], fib_params.dmac, 6);
		count_claimed_drop(DROP_REASON_FIB_FRAG_NEEDED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		if (send_too_big_inbound(skb, inner_version, too_big_mtu, vrf_key, npt_applied) != PMTU_SENT)
			return TC_ACT_SHOT;

		data = (void *) (long) skb->data;
		data_end = (void *) (long) skb->data_end;
		new_eth = data;
		if ((void *) (new_eth + 1) > data_end)
			return TC_ACT_SHOT;
		if (have_macs) {
			__builtin_memcpy(new_eth->h_dest, macs, 6);
			__builtin_memcpy(new_eth->h_source, &macs[6], 6);
		}
		if (bpf_redirect(target, BPF_F_INGRESS) != TC_ACT_REDIRECT) {
			count_pmtu_stat(PMTU_STAT_BUILD_FAILED);
			return TC_ACT_SHOT;
		}
		count_pmtu_stat(inner_version == 6 ? PMTU_STAT_TOO_BIG_SENT_INBOUND_IPV6
						   : PMTU_STAT_FRAG_NEEDED_SENT_INBOUND_IPV4);
		return TC_ACT_REDIRECT;
	}

	// Authorization above must run before cold-neighbor handling. Otherwise a
	// forged or revoked service tunnel can bypass its grant/route checks simply
	// by targeting an attachment whose neighbor entry is not warm.
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
		struct bpf_redir_neigh nh;

		__builtin_memcpy(&nh, &service_nh, sizeof(nh));
		skb->mark |= tp_mark;
		long neigh_rc = bpf_redirect_neigh(fib_params.ifindex, &nh, sizeof(nh), 0);
		if (neigh_rc == TC_ACT_REDIRECT) {
			count_vrf_forwarded(vrf_key, VRF_DIRECTION_INGRESS, tenant_len(skb));
			return neigh_rc;
		}
		if (service_reverse_installed && service_scratch)
			bpf_map_delete_elem(&service_reverse_table, &service_scratch->reverse);
		count_claimed_drop(DROP_REASON_FIB_NO_NEIGH, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	__builtin_memcpy(new_eth->h_dest, fib_params.dmac, sizeof(new_eth->h_dest));
	__builtin_memcpy(new_eth->h_source, fib_params.smac, sizeof(new_eth->h_source));

	// Step 9: redirect to the resolved egress interface.
	//
	// A veth attachment's egress interface is the pod's host-side veth, whose
	// container-side peer is in another namespace, so bpf_redirect_peer crosses
	// straight into it. A tap has no peer at all, being created in this namespace
	// and never moved, so bpf_redirect_peer against a tap is silently discarded
	// after this program returns TC_ACT_REDIRECT, and plain bpf_redirect is
	// required instead.
	//
	// The choice is keyed by the resolved interface, not by vrf_table's entry: a
	// VPC can mix both kinds on one node, and a per-VPC value black-holes
	// whichever kind did not register last.
	long redirect_rc;
	__u32 egress_ifindex = fib_params.ifindex;
	__u32 *egress_kind = bpf_map_lookup_elem(&ifindex_egress_kind_table, &egress_ifindex);

	count_drop(DROP_REASON_TRACE_ING_REACHED_REDIRECT); // TEMPORARY

	if (egress_kind && *egress_kind == EGRESS_KIND_VETH)
		redirect_rc = bpf_redirect_peer(egress_ifindex, 0);
	else {
		skb->mark |= tp_mark;
		redirect_rc = bpf_redirect(egress_ifindex, 0);
	}

	if (redirect_rc != TC_ACT_REDIRECT) {
		if (service_reverse_installed && service_scratch)
			bpf_map_delete_elem(&service_reverse_table, &service_scratch->reverse);
		count_claimed_drop(DROP_REASON_REDIRECT_FAILED, vrf, vrf_key, VRF_DIRECTION_INGRESS);
		return TC_ACT_SHOT;
	}

	count_drop(DROP_REASON_TRACE_ING_REDIRECT_OK); // TEMPORARY

	// Inbound is counted here and on the cold-neighbor redirect above, once the
	// packet is on its way to the attachment, and measured after the strip, so
	// it is the tenant packet alone. vrf_value's own packets and bytes, bumped
	// at step 6, count every claimed packet including the ones dropped since,
	// and the whole tunneled frame.
	count_vrf_forwarded(vrf_key, VRF_DIRECTION_INGRESS, tenant_len(skb));

	return redirect_rc;
}

// usid_egress is usid_ingress's outbound companion. A tenant's outbound traffic
// needs the reverse NPTv6 rewrite and the reverse VIP substitution, both on the
// packet's source, and the tenant VRF's own SRv6 encapsulation, before the
// packet leaves this node.
//
// The attach point is TC ingress of the tenant's own host-side veth or tap, the
// interface usid_ingress's step 9 redirects to, which is the standard
// from-container interception point. At that point the packet is still plain,
// unencapsulated, and per-attachment, so (block, argument) resolves through
// ifindex_vrf_table keyed on skb->ifindex rather than being decoded from packet
// content.
//
// Not the shared fabric interface usid_ingress attaches to. This program's whole
// job is to run before anything has decided how to route the packet onward:
// once it reaches the uplink that decision is made and the SID resolved here
// would have to be undone and redone. There is also nothing at that shared
// point to key a per-sender-VRF lookup on without decoding the inner packet's
// own ULA source address, which can collide across tenants.
//
// This program never claims a packet for its NPTv6 and VIP responsibilities: an
// attachment with neither a mapping nor an active binding is common, so a miss
// on either lookup is not an error. The egress-routing extension is different:
// once egress_route_table has a matching entry, this program is that packet's
// only path off the node, so a failure past that point is a drop rather than a
// pass-through.
#define SERVICE_FLOW_TIMEOUT_NS (300ULL * 1000000000ULL)
#define SERVICE_PARSE_NOT_L4 1
#define SERVICE_PARSE_FRAGMENT 2
#define SERVICE_PARSE_INVALID (-1)
#define SERVICE_FRAGMENT_NONE 0
#define SERVICE_FRAGMENT_FIRST 1
#define SERVICE_FRAGMENT_LATER 2
// Linux's default reassembly timeout, net.ipv6.ip6frag_time and
// net.ipv4.ipfrag_time: a receiver has discarded a datagram older than this.
#define SERVICE_FRAGMENT_TIMEOUT_NS (30ULL * 1000000000ULL)

struct service_ip6_fragment {
	__u8 nexthdr;
	__u8 reserved;
	__be16 frag_off;
	__be32 id;
};

// service_fragment_ports records the ports of the first fragment s describes,
// or fills in a later fragment's ports from that record. scope is the
// attachment or VRF the caller looks the datagram up in. Returns 0 on success
// and -1 for a later fragment with no current record. A global function, so
// the verifier checks it once rather than at every parse.
__attribute__((noinline)) int service_fragment_ports(struct service_fib_scratch_value *s, __u64 scope)
{
	struct service_fragment_key key;

	if (!s)
		return -1;
	__builtin_memset(&key, 0, sizeof(key));
	key.scope = scope;
	key.id = s->fragment_id;
	key.family = s->meta_family;
	key.protocol = s->protocol;
	__builtin_memcpy(key.source_addr, s->source_addr, 16);
	__builtin_memcpy(key.dest_addr, s->dest_addr, 16);
	__u64 now = bpf_ktime_get_ns();
	if (s->fragment == SERVICE_FRAGMENT_FIRST) {
		struct service_fragment_value value = {
			.last_seen_ns = now,
			.source_port = s->source_port,
			.dest_port = s->dest_port,
		};
		bpf_map_update_elem(&service_fragment_table, &key, &value, BPF_ANY);
		return 0;
	}
	struct service_fragment_value *value = bpf_map_lookup_elem(&service_fragment_table, &key);
	if (!value || now - value->last_seen_ns > SERVICE_FRAGMENT_TIMEOUT_NS)
		return -1;
	s->source_port = value->source_port;
	s->dest_port = value->dest_port;
	return 0;
}

// parse_service_packet extracts a TCP/UDP tuple before any NPT or VIP rewrite.
// IPv6 extension headers are walked to a verifier-bounded depth.
//
// A fragment carries the tuple of its datagram. An atomic IPv6 fragment is
// parsed as the whole datagram it is. A first fragment carries the ports and
// is marked SERVICE_FRAGMENT_FIRST; with record set, they are recorded under
// scope for its later fragments, and without it the caller records them once
// it knows the packet is service traffic. A later fragment of a TCP or UDP
// datagram takes the recorded ports and is marked SERVICE_FRAGMENT_LATER. One
// with no record, or whose fragmentable part opens with an extension header,
// returns SERVICE_PARSE_FRAGMENT. A later fragment of any other protocol is
// SERVICE_PARSE_NOT_L4, like the unfragmented packet. A global function, so
// the verifier checks it once rather than at each of its callers.
__attribute__((noinline)) int parse_service_packet(struct __sk_buff *skb, __u32 h_proto,
						   struct service_fib_scratch_value *scratch, __u64 scope, __u32 record)
{
	if (!skb || !scratch)
		return SERVICE_PARSE_INVALID;
	scratch->fragment = SERVICE_FRAGMENT_NONE;
	scratch->fragment_id = 0;
	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ethhdr *eth = data;
	__u32 l4_offset;
	__u8 protocol;

	if ((void *) (eth + 1) > data_end)
		return SERVICE_PARSE_INVALID;

	__builtin_memset(scratch->source_addr, 0, sizeof(scratch->source_addr));
	__builtin_memset(scratch->dest_addr, 0, sizeof(scratch->dest_addr));
	if (h_proto == (__u32) __builtin_bswap16(USID_ETH_P_IPV6)) {
		struct usid_ip6hdr *ip6 = (void *) (eth + 1);

		if ((void *) (ip6 + 1) > data_end)
			return SERVICE_PARSE_INVALID;
		scratch->meta_family = USID_EGRESS_ROUTE_FAMILY_INET6;
		__builtin_memcpy(scratch->source_addr, ip6->saddr, 16);
		__builtin_memcpy(scratch->dest_addr, ip6->daddr, 16);
		protocol = ip6->nexthdr;
		l4_offset = USID_L3_OFFSET + sizeof(*ip6);

#pragma unroll
		for (int i = 0; i < 6; i++) {
			if (protocol == USID_IPPROTO_TCP || protocol == USID_IPPROTO_UDP)
				goto found_l4;
			if (protocol == USID_IPPROTO_FRAGMENT) {
				struct service_ip6_fragment frag;

				if (scratch->fragment != SERVICE_FRAGMENT_NONE ||
				    bpf_skb_load_bytes(skb, l4_offset, &frag, sizeof(frag)))
					return SERVICE_PARSE_INVALID;
				__u16 frag_off = __builtin_bswap16(frag.frag_off);
				protocol = frag.nexthdr;
				l4_offset += sizeof(frag);
				scratch->fragment_id = frag.id;
				if (frag_off & 0xFFF8) {
					scratch->fragment = SERVICE_FRAGMENT_LATER;
					goto later_fragment;
				}
				if (frag_off & 1)
					scratch->fragment = SERVICE_FRAGMENT_FIRST;
				continue;
			}
			__u8 ext[2];
			if (bpf_skb_load_bytes(skb, l4_offset, ext, sizeof(ext)))
				return SERVICE_PARSE_INVALID;
			if (protocol == USID_IPPROTO_HOPOPTS || protocol == USID_IPPROTO_ROUTING ||
			    protocol == USID_IPPROTO_DSTOPTS) {
				protocol = ext[0];
				l4_offset += ((__u32) ext[1] + 1) * 8;
				continue;
			}
			if (protocol == USID_IPPROTO_AH) {
				protocol = ext[0];
				l4_offset += ((__u32) ext[1] + 2) * 4;
				continue;
			}
			return SERVICE_PARSE_NOT_L4;
		}
		return SERVICE_PARSE_INVALID;
	} else {
		struct usid_iphdr *ip4 = (void *) (eth + 1);

		if ((void *) (ip4 + 1) > data_end || (ip4->ver_ihl & 0x0F) < 5)
			return SERVICE_PARSE_INVALID;
		scratch->meta_family = USID_EGRESS_ROUTE_FAMILY_INET4;
		__builtin_memcpy(scratch->source_addr, ip4->saddr, 4);
		__builtin_memcpy(scratch->dest_addr, ip4->daddr, 4);
		protocol = ip4->protocol;
		l4_offset = USID_L3_OFFSET + (__u32) (ip4->ver_ihl & 0x0F) * 4;
		__u16 frag_off = __builtin_bswap16(ip4->frag_off);
		if (frag_off & (USID_IPV4_FRAG_OFFSET_MASK | USID_IPV4_MORE_FRAGMENTS)) {
			scratch->fragment_id = ip4->id;
			scratch->fragment = SERVICE_FRAGMENT_FIRST;
			if (frag_off & USID_IPV4_FRAG_OFFSET_MASK) {
				scratch->fragment = SERVICE_FRAGMENT_LATER;
				goto later_fragment;
			}
		}
		if (protocol != USID_IPPROTO_TCP && protocol != USID_IPPROTO_UDP)
			return SERVICE_PARSE_NOT_L4;
	}

found_l4:
	;
	struct usid_l4ports ports;
	if (bpf_skb_load_bytes(skb, l4_offset, &ports, sizeof(ports)))
		return SERVICE_PARSE_INVALID;
	scratch->protocol = protocol;
	scratch->l4_offset = l4_offset;
	scratch->source_port = ports.source;
	scratch->dest_port = ports.dest;
	if (record && scratch->fragment == SERVICE_FRAGMENT_FIRST)
		service_fragment_ports(scratch, scope);
	return 0;

later_fragment:
	scratch->protocol = protocol;
	scratch->l4_offset = l4_offset;
	if (protocol != USID_IPPROTO_TCP && protocol != USID_IPPROTO_UDP) {
		if (protocol == USID_IPPROTO_HOPOPTS || protocol == USID_IPPROTO_ROUTING ||
		    protocol == USID_IPPROTO_DSTOPTS || protocol == USID_IPPROTO_AH ||
		    protocol == USID_IPPROTO_FRAGMENT)
			return SERVICE_PARSE_FRAGMENT;
		return SERVICE_PARSE_NOT_L4;
	}
	if (service_fragment_ports(scratch, scope))
		return SERVICE_PARSE_FRAGMENT;
	return 0;
}

static USID_ALWAYS_INLINE int service_decrement_hop(struct __sk_buff *skb,
						     const struct service_fib_scratch_value *scratch)
{
	if (scratch->meta_family == USID_EGRESS_ROUTE_FAMILY_INET6) {
		__u32 offset = USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, hop_limit);
		__u8 hop_limit;

		if (bpf_skb_load_bytes(skb, offset, &hop_limit, sizeof(hop_limit)) || hop_limit <= 1)
			return -1;
		hop_limit--;
		return bpf_skb_store_bytes(skb, offset, &hop_limit, sizeof(hop_limit), 0) ? -1 : 0;
	}

	__u32 ttl_offset = USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, ttl);
	__u32 check_offset = USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, check);
	__be16 old_word;
	if (bpf_skb_load_bytes(skb, ttl_offset, &old_word, sizeof(old_word)))
		return -1;
	__be16 new_word = old_word;
	__u8 *ttl = (__u8 *) &new_word;
	if (*ttl <= 1)
		return -1;
	(*ttl)--;
	if (bpf_l3_csum_replace(skb, check_offset, old_word, new_word, 2))
		return -1;
	return bpf_skb_store_bytes(skb, ttl_offset, ttl, 1, 0) ? -1 : 0;
}

static USID_ALWAYS_INLINE long service_redirect(struct __sk_buff *skb,
						 struct service_fib_scratch_value *scratch,
						 __u32 target_ifindex)
{
	if (service_decrement_hop(skb, scratch))
		return TC_ACT_SHOT;
	__builtin_memset(&scratch->neigh, 0, sizeof(scratch->neigh));
	struct service_peer_key key = {.ifindex = target_ifindex, .family = scratch->meta_family};
	struct service_peer_value *peer = bpf_map_lookup_elem(&service_peer_table, &key);
	if (peer && !service_identity_matches(target_ifindex, peer->token))
		return TC_ACT_SHOT;
	if (scratch->meta_family == USID_EGRESS_ROUTE_FAMILY_INET6) {
		scratch->neigh.nh_family = USID_AF_INET6;
		if (peer)
			__builtin_memcpy(scratch->neigh.ipv6_nh, peer->address, 16);
		else
			__builtin_memcpy(scratch->neigh.ipv6_nh, scratch->dest_addr, 16);
	} else {
		scratch->neigh.nh_family = USID_AF_INET;
		if (peer)
			__builtin_memcpy(&scratch->neigh.ipv4_nh, peer->address, 4);
		else
			__builtin_memcpy(&scratch->neigh.ipv4_nh, scratch->dest_addr, 4);
	}
	return bpf_redirect_neigh(target_ifindex, &scratch->neigh, sizeof(scratch->neigh), 0);
}

// public_uplink_lookup returns the public_uplink_table row skb's flow leaves
// through. Every caller treats NULL or a row with a zero link_ifindex as this
// node's uplink not being configured yet. The flow hash is the kernel's own
// (bpf_get_hash_recalc), so every packet of a flow reads one
// public_uplink_slot_table slot and takes one uplink. The slots hold a choice
// made in Go rather than here: a loop over the rows costs the verifier more
// than usid_egress has left.
static USID_ALWAYS_INLINE struct public_uplink_value *public_uplink_lookup(struct __sk_buff *skb)
{
	__u32 slot = bpf_get_hash_recalc(skb) & (USID_PUBLIC_UPLINK_SLOTS - 1);
	__u32 *row = bpf_map_lookup_elem(&public_uplink_slot_table, &slot);
	__u32 key = row ? *row & (USID_PUBLIC_UPLINK_ROWS - 1) : 0;

	return bpf_map_lookup_elem(&public_uplink_table, &key);
}

static USID_NOINLINE long service_remote_encap(struct __sk_buff *skb,
						struct service_fib_scratch_value *scratch)
{
	__u32 ifindex = skb->ifindex;
	struct ifindex_vrf_value *iv = bpf_map_lookup_elem(&ifindex_vrf_table, &ifindex);
	__u32 zero = 0;
	__u8 *base = bpf_map_lookup_elem(&node_src_addr_table, &zero);
	struct public_uplink_value *uplink = bpf_map_lookup_elem(&fabric_uplink_table, &zero);
	if (!uplink || !uplink->link_ifindex)
		uplink = public_uplink_lookup(skb);
	else if (uplink->link_ifindex == FABRIC_UPLINK_NONE)
		return TC_ACT_SHOT;
	if (!iv || !base || !uplink || !uplink->link_ifindex)
		return TC_ACT_SHOT;
	__u8 source_or = 0;
#pragma unroll
	for (int i = 0; i < 16; i++)
		source_or |= base[i];
	if (!source_or)
		return TC_ACT_SHOT;
	__u32 ip_version = scratch->meta_family == USID_EGRESS_ROUTE_FAMILY_INET6 ? 6 : 4;
	if (clamp_tcp_mss(skb, ip_version, sizeof(struct service_tunnel_header)))
		return TC_ACT_SHOT;
	__u64 vrf_key = (iv->block << 12) | iv->argument;
	int pmtu = send_too_big(skb, ip_version, vrf_key, sizeof(struct service_tunnel_header));
	if (pmtu == PMTU_SENT)
		return TC_ACT_REDIRECT;
	if (pmtu == PMTU_DROPPED || service_decrement_hop(skb, scratch))
		return TC_ACT_SHOT;
	__builtin_memcpy(scratch->source_addr, base, 16);
	scratch->source_addr[8] = (__u8) ((scratch->source_addr[8] & 0xF0) | ((iv->argument >> 8) & 0x0F));
	scratch->source_addr[9] = (__u8) iv->argument;

	__u32 flow_label = outer_flow_label(skb);
	__s32 grow = sizeof(struct usid_ip6hdr) + sizeof(struct service_tunnel_header);
	if (bpf_skb_adjust_room(skb, grow, BPF_ADJ_ROOM_MAC, USID_BPF_F_ADJ_ROOM_ENCAP_L3_IPV6) &&
	    bpf_skb_adjust_room(skb, grow, BPF_ADJ_ROOM_MAC, 0))
		return TC_ACT_SHOT;
	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ethhdr *eth = data;
	struct usid_ip6hdr *outer = (void *) (eth + 1);
	struct service_tunnel_header *tunnel = (void *) (outer + 1);
	if ((void *) (tunnel + 1) > data_end)
		return TC_ACT_SHOT;
	__builtin_memset(outer, 0, sizeof(*outer));
	write_outer_vtc_flow(outer->vtc_flow, flow_label);
	outer->payload_len = __builtin_bswap16((__u16) (skb->len - sizeof(*eth) - sizeof(*outer)));
	outer->nexthdr = USID_IPPROTO_SERVICE;
	outer->hop_limit = USID_EGRESS_HOP_LIMIT;
	__builtin_memcpy(outer->saddr, scratch->source_addr, 16);
	__builtin_memcpy(outer->daddr, scratch->tunnel_target_sid, 16);
	__builtin_memset(tunnel, 0, sizeof(*tunnel));
	tunnel->version = SERVICE_TUNNEL_VERSION;
	tunnel->inner_nexthdr = scratch->meta_family == USID_EGRESS_ROUTE_FAMILY_INET6 ? USID_IPPROTO_IPV6 : USID_IPPROTO_IPIP;
	tunnel->direction = scratch->tunnel_direction;
	__builtin_memcpy(tunnel->grant_id, scratch->tunnel_grant_id, 16);
	__builtin_memcpy(tunnel->frontend_addr, scratch->tunnel_frontend_addr, 16);
	eth->h_proto = __builtin_bswap16(USID_ETH_P_IPV6);
	__builtin_memcpy(eth->h_dest, uplink->dmac, 6);
	__builtin_memcpy(eth->h_source, uplink->smac, 6);

	// Counted here rather than by the caller, which also sees TC_ACT_REDIRECT
	// for a Packet Too Big sent back to the tenant instead of this packet.
	long rc = bpf_redirect(uplink->link_ifindex, 0);

	if (rc == TC_ACT_REDIRECT)
		count_vrf_forwarded(vrf_key, VRF_DIRECTION_EGRESS,
				    skb->len - sizeof(*eth) - sizeof(*outer) - sizeof(*tunnel));
	return rc;
}

static USID_NOINLINE int service_install_reverse(struct service_fib_scratch_value *s)
{
	__u64 now = bpf_ktime_get_ns();
	s->reverse_value.last_seen_ns = now;
	if (!bpf_map_update_elem(&service_reverse_table, &s->reverse, &s->reverse_value, BPF_NOEXIST))
		return 0;
	struct service_reverse_value *old = bpf_map_lookup_elem(&service_reverse_table, &s->reverse);
	if (!old)
		return -1;
	if (now - old->last_seen_ns > SERVICE_FLOW_TIMEOUT_NS) {
		bpf_map_delete_elem(&service_reverse_table, &s->reverse);
		return bpf_map_update_elem(&service_reverse_table, &s->reverse, &s->reverse_value, BPF_NOEXIST);
	}
	int same_owner = old->mode == s->reverse_value.mode &&
		old->consumer_ifindex == s->reverse_value.consumer_ifindex &&
		old->consumer_token == s->reverse_value.consumer_token &&
		old->producer_token == s->reverse_value.producer_token &&
		service_id_equal(old->grant_id, s->reverse_value.grant_id) &&
		service_id_equal(old->return_sid, s->reverse_value.return_sid);
	if (!same_owner && old->mode == SERVICE_ROUTE_MODE_LOCAL) {
		__builtin_memset(&s->route, 0, sizeof(s->route));
		s->route.ingress_ifindex = old->consumer_ifindex;
		s->route.family = s->reverse.family;
		s->route.protocol = s->reverse.protocol;
		s->route.port = s->reverse.source_port;
		__builtin_memcpy(s->route.addr, old->frontend_addr, 16);
		struct service_route_value *old_route = bpf_map_lookup_elem(&service_route_table, &s->route);
		if (!old_route || (old_route->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= old_route->authorization_deadline_ns) ||
		    !service_local_route_has_producer(&s->route, old_route, s->reverse.ingress_ifindex,
						      old->producer_token) ||
		    old_route->consumer_token != old->consumer_token ||
		    !service_identity_matches(old->consumer_ifindex, old->consumer_token) ||
		    !service_identity_matches(s->reverse.ingress_ifindex, old->producer_token)) {
			bpf_map_delete_elem(&service_reverse_table, &s->reverse);
			return bpf_map_update_elem(&service_reverse_table, &s->reverse, &s->reverse_value, BPF_NOEXIST);
		}
	}
	if (!same_owner && old->mode == SERVICE_ROUTE_MODE_REMOTE) {
		__builtin_memset(&s->remote_grant, 0, sizeof(s->remote_grant));
		s->remote_grant.producer_ifindex = s->reverse.ingress_ifindex;
		s->remote_grant.family = s->reverse.family;
		s->remote_grant.protocol = s->reverse.protocol;
		s->remote_grant.port = s->reverse.source_port;
		__builtin_memcpy(s->remote_grant.grant_id, old->grant_id, 16);
		__builtin_memcpy(s->remote_grant.addr, s->reverse.source_addr, 16);
		struct service_remote_grant_value *old_grant =
			bpf_map_lookup_elem(&service_remote_grant_table, &s->remote_grant);
		if (!old_grant || (old_grant->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= old_grant->authorization_deadline_ns) ||
            old_grant->producer_token != old->producer_token ||
		    !service_id_equal(old_grant->consumer_sid, old->return_sid) ||
		    !service_identity_matches(s->reverse.ingress_ifindex, old_grant->producer_token)) {
			bpf_map_delete_elem(&service_reverse_table, &s->reverse);
			return bpf_map_update_elem(&service_reverse_table, &s->reverse, &s->reverse_value, BPF_NOEXIST);
		}
	}
	if (!same_owner)
		return -1;
	return bpf_map_update_elem(&service_reverse_table, &s->reverse, &s->reverse_value, BPF_EXIST);
}

// service_local_route_has_producer reports whether route, found under key,
// delivers locally to producer_ifindex as producer_token: its one target, or
// any member of its producer set, draining ones included.
static USID_ALWAYS_INLINE int service_local_route_has_producer(const struct service_route_key *key,
							       const struct service_route_value *route,
							       __u32 producer_ifindex, __u64 producer_token)
{
	if (route->mode == SERVICE_ROUTE_MODE_LOCAL)
		return route->target_ifindex == producer_ifindex && route->producer_token == producer_token;
	if (route->mode != SERVICE_ROUTE_MODE_LOCAL_SET)
		return 0;
	struct service_producer_set_value *set = bpf_map_lookup_elem(&service_producer_set_table, key);
	if (!set)
		return 0;
	__u32 count = set->count;
#pragma unroll
	for (int i = 0; i < SERVICE_PRODUCER_SET_MAX; i++) {
		if ((__u32) i < count && set->members[i].ifindex == producer_ifindex &&
		    set->members[i].token == producer_token)
			return 1;
	}
	return 0;
}

// service_flow_hash is 32-bit FNV-1a over a flow's forward tuple.
static USID_ALWAYS_INLINE __u32 service_flow_hash(const struct service_reverse_key *key)
{
	const __u8 *p = (const __u8 *) key;
	__u32 h = 2166136261u;

#pragma unroll
	for (int i = 0; i < (int) sizeof(*key); i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

// service_load_flow_key fills s->reverse with the consumer flow's forward
// tuple on ifindex, the key of its pin in service_flow_table.
static USID_ALWAYS_INLINE void service_load_flow_key(struct service_fib_scratch_value *s, __u32 ifindex)
{
	__builtin_memset(&s->reverse, 0, sizeof(s->reverse));
	s->reverse.ingress_ifindex = ifindex;
	s->reverse.family = s->meta_family;
	s->reverse.protocol = s->protocol;
	s->reverse.source_port = s->source_port;
	s->reverse.dest_port = s->dest_port;
	__builtin_memcpy(s->reverse.source_addr, s->source_addr, 16);
	__builtin_memcpy(s->reverse.dest_addr, s->dest_addr, 16);
}

// service_rendezvous_score ranks member token for a flow hash. The member with
// the highest score takes the flow, so a member joining or leaving the
// eligible set moves only the flows it gains or loses. The SplitMix64
// finalizer spreads tokens that differ in few bits.
static USID_ALWAYS_INLINE __u64 service_rendezvous_score(__u32 hash, __u64 token)
{
	__u64 x = ((__u64) hash * 0x9e3779b97f4a7c15ULL) ^ token;
	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9ULL;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

// service_select_producer picks the producer of the LocalSet route under
// s->route for the packet s describes, arriving on ifindex. A TCP packet keeps
// the producer its flow is pinned to while that producer is still a member,
// draining or not. Without a live pin, a packet other than an opening SYN keeps
// the member whose live reverse row shows it already carries this consumer's
// flow, since service_reverse_table holds four times the flows
// service_flow_table does; an opening SYN skips that row, so a reused tuple
// cannot reach a draining producer. Otherwise, and for a new TCP flow, it takes
// the eligible producer that rendezvous hashing of the flow ranks first, and
// pins it. A UDP packet takes an eligible producer at random, so the requests
// of one socket spread too. A member whose interface identity no longer matches
// its token is never kept, pinned or picked, so a flow retried while the router
// repairs the set is not held to it and a new flow goes to the eligible member
// with a current identity that ranks first. It returns nonzero when the route has no producer set or no eligible
// producer with a current identity. It overwrites s->reverse.
static USID_NOINLINE int service_select_producer(struct service_fib_scratch_value *s, __u32 ifindex,
						 __u32 *target_ifindex, __u64 *producer_token, int opening)
{
	struct service_producer_set_value *set = bpf_map_lookup_elem(&service_producer_set_table, &s->route);
	if (!set)
		return -1;
	__u32 count = set->count;
	if (count == 0 || count > SERVICE_PRODUCER_SET_MAX)
		return -1;
	__u64 now = bpf_ktime_get_ns();
	int tcp = s->protocol == USID_IPPROTO_TCP;
	__u32 index = SERVICE_PRODUCER_SET_MAX;
	if (tcp) {
		service_load_flow_key(s, ifindex);
		struct service_flow_value *pin = bpf_map_lookup_elem(&service_flow_table, &s->reverse);
		if (pin && now - pin->last_seen_ns <= SERVICE_FLOW_TIMEOUT_NS) {
#pragma unroll
			for (int i = 0; i < SERVICE_PRODUCER_SET_MAX; i++) {
				if ((__u32) i < count && set->members[i].ifindex == pin->producer_ifindex &&
				    set->members[i].token == pin->producer_token &&
				    service_identity_matches(set->members[i].ifindex, set->members[i].token)) {
					pin->last_seen_ns = now;
					*target_ifindex = set->members[i].ifindex;
					*producer_token = set->members[i].token;
					return 0;
				}
			}
		}

		// Probe each member for the reply row this flow's packets left.
		if (opening)
			goto place;
		__builtin_memset(&s->reverse, 0, sizeof(s->reverse));
		s->reverse.family = s->meta_family;
		s->reverse.protocol = s->protocol;
		s->reverse.source_port = s->dest_port;
		s->reverse.dest_port = s->source_port;
		__builtin_memcpy(s->reverse.source_addr, s->dest_addr, 16);
		__builtin_memcpy(s->reverse.dest_addr, s->source_addr, 16);
#pragma unroll
		for (int i = 0; i < SERVICE_PRODUCER_SET_MAX; i++) {
			if ((__u32) i >= count || index != SERVICE_PRODUCER_SET_MAX)
				continue;
			s->reverse.ingress_ifindex = set->members[i].ifindex;
			struct service_reverse_value *row = bpf_map_lookup_elem(&service_reverse_table, &s->reverse);
			if (row && row->mode == SERVICE_ROUTE_MODE_LOCAL && row->consumer_ifindex == ifindex &&
			    row->producer_token == set->members[i].token &&
			    now - row->last_seen_ns <= SERVICE_FLOW_TIMEOUT_NS &&
			    service_identity_matches(set->members[i].ifindex, set->members[i].token))
				index = i;
		}
place:
		service_load_flow_key(s, ifindex);
	}
	if (index == SERVICE_PRODUCER_SET_MAX) {
		__u32 eligible = set->eligible_count;
		if (eligible == 0 || eligible > count)
			return -1;
		// Every fragment of a UDP datagram must reach one producer, so a
		// fragment is placed by its datagram rather than at random.
		__u32 hash;
		if (tcp)
			hash = service_flow_hash(&s->reverse);
		else if (s->fragment != SERVICE_FRAGMENT_NONE)
			hash = s->fragment_id ^ ((__u32) s->source_port << 16 | s->dest_port);
		else
			hash = bpf_get_prandom_u32();
		__u64 best = 0;
#pragma unroll
		for (int i = 0; i < SERVICE_PRODUCER_SET_MAX; i++) {
			if ((__u32) i >= eligible)
				continue;
			__u32 candidate = set->eligible[i];
			if (candidate >= count)
				return -1;
			USID_BARRIER_VAR(candidate);
			struct service_producer_member *option = &set->members[candidate & (SERVICE_PRODUCER_SET_MAX - 1)];
			// A member whose interface is gone or was recreated is skipped,
			// so the flow goes to the best ranked member that is current.
			if (!service_identity_matches(option->ifindex, option->token))
				continue;
			__u64 score = service_rendezvous_score(hash, option->token);
			if (index == SERVICE_PRODUCER_SET_MAX || score > best) {
				index = candidate;
				best = score;
			}
		}
		if (index >= count)
			return -1;
	}
	// The compiler knows index < 16 and drops a plain mask, which the verifier
	// needs to bound the map value offsets.
	USID_BARRIER_VAR(index);
	struct service_producer_member *member = &set->members[index & (SERVICE_PRODUCER_SET_MAX - 1)];
	if (!service_identity_matches(member->ifindex, member->token))
		return -1;
	*target_ifindex = member->ifindex;
	*producer_token = member->token;
	if (tcp) {
		struct service_flow_value value = {
			.producer_ifindex = member->ifindex,
			.producer_token = member->token,
			.last_seen_ns = now,
		};
		bpf_map_update_elem(&service_flow_table, &s->reverse, &value, BPF_ANY);
	}
	return 0;
}

static USID_ALWAYS_INLINE int service_identity_matches(__u32 ifindex, __u64 expected)
{
	if (!expected)
		return 0;
	__u64 *current = bpf_map_lookup_elem(&attachment_identity_table, &ifindex);
	return current && *current == expected;
}

static USID_ALWAYS_INLINE int service_policy_enabled(void)
{
	__u32 zero = 0;
	struct service_policy_state_value *state = bpf_map_lookup_elem(&service_policy_state_table, &zero);
	return state && state->enabled;
}

static USID_ALWAYS_INLINE int service_rewrite_address(struct __sk_buff *skb,
		struct service_fib_scratch_value *s, int source, const __u8 replacement[16])
{
	__u8 *current = source ? s->source_addr : s->dest_addr;
	__u32 addr_off;
	__u32 csum_off = s->l4_offset + (s->protocol == USID_IPPROTO_TCP ?
		USID_TCP_CSUM_OFFSET : USID_UDP_CSUM_OFFSET);
	__u64 flags = USID_BPF_F_PSEUDO_HDR | 4;
	if (s->protocol == USID_IPPROTO_UDP)
		flags |= USID_BPF_F_MARK_MANGLED_0;
	// A later fragment carries no transport header. The first fragment's
	// checksum update covers the whole datagram.
	int l4 = s->fragment != SERVICE_FRAGMENT_LATER;
	if (s->meta_family == USID_EGRESS_ROUTE_FAMILY_INET6) {
		addr_off = USID_L3_OFFSET + (source ? USID_OFFSETOF(struct usid_ip6hdr, saddr) :
			USID_OFFSETOF(struct usid_ip6hdr, daddr));
#pragma unroll
		for (int i = 0; i < 4; i++) {
			__u32 from, to;
			__builtin_memcpy(&from, current + i * 4, 4);
			__builtin_memcpy(&to, replacement + i * 4, 4);
			if (l4 && bpf_l4_csum_replace(skb, csum_off, from, to, flags))
				return -1;
		}
		if (bpf_skb_store_bytes(skb, addr_off, replacement, 16, 0))
			return -1;
		__builtin_memcpy(current, replacement, 16);
		return 0;
	}
	addr_off = USID_L3_OFFSET + (source ? USID_OFFSETOF(struct usid_iphdr, saddr) :
		USID_OFFSETOF(struct usid_iphdr, daddr));
	__u32 from, to;
	__builtin_memcpy(&from, current, 4);
	__builtin_memcpy(&to, replacement, 4);
	if ((l4 && bpf_l4_csum_replace(skb, csum_off, from, to, flags)) ||
	    bpf_l3_csum_replace(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, check), from, to, 4) ||
	    bpf_skb_store_bytes(skb, addr_off, replacement, 4, 0))
		return -1;
	__builtin_memcpy(current, replacement, 4);
	return 0;
}

// count_service_local counts a service packet service_redirect delivered from
// the attachment on from_ifindex straight to the one on to_ifindex: outbound
// for the sender's VRF and inbound for the receiver's, which may belong to
// different VPCs. No other program sees the packet on its way.
static USID_ALWAYS_INLINE void count_service_local(const struct __sk_buff *skb, __u32 from_ifindex, __u32 to_ifindex)
{
	__u64 len = tenant_len(skb);

	count_attachment_forwarded(from_ifindex, VRF_DIRECTION_EGRESS, len);
	count_attachment_forwarded(to_ifindex, VRF_DIRECTION_INGRESS, len);
}

// service_path is noinline so its transient tuple-building scalars do not
// inflate usid_egress's already tight stack on the unrelated encapsulation and
// Packet-Too-Big call chain.
static USID_NOINLINE long service_path(struct __sk_buff *skb, __be16 h_proto, __u32 ifindex)
{
	__u32 scratch_key = 0;
	struct service_fib_scratch_value *s = bpf_map_lookup_elem(&service_fib_scratch, &scratch_key);
	if (!s)
		return TC_ACT_UNSPEC;
	int parsed = parse_service_packet(skb, h_proto, s, ifindex, 0);
	// A first fragment too short for its headers is refused like a later
	// fragment, rather than passed on unauthorized.
	if (parsed == SERVICE_PARSE_INVALID && s->fragment != SERVICE_FRAGMENT_NONE)
		parsed = SERVICE_PARSE_FRAGMENT;
	if (parsed != 0) {
		// Neighbor discovery and other non-TCP/UDP control traffic must reach
		// the legacy attachment path. A later fragment whose ports are unknown
		// cannot be authorized, so one to or from a service address is denied
		// by its address markers.
		if (parsed != SERVICE_PARSE_FRAGMENT)
			return TC_ACT_UNSPEC;
		if (s->meta_family != USID_EGRESS_ROUTE_FAMILY_INET6 &&
		    s->meta_family != USID_EGRESS_ROUTE_FAMILY_INET4)
			return TC_ACT_UNSPEC;
		__builtin_memset(&s->deny, 0, sizeof(s->deny));
		s->deny.ingress_ifindex = ifindex;
		s->deny.family = s->meta_family;
		__builtin_memcpy(s->deny.addr, s->dest_addr, 16);
		struct service_deny_value *deny = bpf_map_lookup_elem(&service_deny_table, &s->deny);
		if (deny && (deny->directions & SERVICE_MARKER_REQUEST)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_FRAGMENT);
			return TC_ACT_SHOT;
		}
		// A request marker is keyed by its service destination on the
		// consumer interface. A reply marker is keyed by the same service
		// address as its source on the producer interface. Checking both keeps
		// unsupported service fragments fail closed without dropping unrelated
		// fragmented tenant traffic, which must continue to the legacy path.
		__builtin_memcpy(s->deny.addr, s->source_addr, 16);
		deny = bpf_map_lookup_elem(&service_deny_table, &s->deny);
		if (deny && (deny->directions & SERVICE_MARKER_REPLY)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_FRAGMENT);
			return TC_ACT_SHOT;
		}
		return TC_ACT_UNSPEC;
	}

	__builtin_memset(&s->reverse, 0, sizeof(s->reverse));
	s->reverse.ingress_ifindex = ifindex;
	s->reverse.family = s->meta_family;
	s->reverse.protocol = s->protocol;
	s->reverse.source_port = s->source_port;
	s->reverse.dest_port = s->dest_port;
	__builtin_memcpy(s->reverse.source_addr, s->source_addr, 16);
	__builtin_memcpy(s->reverse.dest_addr, s->dest_addr, 16);
	struct service_reverse_value *reverse = bpf_map_lookup_elem(&service_reverse_table, &s->reverse);
	if (reverse) {
		if (s->fragment == SERVICE_FRAGMENT_FIRST)
			service_fragment_ports(s, ifindex);
		if (!service_policy_enabled()) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		__u64 now = bpf_ktime_get_ns();
		if (now - reverse->last_seen_ns > SERVICE_FLOW_TIMEOUT_NS) {
			bpf_map_delete_elem(&service_reverse_table, &s->reverse);
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		if (!service_identity_matches(ifindex, reverse->producer_token) ||
		    (reverse->mode == SERVICE_ROUTE_MODE_LOCAL &&
		     !service_identity_matches(reverse->consumer_ifindex, reverse->consumer_token))) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		if (reverse->mode == SERVICE_ROUTE_MODE_REMOTE) {
			__builtin_memset(&s->remote_grant, 0, sizeof(s->remote_grant));
			s->remote_grant.producer_ifindex = ifindex;
			s->remote_grant.family = s->meta_family;
			s->remote_grant.protocol = s->protocol;
			s->remote_grant.port = s->source_port;
			__builtin_memcpy(s->remote_grant.grant_id, reverse->grant_id, 16);
			__builtin_memcpy(s->remote_grant.addr, s->source_addr, 16);
			struct service_remote_grant_value *grant = bpf_map_lookup_elem(&service_remote_grant_table, &s->remote_grant);
			if (!grant || (grant->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= grant->authorization_deadline_ns) ||
            !service_id_equal(grant->consumer_sid, reverse->return_sid) ||
			    !service_identity_matches(ifindex, grant->producer_token)) {
				count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
				return TC_ACT_SHOT;
			}
			// A reply the service policy authorized; the workload's egress
			// traffic policy decides it too, on the tuple captured before
			// any rewrite. A reply the service policy dropped above has no
			// traffic policy outcome.
			if (tp_decide(ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
				return TC_ACT_SHOT;
			if (service_rewrite_address(skb, s, 1, reverse->frontend_addr)) {
				count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
				return TC_ACT_SHOT;
			}
			__builtin_memcpy(s->tunnel_target_sid, reverse->return_sid, 16);
			__builtin_memcpy(s->tunnel_grant_id, reverse->grant_id, 16);
			__builtin_memcpy(s->tunnel_frontend_addr, reverse->frontend_addr, 16);
			s->tunnel_direction = SERVICE_TUNNEL_REPLY;
			reverse->last_seen_ns = now;
			long rc = service_remote_encap(skb, s);
			if (rc != TC_ACT_REDIRECT) count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
			return rc == TC_ACT_REDIRECT ? rc : TC_ACT_SHOT;
		}
		if (service_rewrite_address(skb, s, 1, reverse->frontend_addr)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
			return TC_ACT_SHOT;
		}
		__u32 consumer_ifindex = reverse->consumer_ifindex;
		USID_BARRIER_VAR(consumer_ifindex);
		__builtin_memset(&s->access, 0, sizeof(s->access));
		s->access.ingress_ifindex = consumer_ifindex;
		s->access.family = s->meta_family;
		s->access.protocol = s->protocol;
		s->access.port = s->source_port;
		__builtin_memcpy(s->access.addr, s->source_addr, 16);
		struct service_access_value *access = bpf_map_lookup_elem(&service_access_table, &s->access);
		__builtin_memset(&s->route, 0, sizeof(s->route));
		s->route.ingress_ifindex = consumer_ifindex;
		s->route.family = s->meta_family;
		s->route.protocol = s->protocol;
		s->route.port = s->source_port;
		__builtin_memcpy(s->route.addr, s->source_addr, 16);
		struct service_route_value *reply_route = bpf_map_lookup_elem(&service_route_table, &s->route);
		if (!access || access->attachment_token != reverse->consumer_token || !reply_route ||
		    (reply_route->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= reply_route->authorization_deadline_ns) ||
		    !service_local_route_has_producer(&s->route, reply_route, ifindex, reverse->producer_token) ||
		    reply_route->consumer_token != reverse->consumer_token) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		if (tp_decide(ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		reverse->last_seen_ns = now;
		long rc = service_redirect(skb, s, consumer_ifindex);
		if (rc != TC_ACT_REDIRECT) {
			count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
			return TC_ACT_SHOT;
		}
		count_service_local(skb, ifindex, consumer_ifindex);
		return rc;
	}

	__builtin_memset(&s->route, 0, sizeof(s->route));
	s->route.ingress_ifindex = ifindex;
	s->route.family = s->meta_family;
	s->route.protocol = s->protocol;
	s->route.port = s->dest_port;
	__builtin_memcpy(s->route.addr, s->dest_addr, 16);
	struct service_route_value *route = bpf_map_lookup_elem(&service_route_table, &s->route);
	if (route && s->fragment == SERVICE_FRAGMENT_FIRST)
		service_fragment_ports(s, ifindex);
	if (!route) {
		__builtin_memset(&s->deny, 0, sizeof(s->deny));
		s->deny.ingress_ifindex = ifindex;
		s->deny.family = s->meta_family;
		__builtin_memcpy(s->deny.addr, s->dest_addr, 16);
		struct service_deny_value *deny = bpf_map_lookup_elem(&service_deny_table, &s->deny);
		if (deny && (deny->directions & SERVICE_MARKER_REQUEST)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		__builtin_memcpy(s->deny.addr, s->source_addr, 16);
		deny = bpf_map_lookup_elem(&service_deny_table, &s->deny);
		if (deny && (deny->directions & SERVICE_MARKER_REPLY)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		return TC_ACT_UNSPEC;
	}
	if (!service_policy_enabled()) {
		count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
		return TC_ACT_SHOT;
	}
	if ((route->authorization_deadline_ns && bpf_ktime_get_boot_ns() >= route->authorization_deadline_ns) ||
            !service_identity_matches(ifindex, route->consumer_token) ||
	    (route->mode == SERVICE_ROUTE_MODE_LOCAL &&
	     !service_identity_matches(route->target_ifindex, route->producer_token))) {
		count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
		return TC_ACT_SHOT;
	}

	__builtin_memset(&s->access, 0, sizeof(s->access));
	s->access.ingress_ifindex = ifindex;
	s->access.family = s->meta_family;
	s->access.protocol = s->protocol;
	s->access.port = s->dest_port;
	__builtin_memcpy(s->access.addr, s->dest_addr, 16);
	struct service_access_value *access = bpf_map_lookup_elem(&service_access_table, &s->access);
	if (!access || access->attachment_token != route->consumer_token) {
		count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
		return TC_ACT_SHOT;
	}
	__u8 frontend_addr[16];
	__builtin_memcpy(frontend_addr, s->dest_addr, 16);
	if (listener_link(ifindex) || !edge_gate_skb(skb, ifindex, 0, EDGE_GATE_STAT_EGRESS_CLOSED))
		return TC_ACT_SHOT;
	if (tp_decide(ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
		return TC_ACT_SHOT;
	if (service_rewrite_address(skb, s, 0, route->backend_addr)) {
		count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
		return TC_ACT_SHOT;
	}

	if (route->mode == SERVICE_ROUTE_MODE_REMOTE) {
		__builtin_memcpy(s->tunnel_target_sid, route->target_sid, 16);
		__builtin_memcpy(s->tunnel_grant_id, route->grant_id, 16);
		s->tunnel_direction = SERVICE_TUNNEL_REQUEST;
		__builtin_memcpy(s->tunnel_frontend_addr, frontend_addr, 16);
		long rc = service_remote_encap(skb, s);
		if (rc != TC_ACT_REDIRECT) count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
		return rc == TC_ACT_REDIRECT ? rc : TC_ACT_SHOT;
	}
	__u32 target_ifindex = route->target_ifindex;
	__u64 producer_token = route->producer_token;
	if (route->mode == SERVICE_ROUTE_MODE_LOCAL_SET) {
		__u8 flags = 0;
		if (s->protocol == USID_IPPROTO_TCP && s->fragment != SERVICE_FRAGMENT_LATER &&
		    bpf_skb_load_bytes(skb, s->l4_offset + USID_TCP_FLAGS_OFFSET, &flags, 1)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
		int opening = (flags & (USID_TCP_FLAG_SYN | USID_TCP_FLAG_ACK)) == USID_TCP_FLAG_SYN;
		if (service_select_producer(s, ifindex, &target_ifindex, &producer_token, opening) ||
		    !service_identity_matches(target_ifindex, producer_token)) {
			count_drop(DROP_REASON_SERVICE_ROUTE_DENIED);
			return TC_ACT_SHOT;
		}
	}
	USID_BARRIER_VAR(target_ifindex);
	__builtin_memset(&s->reverse, 0, sizeof(s->reverse));
	s->reverse.ingress_ifindex = target_ifindex;
	s->reverse.family = s->meta_family;
	s->reverse.protocol = s->protocol;
	s->reverse.source_port = s->dest_port;
	s->reverse.dest_port = s->source_port;
	__builtin_memcpy(s->reverse.source_addr, s->dest_addr, 16);
	__builtin_memcpy(s->reverse.dest_addr, s->source_addr, 16);
	__builtin_memset(&s->reverse_value, 0, sizeof(s->reverse_value));
	s->reverse_value.consumer_ifindex = ifindex;
	s->reverse_value.mode = SERVICE_ROUTE_MODE_LOCAL;
	s->reverse_value.consumer_token = route->consumer_token;
	s->reverse_value.producer_token = producer_token;
	__builtin_memcpy(s->reverse_value.frontend_addr, frontend_addr, 16);
	if (service_install_reverse(s)) {
		count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
		return TC_ACT_SHOT;
	}
	long rc = service_redirect(skb, s, target_ifindex);
	if (rc != TC_ACT_REDIRECT) {
		bpf_map_delete_elem(&service_reverse_table, &s->reverse);
		count_drop(DROP_REASON_SERVICE_ROUTE_REDIRECT_FAILED);
		return TC_ACT_SHOT;
	}
	count_service_local(skb, ifindex, target_ifindex);
	return rc;
}

static USID_ALWAYS_INLINE void count_egress_shard_stat(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&egress_shard_stats, &stat);

	if (count)
		*count += 1;
}

// egress_shard_hash is 32-bit FNV-1a over every byte of key, with no
// finalizer, unlike the gateway's flow_hash. load_egress_shard_key zeroes the
// key first, so fields the hash mode does not use, and the padding, hash as
// zeros.
// internal/plumbing/ebpf/egressroutemap rebuilds the same bytes to predict a
// placement.
static USID_ALWAYS_INLINE __u32 egress_shard_hash(const struct egress_shard_pin_key *key)
{
	const __u8 *p = (const __u8 *) key;
	__u32 h = 2166136261u;

#pragma unroll
	for (int i = 0; i < (int) sizeof(*key); i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

// load_egress_shard_key fills key from the packet about to be encapsulated.
// It reads with bpf_skb_load_bytes rather than through packet pointers, so
// nothing the caller derived from skb->data is invalidated.
//
// Source mode reads only the source address. Flow mode adds the destination,
// the protocol and, for an unfragmented TCP or UDP packet, both ports. An IPv6
// packet whose first next header is an extension header, a Fragment header
// included, hashes on its addresses and that header's type, so every fragment
// of a datagram goes to one shard.
//
// Returns 0 on success and -1 when the packet is too short to read.
static USID_ALWAYS_INLINE int load_egress_shard_key(struct __sk_buff *skb, struct egress_shard_pin_key *key,
						    __u32 table_id, __u8 family, __u32 group_id, int flow)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->table_id = table_id;
	key->family = family;
	key->group = (__u8) group_id;

	if (family == USID_EGRESS_ROUTE_FAMILY_INET6) {
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, saddr), key->saddr, 16))
			return -1;
		if (!flow)
			return 0;

		__u8 nexthdr;

		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, nexthdr), &nexthdr, 1))
			return -1;
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, daddr), key->daddr, 16))
			return -1;
		key->protocol = nexthdr;
		if (nexthdr == USID_IPPROTO_TCP || nexthdr == USID_IPPROTO_UDP) {
			// sport and dport are adjacent in the key, as in the header.
			if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr), &key->sport, 4))
				return -1;
		}
		return 0;
	}

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_iphdr, saddr), key->saddr, 4))
		return -1;
	if (!flow)
		return 0;

	struct usid_iphdr ip4;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip4, sizeof(ip4)))
		return -1;
	__builtin_memcpy(key->daddr, ip4.daddr, sizeof(ip4.daddr));
	key->protocol = ip4.protocol;

	__u16 frag = __builtin_bswap16(ip4.frag_off) & (USID_IPV4_FRAG_OFFSET_MASK | USID_IPV4_MORE_FRAGMENTS);

	if (frag == 0 && (ip4.protocol == USID_IPPROTO_TCP || ip4.protocol == USID_IPPROTO_UDP)) {
		__u32 ihl = (__u32) (ip4.ver_ihl & 0x0F) * 4;

		if (ihl < USID_IPV4_MIN_HDR_LEN)
			return -1;
		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + ihl, &key->sport, 4))
			return -1;
	}
	return 0;
}

// resolve_egress_group picks the shard a packet matching a group sentinel goes
// to, and writes the route to encapsulate it with into egress_shard_scratch's
// route: the shard's base SID completed with function_argument, the
// sentinel's bytes 8 and 9, and the shard's link and L2 addresses.
//
// Everything it reads about the group comes from one published snapshot, so
// the Maglev slot, the member's identity, its liveness and its next hop always
// belong together: a snapshot is never written once published.
//
// A live pin wins. A pin is live while its slot is alive and still carries the
// generation the pin recorded, and its last packet is no older than the
// group's pin_idle_sec; a draining shard keeps its pins. Otherwise the Maglev
// table chooses, and with pins on, the choice is pinned.
//
// A packet whose VRF table has an egress_local_shard row reads the group's
// local view from egress_shard_local_groups when one is published, so this
// node's own shard takes its share of the VPC's tenants. Every other packet
// reads egress_shard_groups, whose LOCAL members are never ALIVE.
//
// Returns 0 when the route is ready, 1 when the packet was placed on this
// node's own shard (a member that is both LOCAL and ALIVE, which only a local
// view holds) and goes on unencapsulated, and -1 when the packet must be
// dropped, already counted in egress_shard_stats. Not inlined: usid_egress is
// already close to the verifier's per-function stack and complexity budgets.
static USID_NOINLINE int resolve_egress_group(struct __sk_buff *skb, __u32 table_id, __u32 family, __u32 group_id,
					      __u32 function_argument)
{
	__u32 zero = 0;
	struct egress_shard_scratch_value *s = bpf_map_lookup_elem(&egress_shard_scratch, &zero);

	if (!s)
		return -1;
	if (group_id >= USID_EGRESS_MAX_GROUPS) {
		count_egress_shard_stat(EGRESS_SHARD_STAT_GROUP_EMPTY);
		return -1;
	}

	struct egress_shard_group_value *g = (void *) 0;

	if (bpf_map_lookup_elem(&egress_local_shard, &table_id)) {
		void *local = bpf_map_lookup_elem(&egress_shard_local_groups, &group_id);

		if (local) {
			g = bpf_map_lookup_elem(local, &zero);
			if (g && !(g->flags & USID_EGRESS_GROUP_ENABLED))
				g = (void *) 0;
		}
	}
	if (!g) {
		void *snapshot = bpf_map_lookup_elem(&egress_shard_groups, &group_id);

		if (!snapshot) {
			count_egress_shard_stat(EGRESS_SHARD_STAT_GROUP_EMPTY);
			return -1;
		}
		g = bpf_map_lookup_elem(snapshot, &zero);
	}

	if (!g || !(g->flags & USID_EGRESS_GROUP_ENABLED)) {
		count_egress_shard_stat(EGRESS_SHARD_STAT_GROUP_EMPTY);
		return -1;
	}
	if (load_egress_shard_key(skb, &s->key, table_id, (__u8) family, group_id,
				  (g->flags & USID_EGRESS_GROUP_HASH_FLOW) != 0)) {
		count_egress_shard_stat(EGRESS_SHARD_STAT_PARSE_FAILED);
		return -1;
	}

	__u64 now = bpf_ktime_get_boot_ns();
	__u64 idle_ns = (__u64) g->pin_idle_sec * 1000000000ULL;
	__u32 index = 0;
	int placed = 0;

	if (idle_ns) {
		struct egress_shard_pin_value *pin = bpf_map_lookup_elem(&egress_shard_pin, &s->key);

		if (pin) {
			__u32 pinned = pin->shard;

			USID_BARRIER_VAR(pinned);
			pinned &= USID_EGRESS_MAX_SHARDS - 1;

			struct egress_shard_member *m = &g->shards[pinned];
			__u64 last = pin->last_seen_ns;
			// Another CPU may have stamped the pin after now was read.
			int fresh = last > now || now - last <= idle_ns;

			if ((m->flags & USID_EGRESS_SHARD_ALIVE) && m->generation != 0 &&
			    m->generation == pin->generation && fresh) {
				index = pinned;
				placed = 1;
				pin->last_seen_ns = now;
				count_egress_shard_stat(EGRESS_SHARD_STAT_PIN_HIT);
			} else {
				count_egress_shard_stat(EGRESS_SHARD_STAT_PIN_STALE);
			}
		}
	}

	if (!placed) {
		__u32 slot = egress_shard_hash(&s->key) % USID_EGRESS_MAGLEV_SIZE;

		USID_BARRIER_VAR(slot);
		if (slot >= USID_EGRESS_MAGLEV_SIZE)
			slot = USID_EGRESS_MAGLEV_SIZE - 1;

		__u8 member = g->maglev[slot];

		if (member == USID_EGRESS_SHARD_NONE) {
			count_egress_shard_stat(EGRESS_SHARD_STAT_GROUP_EMPTY);
			return -1;
		}
		// member is a plain byte read from a map value. The mask is the range
		// check; the barrier keeps clang from dropping it as redundant.
		index = member;
		USID_BARRIER_VAR(index);
		index &= USID_EGRESS_MAX_SHARDS - 1;
		if (!(g->shards[index].flags & USID_EGRESS_SHARD_ALIVE)) {
			count_egress_shard_stat(EGRESS_SHARD_STAT_SHARD_DEAD);
			return -1;
		}
		count_egress_shard_stat(EGRESS_SHARD_STAT_MAGLEV);

		if (idle_ns) {
			struct egress_shard_pin_value pin_value = {
				.last_seen_ns = now,
				.generation = g->shards[index].generation,
				.shard = (__u8) index,
			};
			// A failed insert costs nothing but the pin: the next packet asks
			// the Maglev table again and almost always gets this answer.
			bpf_map_update_elem(&egress_shard_pin, &s->key, &pin_value, 0 /* BPF_ANY */);
		}
	}

	USID_BARRIER_VAR(index);
	index &= USID_EGRESS_MAX_SHARDS - 1;

	struct egress_shard_member *shard = &g->shards[index];
	__u32 counter_key = group_id * USID_EGRESS_MAX_SHARDS + index;

	if ((shard->flags & (USID_EGRESS_SHARD_LOCAL | USID_EGRESS_SHARD_ALIVE)) ==
	    (USID_EGRESS_SHARD_LOCAL | USID_EGRESS_SHARD_ALIVE)) {
		struct egress_shard_counter *lc = bpf_map_lookup_elem(&egress_shard_counters, &counter_key);

		if (lc) {
			lc->packets += 1;
			lc->bytes += skb->len;
		}
		count_egress_shard_stat(EGRESS_SHARD_STAT_LOCAL);
		return 1;
	}

	__builtin_memcpy(s->route.sid, shard->sid, sizeof(s->route.sid));
	s->route.sid[8] = (__u8) ((s->route.sid[8] & 0xF0) | ((function_argument >> 8) & 0x0F));
	s->route.sid[9] = (__u8) (function_argument & 0xFF);
	s->route.link_ifindex = shard->link_ifindex;
	__builtin_memcpy(s->route.dmac, shard->dmac, sizeof(s->route.dmac));
	__builtin_memcpy(s->route.smac, shard->smac, sizeof(s->route.smac));

	struct egress_shard_counter *counter = bpf_map_lookup_elem(&egress_shard_counters, &counter_key);

	if (counter) {
		counter->packets += 1;
		counter->bytes += skb->len;
	}
	return 0;
}

// USID_PASSTHROUGH_LOCAL_NAT is the owner byte (egressroutemap.PassThroughLocalNAT)
// of a pass-through entry the egress sweep wrote to send a translation class
// route to this node's own shard through the kernel. Its Argument is the
// tenant's, in the same bytes a shard SID carries it.
#define USID_PASSTHROUGH_LOCAL_NAT 3

// is_local_class_route reports whether rv is such an entry: a pass-through one
// owned by the local NAT writer that carries an Argument. An entry another
// writer made carries none, and is never treated as a route to a shard.
static USID_ALWAYS_INLINE int is_local_class_route(const struct egress_route_value *rv)
{
	return rv->link_ifindex == 0 && rv->sid[0] == USID_PASSTHROUGH_LOCAL_NAT &&
	       ((((__u32) rv->sid[8] & 0x0F) << 8) | rv->sid[9]) != 0;
}

// resolve_dedicated_route places a packet from a workload that holds a
// dedicated-egress rule on that workload's own shard, and writes the route to
// encapsulate it with into egress_shard_scratch's route, as resolve_egress_group
// does. rv is the route the packet's destination matched.
//
// It acts only on a route toward a NAT shard: a shard group sentinel, an entry
// whose SID locator is in egress_dedicated_locators, or the local class route
// of ordered mode, which already goes to this node's own shard. The row is
// found by the packet's source in egress_dedicated_place; the packet's
// destination does not matter.
//
// Returns 1 when the route is ready, 2 when the workload's shard runs on this
// node and the packet goes on unencapsulated, and 0 when the packet is not
// covered, in which case nothing was written and the caller places it as
// before. Not inlined, for the reason resolve_egress_group is not.
static USID_NOINLINE int resolve_dedicated_route(struct __sk_buff *skb, __u32 table_id,
						 const struct egress_route_value *rv, __u32 function_argument)
{
	if (rv->link_ifindex != USID_EGRESS_GROUP_SENTINEL && !is_local_class_route(rv)) {
		__u64 locator;

		__builtin_memcpy(&locator, rv->sid, sizeof(locator));
		if (!bpf_map_lookup_elem(&egress_dedicated_locators, &locator))
			return 0;
	}

	__u32 zero = 0;
	struct egress_shard_scratch_value *s = bpf_map_lookup_elem(&egress_shard_scratch, &zero);

	if (!s)
		return 0;

	struct egress_dedicated_key key;

	__builtin_memset(&key, 0, sizeof(key));
	key.prefixlen = 8 * (__u32) sizeof(key.table_id) + 128;
	key.table_id = table_id;
	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, saddr), key.addr, 16))
		return 0;

	struct egress_dedicated_value *row = bpf_map_lookup_elem(&egress_dedicated_place, &key);

	if (!row)
		return 0;

	if (row->link_ifindex == USID_EGRESS_DEDICATED_LOCAL) {
		count_egress_shard_stat(EGRESS_SHARD_STAT_DEDICATED);
		return 2;
	}

	__builtin_memcpy(s->route.sid, row->sid, sizeof(s->route.sid));
	s->route.sid[8] = (__u8) ((s->route.sid[8] & 0xF0) | ((function_argument >> 8) & 0x0F));
	s->route.sid[9] = (__u8) (function_argument & 0xFF);
	s->route.link_ifindex = row->link_ifindex;
	__builtin_memcpy(s->route.dmac, row->dmac, sizeof(s->route.dmac));
	__builtin_memcpy(s->route.smac, row->smac, sizeof(s->route.smac));
	count_egress_shard_stat(EGRESS_SHARD_STAT_DEDICATED);
	return 1;
}

// resolve_egress_ecmp picks the path a packet matching an ECMP sentinel takes,
// and writes it into egress_shard_scratch's route, which usid_egress then
// encapsulates from. The path is chosen by egress_shard_hash over the packet's
// 5-tuple and table_id, so every packet of one flow takes one path. See struct
// egress_ecmp_group_value.
//
// Returns 0 when the route is ready and -1 when the packet must be dropped.
// Not inlined, for the reason resolve_egress_group is not.
static USID_NOINLINE int resolve_egress_ecmp(struct __sk_buff *skb, __u32 table_id, __u32 family, __u32 group_id)
{
	__u32 zero = 0;
	struct egress_shard_scratch_value *s = bpf_map_lookup_elem(&egress_shard_scratch, &zero);

	if (!s)
		return -1;

	struct egress_ecmp_group_value *g = bpf_map_lookup_elem(&egress_ecmp_groups, &group_id);

	if (!g)
		return -1;

	__u32 count = g->count;

	if (count == 0 || count > USID_EGRESS_ECMP_MAX_PATHS)
		return -1;
	if (load_egress_shard_key(skb, &s->key, table_id, (__u8) family, 0, 1))
		return -1;

	__u32 index = egress_shard_hash(&s->key) % count;

	// The mask is the range check; the barrier keeps clang from dropping it.
	USID_BARRIER_VAR(index);
	index &= USID_EGRESS_ECMP_MAX_PATHS - 1;

	__builtin_memcpy(&s->route, &g->paths[index], sizeof(s->route));
	return 0;
}

// listener_public_send sends a listener's translated ICMP error out the public
// uplink, as usid_egress sends a VIP reply. It returns the program's verdict,
// or -1 when this node's uplink is not configured yet, which leaves the error
// to the listener drop.
static USID_ALWAYS_INLINE long listener_public_send(struct __sk_buff *skb, __u64 vrf_key)
{
	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ethhdr *eth = data;

	if ((void *) (eth + 1) > data_end)
		return TC_ACT_SHOT;

	struct public_uplink_value *pu = public_uplink_lookup(skb);

	if (!pu || pu->link_ifindex == 0)
		return -1;
	__builtin_memcpy(eth->h_dest, pu->dmac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, pu->smac, sizeof(eth->h_source));

	if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PUBLIC_SERVICE))
		return TC_ACT_SHOT;

	long redirect_rc = bpf_redirect(pu->link_ifindex, 0);

	if (redirect_rc != TC_ACT_REDIRECT) {
		count_drop(DROP_REASON_PUBLIC_UPLINK_REDIRECT_FAILED);
		return TC_ACT_SHOT;
	}
	count_vrf_forwarded(vrf_key, VRF_DIRECTION_EGRESS, tenant_len(skb));
	return redirect_rc;
}

SEC("tc")
int usid_egress(struct __sk_buff *skb)
{
	count_drop(DROP_REASON_TRACE_ENTRY);

	// Capture before any rewrite, so egress rules see the workload's own
	// addresses. Every exit that hands the packet on is gated by tp_decide
	// with the path that exit implies; in mode off both are no-ops.
	tp_capture(skb, TP_DIR_EGRESS, skb->ifindex, 0);

	if (bpf_skb_pull_data(skb, 0)) {
		count_drop(DROP_REASON_TRACE_PULL_DATA_FAILED);
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC;
	}

	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;

	struct usid_ethhdr *eth = data;

	if ((void *) (eth + 1) > data_end) {
		count_drop(DROP_REASON_TRACE_ETH_BOUNDS_FAILED);
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC;
	}

	// NPTv6 and the VIP substitution are IPv6-only by design. The
	// egress-routing extension below is not: IPv4 VPC prefixes have always
	// egressed over this IPv6-only underlay, so an IPv4 packet still reaches
	// that logic while skipping the two rewrites above. Anything that is
	// neither passes through unmodified.
	__be16 h_proto = eth->h_proto;

	if (h_proto != __builtin_bswap16(USID_ETH_P_IPV6) && h_proto != __builtin_bswap16(USID_ETH_P_IP)) {
		count_drop(DROP_REASON_TRACE_ETHERTYPE_MISMATCH);
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC;
	}

	__u32 ifindex = skb->ifindex;
	struct ifindex_vrf_value *iv = bpf_map_lookup_elem(&ifindex_vrf_table, &ifindex);

	// A listener link whose rows are missing, such as after a map reload,
	// fails closed until galactic-edge registers it again: handing its
	// traffic to the kernel would route it.
	if (!iv) {
		count_drop(DROP_REASON_TRACE_IFINDEX_MISS);
		if (listener_link(ifindex)) {
			count_drop(DROP_REASON_LISTENER_UNMATCHED_EGRESS);
			return TC_ACT_SHOT;
		}
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC; // no attachment registered on this ifindex at all
	}
	count_drop(DROP_REASON_TRACE_IFINDEX_HIT);

	// An edge host link sends only from its own address and its open gates,
	// checked before any rewrite touches the source.
	if (!edge_gate_skb(skb, ifindex, 0, EDGE_GATE_STAT_EGRESS_CLOSED))
		return TC_ACT_SHOT;

	// A workload sends only from the block its attachment owns, checked before
	// any rewrite touches the source.
	if (tenant_src_drops(skb))
		return TC_ACT_SHOT;
	__u64 vrf_key = (iv->block << 12) | iv->argument;
	struct vrf_value *vrf = bpf_map_lookup_elem(&vrf_table, &vrf_key);
	if (!vrf) {
		count_drop(DROP_REASON_TRACE_MISS_VRF);
		if (listener_link(ifindex)) {
			count_drop(DROP_REASON_LISTENER_UNMATCHED_EGRESS);
			return TC_ACT_SHOT;
		}
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC;
	}
	__u32 scratch_key = 0;
	struct service_fib_scratch_value *egress_scratch =
		bpf_map_lookup_elem(&service_fib_scratch, &scratch_key);
	if (!egress_scratch)
		return tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE) ? TC_ACT_SHOT : TC_ACT_UNSPEC;

	__u8 route_family;
	__builtin_memset(egress_scratch->dest_addr, 0, sizeof(egress_scratch->dest_addr));

	// An IPv6 backend's reply to an IPv4 client of an IPv4 VIP, addressed to
	// the client's 64:ff9b:: form, becomes the IPv4 reply the client expects,
	// before anything else looks at it. It then takes the IPv4 branch's VIP
	// reply path. A reply to 64:ff9b::/96 that matches no row is ordinary
	// NAT64 egress and goes on unchanged. A half-translated packet fits
	// neither family, so a failure is dropped.
	//
	// The destination prefix and next header are read through the packet
	// pointer first, so the rest of a tenant's IPv6 traffic pays no helper
	// call for this.
	__u8 siit = 0;
	struct usid_ip6hdr *siit_ip6 = (void *) (eth + 1);

	if (h_proto == __builtin_bswap16(USID_ETH_P_IPV6) && (void *) (siit_ip6 + 1) <= data_end &&
	    (siit_ip6->nexthdr == USID_IPPROTO_TCP || siit_ip6->nexthdr == USID_IPPROTO_UDP) &&
	    usid_is_nat64_wkp(siit_ip6->daddr)) {
		int siit_rc = vip_siit_egress(skb, iv->block, iv->argument);

		if (siit_rc == USID_SIIT_TTL_EXCEEDED) {
			count_claimed_drop(DROP_REASON_VIP_TTL_EXCEEDED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc < 0) {
			count_claimed_drop(DROP_REASON_VIP_XLAT_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
			return TC_ACT_SHOT;
		}
		if (siit_rc == USID_SIIT_TRANSLATED) {
			siit = 1;
			h_proto = __builtin_bswap16(USID_ETH_P_IP);
		}
		data = (void *) (long) skb->data;
		data_end = (void *) (long) skb->data_end;
		eth = data;
		if ((void *) (eth + 1) > data_end)
			return TC_ACT_SHOT;
	}

	if (h_proto == __builtin_bswap16(USID_ETH_P_IPV6)) {
		struct usid_ip6hdr *ip6 = (void *) (eth + 1);

		if ((void *) (ip6 + 1) > data_end)
			return tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE) ? TC_ACT_SHOT : TC_ACT_UNSPEC;

		// A workload's Router Solicitations are answered by the host stack,
		// whose firewall may admit ICMPv6 against one budget for the whole
		// node. Cap each link before the kernel sees them, so a guest that
		// never accepts an advertisement cannot starve every other link's
		// Neighbor Discovery. Only type 133 is limited: Neighbor
		// Solicitations and Advertisements, which address resolution for the
		// gateway depends on, always pass.
		if (ip6->nexthdr == USID_IPPROTO_ICMPV6 && ip6->hop_limit == 255) {
			struct usid_icmp6hdr *rs = (void *) (ip6 + 1);

			if ((void *) (rs + 1) <= data_end && rs->type == USID_ICMPV6_TYPE_RS && rs->code == 0 &&
			    rs_over_limit(ifindex)) {
				count_drop(DROP_REASON_RS_RATE_LIMITED);
				return TC_ACT_SHOT;
			}
		}

		// Multicast and link-local destinations go to the kernel untouched,
		// before the VIP rewrite and NPTv6 as well as egress_route_table. A
		// VIP's client is never link-local, and a link-local packet never
		// leaves the link, so neither rewrite applies. A host-side TCP probe
		// of a backend's VIP port, sourced from the host interface's
		// link-local address, depends on this: its reply leaves from the
		// backend's bound address and port, which the VIP row would
		// otherwise rewrite and send out the fabric uplink.
		//
		// The ::/0 egress route matches these destinations like any other,
		// so without this a pod's Neighbor Discovery for its own default
		// gateway would be redirected toward a NAT66 shard instead of
		// reaching the host-side NDP handling that must answer it. The
		// container's gateway neighbor entry then goes to FAILED and every
		// packet through it dies with a locally synthesized unreachable,
		// never sending anything this program's drop counters could see.
		// The kernel's own routing handles these scopes the same way.
		if (ip6->daddr[0] == 0xFF || (ip6->daddr[0] == 0xFE && (ip6->daddr[1] & 0xC0) == 0x80)) {
			// An Edge public listener's multicast stays within link
			// scope (interface- or link-local, RFC 4291 section 2.7);
			// anything wider would reach the kernel's routing.
			if (ip6->daddr[0] == 0xFF && (ip6->daddr[1] & 0x0F) > 2 && listener_link(ifindex)) {
				count_claimed_drop(DROP_REASON_LISTENER_UNMATCHED_EGRESS, vrf, vrf_key,
						   VRF_DIRECTION_EGRESS);
				return TC_ACT_SHOT;
			}
			count_drop(DROP_REASON_TRACE_MULTICAST_LL_BAIL);
			if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
				return TC_ACT_SHOT;
			return TC_ACT_UNSPEC;
		}

		// The VIP lookup runs before NPTv6, keyed on the backend's own source
		// address, the one its binding registered. A VIP hit replaces the source
		// outright and skips NPTv6; everything else gets NPTv6 as before.
		struct nptv6_value *npt = bpf_map_lookup_elem(&nptv6_table, &vrf_key);
		int vip_hit = 0;

		// An IPv4-mapped source is skipped, as on ingress: no IPv6 VIP's
		// backend has one.
		if ((ip6->nexthdr == USID_IPPROTO_TCP || ip6->nexthdr == USID_IPPROTO_UDP) &&
		    !usid_is_v4_mapped(ip6->saddr)) {
			struct usid_l4ports *ports = (void *) (ip6 + 1);

			if ((void *) (ports + 1) <= data_end) {
				struct vip_xlat_value *vv = lookup_vip_xlat(iv->block, iv->argument, 0,
									    ip6->nexthdr, USID_VIP_XLAT_DIR_EGRESS,
									    ports->source, ip6->saddr);

				if (vv) {
					vip_hit = 1;

					__u32 csum_off = USID_L3_OFFSET + (ip6->nexthdr == USID_IPPROTO_TCP
									     ? sizeof(struct usid_ip6hdr) + USID_TCP_CSUM_OFFSET
									     : sizeof(struct usid_ip6hdr) + USID_UDP_CSUM_OFFSET);
					__u32 addr_off = USID_L3_OFFSET + USID_OFFSETOF(struct usid_ip6hdr, saddr);
					__u32 port_off = USID_L3_OFFSET + (__u32) sizeof(struct usid_ip6hdr) +
							  USID_OFFSETOF(struct usid_l4ports, source);

					// A checksum or store failure here is not this
					// program's packet to drop. Only the rewrite is
					// abandoned; the egress-routing extension below still
					// runs.
					apply_vip_xlat(skb, addr_off, port_off, csum_off, ip6->nexthdr, ip6->saddr,
							ports->source, vv);

					// The store calls invalidate every previously derived
					// packet pointer, so re-derive before reading the
					// destination below.
					data = (void *) (long) skb->data;
					data_end = (void *) (long) skb->data_end;
					eth = data;
					if ((void *) (eth + 1) > data_end)
						return TC_ACT_SHOT;
					ip6 = (void *) (eth + 1);
					if ((void *) (ip6 + 1) > data_end)
						return TC_ACT_SHOT;

					// This packet's source is now a binding's VIP rather
					// than the backend's real address, so it must be
					// redirected out the public uplink immediately and
					// unconditionally, rather than reach the
					// egress_route_table lookup below. In a VRF with NAT66
					// configured, that lookup re-translates an
					// already-correctly-addressed reply through a shard and
					// the client silently discards it.
					//
					// No claimed-drop count on failure here, unlike the
					// egress route redirect path below: this path is
					// expected essentially never to fire, and its drop
					// reason is enough to find it.
					// A DSR backend's SYN-ACK leaves here, and the
					// client's segments then reach the backend
					// encapsulated by the gateway. Clamping it is what
					// keeps those segments small enough for that
					// encapsulation. The reply itself leaves
					// unencapsulated.
					//
					// The fall-through below, for a node whose uplink
					// is not configured yet, reads ip6 again, so both
					// pointers are re-derived.
					if (clamp_tcp_mss(skb, 6, 0))
						return TC_ACT_SHOT;
					data = (void *) (long) skb->data;
					data_end = (void *) (long) skb->data_end;
					eth = data;
					if ((void *) (eth + 1) > data_end)
						return TC_ACT_SHOT;
					ip6 = (void *) (eth + 1);
					if ((void *) (ip6 + 1) > data_end)
						return TC_ACT_SHOT;

					struct public_uplink_value *pu = public_uplink_lookup(skb);

					if (pu && pu->link_ifindex != 0) {
						__builtin_memcpy(eth->h_dest, pu->dmac, sizeof(eth->h_dest));
						__builtin_memcpy(eth->h_source, pu->smac, sizeof(eth->h_source));

						if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PUBLIC_SERVICE))
							return TC_ACT_SHOT;

						long redirect_rc = bpf_redirect(pu->link_ifindex, 0);

						if (redirect_rc != TC_ACT_REDIRECT) {
							count_drop(DROP_REASON_PUBLIC_UPLINK_REDIRECT_FAILED);
							return TC_ACT_SHOT;
						}
						count_vrf_forwarded(vrf_key, VRF_DIRECTION_EGRESS, tenant_len(skb));
						return redirect_rc;
					}
					// public_uplink_table is not configured yet, so this node
					// has not converged. Fall through rather than drop
					// outright: the NAT66 default below may still misroute
					// this reply, which is no worse than before this redirect
					// existed.
				}
			}
		}

		// An Edge public listener sends nothing but replies to its VIPs'
		// clients, and those left through the VIP redirect above. Anything
		// else, including a VIP reply on a node whose uplink is not
		// configured yet and Neighbor Discovery to anything but link scope,
		// is dropped here rather than routed, whatever routes its VRF holds.
		// A listener's own Neighbor Discovery is link-local: its pod's
		// default route is via fe80::1, and the exit above passed it.
		//
		// The one exception is an ICMPv6 error about a VIP flow, such as
		// a Packet Too Big, which leaves from the VIP like a reply
		// (listener_icmp_error).
		if (listener_link(ifindex)) {
			if (ip6->nexthdr == USID_IPPROTO_ICMPV6) {
				int icmp_rc = listener_icmp_error(skb, iv->block, iv->argument, ifindex);

				if (icmp_rc == USID_LISTENER_ICMP_SENT) {
					long sent = listener_public_send(skb, vrf_key);

					if (sent >= 0)
						return sent;
				} else if (icmp_rc == USID_LISTENER_ICMP_TTL_EXCEEDED) {
					count_claimed_drop(DROP_REASON_VIP_TTL_EXCEEDED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
					return TC_ACT_SHOT;
				} else if (icmp_rc == USID_LISTENER_ICMP_FAILED) {
					count_claimed_drop(DROP_REASON_VIP_XLAT_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
					return TC_ACT_SHOT;
				}
			}
			count_claimed_drop(DROP_REASON_LISTENER_UNMATCHED_EGRESS, vrf, vrf_key, VRF_DIRECTION_EGRESS);
			return TC_ACT_SHOT;
		}

		// An ICMPv6 error a backend sends about one of its VIP flows leaves
		// from the VIP too, as a listener's does, or the client could not
		// match it to its socket. That includes the Packet Too Big
		// usid_ingress builds for a VIP flow's packet too big for this
		// interface, which it injects here as though the backend had sent
		// it. Any other error goes on unchanged.
		if (ip6->nexthdr == USID_IPPROTO_ICMPV6) {
			__u8 *icmp_type = (void *) (ip6 + 1);

			if ((void *) (icmp_type + 1) <= data_end && *icmp_type >= USID_ICMPV6_DEST_UNREACH &&
			    *icmp_type <= USID_ICMPV6_PARAM_PROBLEM) {
				int icmp_rc = listener_icmp_error(skb, iv->block, iv->argument, 0);

				if (icmp_rc == USID_LISTENER_ICMP_SENT) {
					long sent = listener_public_send(skb, vrf_key);

					if (sent >= 0)
						return sent;
					count_claimed_drop(DROP_REASON_VIP_XLAT_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
					return TC_ACT_SHOT;
				} else if (icmp_rc == USID_LISTENER_ICMP_TTL_EXCEEDED) {
					count_claimed_drop(DROP_REASON_VIP_TTL_EXCEEDED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
					return TC_ACT_SHOT;
				} else if (icmp_rc == USID_LISTENER_ICMP_FAILED) {
					count_claimed_drop(DROP_REASON_VIP_XLAT_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
					return TC_ACT_SHOT;
				}
				data = (void *) (long) skb->data;
				data_end = (void *) (long) skb->data_end;
				eth = data;
				ip6 = (void *) (eth + 1);
				if ((void *) (ip6 + 1) > data_end)
					return TC_ACT_SHOT;
			}
		}

		if (npt && !vip_hit)
			apply_nptv6(ip6->saddr, npt, 1 /* outbound: ULA -> public */);

		// The multicast and link-local carve-out above only catches Neighbor Discovery by destination
		// scope, but a reply to a solicitation is unicast to whatever address
		// asked, and this VRF's gateways are ULA, not link-local. That reply
		// is exactly the traffic the comment above warns about: neither
		// multicast nor link-local, so it fell through to egress_route_table,
		// and once a route matched -- this node's own connected subnet is
		// ordinary BGP-redistributed content, not a special case to that
		// table -- the packet never reached the host-side NDP handling that
		// must answer it. The container's gateway neighbor entry went to
		// FAILED and every packet through it died with a locally synthesized
		// unreachable.
		//
		// So bail on the message type directly, regardless of destination:
		// Neighbor Discovery (RFC 4861) is host-local signaling between this
		// node and its directly attached guest, never something a route in
		// this table should ever carry.
		if (ip6->nexthdr == USID_IPPROTO_ICMPV6) {
			struct usid_icmp6hdr *icmp6 = (void *) (ip6 + 1);

			if ((void *) (icmp6 + 1) <= data_end &&
			    icmp6->type >= USID_ICMPV6_TYPE_RS && icmp6->type <= USID_ICMPV6_TYPE_REDIRECT) {
				count_drop(DROP_REASON_TRACE_NDP_BAIL);
				if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
					return TC_ACT_SHOT;
				return TC_ACT_UNSPEC;
			}
		}

		route_family = USID_EGRESS_ROUTE_FAMILY_INET6;
		__builtin_memcpy(egress_scratch->dest_addr, ip6->daddr, 16);
	} else {
		struct usid_iphdr *ip4 = (void *) (eth + 1);

		if ((void *) (ip4 + 1) > data_end)
			return tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE) ? TC_ACT_SHOT : TC_ACT_UNSPEC;

		// A reply vip_siit_egress translated to come from an IPv4 VIP, the
		// IPv6 branch's VIP handling for IPv4: it leaves straight out the
		// public uplink, never reaching egress_route_table, whose IPv4
		// entries would encapsulate it toward a NAT64 shard or another node.
		// Its SYN-ACK is clamped to the IPv4 limit less the 20 bytes
		// vip_siit_ingress adds: the client's segments cross the fabric as
		// IPv4, but reach the backend's link as IPv6, where the ingress FIB
		// lookup drops one that no longer fits without a Packet Too Big.
		if (siit) {
			if (clamp_tcp_mss(skb, 4, USID_V6_V4_HDR_DELTA))
				return TC_ACT_SHOT;
			data = (void *) (long) skb->data;
			data_end = (void *) (long) skb->data_end;
			eth = data;
			if ((void *) (eth + 1) > data_end)
				return TC_ACT_SHOT;

			struct public_uplink_value *pu = public_uplink_lookup(skb);

			if (pu && pu->link_ifindex != 0) {
				__builtin_memcpy(eth->h_dest, pu->dmac, sizeof(eth->h_dest));
				__builtin_memcpy(eth->h_source, pu->smac, sizeof(eth->h_source));

				if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PUBLIC_SERVICE))
					return TC_ACT_SHOT;

				long redirect_rc = bpf_redirect(pu->link_ifindex, 0);

				if (redirect_rc != TC_ACT_REDIRECT) {
					count_drop(DROP_REASON_PUBLIC_UPLINK_REDIRECT_FAILED);
					return TC_ACT_SHOT;
				}
				count_vrf_forwarded(vrf_key, VRF_DIRECTION_EGRESS, tenant_len(skb));
				return redirect_rc;
			}
			// Not converged yet, as in the IPv6 branch: fall through.
			ip4 = (void *) (eth + 1);
			if ((void *) (ip4 + 1) > data_end)
				return TC_ACT_SHOT;
		}

		// As in the IPv6 branch: a listener's translated reply that did not
		// leave through the uplink is not routed.
		if (listener_link(ifindex)) {
			count_claimed_drop(DROP_REASON_LISTENER_UNMATCHED_EGRESS, vrf, vrf_key, VRF_DIRECTION_EGRESS);
			return TC_ACT_SHOT;
		}

		route_family = USID_EGRESS_ROUTE_FAMILY_INET4;
		__builtin_memcpy(egress_scratch->dest_addr, ip4->daddr, sizeof(ip4->daddr));
	}

	union egress_lookup_key *lookup_key = (void *) egress_scratch;

	__builtin_memset(lookup_key, 0, sizeof(*lookup_key));
	lookup_key->route.table_id = vrf->vrf_table_id;
	lookup_key->route.family = route_family;
	__builtin_memcpy(lookup_key->route.addr, egress_scratch->dest_addr, sizeof(lookup_key->route.addr));
	lookup_key->route.prefixlen =
		8 * (sizeof(lookup_key->route.table_id) + sizeof(lookup_key->route.family)) +
		(route_family == USID_EGRESS_ROUTE_FAMILY_INET6 ? 128 : 32);

	struct egress_route_value *rv = bpf_map_lookup_elem(&egress_route_table, &lookup_key->route);

	if (!rv) {
		count_drop(DROP_REASON_TRACE_MISS_ROUTE);
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC; // no configured route for this destination -- defer to the kernel (still-installed netlink route during migration, or genuinely none)
	}

	// A local pass-through entry: it exists only to out-match a shorter default
	// through the trie, not to be encapsulated toward. Defer to the kernel like
	// a genuine miss, before touching node_src_addr_table or doing any encap
	// work.
	//
	// Every pass-through prefix is a guest prefix or gateway address of a
	// workload attachment, or the address or an open prefix of an edge
	// attachment, in this same Linux VRF, and this node keeps one VRF, and one
	// vrf_table row, per VPC. So a packet for anything but this attachment's
	// own gateway is another attachment's on this node: it leaves the sender's
	// VRF and arrives in the receiver's, which is the same row, and no other
	// program sees it, usid_ingress included. It is counted here once in each
	// direction, as handed to the kernel for delivery.
	int dedicated = 0;

	// An ordered-mode class route already rewritten to this node's own shard
	// is a pass-through entry too, but a workload that holds a dedicated-egress
	// rule does not go where it points: its row names the shard, and the
	// advertisement uses that one. A row naming this node's own shard leaves
	// the packet on the pass-through route below; any other row turns it into
	// an encapsulated packet, which carries on from here exactly as one placed
	// from a group does, so the traffic policy decides on the row's shard.
	// Everything else on the route is unchanged. IPv6 only, as below.
	// A row naming the local shard is NAT traffic as well: it stays on the
	// pass-through route, but the traffic policy judges it as PublicNAT, as it
	// does the same workload placed on the local shard through a group.
	int dedicated_local = 0;

	if (route_family == USID_EGRESS_ROUTE_FAMILY_INET6 && is_local_class_route(rv)) {
		int placed_local = resolve_dedicated_route(skb, vrf->vrf_table_id, rv,
							   ((__u32) rv->sid[8] << 8) | rv->sid[9]);

		if (placed_local == 1) {
			__u32 local_dedicated_key = 0;
			struct egress_shard_scratch_value *local_dedicated =
				bpf_map_lookup_elem(&egress_shard_scratch, &local_dedicated_key);

			if (!local_dedicated)
				return TC_ACT_SHOT;
			asm volatile("" : "+r"(local_dedicated));
			rv = &local_dedicated->route;
			dedicated = 1;
		} else if (placed_local == 2) {
			dedicated_local = 1;
		}
	}

	if (rv->link_ifindex == 0) {
		count_drop(DROP_REASON_TRACE_PASSTHROUGH_ENTRY);
		if (!is_own_gateway(ifindex, route_family)) {
			__u64 len = tenant_len(skb);

			count_vrf_forwarded(vrf_key, VRF_DIRECTION_EGRESS, len);
			count_vrf_forwarded(vrf_key, VRF_DIRECTION_INGRESS, len);
		}
		if (tp_decide(skb->ifindex, TP_DIR_EGRESS, dedicated_local ? TP_PATH_PUBLIC_NAT : TP_PATH_PRIVATE))
			return TC_ACT_SHOT;
		return TC_ACT_UNSPEC;
	}

	// node_src_addr_table is an array, not a hash: its single slot always exists
	// from map creation, pre-zeroed, so a lookup on an in-range index can never
	// signal "not configured yet" the way a hash miss can. An all-zero address
	// is never a legitimate value here, following the same unspecified-address
	// convention the Go route installers use, so it is checked explicitly below
	// as this map's not-configured signal.
	__u32 src_key = 0;
	__u8 *src = bpf_map_lookup_elem(&node_src_addr_table, &src_key);

	// A dedicated row names a NAT shard whatever its locator's sync state, as
	// a shard group sentinel does, so a packet placed from the local class
	// route is PublicNAT too. Classifying it by the row's locator would read
	// as unknown before tp_nat_locator_table syncs, and as private when the
	// shard's locator is missing from it.
	__u32 route_path = dedicated ? TP_PATH_PUBLIC_NAT : tp_route_path(rv);

	if (!src)
		return tp_decide(skb->ifindex, TP_DIR_EGRESS, route_path) ? TC_ACT_SHOT : TC_ACT_UNSPEC; // array map, so this is unreachable in practice -- kept as a defensive null check anyway

	__u8 src_or = 0;

#pragma unroll
	for (int i = 0; i < 16; i++)
		src_or |= src[i];

	if (src_or == 0)
		return tp_decide(skb->ifindex, TP_DIR_EGRESS, route_path) ? TC_ACT_SHOT : TC_ACT_UNSPEC; // this node's own source SID isn't registered yet -- fail open rather than encapsulate with an all-zero source

	// The packet is about to be encapsulated, toward a shard group or a
	// single SID. Decide before the group moves a pin or the MSS is clamped.
	if (tp_decide(skb->ifindex, TP_DIR_EGRESS, route_path))
		return TC_ACT_SHOT;

	// A shard group sentinel: pick this packet's shard and carry on from the
	// route resolve_egress_group built, exactly as from an ordinary entry.
	// Placed after the fail-open checks so a packet that is not going to be
	// encapsulated neither moves a pin nor counts toward a shard's share.
	// The dedicated placement of the local class route does not keep that
	// invariant: it runs before the pass-through block, so a packet whose node
	// source address is missing or zero can count as dedicated and then fall
	// open to the local route. A dedicated row holds no pin, and the count is
	// only a statistic, so this is accepted.
	// A workload that holds a dedicated-egress rule goes to its own shard
	// whatever the group or the ordered route would pick. IPv6 only: the
	// workload's block is an IPv6 prefix, and its IPv4 exits go through NAT64.
	// Already placed above when its route was the local class route.
	if (!dedicated && route_family == USID_EGRESS_ROUTE_FAMILY_INET6 &&
	    rv->link_ifindex != USID_EGRESS_ECMP_SENTINEL)
		dedicated = resolve_dedicated_route(skb, vrf->vrf_table_id, rv,
						    ((__u32) rv->sid[8] << 8) | rv->sid[9]);

	if (dedicated == 2) {
		// The workload's shard is this node's own: as for a group member
		// that is both LOCAL and ALIVE, no encapsulation.
		skb->cb[0] = USID_CB_LOCAL_SHARD;
		skb->cb[1] = vrf->vrf_table_id;
		return TC_ACT_UNSPEC;
	}

	if (dedicated) {
		__u32 dedicated_scratch_key = 0;
		struct egress_shard_scratch_value *dedicated_scratch =
			bpf_map_lookup_elem(&egress_shard_scratch, &dedicated_scratch_key);

		if (!dedicated_scratch)
			return TC_ACT_SHOT;
		asm volatile("" : "+r"(dedicated_scratch));
		rv = &dedicated_scratch->route;
	} else if (rv->link_ifindex == USID_EGRESS_GROUP_SENTINEL) {
		__u32 group_id;

		__builtin_memcpy(&group_id, rv->sid, sizeof(group_id));
		__u32 function_argument = ((__u32) rv->sid[8] << 8) | rv->sid[9];

		int placed = resolve_egress_group(skb, vrf->vrf_table_id, route_family, group_id, function_argument);

		if (placed < 0)
			return TC_ACT_SHOT;
		if (placed > 0) {
			// This node's own shard: no encapsulation. The Local module's
			// tc program, next on this ingress, sends the packet into the
			// VPC's service-internal veth pair. The egress decision above
			// already ran on the route's path.
			skb->cb[0] = USID_CB_LOCAL_SHARD;
			skb->cb[1] = vrf->vrf_table_id;
			return TC_ACT_UNSPEC;
		}

		__u32 shard_scratch_key = 0;
		struct egress_shard_scratch_value *shard_scratch =
			bpf_map_lookup_elem(&egress_shard_scratch, &shard_scratch_key);

		if (!shard_scratch)
			return TC_ACT_SHOT;
		// Keep field-pointer arithmetic after the verifier-visible null check.
		asm volatile("" : "+r"(shard_scratch));
		rv = &shard_scratch->route;
	} else if (rv->link_ifindex == USID_EGRESS_ECMP_SENTINEL) {
		// An ECMP group: pick this flow's path, then carry on from it as
		// from an ordinary entry, as for a shard group above.
		__u32 ecmp_group;

		__builtin_memcpy(&ecmp_group, rv->sid, sizeof(ecmp_group));
		if (resolve_egress_ecmp(skb, vrf->vrf_table_id, route_family, ecmp_group)) {
			count_drop(DROP_REASON_EGRESS_ECMP_GROUP_MISSING);
			return TC_ACT_SHOT;
		}

		__u32 ecmp_scratch_key = 0;
		struct egress_shard_scratch_value *ecmp_scratch =
			bpf_map_lookup_elem(&egress_shard_scratch, &ecmp_scratch_key);

		if (!ecmp_scratch)
			return TC_ACT_SHOT;
		asm volatile("" : "+r"(ecmp_scratch));
		rv = &ecmp_scratch->route;
	}

	// Clamp the MSS of a SYN about to be encapsulated: past the last fail-open
	// check above, so only traffic that really crosses the fabric is clamped,
	// and before the header push below, which re-derives every packet pointer
	// it uses. A connection between two pods on this node never reaches here
	// and keeps its full MSS.
	//
	// A failed rewrite after the checksum update leaves a packet whose checksum
	// is wrong, so it is dropped rather than sent, and counted with the encap
	// failure it is part of. mss_clamp_stats records which it was.
	if (clamp_tcp_mss(skb, route_family == USID_EGRESS_ROUTE_FAMILY_INET6 ? 6 : 4, 0)) {
		count_claimed_drop(DROP_REASON_EGRESS_ROUTE_ENCAP_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
		return TC_ACT_SHOT;
	}

	// A packet too big to cross the fabric once encapsulated is answered with
	// a Packet Too Big or Fragmentation Needed rather than sent to be dropped
	// by the uplink. One that gets no error is counted as fib_frag_needed, the
	// drop the same packet would meet at a FIB lookup. pmtu_stats records
	// which outcome it was.
	int pmtu = send_too_big(skb, route_family == USID_EGRESS_ROUTE_FAMILY_INET6 ? 6 : 4, vrf_key, 0);

	if (pmtu == PMTU_SENT)
		return TC_ACT_REDIRECT;
	if (pmtu == PMTU_DROPPED) {
		count_claimed_drop(DROP_REASON_FIB_FRAG_NEEDED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
		return TC_ACT_SHOT;
	}

	// Complete the stored base into this tenant's SID by writing the Argument
	// into bits 69-80, the same field usid_ingress reads back out of an
	// arriving packet's destination in step 5 above and the same layout
	// uformat.Encode writes Go-side. The base carries zeros there, so this is
	// the one field that makes the source a SID some node will decapsulate
	// into a VRF rather than a bare locator address.
	//
	// Spliced here rather than stored per VRF because the Argument is already
	// in hand: ifindex_vrf_table resolved it at the top of this program from
	// the attachment this packet arrived on. Copied to the stack first --
	// src points into a shared map value, and two CPUs completing two
	// tenants' SIDs in place would hand each other the wrong VRF.
	__builtin_memcpy(egress_scratch->source_addr, src, sizeof(egress_scratch->source_addr));
	egress_scratch->source_addr[8] =
		(__u8) ((egress_scratch->source_addr[8] & 0xF0) | ((iv->argument >> 8) & 0x0F));
	egress_scratch->source_addr[9] = (__u8) (iv->argument & 0xFF);

	// Push room for a new outer IPv6 header. A positive length difference grows
	// room, the ingress strip being the same call with a negative one, and the
	// MAC-anchored mode keeps the Ethernet header at the front and opens the
	// space directly after it, where the outer header belongs.
	//
	// The room is declared an outer IPv6 tunnel header. A guest behind a tap
	// with offloads hands over TCP super-segments many MSS long, and only a
	// tunnel-marked GSO packet can be segmented once it reaches the uplink;
	// an unmarked one is dropped there, leaving the connection to crawl along
	// on single-segment retransmissions. The kernel refuses the flag for a
	// packet already marked encapsulated, which keeps the unmarked push.
	__s32 outer_len = (__s32) sizeof(struct usid_ip6hdr);
	__u32 flow_label = outer_flow_label(skb);

	if (bpf_skb_adjust_room(skb, outer_len, BPF_ADJ_ROOM_MAC, USID_BPF_F_ADJ_ROOM_ENCAP_L3_IPV6) &&
	    bpf_skb_adjust_room(skb, outer_len, BPF_ADJ_ROOM_MAC, 0)) {
		count_claimed_drop(DROP_REASON_EGRESS_ROUTE_ENCAP_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
		return TC_ACT_SHOT;
	}
	count_drop(DROP_REASON_TRACE_ADJUST_ROOM_OK);

	data = (void *) (long) skb->data;
	data_end = (void *) (long) skb->data_end;

	struct usid_ethhdr *new_eth = data;

	if ((void *) (new_eth + 1) > data_end) {
		count_claimed_drop(DROP_REASON_EGRESS_ROUTE_ENCAP_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
		return TC_ACT_SHOT;
	}

	struct usid_ip6hdr *outer = (void *) (new_eth + 1);

	if ((void *) (outer + 1) > data_end) {
		count_claimed_drop(DROP_REASON_EGRESS_ROUTE_ENCAP_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
		return TC_ACT_SHOT;
	}

	write_outer_vtc_flow(outer->vtc_flow, flow_label);
	// skb->len is now the full grown frame, Ethernet plus new outer header plus
	// the original inner packet, so the payload length this header must carry
	// is that minus the Ethernet and outer-header bytes just added.
	__u16 inner_len = (__u16) (skb->len - (__u32) sizeof(struct usid_ethhdr) - (__u32) sizeof(struct usid_ip6hdr));

	outer->payload_len = __builtin_bswap16(inner_len);
	outer->nexthdr = (route_family == USID_EGRESS_ROUTE_FAMILY_INET6) ? USID_IPPROTO_IPV6 : USID_IPPROTO_IPIP;
	outer->hop_limit = USID_EGRESS_HOP_LIMIT;
	__builtin_memcpy(outer->saddr, egress_scratch->source_addr, 16);
	__builtin_memcpy(outer->daddr, rv->sid, 16);
	new_eth->h_proto = __builtin_bswap16(USID_ETH_P_IPV6);

	// The L2 addresses and the egress interface come straight from the matched
	// entry, resolved once by the Go control plane at registration time rather
	// than by a FIB lookup here. That is a deliberate departure from
	// usid_ingress's step 8, which does call one per packet: from this
	// program's attach point, the tenant's VRF-enslaved veth, the lookup
	// unconditionally blackholes a main-table destination that resolves fine
	// outside BPF. Every combination of the direct and table-ID flags, and of
	// skb->ifindex against a neutral non-enslaved index, blackholes
	// identically. That is the kernel's VRF and l3mdev isolation boundary
	// asserting itself against the attaching skb's real device, not a parameter
	// bug. usid_ingress never hits it because its attach point was never
	// VRF-enslaved.
	__builtin_memcpy(new_eth->h_dest, rv->dmac, sizeof(new_eth->h_dest));
	__builtin_memcpy(new_eth->h_source, rv->smac, sizeof(new_eth->h_source));

	// Same-namespace redirect: this program's attach point and the resolved
	// uplink both live in the host namespace, unlike usid_ingress's veth branch,
	// which crosses into a different one and needs the peer helper for exactly
	// that reason.
	count_drop(DROP_REASON_TRACE_REACHED_REDIRECT);
	long redirect_rc = bpf_redirect(rv->link_ifindex, 0);

	if (redirect_rc != TC_ACT_REDIRECT) {
		count_claimed_drop(DROP_REASON_EGRESS_ROUTE_REDIRECT_FAILED, vrf, vrf_key, VRF_DIRECTION_EGRESS);
		return TC_ACT_SHOT;
	}

	count_drop(DROP_REASON_TRACE_REDIRECT_OK);
	// From skb->len rather than inner_len, whose 16 bits cannot hold a BIG TCP
	// GSO packet's length.
	count_vrf_forwarded(vrf_key, VRF_DIRECTION_EGRESS,
			    skb->len - sizeof(struct usid_ethhdr) - sizeof(struct usid_ip6hdr));
	return redirect_rc;
}

static USID_ALWAYS_INLINE int host_only_port_listed(const struct host_only_ports_value *v, __be16 port)
{
	__u16 p = __builtin_bswap16(port);

	return p && (v->tcp[0] == p || v->tcp[1] == p || v->tcp[2] == p || v->tcp[3] == p);
}

// host_only_port_drop reports whether skb, about to be transmitted to ifindex's
// guest, is TCP for one of that attachment's host-only ports and not addressed
// to the guest's link-local address. A non-first fragment carries no ports and
// passes, since its first fragment is judged. An IPv6 header chain it cannot
// follow to the transport header is refused rather than guessed.
static USID_ALWAYS_INLINE int host_only_port_drop(struct __sk_buff *skb, __u32 ifindex)
{
	struct host_only_ports_value *v = bpf_map_lookup_elem(&host_only_port_table, &ifindex);

	if (!v)
		return 0;
	__be16 proto;

	if (bpf_skb_load_bytes(skb, 12, &proto, sizeof(proto)))
		return 0;
	__be16 port;

	if (proto == __builtin_bswap16(USID_ETH_P_IP)) {
		struct usid_iphdr ip4;

		if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip4, sizeof(ip4)))
			return 1;
		if (ip4.protocol != USID_IPPROTO_TCP || (__builtin_bswap16(ip4.frag_off) & 0x1fff))
			return 0;
		__u32 off = USID_L3_OFFSET + ((__u32) (ip4.ver_ihl & 0x0f)) * 4;

		if (bpf_skb_load_bytes(skb, off + 2, &port, sizeof(port)))
			return 1;
		return host_only_port_listed(v, port);
	}
	if (proto != __builtin_bswap16(USID_ETH_P_IPV6))
		return 0;
	struct usid_ip6hdr ip6;

	if (bpf_skb_load_bytes(skb, USID_L3_OFFSET, &ip6, sizeof(ip6)))
		return 1;
	if (edge_addr_on_link(ip6.daddr))
		return 0;
	__u32 off = USID_L3_OFFSET + sizeof(ip6);
	__u8 next = ip6.nexthdr;

	for (int i = 0; i < TP_IPV6_MAX_EXT_HEADERS; i++) {
		__u8 ext[4];

		if (next == USID_IPPROTO_FRAGMENT) {
			if (bpf_skb_load_bytes(skb, off, ext, sizeof(ext)))
				return 1;
			if (((((__u16) ext[2]) << 8) | ext[3]) & 0xfff8)
				return 0;
			next = ext[0];
			off += 8;
			continue;
		}
		if (next != USID_IPPROTO_HOPOPTS && next != USID_IPPROTO_DSTOPTS && next != USID_IPPROTO_ROUTING)
			break;
		if (bpf_skb_load_bytes(skb, off, ext, sizeof(ext)))
			return 1;
		off += ((__u32) ext[1] + 1) * 8;
		next = ext[0];
	}
	switch (next) {
	case USID_IPPROTO_HOPOPTS:
	case USID_IPPROTO_DSTOPTS:
	case USID_IPPROTO_ROUTING:
	case USID_IPPROTO_FRAGMENT:
	case USID_IPPROTO_AH:
		return 1;
	case USID_IPPROTO_TCP:
		if (bpf_skb_load_bytes(skb, off + 2, &port, sizeof(port)))
			return 1;
		return host_only_port_listed(v, port);
	}
	return 0;
}

// tp_ingress_decided reports whether skb is a packet usid_ingress decided:
// it carries mark and arrived the way usid_ingress sends it, received on an
// interface Galactic does not manage and redirected here. The mark alone is
// not enough, since any sender with CAP_NET_ADMIN can set it through SO_MARK
// or netfilter. A packet the host originates has no ingress interface, and
// one the host forwards from a managed interface was never seen by
// usid_ingress, so both are decided here whatever mark they carry.
static USID_ALWAYS_INLINE int tp_ingress_decided(struct __sk_buff *skb, __u32 mark)
{
	if (!mark || (skb->mark & mark) != mark)
		return 0;
	__u32 iif = skb->ingress_ifindex;

	if (!iif || iif == skb->ifindex)
		return 0;
	return !bpf_map_lookup_elem(&tp_iface_table, &iif);
}

// tp_deliver is a managed interface's ingress traffic policy check, and an
// edge host link's forwarding gate, for everything the host transmits to it: same-node delivery through the kernel
// VRF, local private service delivery, a Packet Too Big usid_egress sends
// back, host-generated traffic, and the ingress sidecar. Attached at the
// host-side interface's tc egress. A packet usid_ingress already decided
// carries its mark and is passed once, with the mark cleared; any other
// packet is decided here, whatever mark it carries.
SEC("tc")
int tp_deliver(struct __sk_buff *skb)
{
	if (host_only_port_drop(skb, skb->ifindex)) {
		__u32 zero = 0;
		__u64 *drops = bpf_map_lookup_elem(&host_only_port_drops, &zero);

		if (drops)
			*drops += 1;
		return TC_ACT_SHOT;
	}
	__u32 edge_ifindex = skb->ifindex;
	struct edge_link_value *edge_link = bpf_map_lookup_elem(&edge_link_table, &edge_ifindex);

	if (edge_link) {
		if (bpf_skb_pull_data(skb, sizeof(struct usid_ethhdr) + sizeof(struct usid_ip6hdr)))
			return TC_ACT_SHOT;
		if (!edge_gate_skb(skb, edge_ifindex, 1, EDGE_GATE_STAT_DELIVER_CLOSED))
			return TC_ACT_SHOT;
	}

	__u32 mark = tp_ingress_mark();

	if (tp_ingress_decided(skb, mark)) {
		skb->mark &= ~mark;
		return TC_ACT_UNSPEC;
	}
	tp_capture(skb, TP_DIR_INGRESS, skb->ifindex, 0);
	return tp_decide(skb->ifindex, TP_DIR_INGRESS, TP_PATH_PRIVATE) ? TC_ACT_SHOT : TC_ACT_UNSPEC;
}

SEC("tc")
int usid_service_egress(struct __sk_buff *skb)
{
	if (bpf_skb_pull_data(skb, 0))
		goto legacy;

	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	struct usid_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		goto legacy;

	__be16 h_proto = eth->h_proto;
	if (h_proto != __builtin_bswap16(USID_ETH_P_IPV6) &&
	    h_proto != __builtin_bswap16(USID_ETH_P_IP))
		goto legacy;

	tp_capture(skb, TP_DIR_EGRESS, skb->ifindex, 0);
	long service_rc = service_path(skb, h_proto, skb->ifindex);
	if (service_rc != TC_ACT_UNSPEC)
		return service_rc;

legacy:
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
