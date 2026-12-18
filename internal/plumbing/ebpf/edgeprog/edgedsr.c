//go:build ignore

// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// edgedsr.c implements the XDP ingress datapath for the edge gateway's Maglev
// direct-server-return load balancer, for IPv6 and IPv4 VIPs. Plain TCP and
// UDP; IPv6 without extension headers, IPv4 with or without options.
//
// A second program, edge_return, carries the other half of the same connection
// on a node that also routes for the compute tier; see its own comment further
// down.
//
// It does no address or port rewriting at all. It picks a backend by consistent
// hashing on the client's own address and port, then pushes an SRv6 outer
// header addressed to that backend's worker node; the original packet travels
// inside unmodified. A backend on this node itself is handed to Worker's Local
// module instead, again unmodified (step 6). The backend answers the client directly, so reply traffic
// never re-enters this program. That has three consequences:
//
//   - No connection table. The same hash table produces the same backend for
//     the same flow on every packet, with no state.
//   - No return or decap branch, since this node never sees replies.
//   - No port allocation and no checksum touch anywhere in this file, the
//     packet's own checksum already being correct for its unmodified content.
//
// Packet path:
//
//  1. Parse the outer Ethernet and IP header, bounds-checked. Neither IPv6 nor
//     a well-formed IPv4 header, or unparseable: unclaimed. Every unclaimed packet goes on to the later
//     slots of the node's XDP dispatcher (dispatch_next), and past the last
//     one, or with no dispatcher, XDP_PASS to the kernel stack.
//  2. Parse the L4 header, TCP or UDP only. Only the ports are read, and
//     nothing is ever rewritten.
//  3. Match (proto, destination port, destination address) against vip_table. A
//     VIP is globally unique by construction, so no tenant dimension is needed.
//     An IPv4 address is keyed in its IPv4-mapped form (::ffff:a.b.c.d), which
//     no IPv6 VIP can take, so the two families share every map without
//     colliding. No match: unclaimed. An IPv4 fragment to a VIP address is a
//     counted drop instead: a later fragment carries no ports to hash, so the
//     fragments of one packet would reach different backends. That drop
//     covers every port on the address and is counted only in drop_reasons,
//     since a fragment's port, and so its rule, is unknown.
//  4. Claimed past this point. Bump vip_stats_table's counters, creating the
//     row on first match. Stats live in their own map so a control-plane
//     read-modify-write can never race these per-packet increments.
//  5. An empty backend list is a counted drop. Otherwise hash the client's
//     address, with its port or protocol as the rule's affinity selects, and
//     index the precomputed Maglev table to get a backend.
//     Every gateway node computes the same index for the same flow from the
//     same inputs, which is what makes this safe under anycast: a flow landing
//     on a different node mid-connection still resolves to the same backend.
//  6. Look the backend's uSID up in edge_local_table, after the selection
//     above so every node still picks the same backend. A row means the
//     backend runs on this node behind Worker's Local local.tap handoff:
//     write GLM2 metadata (localprog/local_meta.h) naming its TAP and uSID
//     and return XDP_PASS. That verdict is final, the dispatcher never runs
//     a later slot after it, and Worker's local_rx, at the receiving
//     device's tc ingress, checks the uSID, translates the VIP and delivers
//     to the TAP. A row whose TAP is 0, a handoff not Ready, is a counted
//     drop: a Local backend is never encapsulated. No row: step 7.
//  7. Push a fresh 40-byte outer IPv6 header, Next Header 41 for an IPv6
//     packet and 4 for an IPv4 one, addressed to that backend's
//     worker-node uSID, sourced from this node's encap_config_table entry,
//     which is simply this node's SRv6-reachable address and is never compared
//     against anything on a receive path. Resolve the L2 next hop, and leave
//     over the interface that resolution chose: XDP_TX where that is the
//     ingress interface, bpf_redirect and XDP_REDIRECT where it is not. The
//     two differ on every gateway that reaches its clients and its compute
//     nodes over different links, which is this role's normal shape.
//     Where the next hop has no neighbor entry, the encapsulated packet goes
//     to the kernel instead, which resolves the neighbor and forwards it;
//     see push_outer_header.
//  8. A packet the route refuses for size, too big once the outer header is
//     on, is answered with an ICMPv6 Packet Too Big, or for an IPv4 packet
//     with Don't Fragment set an ICMPv4 Fragmentation Needed, to the client
//     instead of vanishing; see send_too_big6 and send_frag_needed4.
//  8. An ICMP error addressed to a VIP, from a router on the way to a client,
//     is about a backend's reply and is sent unmodified to that backend, found
//     from the reply the error quotes; see edge_lb_icmp6_error. Other ICMP is
//     unclaimed, as in step 1.
//
// The verifier's bounds-narrowing behavior described at EDGE_BARRIER_VAR
// applies to the backend-index lookup below, a plain byte read from a map
// rather than an expression the verifier can bound.
#include <linux/bpf.h>

// __u8/__u16/__u32/__u64/__s16/__s32/__be16/__be32 all come transitively
// from <linux/bpf.h> -> <linux/types.h> -> <asm-generic/int-ll64.h>.

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define EDGE_ALWAYS_INLINE inline __attribute__((always_inline))

// EDGE_BARRIER_VAR forces the compiler to treat var as opaque immediately
// before a bounds-narrowing operation on it, so that operation survives
// dead-code elimination even where clang can prove the narrowing redundant.
#define EDGE_BARRIER_VAR(var) asm volatile("" : "=r"(var) : "0"(var))

// ---------------------------------------------------------------------
// BPF helper function declarations.
// ---------------------------------------------------------------------

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
				    __u64 flags) = (void *) BPF_FUNC_map_update_elem;
static long (*bpf_xdp_adjust_head)(void *ctx, int delta) = (void *) BPF_FUNC_xdp_adjust_head;
static long (*bpf_xdp_adjust_meta)(void *ctx, int delta) = (void *) BPF_FUNC_xdp_adjust_meta;
static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params, __s32 plen,
			       __u32 flags) = (void *) BPF_FUNC_fib_lookup;
static __u64 (*bpf_ktime_get_ns)(void) = (void *) BPF_FUNC_ktime_get_ns;
static long (*bpf_xdp_adjust_tail)(void *ctx, int delta) = (void *) BPF_FUNC_xdp_adjust_tail;
static __s64 (*bpf_csum_diff)(__be32 *from, __u32 from_size, __be32 *to, __u32 to_size,
			       __wsum seed) = (void *) BPF_FUNC_csum_diff;
// bpf_redirect, not bpf_redirect_peer: the latter is TC-only, and every egress
// interface here is in this node's own namespace anyway.
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *) BPF_FUNC_redirect;
// edge_return_neigh's two, TC-only: see that program.
static long (*bpf_redirect_neigh)(__u32 ifindex, struct bpf_redir_neigh *params, int plen,
				  __u64 flags) = (void *) BPF_FUNC_redirect_neigh;
static long (*bpf_skb_pull_data)(struct __sk_buff *skb, __u32 len) = (void *) BPF_FUNC_skb_pull_data;

// ---------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------

#define EDGE_AF_INET 2
#define EDGE_AF_INET6 10
#define EDGE_ETH_P_IP 0x0800
#define EDGE_ETH_P_IPV6 0x86DD
#define EDGE_ETH_P_8021Q 0x8100
#define EDGE_VLAN_HLEN 4
#define EDGE_IPPROTO_ICMP 1
#define EDGE_IPPROTO_IPIP 4 // the pushed outer header's Next Header for an IPv4 packet
#define EDGE_IPPROTO_TCP 6
#define EDGE_IPPROTO_UDP 17
#define EDGE_IPPROTO_IPV6 41 // the pushed outer header's Next Header for an IPv6 packet
#define EDGE_IPPROTO_ICMPV6 58
#define EDGE_ICMPV6_DEST_UNREACH 1
#define EDGE_ICMPV6_PACKET_TOO_BIG 2
#define EDGE_ICMPV6_TIME_EXCEEDED 3
#define EDGE_ICMP_TIME_EXCEEDED 11

// EDGE_ICMP_HDR_LEN is an ICMP or ICMPv6 error's fixed header: type, code,
// checksum and four bytes the type defines. The quoted packet follows it.
#define EDGE_ICMP_HDR_LEN 8

// EDGE_IP6HDR_LEN is the IPv6 fixed header size, and also exactly what
// push_outer_header adds to every packet.
#define EDGE_IP6HDR_LEN 40

// EDGE_FRAG_QUOTE6 is how much of the offending packet a Packet Too Big quotes:
// its IPv6 header and first 8 transport bytes, all a sender's stack matches an
// error on.
#define EDGE_FRAG_QUOTE6 (EDGE_IP6HDR_LEN + 8)

// EDGE_IP4HDR_LEN is the IPv4 header without options. A Fragmentation Needed
// quotes it and the first 8 transport bytes, so it is sent only for a packet
// without options; see send_frag_needed4.
#define EDGE_IP4HDR_LEN 20
#define EDGE_FRAG_QUOTE4 (EDGE_IP4HDR_LEN + 8)
#define EDGE_ICMP_DEST_UNREACH 3
#define EDGE_ICMP_FRAG_NEEDED 4

// EDGE_IPV4_MIN_MTU is the smallest MTU an IPv4 host must accept (RFC 791). A
// Fragmentation Needed reporting less is never sent.
#define EDGE_IPV4_MIN_MTU 68

// IPv4 frag_off bits, host order: Don't Fragment, More Fragments and the
// offset. A packet with More Fragments or a non-zero offset is a fragment.
#define EDGE_IP_DF 0x4000
#define EDGE_IP_FRAGMENT 0x3fff
#define EDGE_IP_OFFSET 0x1fff

// EDGE_IPV6_MIN_MTU is the smallest MTU an IPv6 sender ever uses (RFC 8200
// section 5). A Packet Too Big reporting less cannot help: the sender keeps
// sending 1280-byte packets, still too big once encapsulated.
#define EDGE_IPV6_MIN_MTU 1280

// The Packet Too Big this program sends is limited by one token bucket per CPU:
// EDGE_ICMP_RATE messages a second with a burst of EDGE_ICMP_BURST, the same
// limits the egress shard uses. See icmp_rate_bucket.
#define EDGE_ICMP_RATE 1000
#define EDGE_ICMP_BURST 100
#define EDGE_ICMP_COST_NS (1000000000ULL / EDGE_ICMP_RATE)

// EDGE_MAX_BACKENDS matches the CRD's own maximum backend count. It must stay a
// power of two for the masking below to be equivalent to a range check.
#define EDGE_MAX_BACKENDS 64

// EDGE_MAGLEV_TABLE_SIZE is the per-VIP Maglev lookup table size, mirrored here
// as a flat backend-index array.
//
// The Maglev paper recommends at least 100 times the backend count for its
// disruption bound to hold with wide margin, which at this backend cap would be
// 6400 or more. That figure is for a single datacenter-wide table; this is per
// VIP, so 1021, prime and roughly 16 times the backend cap, keeps each row's
// memory cost near 3KB while still bounding disruption meaningfully. Revisit if
// a deployment's measured disruption on backend-set changes needs tighter.
#define EDGE_MAGLEV_TABLE_SIZE 1021

// EDGE_AFFINITY_* are vip_value.affinity's values, selecting what flow_hash
// hashes besides the client's address. Zero is the default, so a value whose
// affinity byte the control plane left zero hashes by address and port.
#define EDGE_AFFINITY_NONE 0 // address and source port
#define EDGE_AFFINITY_CLIENT_IP 1 // address only
#define EDGE_AFFINITY_CLIENT_IP_PROTO 2 // address and L4 protocol

// ---------------------------------------------------------------------
// Minimal, self-contained header structs, byte-exact to the wire formats, with
// one external header dependency.
// ---------------------------------------------------------------------

struct edge_ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__be16 h_proto;
} __attribute__((packed));

struct edge_ip6hdr {
	__u8 vtc_flow[4];
	__be16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
} __attribute__((packed));

// struct edge_iphdr is the fixed part of an IPv4 header. Options, when
// ver_ihl says there are any, follow it and are carried unchanged.
struct edge_iphdr {
	__u8 ver_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__be16 check;
	__u8 saddr[4];
	__u8 daddr[4];
} __attribute__((packed));

// Only the ports are ever read, and TCP and UDP place them at the same offset,
// so one shared struct covers both.
struct edge_l4ports {
	__be16 source;
	__be16 dest;
} __attribute__((packed));

// ---------------------------------------------------------------------
// Map key/value types.
// ---------------------------------------------------------------------

// struct backend is one load-balancing target. addr and port are carried
// through as identifying metadata for the control plane, an IPv4 address in its
// IPv4-mapped form; only usid, always IPv6, is used, as the encapsulation
// destination.
struct backend {
	__u8 addr[16];
	__be16 port;
	__u8 usid[16];
};

// struct vip_key is vip_table's key: proto, dst port, VIP address. No tenant
// dimension: a VIP is globally unique by construction.
struct vip_key {
	__u8 proto;
	__u8 pad[1];
	__be16 port;
	__u8 vip[16];
};

#define EDGE_MAX_RANGES 16

struct vip_range {
	__u16 start;
	__u16 end;
	__u64 generation;
};

struct vip_range_value {
	__u32 count;
	struct vip_range ranges[EDGE_MAX_RANGES];
	__u64 generation;
};

// struct vip_value is vip_table's value: the backend set for one VIP, port, and
// protocol, plus a precomputed Maglev table mapping each slot to an index into
// backends, and the session affinity that selects flow_hash's inputs (one of
// EDGE_AFFINITY_*). affinity sits in the alignment gap before generation and
// adds nothing to the value's size. Keep it there: a size change makes every
// pinned vip_table incompatible, and edgeattach recreates it empty.
// generation is a monotonic reading stamped by the control plane on
// every registration, backing the crash-safe reconcile cutoff, and is never
// read here.
//
// Deliberately no counters: see struct vip_stats_value below, a separate map
// only this program writes.
struct vip_value {
	__u32 backend_count;
	struct backend backends[EDGE_MAX_BACKENDS];
	__u8 maglev_table[EDGE_MAGLEV_TABLE_SIZE];
	__u8 affinity;
	__u64 generation;
};

// struct vip_stats_value is vip_stats_table's value. It is a separate map
// because the control plane never writes it, so this program's per-packet
// atomic increments can never race a control-plane read-modify-write.
struct vip_stats_value {
	__u64 packets;
	__u64 bytes;
	__u64 dropped_packets;
	__u64 last_seen_ns;
};

// struct vip_addr_key is vip_addr_table's key: a VIP address alone, with no
// port or protocol dimension. edge_return matches a reply on its source
// address only, so it claims everything a VIP sources -- TCP, UDP, and the
// ICMPv6 errors that a port-and-protocol key would miss, carrying no ports to
// key on at all.
struct vip_addr_key {
	__u8 vip[16];
};

// struct vip_addr_value is vip_addr_table's value. generation mirrors struct
// vip_value's and backs the same crash-safe reconcile cutoff. The datapath
// reads only whether the row exists, never this field.
struct vip_addr_value {
	__u64 generation;
};

// struct encap_config is encap_config_table's single-entry value: this gateway
// node's SRv6-reachable address, used as the outer source of every pushed
// header. It is never compared against anything on a receive path, since no
// return traffic passes through this node.
struct encap_config {
	__u8 encap_src[16];
};

// Drop reason indices into the drop_reasons map -- a small set, since DSR has
// no connection table, no port allocation, and no return/decap branch to fail
// in.
enum edge_drop_reason {
	DROP_REASON_EMPTY_BACKEND_LIST     = 0,
	DROP_REASON_NO_ENCAP_CONFIG        = 1,
	DROP_REASON_FIB_NO_NEIGH           = 2,
	DROP_REASON_FIB_UNREACHABLE        = 3,
	DROP_REASON_FIB_FRAG_NEEDED        = 4,
	DROP_REASON_FIB_LOOKUP_FAILED      = 5,
	DROP_REASON_ADJUST_HEAD_FAILED     = 6,
	DROP_REASON_NO_EGRESS_IFINDEX      = 7,
	DROP_REASON_REDIRECT_FAILED        = 8,
	DROP_REASON_RETURN_HOP_LIMIT       = 9,
	DROP_REASON_ICMP_RATE_LIMITED      = 10,
	DROP_REASON_IPV4_FRAGMENT          = 11,
	DROP_REASON_ICMP_ERROR_TRUNCATED   = 12,
	DROP_REASON_ICMP_ERROR_NO_LISTENER = 13,
	// The selected backend is Local on this node (edge_local_table) but its
	// handoff is not Ready. A Local backend is never encapsulated instead.
	DROP_REASON_LOCAL_UNAVAILABLE      = 14,
	// bpf_xdp_adjust_meta refused room for the Local handoff's metadata.
	DROP_REASON_ADJUST_META_FAILED     = 15,
	DROP_REASON_COUNT                  = 16,
};

// struct edge_local_key is edge_local_table's key: a backend uSID exactly as
// struct backend carries it.
struct edge_local_key {
	__u8 usid[16];
};

// struct edge_local_value is edge_local_table's value. tap_ifindex is the
// tenant TAP Worker's Local module hands the backend's packets to on this
// node, or 0 while that handoff is not Ready. generation is a monotonic
// reading stamped by the control plane on every write, backing the same
// crash-safe reconcile cutoff as vip_table's, and is never read here.
struct edge_local_value {
	__u32 tap_ifindex;
	__u32 pad;
	__u64 generation;
};

// ---------------------------------------------------------------------
// Maps.
// ---------------------------------------------------------------------

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_key);
	__type(value, struct vip_value);
} vip_table SEC(".maps");

// Separate from vip_table so an older program cannot expose a range start
// as an accidental singleton after rollback. One row serves the whole interval.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_key);
	__type(value, struct vip_value);
} vip_range_backends SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_key);
	__type(value, struct vip_range_value);
} vip_range_table SEC(".maps");

// Ownership outlives individual listeners. Expiry fails closed if reconciliation
// stops while a separate routing process still advertises this address.
struct vip_owned_value {
	__u64 generation;
	__u64 expires_at_ns;
	__u8 blocked;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_addr_key);
	__type(value, struct vip_owned_value);
} vip_owned_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_key);
	__type(value, struct vip_stats_value);
} vip_stats_table SEC(".maps");

// vip_addr_table and vip_return_stats_table are edge_return's pair, split for
// the same reason vip_table and vip_stats_table are: the control plane owns the
// first and never writes the second, so per-packet increments cannot race a
// control-plane read-modify-write.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_addr_key);
	__type(value, struct vip_addr_value);
} vip_addr_table SEC(".maps");

// vip_return_stats_table is keyed like vip_stats_table, by the listener a reply
// came from: see return_stats_key. A reply matching no listener counts under
// port 0 of TCP, UDP, ICMP, ICMPv6 or, for any other protocol, protocol 0, so
// the map holds at most one row per listener plus five per address, and a
// backend sourcing from arbitrary ports or protocols cannot fill it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vip_key);
	__type(value, struct vip_stats_value);
} vip_return_stats_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct encap_config);
} encap_config_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, DROP_REASON_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} drop_reasons SEC(".maps");

// edge_local_table names the backends this gateway node serves itself, through
// Worker's Local local.tap handoff rather than over the fabric. Keyed by the
// backend uSID, which carries this node's locator, so only this node's own
// backends ever have a row. Sized like vip_table: one row per Local backend,
// and a node hosts far fewer backends than the gateway has VIPs.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct edge_local_key);
	__type(value, struct edge_local_value);
} edge_local_table SEC(".maps");

// local_handoffs counts the packets edge_lb handed to Worker's Local module
// instead of encapsulating them; see lb_forward. Not drops, so they have
// their own map rather than a drop_reasons bucket.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} local_handoffs SEC(".maps");

// neigh_fallbacks counts the packets passed to the kernel because their next
// hop had no neighbor entry: encapsulated requests from edge_lb (see
// push_outer_header) and replies from edge_return (see return_neigh_fallback).
// They are not drops, so they have their own map rather than a drop_reasons
// bucket.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} neigh_fallbacks SEC(".maps");

// local_deliveries counts the encapsulated packets edge_lb passed to the
// kernel because the backend Maglev chose is on this node; see lb_forward.
// They are deliveries, not drops, so they have their own map.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} local_deliveries SEC(".maps");

// struct icmp_bucket is one CPU's token bucket, held as nanoseconds of credit
// rather than whole tokens so a refill is an addition, with no division on the
// packet path: each message costs EDGE_ICMP_COST_NS, and credit accrues one
// nanosecond per nanosecond up to EDGE_ICMP_BURST messages' worth.
struct icmp_bucket {
	__u64 last_ns;
	__u64 credit_ns;
};

// icmp_rate_bucket limits the ICMP this program emits, with one independent
// bucket per CPU and no locking. The effective limit for the node is the
// per-CPU rate times the number of CPUs receiving VIP traffic, and it is not
// per client: one client draining a CPU's bucket suppresses the errors every
// other client hashed to that CPU would get until it refills. Every refusal is
// counted as icmp_rate_limited.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct icmp_bucket);
} icmp_rate_bucket SEC(".maps");

// icmp_fwd_rate_bucket limits the ICMP errors edge_lb forwards to backends
// (edge_lb_icmp6_error), with the same rate and burst as icmp_rate_bucket but
// its own credit: anyone can send errors to a VIP, and a flood of them must
// not starve the Packet Too Big this program sends to clients. Every refusal
// is counted as icmp_rate_limited.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct icmp_bucket);
} icmp_fwd_rate_bucket SEC(".maps");

// struct vlan_egress_value is vlan_egress's value: the device a VLAN
// netdevice sits on and its 802.1Q VLAN ID, host order.
struct vlan_egress_value {
	__u32 lower_ifindex;
	__u16 vid;
	__u16 pad;
};

// vlan_egress maps the VLAN netdevice of each tagged transport side this
// gateway uses to its lower device and VLAN ID. The control plane fills it
// from netlink (internal/plumbing/ebpf/vlanegress); nothing here writes it.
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

// The node's XDP dispatcher (internal/plumbing/ebpf/xdpdispatch). edge_lb and
// edge_return run from its gateway slots, and a packet either does not claim
// goes on to the later slots, in practice the egress translation shard, which
// shares these interfaces. The two claim disjoint traffic, a VIP destination
// or source here and a shard SID or masquerade address there, so the order
// they run in changes no verdict. Every slot runs by tail call, which never
// returns, so a verdict these programs return themselves is final: only
// pass_unclaimed_lb and pass_unclaimed_return reach a later slot, and a
// claimed packet's XDP_PASS (a Local handoff or a neighbor fallback) goes
// straight to the kernel. Attached directly instead, with no dispatcher on the
// node, these programs see an empty iface_roles and every unclaimed packet
// passes to the kernel.
#include "../xdpdispatch/dispatch.h"

// The metadata ABI lb_forward hands a Local backend's packet to Worker's
// local_rx with.
#include "../localprog/local_meta.h"

// pass_unclaimed_lb and pass_unclaimed_return are every exit for a packet the
// gateway does not claim, from edge_lb and edge_return.
static EDGE_ALWAYS_INLINE int pass_unclaimed_lb(struct xdp_md *ctx)
{
	return dispatch_next(ctx, XDPD_SLOT_GATEWAY_LB);
}

static EDGE_ALWAYS_INLINE int pass_unclaimed_return(struct xdp_md *ctx)
{
	return dispatch_next(ctx, XDPD_SLOT_GATEWAY_RETURN);
}

static EDGE_ALWAYS_INLINE void count_drop(__u32 reason)
{
	__u64 *counter = bpf_map_lookup_elem(&drop_reasons, &reason);
	if (counter)
		*counter += 1;
}

static EDGE_ALWAYS_INLINE void count_claimed_drop(__u32 reason, struct vip_stats_value *stats)
{
	count_drop(reason);
	if (stats)
		__sync_fetch_and_add(&stats->dropped_packets, 1);
}

// take_token reports whether this CPU's bucket in map, icmp_rate_bucket or
// icmp_fwd_rate_bucket, can pay for one more message, and spends it if so. A
// clock reading behind last_ns earns nothing rather than underflowing into a
// full bucket.
static EDGE_ALWAYS_INLINE int take_token(void *map)
{
	__u32 key = 0;
	struct icmp_bucket *b = bpf_map_lookup_elem(map, &key);
	if (!b)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 credit = b->credit_ns + (now > b->last_ns ? now - b->last_ns : 0);
	if (credit > EDGE_ICMP_BURST * EDGE_ICMP_COST_NS)
		credit = EDGE_ICMP_BURST * EDGE_ICMP_COST_NS;
	if (now > b->last_ns)
		b->last_ns = now;

	if (credit < EDGE_ICMP_COST_NS) {
		b->credit_ns = credit;
		return 0;
	}
	b->credit_ns = credit - EDGE_ICMP_COST_NS;
	return 1;
}

static EDGE_ALWAYS_INLINE int take_icmp_token(void)
{
	return take_token(&icmp_rate_bucket);
}

// csum_fold_add folds a bpf_csum_diff result into a ones'-complement checksum.
static EDGE_ALWAYS_INLINE __be16 csum_fold_add(__be16 check, __s64 diff)
{
	__s64 sum = (__u16) ~check;
	sum += diff;
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__be16) ~((__u16) sum);
}

// stats_row returns key's row in a statistics map, creating a zeroed one on
// first use. A row that cannot be created (map full) yields NULL, which every
// caller of the counting helpers already tolerates: losing a counter must never
// cost a packet its verdict.
static EDGE_ALWAYS_INLINE struct vip_stats_value *stats_row(void *map, const void *key)
{
	struct vip_stats_value *stats = bpf_map_lookup_elem(map, key);
	if (stats)
		return stats;

	struct vip_stats_value init;
	__builtin_memset(&init, 0, sizeof(init));
	bpf_map_update_elem(map, key, &init, BPF_NOEXIST);
	return bpf_map_lookup_elem(map, key);
}

// count_match records a packet this program claimed, whatever verdict it then
// reaches. count_claimed_drop counts the subset that end in a drop, so dropped
// never exceeds packets.
static EDGE_ALWAYS_INLINE void count_match(struct vip_stats_value *stats, __u64 bytes)
{
	if (!stats)
		return;
	__sync_fetch_and_add(&stats->packets, 1);
	__sync_fetch_and_add(&stats->bytes, bytes);
	stats->last_seen_ns = bpf_ktime_get_ns();
}

// flow_hash is a deterministic, stateless hash of a flow's client-facing
// tuple. It feeds Maglev slot selection rather than a direct modulo over the
// backend count, which is what makes a backend-set change reassign roughly one
// flow in N instead of nearly all of them.
//
// It is 32-bit FNV-1a over the 16 address bytes, then, by affinity, the port's
// two bytes in wire order (EDGE_AFFINITY_NONE), nothing (CLIENT_IP) or the L4
// protocol number (CLIENT_IP_PROTO), then murmur3's fmix32 finalizer. Wire
// order keeps bpfel and bpfeb builds in agreement. An affinity value this
// program does not know hashes as EDGE_AFFINITY_NONE; the control plane never
// writes one.
//
// Every gateway node must run this same hash: a flow that changes gateway
// keeps its backend only if both nodes hash it alike. FlowHash in flowhash.go
// mirrors it and must change with it.
static EDGE_ALWAYS_INLINE __u32 flow_hash(const __u8 addr[16], __u8 affinity, __u8 proto,
					  __be16 port)
{
	__u32 h = 2166136261u;
	for (int i = 0; i < 16; i++) {
		h ^= addr[i];
		h *= 16777619u;
	}
	if (affinity == EDGE_AFFINITY_CLIENT_IP_PROTO) {
		h ^= proto;
		h *= 16777619u;
	} else if (affinity != EDGE_AFFINITY_CLIENT_IP) {
		const __u8 *p = (const __u8 *) &port;
		h ^= p[0];
		h *= 16777619u;
		h ^= p[1];
		h *= 16777619u;
	}

	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	return h;
}

// flow_label is the flow label of the outer header push_outer_header wraps a
// client's packet in (RFC 6438). Without it every flow from this gateway to
// one backend node shares one outer address pair and a zero label, and a
// fabric hash sends all of it down one link.
//
// It hashes the whole 5-tuple with flow_hash's steps: FNV-1a over the
// client's 16 address bytes, the VIP's 16, the protocol and both ports in wire
// order, then the fmix32 finalizer. The low 20 bits are the label, and a zero
// result, which means "no label" (RFC 6437), becomes 1. Unlike flow_hash, no
// other node has to agree with it: a label only has to stay the same for one
// flow from one gateway.
static EDGE_ALWAYS_INLINE __u32 flow_label(const __u8 client[16], const struct vip_key *vk,
					   __be16 sport)
{
	__u32 h = 2166136261u;
	for (int i = 0; i < 16; i++) {
		h ^= client[i];
		h *= 16777619u;
	}
	for (int i = 0; i < 16; i++) {
		h ^= vk->vip[i];
		h *= 16777619u;
	}
	const __u8 *sp = (const __u8 *) &sport;
	const __u8 *dp = (const __u8 *) &vk->port;
	__u8 tail[5] = {vk->proto, sp[0], sp[1], dp[0], dp[1]};
	for (int i = 0; i < 5; i++) {
		h ^= tail[i];
		h *= 16777619u;
	}

	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	h *= 0xc2b2ae35u;
	h ^= h >> 16;
	h &= 0xFFFFF;
	return h ? h : 1;
}

// map_v4 writes addr's IPv4-mapped IPv6 form (::ffff:a.b.c.d) into out, the
// form every map here keys an IPv4 address by.
static EDGE_ALWAYS_INLINE void map_v4(__u8 out[16], const __u8 addr[4])
{
	__builtin_memset(out, 0, 10);
	out[10] = 0xff;
	out[11] = 0xff;
	__builtin_memcpy(&out[12], addr, 4);
}

// is_v4_mapped reports whether a is in ::ffff:0:0/96, the range IPv4 rows are
// keyed in. No IPv6 VIP is ever loaded in it, so a native IPv6 packet carrying
// such an address is never one of this gateway's: without this check it would
// match an IPv4 VIP's row and be claimed by the IPv6 path.
static EDGE_ALWAYS_INLINE int is_v4_mapped(const __u8 a[16])
{
	__u64 lo = 0;
	__u16 mid = 0;
	__builtin_memcpy(&lo, a, 8);
	__builtin_memcpy(&mid, &a[8], 2);
	return lo == 0 && mid == 0 && a[10] == 0xff && a[11] == 0xff;
}

// v4_answerable_source reports whether an ICMPv4 error may be sent to addr.
// RFC 1122 3.2.2 forbids one to an unspecified, broadcast or multicast source,
// and a loopback or this-network source cannot be a real client on the wire.
static EDGE_ALWAYS_INLINE int v4_answerable_source(const __u8 addr[4])
{
	if (addr[0] == 0 || addr[0] == 127 || addr[0] >= 224)
		return 0; // 0/8, 127/8, 224/4 multicast, 240/4 and the broadcast address
	return 1;
}

// resolve_fib_and_write_eth and push_outer_header carry the encapsulation
// mechanics: grow the packet, write a fresh Ethernet and IPv6 header at the
// front, and resolve the L2 next hop. They are duplicated rather than shared
// through a header because each datapath file defines its own header structs
// under the one-external-dependency convention.
//
// The ingress interface goes in as the lookup's scope, and the interface the
// route egresses comes back out through egress_ifindex: bpf_fib_lookup
// overwrites fib_params.ifindex with it on success. Discarding that value is
// what made every encapsulated packet leave on the wrong wire before, since the
// MACs written below belong to the egress link and nothing else.
//
// A lookup refused for size reports the route's MTU through frag_mtu, when the
// caller passes one.
static EDGE_ALWAYS_INLINE long resolve_fib_and_write_eth(void *ctx, __u32 ifindex,
							  const __u8 src[16], const __u8 dst[16],
							  __u16 tot_len, struct edge_ethhdr *eth,
							  __u32 *egress_ifindex, __u16 *frag_mtu)
{
	struct bpf_fib_lookup fib_params;
	__builtin_memset(&fib_params, 0, sizeof(fib_params));
	fib_params.family = EDGE_AF_INET6;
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
	eth->h_proto = __builtin_bswap16(EDGE_ETH_P_IPV6);
	*egress_ifindex = fib_params.ifindex;
	return BPF_FIB_LKUP_RET_SUCCESS;
}

static EDGE_ALWAYS_INLINE void count_neigh_fallback(void)
{
	__u32 key = 0;
	__u64 *counter = bpf_map_lookup_elem(&neigh_fallbacks, &key);
	if (counter)
		*counter += 1;
}

// return_neigh_fallback is edge_return's verdict for a reply whose next hop has
// no neighbor entry, as after a neighbor table flush, a link flap or a gateway
// restart. XDP cannot start neighbor resolution, so dropping the reply would
// repeat for every reply until something else resolved the neighbor. The reply
// goes to the kernel instead, unmodified: the FIB lookup wrote nothing on
// failure, and the hop limit or TTL is still the one it arrived with, for the
// kernel's own forwarding to decrement. The kernel continues it on the
// interface it arrived on, a tagged side's VLAN netdevice included, solicits
// the neighbor while it queues the reply, and transmits it through the route's
// interface, which tags it for a tagged side. Later replies find the entry and
// stay in XDP. It is counted in neigh_fallbacks, not as a drop, and returns
// XDP_PASS directly rather than through the dispatcher's later slots, as
// edge_lb's fallback does: the packet is claimed.
//
// The kernel's own forwarding would take the reply through netfilter, where
// connection tracking has no entry for the flow. It judges a TCP SYN-ACK, FIN
// or RST INVALID, and a FORWARD rule that drops INVALID packets, kube-proxy's
// KUBE-FORWARD among them, drops it before it reaches the neighbor layer: the
// reply is lost and starts no resolution either, so every later one falls
// back and is dropped the same way. edge_return_neigh, on the same interfaces'
// TC ingress hook, which runs before netfilter, takes the reply first and
// hands it to the neighbor layer itself. Where it is not attached, the reply
// takes the kernel's forwarding path and meets that drop.
static EDGE_ALWAYS_INLINE int return_neigh_fallback(void)
{
	count_neigh_fallback();
	return XDP_PASS;
}

static EDGE_ALWAYS_INLINE void count_fib_drop(long fib_rc, struct vip_stats_value *stats)
{
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH)
		count_claimed_drop(DROP_REASON_FIB_NO_NEIGH, stats);
	else if (fib_rc == BPF_FIB_LKUP_RET_UNREACHABLE || fib_rc == BPF_FIB_LKUP_RET_BLACKHOLE ||
		 fib_rc == BPF_FIB_LKUP_RET_PROHIBIT)
		count_claimed_drop(DROP_REASON_FIB_UNREACHABLE, stats);
	else if (fib_rc == BPF_FIB_LKUP_RET_FRAG_NEEDED)
		count_claimed_drop(DROP_REASON_FIB_FRAG_NEEDED, stats);
	else
		count_claimed_drop(DROP_REASON_FIB_LOOKUP_FAILED, stats);
}

// resolve_fib4_and_write_eth is resolve_fib_and_write_eth for a plain IPv4
// packet, which only edge_return forwards and send_frag_needed4 emits; every
// packet edge_lb sends on is IPv6 once encapsulated.
static EDGE_ALWAYS_INLINE long resolve_fib4_and_write_eth(void *ctx, __u32 ifindex, const __u8 src[4],
							   const __u8 dst[4], __u16 tot_len,
							   struct edge_ethhdr *eth, __u32 *egress_ifindex)
{
	struct bpf_fib_lookup fib_params;
	__builtin_memset(&fib_params, 0, sizeof(fib_params));
	fib_params.family = EDGE_AF_INET;
	__builtin_memcpy(&fib_params.ipv4_src, src, 4);
	__builtin_memcpy(&fib_params.ipv4_dst, dst, 4);
	fib_params.ifindex = ifindex;
	fib_params.tot_len = tot_len;

	long fib_rc = bpf_fib_lookup(ctx, &fib_params, sizeof(fib_params), BPF_FIB_LOOKUP_DIRECT);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS)
		return fib_rc;

	__builtin_memcpy(eth->h_dest, fib_params.dmac, sizeof(eth->h_dest));
	__builtin_memcpy(eth->h_source, fib_params.smac, sizeof(eth->h_source));
	eth->h_proto = __builtin_bswap16(EDGE_ETH_P_IP);
	*egress_ifindex = fib_params.ifindex;
	return BPF_FIB_LKUP_RET_SUCCESS;
}

// Every failure here is a claimed packet this gateway then failed to deliver,
// so each one counts against the VIP's own dropped_packets as well as its
// reason bucket -- a gateway that cannot deliver must not read as one that did.
//
// A packet the route refuses for size also reports the route's MTU through
// frag_mtu, so the caller can tell the client; see send_too_big6.
//
// outer_payload_len is the whole inner packet's length, header included, and
// nexthdr says what that packet is: EDGE_IPPROTO_IPV6 or EDGE_IPPROTO_IPIP.
//
// A next hop with no neighbor entry is not a failure. XDP has no way to start
// neighbor resolution, so a drop here repeats for every packet until something
// else resolves the neighbor, as after a link flap, a neighbor table purge or
// a gateway restart, for as long as the kernel takes to notice. The
// encapsulated packet goes to the kernel instead, framed as the original was
// so the stack takes it as addressed to this host: the kernel forwards it to
// the backend's uSID, queuing it while it solicits the neighbor, and every
// later packet finds the entry and stays in XDP. That case returns
// EDGE_PUSH_TO_KERNEL and is counted in neigh_fallbacks, not as a drop.
//
// A local destination, a uSID on this node, takes the same path without the
// lookup, which would only meet the discard route for this node's own
// locator. The uplink's usid_ingress claims the packet by that locator and
// delivers it as it would one from another gateway. It returns
// EDGE_PUSH_TO_KERNEL and is counted in local_deliveries.
#define EDGE_PUSH_TO_KERNEL 1

static EDGE_ALWAYS_INLINE int push_outer_header(struct xdp_md *ctx, const __u8 src[16],
						 const __u8 dst[16], __be16 outer_payload_len, __u8 nexthdr,
						 __u32 label, struct vip_stats_value *stats,
						 __u32 *egress_ifindex, __u16 *frag_mtu, int local)
{
	struct edge_ethhdr orig_eth;
	void *orig = (void *) (long) ctx->data;
	if (orig + sizeof(orig_eth) > (void *) (long) ctx->data_end) {
		count_claimed_drop(DROP_REASON_ADJUST_HEAD_FAILED, stats);
		return -1;
	}
	__builtin_memcpy(&orig_eth, orig, sizeof(orig_eth));

	if (bpf_xdp_adjust_head(ctx, -40) != 0) {
		count_claimed_drop(DROP_REASON_ADJUST_HEAD_FAILED, stats);
		return -1;
	}

	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct edge_ethhdr) + sizeof(struct edge_ip6hdr) > data_end) {
		count_claimed_drop(DROP_REASON_ADJUST_HEAD_FAILED, stats);
		return -1;
	}

	struct edge_ethhdr *eth = data;
	struct edge_ip6hdr *outer = (void *) (eth + 1);

	// vtc_flow's first nibble is the IPv6 version and must be 6 rather than a
	// zeroed default. A synthetic program run never validates this, but any
	// receiver downstream parses such a header as invalid IPv6 with version 0.
	// usid_ingress's decap reads fields at fixed offsets and never checks the
	// version, so this is invisible on that path, while any version-checking
	// hop or receiver would reject every packet pushed. The traffic class is
	// 0, and the low 20 bits carry the flow's label (flow_label).
	outer->vtc_flow[0] = 0x60;
	outer->vtc_flow[1] = (__u8) ((label >> 16) & 0x0F);
	outer->vtc_flow[2] = (__u8) (label >> 8);
	outer->vtc_flow[3] = (__u8) label;
	outer->payload_len = outer_payload_len;
	outer->nexthdr = nexthdr;
	outer->hop_limit = 64;
	__builtin_memcpy(outer->saddr, src, 16);
	__builtin_memcpy(outer->daddr, dst, 16);

	if (local) {
		__builtin_memcpy(eth->h_dest, orig_eth.h_dest, sizeof(eth->h_dest));
		__builtin_memcpy(eth->h_source, orig_eth.h_source, sizeof(eth->h_source));
		eth->h_proto = __builtin_bswap16(EDGE_ETH_P_IPV6);
		__u32 key = 0;
		__u64 *counter = bpf_map_lookup_elem(&local_deliveries, &key);
		if (counter)
			*counter += 1;
		return EDGE_PUSH_TO_KERNEL;
	}

	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, src, dst,
						 (__u16) (sizeof(*outer) + __builtin_bswap16(outer_payload_len)),
						 eth, egress_ifindex, frag_mtu);
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
		__builtin_memcpy(eth->h_dest, orig_eth.h_dest, sizeof(eth->h_dest));
		__builtin_memcpy(eth->h_source, orig_eth.h_source, sizeof(eth->h_source));
		eth->h_proto = __builtin_bswap16(EDGE_ETH_P_IPV6);
		count_neigh_fallback();
		return EDGE_PUSH_TO_KERNEL;
	}
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc, stats);
		return -1;
	}
	return 0;
}

// push_vlan_tag inserts one 802.1Q header carrying vid between the Ethernet
// addresses and the EtherType, which then describes the payload as before.
static EDGE_ALWAYS_INLINE int push_vlan_tag(struct xdp_md *ctx, __u16 vid)
{
	if (bpf_xdp_adjust_head(ctx, -EDGE_VLAN_HLEN) != 0)
		return -1;
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct edge_ethhdr) + EDGE_VLAN_HLEN > data_end)
		return -1;
	// Move both MAC addresses forward over the new four bytes; the old
	// EtherType stays where it is and becomes the tag's encapsulated type.
	__builtin_memmove(data, data + EDGE_VLAN_HLEN, 12);
	__u8 *tag = (__u8 *) data + 12;
	tag[0] = EDGE_ETH_P_8021Q >> 8;
	tag[1] = EDGE_ETH_P_8021Q & 0xff;
	tag[2] = (vid >> 8) & 0x0f;
	tag[3] = vid & 0xff;
	return 0;
}

// leave_via turns a resolved egress interface into this packet's verdict, for a
// packet whose Ethernet header resolve_fib_and_write_eth has already written.
//
// Leave over the interface the route selected, which is not in general the one
// the packet arrived on: a gateway normally reaches its clients over a transit
// uplink and its compute nodes over a site-internal link. XDP_TX retransmits out
// the ingress interface unconditionally, so on those gateways it puts a frame
// carrying the egress link's source and next-hop MACs onto the wrong wire, where
// the neighbour discards it -- and the FIB lookup having succeeded, nothing
// counts that as a failure. XDP_TX is kept for the case where it is actually
// correct, the route egressing the ingress interface, where it is also the
// cheaper verdict.
//
// An egress interface in vlan_egress is a tagged side's VLAN netdevice: the
// packet leaves through its lower device carrying exactly that side's tag,
// pushed here (push_vlan_tag). The frame has no tag of its own at this point:
// every hook sees untagged data, a tagged side's hook running on the VLAN
// netdevice after the kernel removed the tag. Where the route egresses the
// ingress interface itself, XDP_TX needs no tag push: only a generic hook on
// a VLAN netdevice can see that, and its transmit goes through the VLAN
// netdevice, which inserts the tag.
static EDGE_ALWAYS_INLINE int leave_via(struct xdp_md *ctx, __u32 egress_ifindex,
					 struct vip_stats_value *stats)
{
	if (egress_ifindex == 0) {
		count_claimed_drop(DROP_REASON_NO_EGRESS_IFINDEX, stats);
		return XDP_DROP;
	}
	if (egress_ifindex == ctx->ingress_ifindex)
		return XDP_TX;

	struct vlan_egress_value *vlan = bpf_map_lookup_elem(&vlan_egress, &egress_ifindex);
	if (vlan) {
		__u32 lower = vlan->lower_ifindex;
		if (push_vlan_tag(ctx, vlan->vid) != 0) {
			count_claimed_drop(DROP_REASON_ADJUST_HEAD_FAILED, stats);
			return XDP_DROP;
		}
		if (lower == ctx->ingress_ifindex)
			return XDP_TX;
		egress_ifindex = lower;
	}

	if (bpf_redirect(egress_ifindex, 0) != XDP_REDIRECT) {
		count_claimed_drop(DROP_REASON_REDIRECT_FAILED, stats);
		return XDP_DROP;
	}
	return XDP_REDIRECT;
}

// send_too_big6 answers a client whose packet is too big for the fabric once
// push_outer_header has added its 40 bytes, the way a router would: with an
// ICMPv6 Packet Too Big, so its path MTU discovery adapts instead of every
// large packet to the VIP vanishing.
//
// It runs after push_outer_header has failed, so the frame holds the 54 bytes
// it wrote and then the client's packet, untouched, which is what gets quoted.
// The message comes from the VIP, the address the client was talking to and
// the one announced publicly, rather than this node's SRv6 source, which
// upstream source filtering may drop. mtu is the route's, less the
// encapsulation, so the client's next packet fits once wrapped.
//
// The packet itself is already counted as a fib_frag_needed drop against the
// VIP, so nothing here counts against the VIP's dropped_packets again; a
// failure only moves its reason bucket. It answers only TCP and UDP: an ICMP
// error edge_lb claims is forwarded or dropped, never answered with another.
static EDGE_ALWAYS_INLINE int send_too_big6(struct xdp_md *ctx, __u32 mtu)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	const __u8 *inner = data + sizeof(struct edge_ethhdr) + EDGE_IP6HDR_LEN;
	if ((void *) (inner + EDGE_FRAG_QUOTE6) > data_end)
		return XDP_DROP;

	if (!take_icmp_token()) {
		count_drop(DROP_REASON_ICMP_RATE_LIMITED);
		return XDP_DROP;
	}

	__be32 msg[(8 + EDGE_FRAG_QUOTE6) / 4];
	__builtin_memset(msg, 0, 8);
	((__u8 *) msg)[0] = EDGE_ICMPV6_PACKET_TOO_BIG;
	msg[1] = __builtin_bswap32(mtu);
	__builtin_memcpy(&msg[2], inner, EDGE_FRAG_QUOTE6);

	// The client is the quoted packet's source, and the VIP its destination.
	__u8 client[16];
	__builtin_memcpy(client, &inner[8], 16);
	__u8 vip[16];
	__builtin_memcpy(vip, &inner[24], 16);

	{
		__be32 pseudo[10];
		__builtin_memcpy(&pseudo[0], vip, 16);
		__builtin_memcpy(&pseudo[4], client, 16);
		pseudo[8] = __builtin_bswap32(sizeof(msg));
		pseudo[9] = __builtin_bswap32(EDGE_IPPROTO_ICMPV6);
		__s64 sum = bpf_csum_diff(0, 0, pseudo, sizeof(pseudo), 0);
		sum = bpf_csum_diff(0, 0, msg, sizeof(msg), (__wsum) sum);
		__be16 check = csum_fold_add(0xFFFF, sum);
		__builtin_memcpy(&((__u8 *) msg)[2], &check, 2);
	}

	int cur = (int) ((long) data_end - (long) data);
	int want = (int) (sizeof(struct edge_ethhdr) + EDGE_IP6HDR_LEN + sizeof(msg));
	if (bpf_xdp_adjust_tail(ctx, want - cur) != 0) {
		count_drop(DROP_REASON_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}
	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct edge_ethhdr) + EDGE_IP6HDR_LEN + sizeof(msg) > data_end) {
		count_drop(DROP_REASON_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct edge_ethhdr *eth = data;
	struct edge_ip6hdr *ip6 = (void *) (eth + 1);
	__builtin_memset(ip6->vtc_flow, 0, sizeof(ip6->vtc_flow));
	ip6->vtc_flow[0] = 0x60;
	ip6->payload_len = __builtin_bswap16(sizeof(msg));
	ip6->nexthdr = EDGE_IPPROTO_ICMPV6;
	ip6->hop_limit = 64;
	__builtin_memcpy(ip6->saddr, vip, 16);
	__builtin_memcpy(ip6->daddr, client, 16);
	__builtin_memcpy((void *) (ip6 + 1), msg, sizeof(msg));

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, vip, client,
						 (__u16) (EDGE_IP6HDR_LEN + sizeof(msg)), eth, &egress_ifindex, 0);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc, 0);
		return XDP_DROP;
	}
	return leave_via(ctx, egress_ifindex, 0);
}

// send_frag_needed4 is send_too_big6 for an IPv4 client: an ICMPv4
// Destination Unreachable, Fragmentation Needed (RFC 1191), sent only when the
// client set Don't Fragment, since that is the packet a router would have
// answered the same way. Without Don't Fragment a router would fragment
// instead, which this program cannot do, so that packet stays a
// fib_frag_needed drop.
//
// The quote is the client's IPv4 header and first 8 transport bytes, so only a
// header without options is answered; the caller checks. ICMPv4 has no
// pseudo-header, so the checksum covers the message alone.
static EDGE_ALWAYS_INLINE int send_frag_needed4(struct xdp_md *ctx, __u32 mtu)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;
	const __u8 *inner = data + sizeof(struct edge_ethhdr) + EDGE_IP6HDR_LEN;
	if ((void *) (inner + EDGE_FRAG_QUOTE4) > data_end)
		return XDP_DROP;

	if (!take_icmp_token()) {
		count_drop(DROP_REASON_ICMP_RATE_LIMITED);
		return XDP_DROP;
	}

	__be32 msg[(8 + EDGE_FRAG_QUOTE4) / 4];
	__builtin_memset(msg, 0, 8);
	((__u8 *) msg)[0] = EDGE_ICMP_DEST_UNREACH;
	((__u8 *) msg)[1] = EDGE_ICMP_FRAG_NEEDED;
	msg[1] = __builtin_bswap32(mtu & 0xffff);
	__builtin_memcpy(&msg[2], inner, EDGE_FRAG_QUOTE4);
	{
		__s64 sum = bpf_csum_diff(0, 0, msg, sizeof(msg), 0);
		__be16 check = csum_fold_add(0xFFFF, sum);
		__builtin_memcpy(&((__u8 *) msg)[2], &check, 2);
	}

	// The client is the quoted packet's source, and the VIP its destination.
	__u8 client[4];
	__builtin_memcpy(client, &inner[12], 4);
	__u8 vip[4];
	__builtin_memcpy(vip, &inner[16], 4);

	struct edge_iphdr ip;
	__builtin_memset(&ip, 0, sizeof(ip));
	ip.ver_ihl = 0x45;
	ip.tot_len = __builtin_bswap16(EDGE_IP4HDR_LEN + sizeof(msg));
	ip.ttl = 64;
	ip.protocol = EDGE_IPPROTO_ICMP;
	__builtin_memcpy(ip.saddr, vip, 4);
	__builtin_memcpy(ip.daddr, client, 4);
	{
		__s64 sum = bpf_csum_diff(0, 0, (__be32 *) &ip, sizeof(ip), 0);
		ip.check = csum_fold_add(0xFFFF, sum);
	}

	int cur = (int) ((long) data_end - (long) data);
	int want = (int) (sizeof(struct edge_ethhdr) + EDGE_IP4HDR_LEN + sizeof(msg));
	if (bpf_xdp_adjust_tail(ctx, want - cur) != 0) {
		count_drop(DROP_REASON_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}
	data = (void *) (long) ctx->data;
	data_end = (void *) (long) ctx->data_end;
	if (data + sizeof(struct edge_ethhdr) + EDGE_IP4HDR_LEN + sizeof(msg) > data_end) {
		count_drop(DROP_REASON_ADJUST_HEAD_FAILED);
		return XDP_DROP;
	}

	struct edge_ethhdr *eth = data;
	__builtin_memcpy((void *) (eth + 1), &ip, sizeof(ip));
	__builtin_memcpy((__u8 *) (eth + 1) + EDGE_IP4HDR_LEN, msg, sizeof(msg));

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib4_and_write_eth(ctx, ctx->ingress_ifindex, vip, client,
						  (__u16) (EDGE_IP4HDR_LEN + sizeof(msg)), eth, &egress_ifindex);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc, 0);
		return XDP_DROP;
	}
	return leave_via(ctx, egress_ifindex, 0);
}

// backend_is_local reports whether usid is on this node: whether its first 64
// bits, the Block and Node ID that name a node, equal those of encap_src,
// this node's locator address. usid_ingress claims a packet by the same 64
// bits against locator_table, so a local backend's packet is one this node's
// own uplink decapsulates.
static EDGE_ALWAYS_INLINE int backend_is_local(const __u8 usid[16], const __u8 encap_src[16])
{
	__u64 a, b;
	__builtin_memcpy(&a, usid, sizeof(a));
	__builtin_memcpy(&b, encap_src, sizeof(b));
	return a == b;
}

// ---------------------------------------------------------------------
// Entry points.
// ---------------------------------------------------------------------

// local_handoff hands a claimed packet for a backend on this node to Worker's
// Local module: it writes GLM2 metadata naming the backend's TAP and uSID and
// returns XDP_PASS, a final verdict that no later dispatcher slot sees, and
// local_rx at the receiving device's tc ingress delivers it. The packet itself
// is unchanged; local_rx translates the VIP.
//
// A tap_ifindex of 0 is a Local backend whose handoff is not Ready. It is a
// counted drop, never encapsulated instead: a Local backend has no fabric
// path to fall back to.
static EDGE_ALWAYS_INLINE int local_handoff(struct xdp_md *ctx, __u32 tap_ifindex, const __u8 usid[16],
					     struct vip_stats_value *stats)
{
	if (tap_ifindex == 0) {
		count_claimed_drop(DROP_REASON_LOCAL_UNAVAILABLE, stats);
		return XDP_DROP;
	}
	if (bpf_xdp_adjust_meta(ctx, -GALACTIC_LOCAL_META_V2_LEN) != 0) {
		count_claimed_drop(DROP_REASON_ADJUST_META_FAILED, stats);
		return XDP_DROP;
	}
	struct galactic_local_meta *meta = (void *) (long) ctx->data_meta;
	if ((void *) (meta + 1) > (void *) (long) ctx->data) {
		count_claimed_drop(DROP_REASON_ADJUST_META_FAILED, stats);
		return XDP_DROP;
	}
	meta->magic = GALACTIC_LOCAL_META_MAGIC_V2;
	meta->tap_ifindex = tap_ifindex;
	__builtin_memcpy(meta->backend_sid, usid, sizeof(meta->backend_sid));

	__u32 key = 0;
	__u64 *counter = bpf_map_lookup_elem(&local_handoffs, &key);
	if (counter)
		*counter += 1;
	return XDP_PASS;
}

// lb_forward sends a claimed packet to the backend rule's Maglev table picks for
// the client's address and source port, by pushing the outer header and
// leaving over the interface its route selects, or, for a backend on this
// node, by handing it to Worker's Local module (local_handoff). client is 16 bytes, an IPv4
// address in its IPv4-mapped form, and is read before the push, which
// invalidates every pointer into the packet. vk is the key the rule was found
// by, giving the protocol, VIP and destination port the flow label hashes
// with client and sport. outer_payload_len is the inner
// packet's whole length and nexthdr its family, as push_outer_header takes
// them. It returns the verdict, or -1 with frag_mtu set when the route refused
// the packet for size, for the caller to answer.
static EDGE_ALWAYS_INLINE int lb_forward(struct xdp_md *ctx, struct vip_value *rule,
					  struct vip_stats_value *stats, const __u8 client[16],
					  const struct vip_key *vk, __be16 sport, __be16 outer_payload_len,
					  __u8 nexthdr, __u16 *frag_mtu)
{
	if (rule->backend_count == 0) {
		count_claimed_drop(DROP_REASON_EMPTY_BACKEND_LIST, stats);
		return XDP_DROP;
	}

	// Maglev slot selection. Unlike a literal array index, the verifier does
	// not track a bounded range through clang's division-by-constant sequence
	// for this modulo: the table size is prime, so clang lowers it to a
	// multiply-and-shift reciprocal rather than a mask, and the read below is
	// rejected as unbounded without help. The same barrier-then-clamp technique
	// the backend index needs is applied here, as an explicit range clamp
	// rather than a mask, since no bitmask bounds a prime.
	__u32 slot = flow_hash(client, rule->affinity, vk->proto, sport) % EDGE_MAGLEV_TABLE_SIZE;
	EDGE_BARRIER_VAR(slot);
	if (slot >= EDGE_MAGLEV_TABLE_SIZE)
		slot = EDGE_MAGLEV_TABLE_SIZE - 1;
	__u8 backend_idx = rule->maglev_table[slot];

	// backend_idx is a plain byte read from a map value, not derived from an
	// expression the verifier can bound. EDGE_MAX_BACKENDS must stay a power of
	// two for this mask to be equivalent to a range check, and the barrier
	// keeps clang from eliminating the mask as dead once it proves it redundant
	// given the declared type.
	EDGE_BARRIER_VAR(backend_idx);
	backend_idx &= (EDGE_MAX_BACKENDS - 1);
	struct backend *b = &rule->backends[backend_idx];

	// Locality applies after the shared selection, so every gateway node still
	// picks the same backend for the same flow. Only a backend on this node
	// has a row.
	struct edge_local_key lk;
	__builtin_memcpy(lk.usid, b->usid, sizeof(lk.usid));
	struct edge_local_value *local = bpf_map_lookup_elem(&edge_local_table, &lk);
	if (local)
		return local_handoff(ctx, local->tap_ifindex, lk.usid, stats);

	__u32 cfg_key = 0;
	struct encap_config *cfg = bpf_map_lookup_elem(&encap_config_table, &cfg_key);
	if (!cfg) {
		count_claimed_drop(DROP_REASON_NO_ENCAP_CONFIG, stats);
		return XDP_DROP;
	}

	// The inner packet is pushed completely unmodified: no translation and no
	// checksum touch, the client's packet travelling inside untouched to the
	// backend, which replies to the client directly. A backend on this node is
	// delivered through the kernel instead of the FIB (backend_is_local).
	__u32 egress_ifindex = 0;
	__u32 label = flow_label(client, vk, sport);
	int pushed = push_outer_header(ctx, cfg->encap_src, b->usid, outer_payload_len, nexthdr, label,
				       stats, &egress_ifindex, frag_mtu,
				       backend_is_local(b->usid, cfg->encap_src));
	if (pushed == EDGE_PUSH_TO_KERNEL)
		return XDP_PASS;
	if (pushed != 0)
		return -1;
	return leave_via(ctx, egress_ifindex, stats);
}

static EDGE_ALWAYS_INLINE struct vip_value *lookup_vip_rule(struct vip_key *key)
{
	struct vip_value *rule = bpf_map_lookup_elem(&vip_table, key);
	__u16 wire_port = key->port;
	__u16 port = __builtin_bswap16(wire_port);
	key->port = 0;
	struct vip_range_value *ranges = bpf_map_lookup_elem(&vip_range_table, key);
	key->port = wire_port;
	if (!ranges)
		return rule;
#pragma unroll
	for (int i = 0; i < EDGE_MAX_RANGES; i++) {
		if (i < ranges->count && port >= ranges->ranges[i].start && port <= ranges->ranges[i].end) {
			// A stale exact row must not override newly claimed range coverage.
			if (rule)
				return (void *) 0;
			key->port = __builtin_bswap16(ranges->ranges[i].start);
			struct vip_value *matched = bpf_map_lookup_elem(&vip_range_backends, key);
			if (matched && matched->generation == ranges->ranges[i].generation)
				return matched;
			return (void *) 0;
		}
	}
	return rule;
}

static EDGE_ALWAYS_INLINE int vip_owned(const __u8 *addr)
{
	struct vip_addr_key key;
	__builtin_memcpy(key.vip, addr, 16);
	struct vip_owned_value *value = bpf_map_lookup_elem(&vip_owned_table, &key);
	return value ? ((value->blocked || value->expires_at_ns <= bpf_ktime_get_ns()) ? 2 : 1) : 0;
}

// return_stats_key fills key with the listener a reply sourced from vip came
// from, for vip_return_stats_table: proto and the reply's source port, resolved
// the way edge_lb resolves a request's destination port, so a UDP port range
// counts under its start port as the forward counters do. has_ports is 0 for a
// reply carrying no readable ports. A reply whose port matches no listener, or
// that has none, counts under port 0. Protocols other than TCP, UDP, ICMP and
// ICMPv6 share protocol 0, since edge_return claims any protocol and keying on
// each would let one address take up to 256 rows.
static EDGE_ALWAYS_INLINE void return_stats_key(struct vip_key *key, const __u8 *vip, __u8 proto, int has_ports,
						__be16 sport)
{
	__builtin_memset(key, 0, sizeof(*key));
	if (proto == EDGE_IPPROTO_TCP || proto == EDGE_IPPROTO_UDP || proto == EDGE_IPPROTO_ICMP ||
	    proto == EDGE_IPPROTO_ICMPV6)
		key->proto = proto;
	__builtin_memcpy(key->vip, vip, 16);
	if (!has_ports)
		return;
	key->port = sport;
	if (!lookup_vip_rule(key))
		key->port = 0;
}

static EDGE_ALWAYS_INLINE int addr16_eq(const __u8 a[16], const __u8 b[16])
{
	__u64 a0, a1, b0, b1;
	__builtin_memcpy(&a0, a, 8);
	__builtin_memcpy(&a1, &a[8], 8);
	__builtin_memcpy(&b0, b, 8);
	__builtin_memcpy(&b1, &b[8], 8);
	return a0 == b0 && a1 == b1;
}

static EDGE_ALWAYS_INLINE int addr4_eq(const __u8 a[4], const __u8 b[4])
{
	__u32 x, y;
	__builtin_memcpy(&x, a, 4);
	__builtin_memcpy(&y, b, 4);
	return x == y;
}

// Forwarding ICMP errors to the backend.
//
// With direct server return a backend replies from the VIP, so an error about
// that reply, from a router on the way to the client, is addressed to the VIP
// and arrives here rather than at the backend. This node's kernel has no
// socket for the flow and discards it; the backend never hears, so a smaller
// path MTU mid-path stalls the connection after its handshake.
//
// edge_lb_icmp6_error and edge_lb_icmp4_error claim Destination Unreachable,
// Packet Too Big (IPv6) and Time Exceeded addressed to an address with
// listeners, and send the error, unmodified, to the backend that owns the
// flow. The error's own header carries no ports, so the flow comes from the
// quote: a reply from the VIP, so the quoted source port names the listener
// and the quoted destination is the client, the address and port a request
// hashes on. Hashing those the way edge_lb hashes a request picks the same
// backend, statelessly and on any gateway node.
//
// Once the destination is a VIP address the error is claimed: a quote too short
// to carry the ports counts as icmp_error_truncated, and one that is not a TCP
// or UDP reply from that VIP to one of its listeners as icmp_error_no_listener.
// Neither has a listener to count against. A forwarded error counts in the
// listener's vip_stats, spends a token from icmp_fwd_rate_bucket, and is
// dropped rather than answered if the fabric refuses it for size: no error is
// ever sent about an error.
//
// An error to a VIP that matches no listener used to reach this node's kernel
// and is now dropped. The kernel holds no socket for a VIP flow; such an error
// could only be about something the kernel itself sent from the VIP, such as an
// echo reply, and dropping it costs only the path MTU the kernel would have
// cached for that.
static EDGE_ALWAYS_INLINE int edge_lb_icmp6_error(struct xdp_md *ctx, struct edge_ethhdr *eth,
						  struct edge_ip6hdr *ip6, void *data_end, int owned)
{
	__u8 *icmp = (void *) (ip6 + 1);
	if ((void *) (icmp + 1) > data_end)
		return pass_unclaimed_lb(ctx);
	__u8 type = icmp[0];
	if (type != EDGE_ICMPV6_DEST_UNREACH && type != EDGE_ICMPV6_PACKET_TOO_BIG &&
	    type != EDGE_ICMPV6_TIME_EXCEEDED)
		return pass_unclaimed_lb(ctx);
	if (is_v4_mapped(ip6->daddr))
		return pass_unclaimed_lb(ctx);
	struct vip_addr_key ak;
	__builtin_memcpy(ak.vip, ip6->daddr, 16);
	if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
		return pass_unclaimed_lb(ctx);
	if (owned == 2)
		return XDP_DROP;

	__u32 payload_len = __builtin_bswap16(ip6->payload_len);
	struct edge_ip6hdr *q = (void *) (icmp + EDGE_ICMP_HDR_LEN);
	struct edge_l4ports *qports = (void *) (q + 1);
	if ((void *) (qports + 1) > data_end ||
	    payload_len < EDGE_ICMP_HDR_LEN + EDGE_IP6HDR_LEN + sizeof(*qports)) {
		count_drop(DROP_REASON_ICMP_ERROR_TRUNCATED);
		return XDP_DROP;
	}
	if ((q->nexthdr != EDGE_IPPROTO_TCP && q->nexthdr != EDGE_IPPROTO_UDP) ||
	    !addr16_eq(q->saddr, ip6->daddr) || is_v4_mapped(q->daddr)) {
		count_drop(DROP_REASON_ICMP_ERROR_NO_LISTENER);
		return XDP_DROP;
	}

	struct vip_key vk;
	__builtin_memset(&vk, 0, sizeof(vk));
	vk.proto = q->nexthdr;
	vk.port = qports->source;
	__builtin_memcpy(vk.vip, ip6->daddr, 16);
	struct vip_value *rule = lookup_vip_rule(&vk);
	if (!rule) {
		count_drop(DROP_REASON_ICMP_ERROR_NO_LISTENER);
		return XDP_DROP;
	}

	struct vip_stats_value *stats = stats_row(&vip_stats_table, &vk);
	count_match(stats, (__u64) ((char *) data_end - (char *) eth));
	if (!take_token(&icmp_fwd_rate_bucket)) {
		count_claimed_drop(DROP_REASON_ICMP_RATE_LIMITED, stats);
		return XDP_DROP;
	}

	__u16 frag_mtu = 0;
	int verdict = lb_forward(ctx, rule, stats, q->daddr, &vk, qports->dest,
				 __builtin_bswap16((__u16) (EDGE_IP6HDR_LEN + payload_len)), EDGE_IPPROTO_IPV6,
				 &frag_mtu);
	return verdict >= 0 ? verdict : XDP_DROP;
}

// edge_lb_icmp4_error is edge_lb_icmp6_error for IPv4: Destination Unreachable,
// any code, Fragmentation Needed included, and Time Exceeded. The caller has
// validated the outer header as edge_lb_v4 does; hlen and tot_len are its. A
// fragmented error is not claimed, as no fragment to a VIP is forwarded. The
// quoted header may carry options, and only a first or unfragmented quote
// carries ports. Padding past tot_len is trimmed before the outer header goes
// on, as edge_lb_v4 does.
static EDGE_ALWAYS_INLINE int edge_lb_icmp4_error(struct xdp_md *ctx, struct edge_ethhdr *eth,
						  struct edge_iphdr *ip4, __u32 hlen, __u32 tot_len,
						  void *data_end)
{
	if (__builtin_bswap16(ip4->frag_off) & EDGE_IP_FRAGMENT)
		return pass_unclaimed_lb(ctx);
	__u8 *icmp = (__u8 *) ip4 + hlen;
	if ((void *) (icmp + 1) > data_end || hlen + EDGE_ICMP_HDR_LEN > tot_len)
		return pass_unclaimed_lb(ctx);
	__u8 type = icmp[0];
	if (type != EDGE_ICMP_DEST_UNREACH && type != EDGE_ICMP_TIME_EXCEEDED)
		return pass_unclaimed_lb(ctx);

	struct vip_addr_key ak;
	map_v4(ak.vip, ip4->daddr);
	if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
		return pass_unclaimed_lb(ctx);

	struct edge_iphdr *q = (void *) (icmp + EDGE_ICMP_HDR_LEN);
	if ((void *) (q + 1) > data_end || hlen + EDGE_ICMP_HDR_LEN + EDGE_IP4HDR_LEN > tot_len) {
		count_drop(DROP_REASON_ICMP_ERROR_TRUNCATED);
		return XDP_DROP;
	}
	__u32 qhlen = (q->ver_ihl & 0x0f) << 2;
	if ((q->ver_ihl >> 4) != 4 || qhlen < EDGE_IP4HDR_LEN ||
	    (q->protocol != EDGE_IPPROTO_TCP && q->protocol != EDGE_IPPROTO_UDP) ||
	    (__builtin_bswap16(q->frag_off) & EDGE_IP_OFFSET) || !addr4_eq(q->saddr, ip4->daddr)) {
		count_drop(DROP_REASON_ICMP_ERROR_NO_LISTENER);
		return XDP_DROP;
	}
	struct edge_l4ports *qports = (void *) ((__u8 *) q + qhlen);
	if ((void *) (qports + 1) > data_end ||
	    hlen + EDGE_ICMP_HDR_LEN + qhlen + sizeof(*qports) > tot_len) {
		count_drop(DROP_REASON_ICMP_ERROR_TRUNCATED);
		return XDP_DROP;
	}

	struct vip_key vk;
	__builtin_memset(&vk, 0, sizeof(vk));
	vk.proto = q->protocol;
	vk.port = qports->source;
	__builtin_memcpy(vk.vip, ak.vip, 16);
	struct vip_value *rule = lookup_vip_rule(&vk);
	if (!rule) {
		count_drop(DROP_REASON_ICMP_ERROR_NO_LISTENER);
		return XDP_DROP;
	}

	struct vip_stats_value *stats = stats_row(&vip_stats_table, &vk);
	count_match(stats, (__u64) ((char *) data_end - (char *) eth));
	if (!take_token(&icmp_fwd_rate_bucket)) {
		count_claimed_drop(DROP_REASON_ICMP_RATE_LIMITED, stats);
		return XDP_DROP;
	}

	// Everything the forward needs is copied out before the trim, which
	// invalidates every pointer into the packet.
	__u8 client[16];
	map_v4(client, q->daddr);
	__be16 cport = qports->dest;

	__u32 frame_l3 = (__u32) ((long) data_end - (long) ip4);
	if (frame_l3 > tot_len) {
		if (bpf_xdp_adjust_tail(ctx, -(int) (frame_l3 - tot_len)) != 0) {
			count_claimed_drop(DROP_REASON_ADJUST_HEAD_FAILED, stats);
			return XDP_DROP;
		}
	}

	__u16 frag_mtu = 0;
	int verdict = lb_forward(ctx, rule, stats, client, &vk, cport, __builtin_bswap16((__u16) tot_len),
				 EDGE_IPPROTO_IPIP, &frag_mtu);
	return verdict >= 0 ? verdict : XDP_DROP;
}

static EDGE_ALWAYS_INLINE int edge_lb_v6(struct xdp_md *ctx, struct edge_ethhdr *eth, void *data_end)
{
	struct edge_ip6hdr *ip6 = (void *) (eth + 1);
	if ((void *) (ip6 + 1) > data_end)
		return pass_unclaimed_lb(ctx);

	int owned = vip_owned(ip6->daddr);
	if (ip6->nexthdr == EDGE_IPPROTO_ICMPV6)
		return edge_lb_icmp6_error(ctx, eth, ip6, data_end, owned);
	if (ip6->nexthdr != EDGE_IPPROTO_TCP && ip6->nexthdr != EDGE_IPPROTO_UDP) {
		if (owned)
			return XDP_DROP;
		return pass_unclaimed_lb(ctx);
	}

	if (owned == 2)
		return XDP_DROP;

	if (is_v4_mapped(ip6->daddr))
		return pass_unclaimed_lb(ctx);

	struct edge_l4ports *ports = (void *) (ip6 + 1);
	if ((void *) (ports + 1) > data_end)
		return owned ? XDP_DROP : pass_unclaimed_lb(ctx);

	struct vip_key vk;
	__builtin_memset(&vk, 0, sizeof(vk));
	vk.proto = ip6->nexthdr;
	vk.port = ports->dest;
	__builtin_memcpy(vk.vip, ip6->daddr, 16);

	struct vip_value *rule = lookup_vip_rule(&vk);
	if (!rule)
		return owned ? XDP_DROP : pass_unclaimed_lb(ctx);

	// Claimed past this point -- every subsequent failure is a drop, not
	// a pass-through (this gateway owns this VIP+port+protocol).
	struct vip_stats_value *stats = stats_row(&vip_stats_table, &vk);
	count_match(stats, (__u64) ((char *) data_end - (char *) eth));

	// The outer header's payload length must cover the entire inner packet
	// including its own 40-byte IPv6 header, not just the transport payload the
	// inner payload_len names. Passing that field directly undercounts the outer
	// length by exactly 40 bytes on every packet, which a receiver parses as an
	// invalid length. usid_ingress's decap reads at fixed offsets and never
	// validates the length, so this is invisible on that path while any
	// length-validating hop would reject every packet pushed.
	__be16 outer_payload_len =
		__builtin_bswap16((__u16) sizeof(struct edge_ip6hdr) + __builtin_bswap16(ip6->payload_len));

	__u16 frag_mtu = 0;
	int verdict = lb_forward(ctx, rule, stats, ip6->saddr, &vk, ports->source, outer_payload_len,
				 EDGE_IPPROTO_IPV6, &frag_mtu);
	if (verdict >= 0)
		return verdict;
	// A fabric route under 1320 bytes cannot carry even a minimum-MTU packet
	// once encapsulated, so no Packet Too Big would help; the drop is already
	// counted as fib_frag_needed.
	if (frag_mtu >= EDGE_IPV6_MIN_MTU + EDGE_IP6HDR_LEN)
		return send_too_big6(ctx, frag_mtu - EDGE_IP6HDR_LEN);
	return XDP_DROP;
}

// edge_lb_v4 claims an IPv4 TCP or UDP packet to one of this gateway's IPv4
// VIPs. Everything that decides whether to claim it is checked first, so a
// short or malformed header is passed on unclaimed, for the later slots and the
// kernel to judge, rather than dropped here: the version, a header length of at
// least 20 bytes, a total length that covers the header and fits the frame,
// and a whole TCP or UDP header inside that total length. The header checksum
// is not checked; the packet travels unmodified, and the backend's kernel
// drops it if it is wrong.
//
// Options are carried unchanged, and the transport header is read past them.
// Bytes past the total length are Ethernet padding, which a short frame
// carries to reach the minimum size; they are trimmed before the outer header
// goes on, so its payload length is exactly the inner packet's.
static EDGE_ALWAYS_INLINE int edge_lb_v4(struct xdp_md *ctx, struct edge_ethhdr *eth, void *data_end)
{
	struct edge_iphdr *ip4 = (void *) (eth + 1);
	if ((void *) (ip4 + 1) > data_end)
		return pass_unclaimed_lb(ctx);
	if ((ip4->ver_ihl >> 4) != 4)
		return pass_unclaimed_lb(ctx);
	__u32 hlen = (ip4->ver_ihl & 0x0f) << 2;
	if (hlen < EDGE_IP4HDR_LEN)
		return pass_unclaimed_lb(ctx);
	__u32 tot_len = __builtin_bswap16(ip4->tot_len);
	__u32 frame_l3 = (__u32) ((long) data_end - (long) ip4);
	if (tot_len < hlen || tot_len > frame_l3)
		return pass_unclaimed_lb(ctx);

	__u8 proto = ip4->protocol;
	if (proto == EDGE_IPPROTO_ICMP)
		return edge_lb_icmp4_error(ctx, eth, ip4, hlen, tot_len, data_end);
	if (proto != EDGE_IPPROTO_TCP && proto != EDGE_IPPROTO_UDP)
		return pass_unclaimed_lb(ctx);

	__u8 vip[16];
	map_v4(vip, ip4->daddr);

	__u16 frag_off = __builtin_bswap16(ip4->frag_off);
	if (frag_off & EDGE_IP_FRAGMENT) {
		struct vip_addr_key ak;
		__builtin_memcpy(ak.vip, vip, 16);
		if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
			return pass_unclaimed_lb(ctx);
		count_drop(DROP_REASON_IPV4_FRAGMENT);
		return XDP_DROP;
	}

	__u32 l4min = proto == EDGE_IPPROTO_TCP ? 20 : 8;
	if (hlen + l4min > tot_len)
		return pass_unclaimed_lb(ctx);
	struct edge_l4ports *ports = (void *) ((__u8 *) ip4 + hlen);
	if ((void *) (ports + 1) > data_end)
		return pass_unclaimed_lb(ctx);

	struct vip_key vk;
	__builtin_memset(&vk, 0, sizeof(vk));
	vk.proto = proto;
	vk.port = ports->dest;
	__builtin_memcpy(vk.vip, vip, 16);

	struct vip_value *rule = lookup_vip_rule(&vk);
	if (!rule)
		return pass_unclaimed_lb(ctx); // not one of this gateway's VIPs

	struct vip_stats_value *stats = stats_row(&vip_stats_table, &vk);
	count_match(stats, (__u64) ((char *) data_end - (char *) eth));

	__u8 client[16];
	map_v4(client, ip4->saddr);
	__be16 sport = ports->source;
	int answerable = (frag_off & EDGE_IP_DF) && hlen == EDGE_IP4HDR_LEN &&
			 v4_answerable_source(ip4->saddr);

	if (frame_l3 > tot_len) {
		if (bpf_xdp_adjust_tail(ctx, -(int) (frame_l3 - tot_len)) != 0) {
			count_claimed_drop(DROP_REASON_ADJUST_HEAD_FAILED, stats);
			return XDP_DROP;
		}
	}

	__u16 frag_mtu = 0;
	int verdict = lb_forward(ctx, rule, stats, client, &vk, sport, __builtin_bswap16((__u16) tot_len),
				 EDGE_IPPROTO_IPIP, &frag_mtu);
	if (verdict >= 0)
		return verdict;
	if (answerable && frag_mtu >= EDGE_IPV4_MIN_MTU + EDGE_IP6HDR_LEN)
		return send_frag_needed4(ctx, frag_mtu - EDGE_IP6HDR_LEN);
	return XDP_DROP;
}

SEC("xdp")
int edge_lb(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct edge_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return pass_unclaimed_lb(ctx);
	if (eth->h_proto == __builtin_bswap16(EDGE_ETH_P_IPV6))
		return edge_lb_v6(ctx, eth, data_end);
	if (eth->h_proto == __builtin_bswap16(EDGE_ETH_P_IP))
		return edge_lb_v4(ctx, eth, data_end);
	return pass_unclaimed_lb(ctx);
}

// edge_return forwards the other half of a load-balanced connection: a reply a
// backend sent to a client, sourced from one of this node's VIPs, crossing this
// node on its way to the fabric.
//
// DSR means the two halves never traverse the same stateful path. The forward
// half reaches the backend inside an SRv6 packet, through XDP, which netfilter
// never sees, so connection tracking holds no record of the inner flow. When the
// plain reply crosses this node, tracking marks it INVALID and kube-proxy's
// KUBE-FORWARD chain drops it on its first rule. That is not a misconfiguration
// to exempt: no forward packet will ever create the entry the reply is judged
// against. This program forwards the reply itself, before netfilter, so the
// question never arises and the node keeps its stock forwarding rules.
//
// Attached only to the interfaces facing the compute tier, never the public
// uplink. On the uplink, an external client could source a packet from a VIP
// address and have it forwarded unexamined; from the compute side that traffic
// is this gateway's own by construction.
//
// Where a node has no compute tier behind it, no interface is configured and
// this program is never attached: the packet path is unchanged.
//
// Matching is on the source address alone -- see struct vip_addr_key. There is
// no per-flow state and no relationship to the forward half's backend choice,
// so it holds under anycast the same way the forward path does: a site with two
// edge nodes may take the request through one and the reply through the other,
// and both hold the same VIP rows.
static EDGE_ALWAYS_INLINE int edge_return_v6(struct xdp_md *ctx, struct edge_ethhdr *eth, void *data_end)
{
	struct edge_ip6hdr *ip6 = (void *) (eth + 1);
	if ((void *) (ip6 + 1) > data_end)
		return pass_unclaimed_return(ctx);
	if (is_v4_mapped(ip6->saddr))
		return pass_unclaimed_return(ctx);

	struct vip_addr_key ak;
	__builtin_memset(&ak, 0, sizeof(ak));
	__builtin_memcpy(ak.vip, ip6->saddr, 16);

	if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
		return pass_unclaimed_return(ctx); // not sourced from one of this gateway's VIPs

	// Claimed past this point: this node owns the source address, so every
	// subsequent failure is a counted drop rather than a pass-through that
	// would meet the connection-tracking drop this program exists to avoid.
	// An unresolved next hop is not a failure; see return_neigh_fallback.
	int has_ports = 0;
	__be16 sport = 0;
	struct edge_l4ports *ports = (void *) (ip6 + 1);
	if ((ip6->nexthdr == EDGE_IPPROTO_TCP || ip6->nexthdr == EDGE_IPPROTO_UDP) &&
	    (void *) (ports + 1) <= data_end) {
		has_ports = 1;
		sport = ports->source;
	}
	struct vip_key rk;
	return_stats_key(&rk, ip6->saddr, ip6->nexthdr, has_ports, sport);
	struct vip_stats_value *stats = stats_row(&vip_return_stats_table, &rk);
	count_match(stats, (__u64) ((char *) data_end - (char *) eth));

	// Forwarding in XDP means the kernel never sees this packet, so nothing
	// else decrements the hop limit. Omitting it would forward a looping
	// packet forever and make this node invisible to traceroute. No ICMPv6
	// Time Exceeded is emitted, and a reply too big for its route is dropped
	// as fib_frag_needed without a Packet Too Big; only edge_lb sends one.
	if (ip6->hop_limit <= 1) {
		count_claimed_drop(DROP_REASON_RETURN_HOP_LIMIT, stats);
		return XDP_DROP;
	}

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib_and_write_eth(ctx, ctx->ingress_ifindex, ip6->saddr, ip6->daddr,
						 (__u16) (sizeof(*ip6) + __builtin_bswap16(ip6->payload_len)),
						 eth, &egress_ifindex, 0);
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH)
		return return_neigh_fallback();
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		// Including BPF_FIB_LKUP_RET_NOT_FWDED, which covers both a
		// locally destined reply and forwarding being disabled on this
		// interface. Passing those to the stack instead would deliver
		// the first correctly while turning the second back into the
		// silent connection-tracking drop, with nothing counted either
		// way. A counted drop is diagnosable; attach-time sysctls (see
		// setupGatewayDatapath) are what keep the second from arising.
		count_fib_drop(fib_rc, stats);
		return XDP_DROP;
	}

	ip6->hop_limit -= 1;
	return leave_via(ctx, egress_ifindex, stats);
}

// edge_return_v4 is edge_return_v6 for a reply sourced from an IPv4 VIP. The
// header is validated as edge_lb_v4 validates it before anything is claimed.
// Any protocol is accepted and a fragment is forwarded like any other packet,
// since nothing here reads past the IPv4 header. The TTL is decremented with
// the header checksum updated incrementally, as the kernel's own forwarding
// does (RFC 1624): the TTL is the high byte of its 16-bit word, so the word
// drops by 0x0100 and the checksum rises by the same, end-around carry
// included.
static EDGE_ALWAYS_INLINE int edge_return_v4(struct xdp_md *ctx, struct edge_ethhdr *eth, void *data_end)
{
	struct edge_iphdr *ip4 = (void *) (eth + 1);
	if ((void *) (ip4 + 1) > data_end)
		return pass_unclaimed_return(ctx);
	if ((ip4->ver_ihl >> 4) != 4)
		return pass_unclaimed_return(ctx);
	__u32 hlen = (ip4->ver_ihl & 0x0f) << 2;
	__u32 tot_len = __builtin_bswap16(ip4->tot_len);
	if (hlen < EDGE_IP4HDR_LEN || tot_len < hlen ||
	    tot_len > (__u32) ((long) data_end - (long) ip4))
		return pass_unclaimed_return(ctx);

	struct vip_addr_key ak;
	map_v4(ak.vip, ip4->saddr);
	if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
		return pass_unclaimed_return(ctx);

	// Only a first or unfragmented TCP or UDP packet carries ports, and only
	// inside the header's total length.
	__u8 proto = ip4->protocol;
	int has_ports = 0;
	__be16 sport = 0;
	struct edge_l4ports *ports = (void *) ((__u8 *) ip4 + hlen);
	if ((proto == EDGE_IPPROTO_TCP || proto == EDGE_IPPROTO_UDP) &&
	    !(__builtin_bswap16(ip4->frag_off) & EDGE_IP_OFFSET) && hlen + sizeof(*ports) <= tot_len &&
	    (void *) (ports + 1) <= data_end) {
		has_ports = 1;
		sport = ports->source;
	}
	struct vip_key rk;
	return_stats_key(&rk, ak.vip, proto, has_ports, sport);
	struct vip_stats_value *stats = stats_row(&vip_return_stats_table, &rk);
	count_match(stats, (__u64) ((char *) data_end - (char *) eth));

	if (ip4->ttl <= 1) {
		count_claimed_drop(DROP_REASON_RETURN_HOP_LIMIT, stats);
		return XDP_DROP;
	}

	__u32 egress_ifindex = 0;
	long fib_rc = resolve_fib4_and_write_eth(ctx, ctx->ingress_ifindex, ip4->saddr, ip4->daddr,
						  (__u16) tot_len, eth, &egress_ifindex);
	if (fib_rc == BPF_FIB_LKUP_RET_NO_NEIGH)
		return return_neigh_fallback();
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		count_fib_drop(fib_rc, stats);
		return XDP_DROP;
	}

	__u32 check = ip4->check;
	check += __builtin_bswap16(0x0100);
	ip4->check = (__be16) (check + (check >= 0xFFFF));
	ip4->ttl -= 1;
	return leave_via(ctx, egress_ifindex, stats);
}

SEC("xdp")
int edge_return(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data;
	void *data_end = (void *) (long) ctx->data_end;

	struct edge_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return pass_unclaimed_return(ctx);
	if (eth->h_proto == __builtin_bswap16(EDGE_ETH_P_IPV6))
		return edge_return_v6(ctx, eth, data_end);
	if (eth->h_proto == __builtin_bswap16(EDGE_ETH_P_IP))
		return edge_return_v4(ctx, eth, data_end);
	return pass_unclaimed_return(ctx);
}

// TC verdicts, reproduced to avoid a second header dependency. TC_ACT_UNSPEC
// is TCX_NEXT under TCX: the next program or classifier on the hook decides.
#define EDGE_TC_ACT_UNSPEC (-1)

// edge_return_neigh_v6 is edge_return_neigh for an IPv6 reply, whose headers
// start at data.
static EDGE_ALWAYS_INLINE int edge_return_neigh_v6(struct __sk_buff *skb, void *data, void *data_end)
{
	struct edge_ip6hdr *ip6 = data + sizeof(struct edge_ethhdr);
	if ((void *) (ip6 + 1) > data_end || is_v4_mapped(ip6->saddr) || ip6->hop_limit <= 1)
		return EDGE_TC_ACT_UNSPEC;
	struct vip_addr_key ak;
	__builtin_memset(&ak, 0, sizeof(ak));
	__builtin_memcpy(ak.vip, ip6->saddr, 16);
	if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
		return EDGE_TC_ACT_UNSPEC;

	// tot_len 0 has the lookup check the route's MTU against the sk_buff,
	// a GRO-merged one included, and only where the neighbor is resolved;
	// either way this program forwards only what the kernel would.
	struct bpf_fib_lookup fib;
	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = EDGE_AF_INET6;
	__builtin_memcpy(&fib.ipv6_src, ip6->saddr, 16);
	__builtin_memcpy(&fib.ipv6_dst, ip6->daddr, 16);
	fib.ifindex = skb->ingress_ifindex;
	long rc = bpf_fib_lookup(skb, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT);
	if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH)
		return EDGE_TC_ACT_UNSPEC;

	ip6->hop_limit -= 1;
	// The lookup left the next hop in ipv6_dst, and its family in family.
	struct bpf_redir_neigh nh;
	__builtin_memset(&nh, 0, sizeof(nh));
	nh.nh_family = fib.family;
	__builtin_memcpy(nh.ipv6_nh, fib.ipv6_dst, 16);
	return bpf_redirect_neigh(fib.ifindex, &nh, sizeof(nh), 0);
}

// edge_return_neigh_v4 is edge_return_neigh for an IPv4 reply.
static EDGE_ALWAYS_INLINE int edge_return_neigh_v4(struct __sk_buff *skb, void *data, void *data_end)
{
	struct edge_iphdr *ip4 = data + sizeof(struct edge_ethhdr);
	if ((void *) (ip4 + 1) > data_end || (ip4->ver_ihl >> 4) != 4 || ip4->ttl <= 1)
		return EDGE_TC_ACT_UNSPEC;
	// The header checks edge_return_v4 makes before it claims anything: a
	// header it passed unclaimed is not passed on here either.
	__u32 hlen = (ip4->ver_ihl & 0x0f) << 2;
	__u32 tot_len = __builtin_bswap16(ip4->tot_len);
	if (hlen < EDGE_IP4HDR_LEN || tot_len < hlen || tot_len > skb->len - sizeof(struct edge_ethhdr))
		return EDGE_TC_ACT_UNSPEC;
	struct vip_addr_key ak;
	map_v4(ak.vip, ip4->saddr);
	if (!bpf_map_lookup_elem(&vip_addr_table, &ak))
		return EDGE_TC_ACT_UNSPEC;

	struct bpf_fib_lookup fib;
	__builtin_memset(&fib, 0, sizeof(fib));
	fib.family = EDGE_AF_INET;
	__builtin_memcpy(&fib.ipv4_src, ip4->saddr, 4);
	__builtin_memcpy(&fib.ipv4_dst, ip4->daddr, 4);
	fib.ifindex = skb->ingress_ifindex;
	long rc = bpf_fib_lookup(skb, &fib, sizeof(fib), BPF_FIB_LOOKUP_DIRECT);
	if (rc != BPF_FIB_LKUP_RET_SUCCESS && rc != BPF_FIB_LKUP_RET_NO_NEIGH)
		return EDGE_TC_ACT_UNSPEC;

	// As edge_return_v4 decrements it (RFC 1624).
	__u32 check = ip4->check;
	check += __builtin_bswap16(0x0100);
	ip4->check = (__be16) (check + (check >= 0xFFFF));
	ip4->ttl -= 1;
	// An IPv4 route through an IPv6 next hop (RFC 5549) reports family
	// AF_INET6 and the next hop in ipv6_dst.
	struct bpf_redir_neigh nh;
	__builtin_memset(&nh, 0, sizeof(nh));
	nh.nh_family = fib.family;
	if (fib.family == EDGE_AF_INET6)
		__builtin_memcpy(nh.ipv6_nh, fib.ipv6_dst, 16);
	else
		nh.ipv4_nh = fib.ipv4_dst;
	return bpf_redirect_neigh(fib.ifindex, &nh, sizeof(nh), 0);
}

// edge_return_neigh delivers the replies edge_return hands to the kernel for
// an unresolved next hop (return_neigh_fallback). It runs on TC ingress of the
// interfaces edge_return runs on, so it sees a frame only once edge_return has
// passed it, and before netfilter, which would drop a TCP SYN-ACK, FIN or RST
// there as INVALID: DSR leaves connection tracking no entry for the flow.
//
// It does not ask why the frame was passed. edge_return claims every reply
// from a VIP and forwards or drops it itself, except one whose next hop is
// unresolved, so a VIP-sourced frame arriving here is that fallback, or one
// edge_return never saw, as when its dispatcher slot's lease has lapsed.
// Either way the reply is forwarded the way edge_return would forward it.
//
// A reply sourced from one of this node's VIPs is forwarded as the kernel
// would: route lookup from the ingress interface, hop limit or TTL decremented,
// then bpf_redirect_neigh to the route's interface and next hop. The neighbor
// layer queues the reply while it solicits the next hop, and a tagged side's
// VLAN netdevice tags it on transmit. Later replies find the entry and stay in
// edge_return.
//
// Everything else goes on to the hook's next program unchanged: traffic not
// from a VIP, a hop limit or TTL that would expire, and any route the lookup
// does not resolve or refuses for size, which the kernel then answers or
// drops as before.
SEC("tc")
int edge_return_neigh(struct __sk_buff *skb)
{
	// A frame tagged for a VLAN this interface does not terminate reaches
	// the hook with its tag already moved out of the frame, so its headers
	// read as untagged. It belongs to that VLAN's netdevice, not to this
	// side, and edge_return never claimed it.
	if (skb->vlan_present)
		return EDGE_TC_ACT_UNSPEC;
	// The headers this reads, Ethernet then a fixed IPv6 header, must sit in
	// the sk_buff's linear part for direct access.
	const __u32 need = sizeof(struct edge_ethhdr) + sizeof(struct edge_ip6hdr);
	void *data = (void *) (long) skb->data;
	void *data_end = (void *) (long) skb->data_end;
	if (data + need > data_end && skb->len >= need) {
		if (bpf_skb_pull_data(skb, need) != 0)
			return EDGE_TC_ACT_UNSPEC;
		data = (void *) (long) skb->data;
		data_end = (void *) (long) skb->data_end;
	}
	struct edge_ethhdr *eth = data;
	if ((void *) (eth + 1) > data_end)
		return EDGE_TC_ACT_UNSPEC;
	if (eth->h_proto == __builtin_bswap16(EDGE_ETH_P_IPV6))
		return edge_return_neigh_v6(skb, data, data_end);
	if (eth->h_proto == __builtin_bswap16(EDGE_ETH_P_IP))
		return edge_return_neigh_v4(skb, data, data_end);
	return EDGE_TC_ACT_UNSPEC;
}

char _license[] SEC("license") = "GPL";
