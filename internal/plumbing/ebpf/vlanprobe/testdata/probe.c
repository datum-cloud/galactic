//go:build ignore

// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// probe.c observes where an 802.1Q tag is when a frame reaches an XDP or tc
// hook, and what the kernel does with redirects toward VLAN netdevices. It is
// characterization code for the vlanprobe root test only: no Galactic binary
// loads it. Every program records into one hash map and passes the frame on
// unchanged, except the two redirect programs, which forward IPv4 frames to
// the interface bpf_fib_lookup returns (or to a fixed interface) so the test
// can see what reaches the far side.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __ksym __attribute__((section(".ksyms")))
#define __weak __attribute__((weak))

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) =
	(void *) BPF_FUNC_map_update_elem;
static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params, int plen, __u32 flags) =
	(void *) BPF_FUNC_fib_lookup;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *) BPF_FUNC_redirect;

// Present on kernels 6.8 and later, implemented by a few drivers (veth among
// them). Weak, so the object still loads where the kfunc does not exist.
extern int bpf_xdp_metadata_rx_vlan_tag(const struct xdp_md *ctx, __be16 *vlan_proto,
					__u16 *vlan_tci) __ksym __weak;

enum hook {
	HOOK_XDP      = 1, // xdp_observe
	HOOK_TC       = 2, // tc_observe
	HOOK_XDP_META = 3, // xdp_observe_meta (device-bound)
	HOOK_XDP_FIB  = 4, // xdp_fib_redirect
	HOOK_TC_FIB   = 5, // tc_fib_redirect
};

// One row per distinct observation. data_proto and data_vid are read from the
// packet bytes; meta_* come from skb metadata (tc) or the XDP metadata kfunc.
struct obs_key {
	__u32 hook;
	__u32 ifindex;
	__u16 data_proto; // EtherType at offset 12, host order
	__u16 data_vid;   // VLAN ID in packet data when data_proto is 802.1Q/802.1ad
	__u16 inner_proto; // EtherType after one in-data tag, else 0
	__u16 meta_vid;   // VLAN ID from metadata
	__u16 meta_proto; // tag protocol from metadata, host order
	__u8 meta_state;  // 0 none, 1 present, 2 kfunc error
	__u8 pad;
	__s32 fib_rc;     // bpf_fib_lookup return, fib hooks only, else -1
	__u32 fib_ifindex;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct obs_key);
	__type(value, __u64);
} observations SEC(".maps");

// redirect_cfg[0]: 0 means redirect to the FIB result, otherwise this ifindex.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} redirect_cfg SEC(".maps");

static __always_inline __u16 bswap16(__u16 v) { return (v << 8) | (v >> 8); }

static __always_inline void record(struct obs_key *k)
{
	__u64 one = 1, *v = bpf_map_lookup_elem(&observations, k);
	if (v)
		__sync_fetch_and_add(v, 1);
	else
		bpf_map_update_elem(&observations, k, &one, BPF_NOEXIST);
}

static __always_inline void read_data(struct obs_key *k, void *data, void *end)
{
	unsigned char *p = data;
	if (p + 14 > (unsigned char *) end)
		return;
	k->data_proto = ((__u16) p[12] << 8) | p[13];
	if ((k->data_proto == ETH_P_8021Q || k->data_proto == ETH_P_8021AD) && p + 18 <= (unsigned char *) end) {
		k->data_vid = (((__u16) p[14] << 8) | p[15]) & 0x0fff;
		k->inner_proto = ((__u16) p[16] << 8) | p[17];
	}
}

SEC("xdp")
int xdp_observe(struct xdp_md *ctx)
{
	struct obs_key k = { .hook = HOOK_XDP, .ifindex = ctx->ingress_ifindex, .fib_rc = -1 };
	read_data(&k, (void *) (long) ctx->data, (void *) (long) ctx->data_end);
	record(&k);
	return XDP_PASS;
}

SEC("xdp")
int xdp_observe_meta(struct xdp_md *ctx)
{
	struct obs_key k = { .hook = HOOK_XDP_META, .ifindex = ctx->ingress_ifindex, .fib_rc = -1 };
	__be16 proto = 0;
	__u16 tci = 0;
	read_data(&k, (void *) (long) ctx->data, (void *) (long) ctx->data_end);
	if (bpf_xdp_metadata_rx_vlan_tag) {
		int err = bpf_xdp_metadata_rx_vlan_tag(ctx, &proto, &tci);
		if (err == 0) {
			k.meta_state = 1;
			k.meta_vid = tci & 0x0fff;
			k.meta_proto = bswap16(proto);
		} else if (err != -61 /* ENODATA: no tag */) {
			k.meta_state = 2;
		}
	} else {
		k.meta_state = 2;
	}
	record(&k);
	return XDP_PASS;
}

SEC("tc")
int tc_observe(struct __sk_buff *skb)
{
	struct obs_key k = { .hook = HOOK_TC, .ifindex = skb->ifindex, .fib_rc = -1 };
	read_data(&k, (void *) (long) skb->data, (void *) (long) skb->data_end);
	if (skb->vlan_present) {
		k.meta_state = 1;
		k.meta_vid = skb->vlan_tci & 0x0fff;
		k.meta_proto = bswap16(skb->vlan_proto);
	}
	record(&k);
	return TC_ACT_OK;
}

// fib_fill looks up an untagged IPv4 frame's destination and, on success,
// rewrites its Ethernet addresses. It returns the target ifindex or 0.
static __always_inline __u32 fib_fill(void *ctx, struct obs_key *k, void *data, void *end, __u32 in_ifindex)
{
	unsigned char *p = data;
	struct bpf_fib_lookup f = {};
	if (k->data_proto != ETH_P_IP || p + 34 > (unsigned char *) end)
		return 0;
	f.family = 2; // AF_INET
	f.ifindex = in_ifindex;
	f.tos = p[15];
	f.l4_protocol = p[23];
	f.tot_len = ((__u16) p[16] << 8) | p[17];
	__builtin_memcpy(&f.ipv4_src, p + 26, 4);
	__builtin_memcpy(&f.ipv4_dst, p + 30, 4);
	k->fib_rc = bpf_fib_lookup(ctx, &f, sizeof(f), 0);
	k->fib_ifindex = f.ifindex;
	if (k->fib_rc != BPF_FIB_LKUP_RET_SUCCESS)
		return 0;
	__builtin_memcpy(p, f.dmac, 6);
	__builtin_memcpy(p + 6, f.smac, 6);
	// Decrement TTL without fixing the checksum: the receiving side only
	// counts frames, it does not validate them.
	return f.ifindex;
}

static __always_inline __u32 target(__u32 fib_ifindex)
{
	__u32 zero = 0, *fixed = bpf_map_lookup_elem(&redirect_cfg, &zero);
	if (fixed && *fixed)
		return *fixed;
	return fib_ifindex;
}

SEC("xdp")
int xdp_fib_redirect(struct xdp_md *ctx)
{
	void *data = (void *) (long) ctx->data, *end = (void *) (long) ctx->data_end;
	struct obs_key k = { .hook = HOOK_XDP_FIB, .ifindex = ctx->ingress_ifindex, .fib_rc = -1 };
	__u32 out;
	read_data(&k, data, end);
	out = fib_fill(ctx, &k, data, end, ctx->ingress_ifindex);
	record(&k);
	if (!out)
		return XDP_PASS;
	return bpf_redirect(target(out), 0);
}

SEC("tc")
int tc_fib_redirect(struct __sk_buff *skb)
{
	void *data = (void *) (long) skb->data, *end = (void *) (long) skb->data_end;
	struct obs_key k = { .hook = HOOK_TC_FIB, .ifindex = skb->ifindex, .fib_rc = -1 };
	__u32 out;
	read_data(&k, data, end);
	out = fib_fill(skb, &k, data, end, skb->ifindex);
	record(&k);
	if (!out)
		return TC_ACT_OK;
	return bpf_redirect(target(out), 0);
}

char _license[] SEC("license") = "GPL";
