#!/usr/bin/env python3
# vlan-inject.py -- send crafted IPv6/UDP frames with chosen 802.1Q/802.1ad
# headers out of one interface, for the isolation rows of the tagged
# transport baseline (docs/designs/vlan-transport/acceptance.md V11 to V13).
# Runs inside a lab node (tr2 or a Kind node), which has python3. Standard
# library only.
#
#   vlan-inject.py IFACE DST_MAC SRC_IP6 DST_IP6 DPORT CASE COUNT
#
# CASE is one of:
#   untagged          no tag
#   q:VID             one 802.1Q tag
#   prio              802.1Q with VLAN ID 0 (priority tag)
#   qq:VID1:VID2      two 802.1Q tags
#   ad:VID1:VID2      802.1ad outer tag, 802.1Q inner tag
#   trunc:VID         802.1Q tag with the frame cut inside the tag header
import socket
import struct
import sys


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv6_udp(src, dst, sport, dport, payload):
    s = socket.inet_pton(socket.AF_INET6, src)
    d = socket.inet_pton(socket.AF_INET6, dst)
    length = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    pseudo = s + d + struct.pack("!I3xB", length, 17)
    c = csum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", c) + udp[8:]
    hdr = struct.pack("!IHBB", 6 << 28, length, 17, 64) + s + d
    return hdr + udp


def tags(case):
    kind, _, rest = case.partition(":")
    ids = [int(x) for x in rest.split(":")] if rest else []
    if kind == "untagged":
        return b"", False
    if kind == "q":
        return struct.pack("!HH", 0x8100, ids[0]), False
    if kind == "prio":
        return struct.pack("!HH", 0x8100, 0), False
    if kind == "qq":
        return struct.pack("!HHHH", 0x8100, ids[0], 0x8100, ids[1]), False
    if kind == "ad":
        return struct.pack("!HHHH", 0x88A8, ids[0], 0x8100, ids[1]), False
    if kind == "trunc":
        return struct.pack("!HH", 0x8100, ids[0]), True
    raise SystemExit("unknown case " + case)


def main():
    iface, dst_mac, src, dst, dport, case, count = sys.argv[1:8]
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    src_mac = sock.getsockname()[4]
    dmac = bytes.fromhex(dst_mac.replace(":", ""))
    tag, truncate = tags(case)
    sent = 0
    for i in range(int(count)):
        body = ipv6_udp(src, dst, 40000 + i, int(dport), b"vlan-inject %s %d" % (case.encode(), i))
        frame = dmac + src_mac + tag + struct.pack("!H", 0x86DD) + body
        if truncate:
            frame = dmac + src_mac + tag[:3]
        sock.send(frame)
        sent += 1
    print("sent %d %s frames on %s" % (sent, case, iface))


if __name__ == "__main__":
    main()
