#!/bin/bash
# vlan-transport-inject.sh OUT PUB_LOGICAL PUB_VID: isolation baseline for
# the tagged transport variant (acceptance rows V11 to V13). Sends UDP to
# sjc's IPv6 VIP from tr2 toward sjc-worker2's public side in two
# representations, and reports for each case whether the edge's gateway
# claimed it (its per-VIP rule counter rose):
#
#   in-frame  raw frames from vlan-inject.py on tr2's bond member, so every
#             tag is in packet data when sjc-worker2 receives it;
#   kernel    datagrams sent through a temporary VLAN netdevice on tr2's
#             bond, so the tag crosses the veth as skb metadata, as receive
#             VLAN offload presents it to XDP.
#
# INJECT_NODE, INJECT_DEV and INJECT_BOND move the sender: by default tr2's
# bond1 and its member eth1. Cell C5 sends from the switch node's edge-facing
# bond (vtsw, bondsw, e1), so the fabric VLAN reaches the shared parent too.
# FAB_VID is the other side's ID (default 202), used as a wrong ID.
#
# Called inside the lab reservation; every change on the sender is echoed
# with "change:" and removed before returning.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
LAB=${LAB:-gvpc}
OUT=${1:?out}
PUB_L=${2:?public logical interface}
PUB_VID=${3:-}
EDGE=sjc-worker2
TR=${INJECT_NODE:-clab-${LAB}-tr2}
DEV=${INJECT_DEV:-eth1}
BOND=${INJECT_BOND:-bond1}
FAB=${FAB_VID:-202}
VIP=2001:db8:6060:2::1
SRC=2001:db8:1:40::2
COUNT=20
q() { docker exec "$@"; }
mkdir -p "${OUT}"
exec > >(tee "${OUT}/inject.txt") 2>&1

rule_packets() {
  q "${EDGE}" curl -s --max-time 4 http://localhost:8081/metrics \
    | awk -v vip="${VIP}" '/^galactic_edge_rule_packets_total/ && index($0, vip) {s += $2} END {print s + 0}'
}

edge_mac=$(q "${EDGE}" cat "/sys/class/net/${PUB_L}/address")
docker cp "${SCRIPT_DIR}/vlan-inject.py" "${TR}:/tmp/vlan-inject.py" >/dev/null
other=$(( ${PUB_VID:-0} == 999 ? 998 : 999 ))
pub=${PUB_VID:-101}

echo "edge public ${PUB_L} (VID ${PUB_VID:-none}); edge MAC ${edge_mac}"
for c in untagged "q:${pub}" "q:${other}" "q:${FAB}" prio "qq:${pub}:5" "ad:300:${pub}" "trunc:${pub}"; do
  before=$(rule_packets)
  q "${TR}" python3 /tmp/vlan-inject.py "${DEV}" "${edge_mac}" "${SRC}" "${VIP}" 80 "${c}" "${COUNT}" >/dev/null
  sleep 2
  after=$(rule_packets)
  echo "case in-frame ${c}: sent ${COUNT}, gateway rule packets +$((after - before))"
done

# Kernel-tagged: the same VIP reached through a temporary VLAN on tr2's bond.
for vid in "${pub}" "${other}" "${FAB}"; do
  dev="${BOND}.${vid}"
  created=0
  if ! q "${TR}" ip link show dev "${dev}" >/dev/null 2>&1; then
    echo "change: ${TR}: ip link add link ${BOND} name ${dev} type vlan id ${vid}"
    q "${TR}" ip link add link "${BOND}" name "${dev}" type vlan id "${vid}"
    q "${TR}" ip link set dev "${dev}" up
    created=1
  fi
  q "${TR}" ip -6 addr add 2001:db8:ffff::1/64 dev "${dev}" nodad 2>/dev/null
  q "${TR}" ip -6 neigh replace 2001:db8:ffff::2 lladdr "${edge_mac}" dev "${dev}"
  before=$(rule_packets)
  q "${TR}" python3 - "${VIP}" "${dev}" "${COUNT}" <<'EOF'
import socket, sys
vip, dev, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
s.bind(("2001:db8:ffff::1", 0))
for i in range(n):
    # Through the static neighbour: the destination is reached on-link.
    s.sendto(b"vlan-transport kernel %d" % i, ("2001:db8:ffff::2", 9))
EOF
  # The datagram above proves the netdevice transmits; the VIP probe below is
  # what the gateway would claim.
  q "${TR}" ip -6 route replace "${VIP}/128" via 2001:db8:ffff::2 dev "${dev}" table 4242
  q "${TR}" ip -6 rule add to "${VIP}/128" ipproto udp dport 80 lookup 4242 priority 4242 2>/dev/null
  q "${TR}" python3 -c "
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(('2001:db8:ffff::1', 0))
for i in range(${COUNT}):
    s.sendto(b'vlan-transport vip %d' % i, ('${VIP}', 80))
"
  sleep 2
  after=$(rule_packets)
  q "${TR}" ip -6 rule del to "${VIP}/128" ipproto udp dport 80 lookup 4242 priority 4242 2>/dev/null
  q "${TR}" ip -6 route flush table 4242 2>/dev/null
  q "${TR}" ip -6 neigh del 2001:db8:ffff::2 dev "${dev}" 2>/dev/null
  q "${TR}" ip -6 addr del 2001:db8:ffff::1/64 dev "${dev}" 2>/dev/null
  if [ "${created}" = 1 ]; then
    echo "change: ${TR}: ip link del ${dev}"
    q "${TR}" ip link del dev "${dev}"
  fi
  echo "case kernel q:${vid}: sent ${COUNT}, gateway rule packets +$((after - before))"
done
