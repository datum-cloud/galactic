#!/bin/bash
# vlan-transport-interrupt.sh OUT: interruption baselines for the tagged
# transport variant (acceptance rows V23, V24, V27, V28). A tenant pod on
# sjc's compute node pings the off-fabric host every 20 ms through sjc's NAT
# shard, crossing both of sjc's transport sides, while one event happens. The
# interruption is the longest run of missing replies times 20 ms.
#
# Events, each with its own prober:
#   restart-C1         galactic-nat restarted on untagged sides (V27 baseline)
#   transition-C1-C2   C1 to C2 with parent selection (V23)
#   restart-C2         galactic-nat restarted with the public side tagged (V27)
#   recreate-C2        the edge's public VLAN netdevice deleted and recreated (V24)
#   rollback-C2-C1     C2 back to C1 (V28)
#
# Runs inside the lab reservation; leaves sjc at C1.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/lib.sh"
OUT=${1:?out}
VT="${SCRIPT_DIR}/vlan-transport.sh"
CP=sjc-control-plane
EDGE=sjc-worker2
TARGET=2001:db8:1:40::2
INTERVAL=0.02
COUNT=9000 # 180 s, enough for an apply or revert to finish
mkdir -p "${OUT}"

POD=$(pod_name "${CP}" ns20)

# probe NAME EVENT_DELAY COMMAND...: start the prober, run COMMAND after
# EVENT_DELAY seconds, wait for the prober, and report the longest gap.
probe() {
  local name="$1" delay="$2"
  shift 2
  docker exec "${CP}" kubectl -n ns20 exec "${POD}" -- \
    ping -6 -n -i "${INTERVAL}" -c "${COUNT}" -W 1 "${TARGET}" >"${OUT}/${name}.ping" 2>&1 &
  local pinger=$!
  sleep "${delay}"
  echo "event ${name} at $(date -u +%T.%N | cut -c1-12): $*"
  "$@" >"${OUT}/${name}.event" 2>&1
  wait "${pinger}"
  python3 - "${OUT}/${name}.ping" "${COUNT}" <<'EOF' | tee -a "${OUT}/results.txt"
import re, sys
path, count = sys.argv[1], int(sys.argv[2])
seen = set(int(m.group(1)) for m in re.finditer(r"icmp_seq=(\d+)", open(path).read()))
gap = run = 0
for s in range(1, count + 1):
    run = 0 if s in seen else run + 1
    gap = max(gap, run)
name = path.rsplit("/", 1)[1][:-5]
print("%s: %d/%d replies, longest gap %d probes = %d ms" % (name, len(seen), count, gap, gap * 20))
EOF
}

restart_nat() {
  docker exec "${CP}" kubectl -n galactic-system rollout restart ds/galactic-nat
  docker exec "${CP}" kubectl -n galactic-system rollout status ds/galactic-nat --timeout=120s
}

recreate_vlan() {
  local dev vid
  dev=$(docker exec "${EDGE}" sh -c "grep '^public=' /galactic/vlan-transport.state | cut -d= -f2 | cut -d/ -f1")
  vid=${dev##*.}
  echo "change: ${EDGE}: ip link del ${dev}; recreate it with VID ${vid} and its addresses"
  docker exec "${EDGE}" sh -c "ip link del ${dev} && ip link add link ${dev%.*} name ${dev} type vlan id ${vid} \
    && ip link set ${dev} up && ip -6 addr add 2001:db8:1:21::2/64 dev ${dev} && ip -4 addr add 10.1.21.2/24 dev ${dev}"
}

probe restart-C1 10 restart_nat
probe transition-C1-C2 10 "${VT}" apply C2 parent
probe restart-C2 10 restart_nat
probe recreate-C2 10 recreate_vlan
probe rollback-C2-C1 10 "${VT}" revert
cat "${OUT}/results.txt"
