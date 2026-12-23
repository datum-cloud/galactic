#!/bin/bash
# vlan-transport-perf.sh OUT: throughput and latency for acceptance row V09
# on sjc's transport sides, written to OUT/perf.tsv as
# "path direction metric value". The untagged run (C1) of the same XDP mode
# and offload settings is the baseline every tagged run is compared with
# (contract section 8); this script only measures.
#
# Paths (docs/designs/vlan-transport/packet-paths.md):
#   tenant  sjc's ns20 pod to dfw's, P6/P7: tenant SRv6 across sjc's fabric
#           and public sides
#   nat     sjc's ns20 pod to the off-fabric host, P4/P5: NAT66 through
#           sjc's shard. The host has no iperf3, so a PERF_IMAGE container
#           joins its network namespace for the server.
#
# Throughput is iperf3 TCP for PERF_SECONDS (default 10) each way; latency is
# the 99th percentile of PING_COUNT (default 1000) pings 10 ms apart. The
# gateway path (P1/P3) has no iperf3 backend behind a VIP and is not
# measured here; the harness reports it as a skip.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/lib.sh"
OUT=${1:?out}
LAB=${LAB:-gvpc}
HOST=clab-${LAB}-remote-host
TARGET=2001:db8:1:40::2
SECONDS_=${PERF_SECONDS:-10}
PINGS=${PING_COUNT:-1000}
# The netshoot release galactic-debug builds on, which carries iperf3.
PERF_IMAGE=${PERF_IMAGE:-nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70}
mkdir -p "${OUT}"

SRC_CP=sjc-control-plane
DST_CP=dfw-control-plane
SRC=$(pod_name "${SRC_CP}" ns20)
DST=$(pod_name "${DST_CP}" ns20)
DST_IP=$(pod_ip6 "${DST_CP}" ns20 "${DST}")
in_src() { docker exec "${SRC_CP}" kubectl -n ns20 exec "${SRC}" -- "$@"; }
in_dst() { docker exec "${DST_CP}" kubectl -n ns20 exec "${DST}" -- "$@"; }

emit() { printf '%s\t%s\t%s\t%s\n' "$@" | tee -a "${OUT}/perf.tsv"; }

# iperf PATH SERVER: TCP each way, from the sjc pod to SERVER.
iperf() {
  local path="$1" server="$2" dir flag bps
  for dir in out in; do
    flag=()
    [ "${dir}" = in ] && flag=(-R)
    in_src iperf3 -6 -J -t "${SECONDS_}" -c "${server}" "${flag[@]}" >"${OUT}/perf-${path}-${dir}.json" 2>&1
    bps=$(python3 -I -c 'import json,sys; print(round(json.load(open(sys.argv[1]))["end"]["sum_received"]["bits_per_second"] / 1e6, 1))' \
      "${OUT}/perf-${path}-${dir}.json" 2>/dev/null || echo error)
    emit "${path}" "${dir}" throughput_mbps "${bps}"
  done
}

# latency PATH DEST: p99 round trip, which covers both directions at once.
latency() {
  local path="$1" dest="$2" p99
  in_src ping -6 -n -i 0.01 -c "${PINGS}" "${dest}" >"${OUT}/perf-${path}-ping.txt" 2>&1
  p99=$(python3 -I -c '
import re, sys
r = sorted(float(m) for m in re.findall(r"time=([0-9.]+)", open(sys.argv[1]).read()))
print("%.3f" % r[min(len(r) - 1, int(len(r) * 0.99))] if r else "error")' "${OUT}/perf-${path}-ping.txt")
  emit "${path}" both p99_ms "${p99}"
}

echo "tenant: ${SRC} (sjc) -> ${DST} (dfw, ${DST_IP})"
in_dst sh -c "pkill iperf3; iperf3 -s -D" >/dev/null 2>&1
iperf tenant "${DST_IP}"
latency tenant "${DST_IP}"
in_dst pkill iperf3 >/dev/null 2>&1

echo "nat: ${SRC} (sjc) -> ${TARGET} (${HOST}, server from ${PERF_IMAGE%@*})"
docker rm -f vt-perf-server >/dev/null 2>&1
docker run -d --rm --name vt-perf-server --network "container:${HOST}" "${PERF_IMAGE}" iperf3 -s >/dev/null
sleep 2
iperf nat "${TARGET}"
latency nat "${TARGET}"
docker rm -f vt-perf-server >/dev/null 2>&1
exit 0
