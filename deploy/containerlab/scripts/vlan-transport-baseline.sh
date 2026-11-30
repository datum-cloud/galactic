#!/bin/bash
# vlan-transport-baseline.sh: record the tagged/untagged transport baseline
# for one configuration cell on the sjc site (issue #1401). Applies the cell
# with vlan-transport.sh, runs each traffic row with captures on every
# transport link, and writes everything under OUT. It does not revert: the
# caller runs `vlan-transport.sh revert` and the site baseline afterwards,
# inside the same containerlab-manager reservation.
#
# Usage: vlan-transport-baseline.sh CELL SELECT OUT [ROWS]
#   ROWS: space-separated subset of "V06 V01 V03 V05 V07 V11" (default all but V11)
#
# A row's result is what happened, pass or fail; a failing row is baseline
# evidence, so this script exits 0 unless the harness itself breaks.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
LAB=${LAB:-gvpc}
CELL=${1:?cell}
SELECT=${2:?logical or parent}
OUT=${3:?output directory}
ROWS=${4:-V06 V01 V03 V05 V07}
EDGE=sjc-worker2
COMPUTE=sjc-worker
TR=clab-${LAB}-tr2
VT="${SCRIPT_DIR}/vlan-transport.sh"
GW_METRICS=8081
NAT_METRICS=9182
mkdir -p "${OUT}"
exec > >(tee -a "${OUT}/run.log") 2>&1

q() { docker exec "$@"; }
result() { echo "RESULT ${CELL}/${SELECT} $1: $2" | tee -a "${OUT}/results.txt"; }

metrics() { # NODE PORT FILE
  q "$1" curl -s --max-time 4 "http://localhost:$2/metrics" | grep -E '^galactic_' >"$3" || true
}

# metric_delta BEFORE AFTER PATTERN: per-series increases for matching series.
metric_delta() {
  join -a2 -e 0 -o '0,1.2,2.2' <(grep -E "$3" "$1" | awk '{print $1, $2}' | sort) \
    <(grep -E "$3" "$2" | awk '{print $1, $2}' | sort) | awk '$3 != $2 {printf "  %s %s -> %s\n", $1, $2, $3}'
}

counters_before() {
  metrics "${EDGE}" "${GW_METRICS}" "${OUT}/$1-gw.before"
  metrics "${EDGE}" "${NAT_METRICS}" "${OUT}/$1-nat.before"
}

counters_after() {
  metrics "${EDGE}" "${GW_METRICS}" "${OUT}/$1-gw.after"
  metrics "${EDGE}" "${NAT_METRICS}" "${OUT}/$1-nat.after"
  {
    echo "gateway counters that moved:"
    metric_delta "${OUT}/$1-gw.before" "${OUT}/$1-gw.after" '^galactic_(edge|xdp|gateway)'
    echo "nat counters that moved:"
    metric_delta "${OUT}/$1-nat.before" "${OUT}/$1-nat.after" '^galactic_(nat|xdp)'
  } | tee "${OUT}/$1-counters.txt"
}

field() { q "${EDGE}" sh -c "grep '^$1=' /galactic/vlan-transport.state | cut -d= -f2-"; }

echo "=== ${CELL} ${SELECT} $(date -u +%FT%TZ)"
"${VT}" apply "${CELL}" "${SELECT}"
"${VT}" snapshot "${OUT}"
IFS=/ read -r PUB_L PUB_P PUB_VID <<<"$(field public)"
IFS=/ read -r FAB_L FAB_P FAB_VID <<<"$(field fabric)"
TR_DEV=bond1
[ -n "${PUB_VID}" ] && TR_DEV=$(q "${TR}" sh -c "ip -o link show type vlan | awk -F': ' '{print \$2}' | cut -d@ -f1 | grep '\.${PUB_VID}\$' | head -1")
[ "${PUB_P}" = eth1 ] && [ -z "${PUB_VID}" ] && TR_DEV=eth1
export TAG_A=${PUB_VID:-101} TAG_B=${FAB_VID:-202}
echo "public ${PUB_L} (parent ${PUB_P}, VID ${PUB_VID:-none}); fabric ${FAB_L} (parent ${FAB_P}, VID ${FAB_VID:-none}); tr2 device ${TR_DEV}"

# Component state after the change: readiness, restarts and the log lines
# that say which interfaces each component took (V17/V18, contract Q1).
sleep 20
{
  docker exec sjc-control-plane kubectl -n galactic-system get pods -o wide | grep -E "(${EDGE}|${COMPUTE})"
  for app in galactic-gateway galactic-nat galactic-cni; do
    for pod in $(docker exec sjc-control-plane kubectl -n galactic-system get pods -o wide | awk -v a="${app}" -v e="${EDGE}" -v c="${COMPUTE}" '$1 ~ "^"a && ($7 == e || $7 == c) {print $1}'); do
      echo "--- ${pod}"
      docker exec sjc-control-plane kubectl -n galactic-system logs "${pod}" --all-containers --tail=400 2>&1 \
        | grep -iE 'interface|xdp|attach|uplink|vlan|refus|error|fail|ready' | tail -25
      docker exec sjc-control-plane kubectl -n galactic-system logs "${pod}" --all-containers --previous --tail=60 2>/dev/null \
        | grep -iE 'refus|error|fail' | tail -5 | sed 's/^/previous: /'
    done
  done
} >"${OUT}/components.txt" 2>&1
grep -cE 'Running' "${OUT}/components.txt" >/dev/null
head -80 "${OUT}/components.txt"

for row in ${ROWS}; do
  case "${row}" in
  V06)
    {
      echo "--- tr2 BGP toward the edge"
      q "${TR}" vtysh -c 'show bgp ipv6 unicast summary' | grep -E '2001:db8:1:21::2|Neighbor'
      q "${TR}" vtysh -c 'show bgp ipv4 unicast summary' | grep -E '10\.1\.21\.2|Neighbor'
      echo "--- neighbours"
      q "${TR}" ip neigh show dev "${TR_DEV}"
      q "${EDGE}" ip neigh show dev "${PUB_L}"
      q "${EDGE}" ip neigh show dev "${FAB_L}"
    } | tee "${OUT}/V06.txt"
    if grep -qE '2001:db8:1:21::2 .*[0-9]+ +[0-9]+ *$|2001:db8:1:21::2.* [0-9]+ +N/A' "${OUT}/V06.txt" \
      && ! grep -E '2001:db8:1:21::2' "${OUT}/V06.txt" | grep -qE 'Active|Connect|Idle'; then
      result V06 "public BGP Established"
    else
      result V06 "public BGP not established (see V06.txt)"
    fi
    ;;
  V01)
    counters_before V01
    "${VT}" capture-start "${OUT}" V01
    UPLINK_DEV="${EDGE}=${TR_DEV}" LAB=${LAB} "${SCRIPT_DIR}/verify-gateway-ingress.sh" --node "${EDGE}" >"${OUT}/V01-ipv6.txt" 2>&1 && r6=pass || r6=fail
    UPLINK_DEV="${EDGE}=${TR_DEV}" LAB=${LAB} "${SCRIPT_DIR}/verify-gateway-ingress-ipv4.sh" --node "${EDGE}" >"${OUT}/V01-ipv4.txt" 2>&1 && r4=pass || r4=fail
    "${VT}" capture-stop "${OUT}" V01
    counters_after V01
    tail -4 "${OUT}/V01-ipv6.txt" "${OUT}/V01-ipv4.txt"
    result "V01/V02" "IPv6 VIP ${r6}, IPv4 VIP ${r4}"
    ;;
  V03)
    counters_before V03
    "${VT}" capture-start "${OUT}" V03
    (cd "${SCRIPT_DIR}/.." && task verify:nat-datapath SENDER_SITE=sjc SHARD_NODE="${EDGE}" SHARD_SITE=sjc) >"${OUT}/V03.txt" 2>&1 && r=pass || r=fail
    "${VT}" capture-stop "${OUT}" V03
    counters_after V03
    cat "${OUT}/V03.txt"
    result "V03/V04" "NAT66 and NAT64 round trip ${r} ($(grep -cE '^  ok' "${OUT}/V03.txt") ok lines, $(grep -cE 'FAIL' "${OUT}/V03.txt") FAIL lines)"
    ;;
  V05)
    "${VT}" capture-start "${OUT}" V05
    # ns20 is dual-stack and spans every site, so sjc's pod reaches dfw's and
    # iad's across sjc's fabric and public sides.
    "${SCRIPT_DIR}/verify-ns20.sh" >"${OUT}/V05.txt" 2>&1 && r=pass || r=fail
    "${VT}" capture-stop "${OUT}" V05
    cat "${OUT}/V05.txt"
    result V05 "ns20 dual-stack tenant ping between every site pair ${r}"
    ;;
  V07)
    counters_before V07
    echo "change: ${EDGE}: ip neigh flush dev ${PUB_L}; ip neigh flush dev ${FAB_L}"
    q "${EDGE}" ip neigh flush dev "${PUB_L}"
    q "${EDGE}" ip neigh flush dev "${FAB_L}"
    UPLINK_DEV="${EDGE}=${TR_DEV}" LAB=${LAB} "${SCRIPT_DIR}/verify-gateway-ingress.sh" --node "${EDGE}" >"${OUT}/V07-gw.txt" 2>&1 && rg=pass || rg=fail
    echo "change: ${EDGE}: ip neigh flush dev ${PUB_L}; ip neigh flush dev ${FAB_L}"
    q "${EDGE}" ip neigh flush dev "${PUB_L}"
    q "${EDGE}" ip neigh flush dev "${FAB_L}"
    (cd "${SCRIPT_DIR}/.." && task verify:nat-datapath SENDER_SITE=sjc SHARD_NODE="${EDGE}" SHARD_SITE=sjc) >"${OUT}/V07-nat.txt" 2>&1 && rn=pass || rn=fail
    counters_after V07
    result V07 "after neighbour flush: gateway ${rg}, NAT ${rn}; fallbacks: $(grep -E 'neigh|fallback' "${OUT}/V07-counters.txt" | tr -s ' ' | tr '\n' ';')"
    ;;
  V11)
    "${SCRIPT_DIR}/vlan-transport-inject.sh" "${OUT}" "${PUB_L}" "${PUB_VID}" | tee "${OUT}/V11.txt"
    result "V11-V13" "$(grep -c '^case' "${OUT}/V11.txt") injection cases recorded"
    ;;
  esac
done
echo "=== ${CELL} ${SELECT} done $(date -u +%FT%TZ)"
exit 0
