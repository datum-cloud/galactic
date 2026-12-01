#!/bin/bash
# vlan-transport-rows.sh: the acceptance rows of
# docs/designs/vlan-transport/acceptance.md as functions, sourced by
# verify-vlan-transport.sh (every row) and vlan-transport-baseline.sh (its
# counters). Not run on its own.
#
# Every step that touches the lab goes through x or xo, which log it to the
# run's commands.log and the row's .cmds file, or with DRY_RUN=1 only print
# it. Every row ends in record, which appends one line per check to the
# results file the report writer (vlan-transport-report.sh) reads:
#
#   PASS      the pass condition held, with the evidence named
#   FAIL      it did not; the observed column says what was seen
#   SKIP      the check did not run; the observed column says why. A skip is
#             never a pass
#   BASELINE  an untagged measurement other cells are compared with; not
#             acceptance
#   N/A       the contract excludes the case for this cell (such as a VLAN on
#             an untagged side's parent, contract Q8)
#   PLANNED   dry run: the steps were printed, nothing ran
#
# The caller sets LAB, VT, OUT (the run directory), RESULTS, RUN_ID, CELL,
# XMODE, OFFLOAD, SELECT, DRY_RUN and the side names (side_names), and
# sources lib.sh for node_ping.
# shellcheck disable=SC2034 # globals shared with the sourcing scripts

GW_METRICS=8081
NAT_METRICS=9182
CNI_METRICS=9180
EDGE=${EDGE:-sjc-worker2}
COMPUTE=${COMPUTE:-sjc-worker}
CP=${CP:-sjc-control-plane}
TR=clab-${LAB:-gvpc}-tr2
SW=clab-${LAB:-gvpc}-vtsw
THIRD_VID=${THIRD_VID:-303}
DRY_RUN=${DRY_RUN:-0}

# What each row passes on, condensed from the acceptance matrix.
declare -A EXPECTED=(
  [XM]="Every Galactic XDP hook runs in the host's mode, except on a VLAN netdevice, which runs generic"
  [NAA]="verify:nat-active-active passes (reproduces the #1405 finding if it recurs)"
  [V01]="Every TCP and UDP probe to the IPv6 and IPv4 VIP reaches the backend; wire observation rule holds"
  [V02]="The backend's replies reach the client through the public side; wire observation rule holds"
  [V03]="NAT66 TCP and UDP flows deliver both ways; wire observation rule holds"
  [V04]="NAT64 TCP and UDP flows deliver both ways; wire observation rule holds"
  [V05]="Tenant traffic between sites delivers both ways; no tag at the tenant"
  [V06]="BGP on each side Established; ND and ARP resolve on each logical interface; the node is Ready"
  [V07]="After a neighbour flush V01 and V03 still pass and neigh_fallbacks rises"
  [V08]="Full-size packets deliver; one byte over draws PTB or Fragmentation Needed where sent today"
  [V09]="Per direction: throughput >= 90% and p99 latency <= 110% of the untagged baseline"
  [V10]="With the backend on the gateway's node, V01 and V02 deliver and local_deliveries rises"
  [V11]="Traffic with the other side's or an unknown VLAN ID is claimed by no Galactic program"
  [V12]="Priority-tagged, double-tagged, 802.1ad and truncated frames are claimed by no Galactic program"
  [V13]="Untagged on a tagged side and tagged on an untagged side are not claimed; valid traffic is"
  [V14]="C5: V01 to V05 and V11 pass with both VLANs on one parent"
  [V15]="A third VLAN on a side's parent carries host traffic both ways with its own tag, unclaimed"
  [V16]="Zero frames with the other side's tag, zero tagged frames at the tenant, zero cross-VPC packets"
  [V17]="Each component reports per side: mode, VLAN ID, parent and logical interface (contract section 1 roles)"
  [V18]="Each invalid configuration fails with an error naming side, component, interface and rule"
  [V19]="C1 unset matches C1 named (galactic-nat, galactic-cni); a compute node with only a fabric side auto-detects it"
  [V20]="C1 passes V01 to V08 with the same results as the pre-change baseline"
  [V21]="VLAN ID change: changed side recovers within baseline + 1 s; other side loses nothing; nothing stale"
  [V22]="Parent change: as V21"
  [V23]="Untagged to tagged and back: as V21"
  [V24]="VLAN netdevice recreated: as V21"
  [V25]="Bond member failure and return: as V21"
  [V26]="Route and neighbour changes on each side: as V21"
  [V27]="Restart of each component: as V21"
  [V28]="Rollback of V21 to V23: as V21"
  [POST]="sjc passes its untagged checks after revert"
)

# --- execution and recording -------------------------------------------------

ROW_CMDS=/dev/null

row_start() { # ROW TITLE
  ROW_CMDS="${OUT}/$1.cmds"
  [ "${DRY_RUN}" = 1 ] || : >"${ROW_CMDS}"
  echo "-- ${RUN_ID} $1: $2"
}

log_cmd() {
  local line
  line=$(printf '%q ' "$@")
  # Paths relative to deploy/containerlab, where every command is run from.
  [ -n "${CLAB:-}" ] && line=${line//"${CLAB}/"/./} && line=${line//" ${CLAB} "/ . }
  if [ "${DRY_RUN}" = 1 ]; then
    echo "   plan: ${line% }"
  else
    echo "   run: ${line% }"
    echo "${line% }" >>"${ROW_CMDS}"
    echo "$(date -u +%FT%TZ) ${RUN_ID} ${line% }" >>"${OUT}/commands.log"
  fi
}

# x CMD...: run a lab step, or print it in a dry run. Returns its status.
x() {
  log_cmd "$@"
  [ "${DRY_RUN}" = 1 ] && return 0
  "$@"
}

# xo FILE CMD...: as x, with the step's output in FILE.
xo() {
  local f="$1"
  shift
  log_cmd "$@"
  [ "${DRY_RUN}" = 1 ] && { echo "         > ${f#"${TOP:-}"/}"; return 0; }
  echo "         > ${f#"${TOP:-}"/}" >>"${ROW_CMDS}"
  "$@" >"${f}" 2>&1
}

# record ROW CASE STATUS OBSERVED [EVIDENCE]: one result line. In a dry run
# every status but SKIP becomes PLANNED, since nothing was observed.
record() {
  local row="$1" case="$2" status="$3" obs="$4" ev="${5:-}"
  if [ "${DRY_RUN}" = 1 ] && [ "${status}" != SKIP ] && [ "${status}" != N/A ]; then
    status=PLANNED obs="not run (dry run)"
  fi
  obs=${obs//$'\t'/ }
  obs=${obs//$'\n'/; }
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${RUN_ID}" "${CELL}" "${XMODE}" "${OFFLOAD}" \
    "${row}" "${case:--}" "${status}" "${EXPECTED[${row}]:-}" "${obs}" "${ev:--}" "${ROW_CMDS#"${TOP:-}"/}" >>"${RESULTS}"
  echo "   ${status} ${row}${case:+ (${case})}: ${obs}"
}

skip() { record "$1" "$2" SKIP "$3"; }

# --- lab reads ----------------------------------------------------------------

kc() { kube_retry docker exec "${CP}" kubectl -n galactic-system "$@"; }

# edge_gateway_ds names the edge node's own galactic-gateway DaemonSet.
edge_gateway_ds() {
  if [ "${DRY_RUN}" = 1 ]; then
    echo "galactic-gateway-${EDGE}"
  else
    kc get ds -o name | grep -E "galactic-gateway.*${EDGE}" | head -1 | cut -d/ -f2
  fi
}

metrics() { # NODE PORT FILE
  docker exec "$1" curl -s --max-time 4 "http://localhost:$2/metrics" | grep -E '^galactic_' >"$3" || true
}

# metric_delta BEFORE AFTER PATTERN: per-series increases for matching series.
metric_delta() {
  join -a2 -e 0 -o '0,1.2,2.2' <(grep -E "$3" "$1" | awk '{print $1, $2}' | sort) \
    <(grep -E "$3" "$2" | awk '{print $1, $2}' | sort) | awk '$3 != $2 {printf "  %s %s -> %s\n", $1, $2, $3}'
}

counters_before() {
  [ "${DRY_RUN}" = 1 ] && return 0
  metrics "${EDGE}" "${GW_METRICS}" "${OUT}/$1-gw.before"
  metrics "${EDGE}" "${NAT_METRICS}" "${OUT}/$1-nat.before"
}

counters_after() {
  [ "${DRY_RUN}" = 1 ] && return 0
  metrics "${EDGE}" "${GW_METRICS}" "${OUT}/$1-gw.after"
  metrics "${EDGE}" "${NAT_METRICS}" "${OUT}/$1-nat.after"
  {
    echo "gateway counters that moved:"
    metric_delta "${OUT}/$1-gw.before" "${OUT}/$1-gw.after" '^galactic_(edge|xdp|gateway)'
    echo "nat counters that moved:"
    metric_delta "${OUT}/$1-nat.before" "${OUT}/$1-nat.after" '^galactic_(nat|xdp)'
  } | tee "${OUT}/$1-counters.txt"
}

# --- captures and the wire observation rule ------------------------------------

cap_start() { # NAME
  x env LAB="${LAB}" "${VT}" capture-start "${OUT}" "$1"
  x env LAB="${LAB}" "${VT}" tenant-capture-start "${OUT}" "$1"
}

cap_stop() { # NAME
  x env LAB="${LAB}" TAG_A="${PUB_VID:-101}" TAG_B="${FAB_VID:-202}" "${VT}" capture-stop "${OUT}" "$1"
  x env LAB="${LAB}" "${VT}" tenant-capture-stop "${OUT}" "$1"
}

# wire NAME: check NAME's capture summaries against the wire observation
# rule and set WIRE to what was seen. Fails on any breach, on a side that
# carried no frames at all (no positive control), or on a missing summary.
wire() {
  WIRE="not run (dry run)"
  [ "${DRY_RUN}" = 1 ] && return 0
  local f="${OUT}/$1-tags.txt" t="${OUT}/$1-tenant.txt"
  if [ ! -s "${f}" ]; then
    WIRE="no capture summary"
    return 1
  fi
  WIRE=$(awk -v pt="${PUB_VID:+1}" -v ft="${FAB_VID:+1}" '
    $4 == "capture" { printf "%s %s %s: capture missing; ", $1, $2, $3; breach = 1; next }
    { for (i = 4; i <= NF; i++) { split($i, kv, "="); v[i] = kv[2] }
      role = $1; tot = v[4]; a = v[5]; b = v[6]; un = v[7]; oth = v[8]
      cls = role; sub(/-.*/, "", cls); seen[cls] += tot
      bad = ""
      if (oth > 0) bad = bad " other-tag=" oth
      if (cls == "public") { if (b > 0) bad = bad " fabric-tag=" b; if (pt && un > 0) bad = bad " untagged=" un; if (!pt && a > 0) bad = bad " public-tag-on-untagged=" a }
      if (cls == "fabric") { if (a > 0) bad = bad " public-tag=" a; if (ft && un > 0) bad = bad " untagged=" un; if (!ft && b > 0) bad = bad " fabric-tag-on-untagged=" b }
      if (cls == "trunk") { if (un > 0) bad = bad " untagged=" un }
      if (bad != "") { printf "%s %s %s:%s; ", role, $2, $3, bad; breach = 1 } }
    END { for (c in seen) if (seen[c] == 0) { printf "no frames on %s links; ", c; breach = 1 }
          if (!breach) printf "rule holds"; exit breach }' "${f}")
  local rc=$?
  if [ -s "${t}" ]; then
    local tagged total
    tagged=$(grep -Eo ' tagged=[0-9]+' "${t}" | cut -d= -f2)
    total=$(grep -Eo 'total=[0-9]+' "${t}" | cut -d= -f2)
    if [ "${tagged:-1}" != 0 ]; then
      WIRE="${WIRE}; tenant saw ${tagged:-unknown} tagged frames"
      rc=1
    elif [ "${total:-0}" = 0 ]; then
      # This path does not reach sjc's ns20 tenant, so its capture says
      # nothing either way.
      WIRE="${WIRE}; ns20 tenant not on this path"
    else
      WIRE="${WIRE}; tenant untagged (${total} frames)"
    fi
  else
    WIRE="${WIRE}; no tenant capture"
    rc=1
  fi
  return "${rc}"
}

# verdict OK...: PASS when every argument is 0.
verdict() {
  local a
  for a in "$@"; do [ "${a}" = 0 ] || { echo FAIL; return; }; done
  echo PASS
}

# --- rows ----------------------------------------------------------------------

row_XM() {
  row_start XM "XDP attach mode"
  local want=${XMODE}
  [ "${want}" = auto ] && want=native
  xo "${OUT}/XM.txt" "${SCRIPT_DIR}/verify-xdp-mode.sh" "${want}"
  local rc=$?
  record XM "" "$(verdict "${rc}")" "verify-xdp-mode ${want}: exit ${rc}" "XM.txt"
}

row_NAA() {
  row_start NAA "verify:nat-active-active"
  xo "${OUT}/NAA.txt" task -d "${CLAB}" verify:nat-active-active
  local rc=$?
  local why="exit ${rc}"
  [ "${DRY_RUN}" = 1 ] || why="${why}; $(grep -m1 -E 'want [0-9]+' "${OUT}/NAA.txt" || echo 'no route-count mismatch logged')"
  record NAA "" "$(verdict "${rc}")" "${why}" "NAA.txt"
}

row_V01() { # also V02
  row_start V01 "gateway ingress and DSR return"
  counters_before V01
  cap_start V01
  xo "${OUT}/V01-ipv6.txt" env UPLINK_DEV="${EDGE}=${TR_DEV}" LAB="${LAB}" "${SCRIPT_DIR}/verify-gateway-ingress.sh" --node "${EDGE}"
  local r6=$?
  xo "${OUT}/V01-ipv4.txt" env UPLINK_DEV="${EDGE}=${TR_DEV}" LAB="${LAB}" "${SCRIPT_DIR}/verify-gateway-ingress-ipv4.sh" --node "${EDGE}"
  local r4=$?
  cap_stop V01
  counters_after V01
  wire V01
  local w=$?
  record V01 "" "$(verdict "${r6}" "${r4}" "${w}")" "IPv6 VIP exit ${r6}, IPv4 VIP exit ${r4}; ${WIRE}" "V01-ipv6.txt V01-ipv4.txt V01-tags.txt V01-counters.txt"
  record V02 "" "$(verdict "${r6}" "${r4}" "${w}")" "replies in V01's probes (exit ${r6}/${r4}); ${WIRE}" "V01-tags.txt"
}

row_V03() { # also V04
  row_start V03 "NAT66 and NAT64 outbound and return"
  counters_before V03
  cap_start V03
  xo "${OUT}/V03.txt" task -d "${CLAB}" verify:nat-datapath SENDER_SITE=sjc SHARD_NODE="${EDGE}" SHARD_SITE=sjc
  local r=$?
  cap_stop V03
  counters_after V03
  wire V03
  local w=$?
  local n66="exit ${r}" n64="exit ${r}"
  if [ "${DRY_RUN}" != 1 ]; then
    n66="${n66}, $(grep -cE '^ +ok .*(2001:db8|::)' "${OUT}/V03.txt") IPv6 ok lines"
    n64="${n64}, $(grep -cE '^ +ok .*192\.0\.2\.' "${OUT}/V03.txt") IPv4 ok lines"
  fi
  record V03 "" "$(verdict "${r}" "${w}")" "verify:nat-datapath ${n66}; ${WIRE}" "V03.txt V03-tags.txt V03-counters.txt"
  record V04 "" "$(verdict "${r}" "${w}")" "verify:nat-datapath ${n64}; ${WIRE}" "V03.txt V03-tags.txt"
}

row_V05() {
  row_start V05 "tenant SRv6 between nodes"
  cap_start V05
  xo "${OUT}/V05.txt" "${SCRIPT_DIR}/verify-ns20.sh"
  local r=$?
  cap_stop V05
  wire V05
  local w=$?
  record V05 "" "$(verdict "${r}" "${w}")" "ns20 full mesh exit ${r}; ${WIRE}" "V05.txt V05-tags.txt V05-tenant.txt"
}

row_V06() {
  row_start V06 "control plane"
  xo "${OUT}/V06-public-bgp.txt" docker exec "${TR}" vtysh -c 'show bgp summary json'
  xo "${OUT}/V06-fabric-bgp.txt" docker exec "${CP}" sh -c \
    "kubectl -n galactic-system exec \$(kubectl -n galactic-system get pods -l app.kubernetes.io/name=fabric-router --field-selector spec.nodeName=${EDGE} -o name) -c frr -- vtysh -c 'show bgp summary json'"
  xo "${OUT}/V06-neigh.txt" docker exec "${EDGE}" sh -c "ip neigh show dev ${PUB_L}; echo ---; ip neigh show dev ${FAB_L}"
  xo "${OUT}/V06-node.txt" docker exec "${CP}" kubectl get node "${EDGE}" --no-headers
  [ "${DRY_RUN}" = 1 ] && { record V06 "" PLANNED ""; return; }
  est() { # FILE PEER
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); p=sys.argv[2]
print(any(af.get("peers",{}).get(p,{}).get("state")=="Established" for af in d.values() if isinstance(af,dict)))' "$1" "$2" 2>/dev/null
  }
  local pub=1 fab=1 nd node
  if [ "$(est "${OUT}/V06-public-bgp.txt" 2001:db8:1:21::2)" = True ] && [ "$(est "${OUT}/V06-public-bgp.txt" 10.1.21.2)" = True ]; then pub=0; fi
  if [ "$(est "${OUT}/V06-fabric-bgp.txt" 2001:db8:1:20::2)" = True ] && [ "$(est "${OUT}/V06-fabric-bgp.txt" 10.1.20.2)" = True ]; then fab=0; fi
  nd=$(awk 'BEGIN {s = 0} /^---/ {s = 1; next} / (REACHABLE|STALE|DELAY|PERMANENT) *$/ {ok[s] = 1} END {exit !(ok[0] && ok[1])}' "${OUT}/V06-neigh.txt"; echo $?)
  node=$(grep -qw Ready "${OUT}/V06-node.txt"; echo $?)
  record V06 "" "$(verdict "${pub}" "${fab}" "${nd}" "${node}")" \
    "public BGP $([ "${pub}" = 0 ] && echo up || echo down), fabric BGP $([ "${fab}" = 0 ] && echo up || echo down), neighbours on ${PUB_L} and ${FAB_L} $([ "${nd}" = 0 ] && echo resolved || echo missing), node $([ "${node}" = 0 ] && echo Ready || echo 'not Ready')" \
    "V06-public-bgp.txt V06-fabric-bgp.txt V06-neigh.txt"
}

row_V07() {
  row_start V07 "cold and warm neighbours"
  counters_before V07
  x docker exec "${EDGE}" ip neigh flush dev "${PUB_L}"
  x docker exec "${EDGE}" ip neigh flush dev "${FAB_L}"
  xo "${OUT}/V07-gw.txt" env UPLINK_DEV="${EDGE}=${TR_DEV}" LAB="${LAB}" "${SCRIPT_DIR}/verify-gateway-ingress.sh" --node "${EDGE}"
  local rg=$?
  x docker exec "${EDGE}" ip neigh flush dev "${PUB_L}"
  x docker exec "${EDGE}" ip neigh flush dev "${FAB_L}"
  xo "${OUT}/V07-nat.txt" task -d "${CLAB}" verify:nat-datapath SENDER_SITE=sjc SHARD_NODE="${EDGE}" SHARD_SITE=sjc
  local rn=$?
  counters_after V07
  local fb=1 fbs="not read"
  if [ "${DRY_RUN}" != 1 ]; then
    fbs=$(grep -E 'neigh_fallbacks' "${OUT}/V07-counters.txt" | tr -s ' ' | tr '\n' ';')
    [ -n "${fbs}" ] && fb=0
  fi
  record V07 "" "$(verdict "${rg}" "${rn}" "${fb}")" "gateway exit ${rg}, NAT exit ${rn}; neigh_fallbacks: ${fbs:-did not rise}" "V07-gw.txt V07-nat.txt V07-counters.txt"
}

row_V08() {
  row_start V08 "MTU, TCP, UDP and ICMP errors"
  cap_start V08
  xo "${OUT}/V08-pmtu.txt" "${SCRIPT_DIR}/verify-pmtu.sh"
  local rp=$?
  xo "${OUT}/V08-mss.txt" "${SCRIPT_DIR}/verify-mss-clamp.sh"
  local rm=$?
  cap_stop V08
  wire V08
  local w=$?
  record V08 tenant-and-nat "$(verdict "${rp}" "${rm}" "${w}")" "verify-pmtu exit ${rp}, verify-mss-clamp exit ${rm}; ${WIRE}" "V08-pmtu.txt V08-mss.txt V08-tags.txt"
  skip V08 gateway "full-size and one-byte-over probes through a VIP are not automated; verify-pmtu covers the CNI and NAT paths only"
}

# perf_of FILE PATH DIR METRIC prints one value from a perf.tsv.
perf_of() { awk -F'\t' -v p="$2" -v d="$3" -v m="$4" '$1 == p && $2 == d && $3 == m {print $4}' "$1" 2>/dev/null; }

row_V09() {
  row_start V09 "throughput and latency"
  xo "${OUT}/V09.txt" env LAB="${LAB}" "${SCRIPT_DIR}/vlan-transport-perf.sh" "${OUT}"
  skip V09 gateway "no iperf3 backend behind a VIP; P1/P3 throughput is not measured"
  [ "${DRY_RUN}" = 1 ] && { record V09 tenant-and-nat PLANNED ""; return; }
  local base="${BASE_DIR}/perf.tsv"
  if [ "${IS_BASE}" = 1 ]; then
    record V09 tenant-and-nat BASELINE "$(tr '\t\n' ' ;' <"${OUT}/perf.tsv")" "perf.tsv"
    return
  fi
  if [ ! -s "${base}" ]; then
    skip V09 tenant-and-nat "no untagged baseline for ${XMODE}/offload ${OFFLOAD} (run ${BASE_CELL} first)"
    return
  fi
  local path dir v b obs="" bad=0
  for path in tenant nat; do
    for dir in out in; do
      v=$(perf_of "${OUT}/perf.tsv" "${path}" "${dir}" throughput_mbps)
      b=$(perf_of "${base}" "${path}" "${dir}" throughput_mbps)
      obs="${obs}${path} ${dir} ${v:-?}/${b:-?} Mb/s; "
      awk -v v="${v}" -v b="${b}" 'BEGIN{exit !(v+0 > 0 && b+0 > 0 && v >= 0.9 * b)}' || bad=1
    done
    v=$(perf_of "${OUT}/perf.tsv" "${path}" both p99_ms)
    b=$(perf_of "${base}" "${path}" both p99_ms)
    obs="${obs}${path} p99 ${v:-?}/${b:-?} ms; "
    awk -v v="${v}" -v b="${b}" 'BEGIN{exit !(v+0 > 0 && b+0 > 0 && v <= 1.1 * b)}' || bad=1
  done
  record V09 tenant-and-nat "$(verdict "${bad}")" "this/baseline: ${obs}" "perf.tsv ${base#"${TOP}"/}"
}

row_V10() {
  row_start V10 "same-node gateway delivery (dfw-worker3)"
  if [ "${PUB_KIND}" = shared ] || [ "${CELL_BOND_MODE}" != 802.3ad ]; then
    skip V10 "" "the dfw-worker3 variant builds neither the shared parent nor active-backup bonds; ${BASE_CELL} has parent ${PUB_KIND}, bonds ${CELL_BOND_MODE}"
    return
  fi
  local plan dev
  plan=$(env VT_SITE=dfw-worker3 "${VT_ENV[@]}" "${VT}" plan "${BASE_CELL}" "${SELECT}")
  dev=$(awk '/PUB_PEER:/ {print $4; exit}' <<<"${plan}" | tr -d ,)
  x env VT_SITE=dfw-worker3 LAB="${LAB}" "${VT_ENV[@]}" "${VT}" apply "${BASE_CELL}" "${SELECT}"
  xo "${OUT}/V10.txt" env EDGE_CONFORMANCE_UPLINK_DEV="dfw-worker3=${dev}" task -d "${CLAB}" verify:edge-listener
  local r=$?
  x env VT_SITE=dfw-worker3 LAB="${LAB}" "${VT}" revert
  record V10 "" "$(verdict "${r}")" "verify:edge-listener through tr1 ${dev}: exit ${r}" "V10.txt"
}

row_V11() { # also V12, V13
  row_start V11 "isolation by injection on the public side"
  local -a inj=()
  [ "${PUB_KIND}" = shared ] && inj=(INJECT_NODE="${SW}" INJECT_DEV=e1 INJECT_BOND=bondsw)
  xo "${OUT}/V11.txt" env LAB="${LAB}" FAB_VID="${FAB_VID:-202}" "${inj[@]}" "${SCRIPT_DIR}/vlan-transport-inject.sh" "${OUT}" "${PUB_L}" "${PUB_VID}"
  skip V11 fabric-sid-and-shard "injection drives the public VIP only; wrong-ID shard and SID traffic is not sent"
  if [ "${DRY_RUN}" = 1 ]; then
    record V11 public-vip PLANNED ""
    record V12 public-vip PLANNED ""
    record V13 public-vip PLANNED ""
    return
  fi
  # claimed CASE prints the gateway's claim count for one injection case.
  claimed() { awk -v c="case $1:" 'index($0, c) == 1 {sub(/.*\+/, ""); print; exit}' "${OUT}/V11.txt"; }
  local pv=${PUB_VID:-101} fv=${FAB_VID:-202} other
  other=$((${PUB_VID:-0} == 999 ? 998 : 999))
  local valid wrong=() malformed=(in-frame\ prio "in-frame qq:${pv}:5" "in-frame ad:300:${pv}" "in-frame trunc:${pv}") cross=()
  # On an untagged side with receive VLAN offload on, a kernel-tagged frame's
  # tag is in skb metadata, which native XDP cannot read, so the side may
  # claim it (contract section 6, the note on receive VLAN offload). Those
  # cases are reported, not judged. With offload off the tag is in packet
  # data and every case is judged.
  local accepted=() kernel_judged=1
  if [ -z "${PUB_VID}" ] && [ "${OFFLOAD}" = on ]; then kernel_judged=0; fi
  if [ -n "${PUB_VID}" ]; then
    valid=("in-frame q:${pv}" "kernel q:${pv}")
    cross=("in-frame untagged")
  else
    valid=("in-frame untagged")
    cross=("in-frame q:${pv}")
    if [ "${kernel_judged}" = 1 ]; then cross+=("kernel q:${pv}"); else accepted+=("kernel q:${pv}"); fi
  fi
  wrong=("in-frame q:${other}" "in-frame q:${fv}")
  if [ "${kernel_judged}" = 1 ]; then
    wrong+=("kernel q:${other}" "kernel q:${fv}")
  else
    accepted+=("kernel q:${other}" "kernel q:${fv}")
  fi
  # none LABEL CASE...: 0 when every case was claimed zero times.
  local c n obs bad
  check() { # ROW WANT CASE...
    local row="$1" want="$2"
    shift 2
    obs="" bad=0
    for c in "$@"; do
      n=$(claimed "${c}")
      obs="${obs}${c} +${n:-?}; "
      if [ "${want}" = none ]; then [ "${n:-x}" = 0 ] || bad=1; else [ "${n:-0}" -gt 0 ] 2>/dev/null || bad=1; fi
    done
  }
  check V11 some "${valid[@]}"
  local ctl_bad=${bad} ctl_obs=${obs} acc_obs=""
  for c in "${accepted[@]}"; do acc_obs="${acc_obs}${c} +$(claimed "${c}"); "; done
  [ -n "${acc_obs}" ] && acc_obs="; accepted on an untagged side with offload on (contract section 6 note): ${acc_obs}"
  check V11 none "${wrong[@]}"
  record V11 public-vip "$(verdict "${bad}" "${ctl_bad}")" "positive control ${ctl_obs}wrong IDs ${obs}${acc_obs}" "V11.txt inject.txt"
  check V12 none "${malformed[@]}"
  record V12 public-vip "$(verdict "${bad}" "${ctl_bad}")" "${obs}" "V11.txt"
  check V13 none "${cross[@]}"
  record V13 public-vip "$(verdict "${bad}" "${ctl_bad}")" "${obs}valid: ${ctl_obs}${acc_obs}" "V11.txt"
}

row_V14() {
  row_start V14 "two VLANs on one parent"
  if [ "${PUB_KIND}" != shared ]; then
    return 0
  fi
  [ "${DRY_RUN}" = 1 ] && { record V14 "" PLANNED ""; return; }
  local s st bad=0 obs=""
  for s in V01 V02 V03 V04 V05 V11; do
    st=$(awk -F'\t' -v r="${RUN_ID}" -v w="${s}" '$1 == r && $5 == w && $6 != "fabric-sid-and-shard" {print $7}' "${RESULTS}" | sort -u | tr '\n' ' ')
    obs="${obs}${s} ${st:-not run}; "
    [ "${st}" = "PASS " ] || bad=1
  done
  record V14 "" "$(verdict "${bad}")" "${obs}" "results of ${RUN_ID}"
}

# cilium_vlan_drops NODE FILE: Cilium's drop counters on NODE that name a
# VLAN, from its agent's metrics. FILE's first line is a marker saying what
# was found: cilium-pod-not-found, cilium-metrics-unreadable,
# no-vlan-drop-counters or vlan-drop-counters, so a failed read is never
# mistaken for zero drops.
cilium_vlan_drops() {
  log_cmd cilium-dbg metrics list "($1)"
  [ "${DRY_RUN}" = 1 ] && return 0
  local pod metrics drops
  pod=$(docker exec "${CP}" kubectl -n kube-system get pods -l k8s-app=cilium --field-selector "spec.nodeName=$1" -o name 2>&1)
  if [[ "${pod}" != pod/* ]] || [ "$(wc -l <<<"${pod}")" -ne 1 ]; then
    printf 'MARKER cilium-pod-not-found %s\n%s\n' "$1" "${pod}" >"$2"
    return 0
  fi
  if ! metrics=$(docker exec "${CP}" kubectl -n kube-system exec "${pod}" -c cilium-agent -- cilium-dbg metrics list 2>&1); then
    printf 'MARKER cilium-metrics-unreadable %s %s\n%s\n' "$1" "${pod}" "${metrics}" >"$2"
    return 0
  fi
  drops=$(grep -i 'drop' <<<"${metrics}" | grep -i 'vlan')
  if [ -z "${drops}" ]; then
    printf 'MARKER no-vlan-drop-counters %s %s\n' "$1" "${pod}" >"$2"
  else
    printf 'MARKER vlan-drop-counters %s %s\n%s\n' "$1" "${pod}" "${drops}" >"$2"
  fi
}

# third_vlan SIDE: V15 on one side's parent.
third_vlan() {
  local side="$1" a_node a_par b_node b_par a_addr=2001:db8:ffff:15::1 b_addr=2001:db8:ffff:15::2
  if [ "${side}" = public ]; then
    a_node=${TR} a_par=${TR_PAR} b_node=${EDGE} b_par=${PUB_P}
  else
    a_node=${COMPUTE} a_par=${CPT_P} b_node=${EDGE} b_par=${FAB_P}
  fi
  local dev_a="${a_par}.${THIRD_VID}" dev_b="${b_par}.${THIRD_VID}"
  counters_before "V15-${side}"
  x docker exec "${a_node}" ip link add link "${a_par}" name "${dev_a}" type vlan id "${THIRD_VID}"
  x docker exec "${b_node}" ip link add link "${b_par}" name "${dev_b}" type vlan id "${THIRD_VID}"
  x docker exec "${a_node}" sh -c "ip link set ${dev_a} up && ip -6 addr add ${a_addr}/64 dev ${dev_a} nodad"
  x docker exec "${b_node}" sh -c "ip link set ${dev_b} up && ip -6 addr add ${b_addr}/64 dev ${dev_b} nodad"
  # Cilium drops a VLAN it has not adopted yet (DROP_VLAN_FILTERED), so wait
  # until one round trip each way succeeds, at most ADMIT_WAIT s, before the
  # measured pings. A VLAN that never gets through is "not admitted", never
  # a pass. Cilium's VLAN filter drops are kept from before and after.
  cilium_vlan_drops "${b_node}" "${OUT}/V15-${side}-cilium-before.txt"
  [[ "${a_node}" == clab-* ]] || cilium_vlan_drops "${a_node}" "${OUT}/V15-${side}-cilium-peer-before.txt"
  local waited=-1
  log_cmd admit_wait "${a_node}" "${b_addr}" "${b_node}" "${a_addr}"
  if [ "${DRY_RUN}" = 1 ]; then
    waited=0
  else
    local t0=${SECONDS}
    while [ $((SECONDS - t0)) -lt "${ADMIT_WAIT:-60}" ]; do
      if node_ping "${a_node}" -- -6 -c 1 -W 1 "${b_addr}" >/dev/null 2>&1 &&
        node_ping "${b_node}" -- -6 -c 1 -W 1 "${a_addr}" >/dev/null 2>&1; then
        waited=$((SECONDS - t0))
        break
      fi
      sleep 1
    done
  fi
  if [ "${waited}" -lt 0 ]; then
    cilium_vlan_drops "${b_node}" "${OUT}/V15-${side}-cilium-after.txt"
    [[ "${a_node}" == clab-* ]] || cilium_vlan_drops "${a_node}" "${OUT}/V15-${side}-cilium-peer-after.txt"
    x docker exec "${a_node}" ip link del "${dev_a}"
    x docker exec "${b_node}" ip link del "${dev_b}"
    record V15 "${side}" FAIL "not admitted: no round trip on VLAN ${THIRD_VID} within ${ADMIT_WAIT:-60} s; see the Cilium counters for the cause" \
      "V15-${side}-cilium-*.txt"
    return
  fi
  x docker exec "${a_node}" ip -6 neigh flush dev "${dev_a}"
  x docker exec "${b_node}" ip -6 neigh flush dev "${dev_b}"
  x env LAB="${LAB}" "${VT}" capture-start "${OUT}" "V15-${side}"
  xo "${OUT}/V15-${side}-a.txt" node_ping "${a_node}" -- -6 -c 20 -i 0.2 -W 1 "${b_addr}"
  local ra=$?
  xo "${OUT}/V15-${side}-b.txt" node_ping "${b_node}" -- -6 -c 20 -i 0.2 -W 1 "${a_addr}"
  local rb=$?
  x env LAB="${LAB}" TAG_A="${THIRD_VID}" TAG_B="${PUB_VID:-${FAB_VID}}" "${VT}" capture-stop "${OUT}" "V15-${side}"
  counters_after "V15-${side}"
  cilium_vlan_drops "${b_node}" "${OUT}/V15-${side}-cilium-after.txt"
  [[ "${a_node}" == clab-* ]] || cilium_vlan_drops "${a_node}" "${OUT}/V15-${side}-cilium-peer-after.txt"
  x docker exec "${a_node}" ip link del "${dev_a}"
  x docker exec "${b_node}" ip link del "${dev_b}"
  local tag=1 tagobs="not read"
  if [ "${DRY_RUN}" != 1 ]; then
    tagobs=$(awk -v s="${side}" -v t="vlan${THIRD_VID}=" 'index($1, s) == 1 {for (i = 1; i <= NF; i++) if (index($i, t) == 1) {split($i, kv, "="); n += kv[2]}} END {print n + 0}' "${OUT}/V15-${side}-tags.txt")
    [ "${tagobs}" -gt 0 ] 2>/dev/null && tag=0
  fi
  record V15 "${side}" "$(verdict "${ra}" "${rb}" "${tag}")" \
    "admitted after ${waited} s; pings ${a_node#clab-"${LAB}"-}->${b_node} exit ${ra}, back exit ${rb}; ${tagobs} frames tagged ${THIRD_VID}; Galactic counters in V15-${side}-counters.txt" \
    "V15-${side}-a.txt V15-${side}-b.txt V15-${side}-tags.txt V15-${side}-counters.txt V15-${side}-cilium-*.txt"
}

row_V15() {
  row_start V15 "unrelated trunk traffic"
  if [ -n "${PUB_VID}" ]; then third_vlan public; else record V15 public N/A "untagged side: a VLAN on its parent is contract Q8, not supported"; fi
  if [ -z "${FAB_VID}" ]; then
    record V15 fabric N/A "untagged side: a VLAN on its parent is contract Q8, not supported"
  elif [ "${FAB_KIND}" = shared ]; then
    skip V15 fabric "C5's switch trunks the extra VLAN toward tr2 only"
  else
    third_vlan fabric
  fi
}

row_V16() {
  row_start V16 "no leakage, no cross-tenant delivery"
  skip V16 cross-vpc "the lab has no two VPCs with identical prefixes on sjc; not automated"
  [ "${DRY_RUN}" = 1 ] && { record V16 wire PLANNED ""; return; }
  local f bad=0 obs="" n=0
  for f in "${OUT}"/V*-tags.txt; do
    [ -e "${f}" ] || continue
    case "${f}" in *V15-*) continue ;; esac
    n=$((n + 1))
    if ! wire "$(basename "${f}" -tags.txt)"; then
      bad=1
      obs="${obs}$(basename "${f}" -tags.txt): ${WIRE}; "
    fi
  done
  [ "${n}" -gt 0 ] || { skip V16 wire "no captures in this run"; return; }
  record V16 wire "$(verdict "${bad}")" "${n} captures; ${obs:-no breach}" "*-tags.txt *-tenant.txt"
}

# side_info NODE PORT: the galactic_transport_side_info series a component
# exports, one "side interface mode vlan parent" line each.
side_info() {
  docker exec "$1" curl -s --max-time 4 "http://localhost:$2/metrics" \
    | sed -n 's/^galactic_transport_side_info{\(.*\)} 1$/\1/p' \
    | awk -F, '{for (i = 1; i <= NF; i++) {split($i, kv, "="); gsub(/"/, "", kv[2]); v[kv[1]] = kv[2]}
                print v["side"], v["interface"], v["mode"], (v["vlan_id"] == "" ? "-" : v["vlan_id"]), (v["parent"] == "" ? "-" : v["parent"])}'
}

# want_side SIDE L P VID prints the side_info line a side should report:
# an untagged side reports no VLAN ID and no parent.
want_side() {
  if [ -n "$4" ]; then echo "$1 $2 tagged $4 $3"; else echo "$1 $2 untagged - -"; fi
}

# V17, by contract section 1: galactic-gateway names both sides;
# galactic-nat has no public and fabric split, so its uplinks are unassigned;
# galactic-cni reports what the node selects. sjc's edge selects only its
# public side, named public; the compute node names no public side, so its
# fabric interface is unassigned.
row_V17() {
  row_start V17 "derived mode is visible"
  local comp node port
  for comp in "galactic-gateway ${EDGE} ${GW_METRICS}" "galactic-nat ${EDGE} ${NAT_METRICS}" "galactic-cni ${EDGE} ${CNI_METRICS}" "galactic-cni ${COMPUTE} ${CNI_METRICS}"; do
    read -r comp node port <<<"${comp}"
    log_cmd docker exec "${node}" curl -s "http://localhost:${port}/metrics"
    [ "${DRY_RUN}" = 1 ] && { record V17 "${comp}@${node}" PLANNED ""; continue; }
    local got
    got=$(side_info "${node}" "${port}")
    echo "${got}" >"${OUT}/V17-${comp}-${node}.txt"
    local want=() w bad=0 miss=""
    case "${comp}@${node}" in
      galactic-gateway@*)
        want=("$(want_side public "${PUB_L}" "${PUB_P}" "${PUB_VID}")" "$(want_side fabric "${FAB_L}" "${FAB_P}" "${FAB_VID}")") ;;
      galactic-nat@*)
        want=("$(want_side unassigned "${PUB_L}" "${PUB_P}" "${PUB_VID}")" "$(want_side unassigned "${FAB_L}" "${FAB_P}" "${FAB_VID}")") ;;
      "galactic-cni@${EDGE}")
        want=("$(want_side public "${PUB_L}" "${PUB_P}" "${PUB_VID}")") ;;
      *)
        want=("$(want_side unassigned "${CPT_L}" "${CPT_P}" "${FAB_VID}")") ;;
    esac
    for w in "${want[@]}"; do
      grep -qxF "${w}" <<<"${got}" || { bad=1; miss="${miss}missing '${w}'; "; }
    done
    record V17 "${comp}@${node}" "$(verdict "${bad}")" "${miss:-reports} ${got//$'\n'/ | }" "V17-${comp}-${node}.txt"
  done
}

# invalid CASE RULE PUBLIC INTERNAL SETUP TEARDOWN: point the edge's gateway
# and NAT at an invalid configuration, expect both to refuse it with RULE,
# then restore the cell.
invalid() {
  local case="$1" rule="$2" pub="$3" int="$4" setup="$5" teardown="$6" gw
  [ -n "${setup}" ] && x docker exec "${EDGE}" sh -c "${setup}"
  gw=$(edge_gateway_ds)
  x kube_retry docker exec "${CP}" kubectl -n galactic-system set env "ds/${gw}" -c galactic-gateway \
    "GALACTIC_GATEWAY_PUBLIC_INTERFACE=${pub}" "GALACTIC_GATEWAY_INTERNAL_INTERFACES=${int}"
  x kube_retry docker exec "${CP}" kubectl -n galactic-system set env ds/galactic-nat -c galactic-nat "GALACTIC_NAT_UPLINK_INTERFACES=${pub},${int}"
  x sleep "${V18_WAIT:-60}"
  xo "${OUT}/V18-${case}.txt" docker exec "${CP}" sh -c \
    "for l in app.kubernetes.io/name=galactic-gateway app.kubernetes.io/name=galactic-nat; do
       for p in \$(kubectl -n galactic-system get pods -l \$l --field-selector spec.nodeName=${EDGE} -o name); do
         echo \"=== \$p\"; kubectl -n galactic-system get \$p -o jsonpath='{range .status.containerStatuses[*]}{.name} ready={.ready} restarts={.restartCount}{\"\\n\"}{end}';
         kubectl -n galactic-system logs \$p --all-containers --tail=200 2>&1 | grep -iE 'transport|error|fatal|refus|${rule}' | tail -8;
         kubectl -n galactic-system logs \$p --all-containers --previous --tail=200 2>/dev/null | grep -iE 'transport|error|fatal|refus|${rule}' | tail -8;
       done; done"
  [ -n "${teardown}" ] && x docker exec "${EDGE}" sh -c "${teardown}"
  x env LAB="${LAB}" "${VT_ENV[@]}" "${VT}" apply "${BASE_CELL}" "${SELECT}"
  [ "${DRY_RUN}" = 1 ] && { record V18 "${case}" PLANNED ""; return; }
  local pods refused named
  pods=$(grep -c '^=== ' "${OUT}/V18-${case}.txt")
  refused=$(grep -c 'ready=false' "${OUT}/V18-${case}.txt")
  named=$(grep -ciE "${rule}" "${OUT}/V18-${case}.txt")
  local ok=1
  [ "${pods}" -ge 2 ] && [ "${refused}" -ge 2 ] && [ "${named}" -ge 2 ] && ok=0
  record V18 "${case}" "$(verdict "${ok}")" "${refused} of ${pods} gateway/NAT pods not ready; ${named} log lines name ${rule}" "V18-${case}.txt"
}

row_V18() {
  row_start V18 "invalid configuration is rejected"
  local pp=${PUB_P}
  invalid not-found interface_not_found vtnone0 "${FAB_L}" "" ""
  invalid vlan-id-0 vlan_id_out_of_range "${pp}.0" "${FAB_L}" \
    "ip link add link ${pp} name ${pp}.0 type vlan id 0 && ip link set ${pp}.0 up" "ip link del ${pp}.0"
  invalid 802.1ad vlan_protocol_unsupported vtad.101 "${FAB_L}" \
    "ip link add link ${pp} name vtad.101 type vlan protocol 802.1ad id 101 && ip link set vtad.101 up" "ip link del vtad.101"
  invalid stacked stacked_vlan vtst.5 "${FAB_L}" \
    "ip link add link ${pp} name vtst type vlan id 3001 && ip link add link vtst name vtst.5 type vlan id 5 && ip link set vtst up && ip link set vtst.5 up" \
    "ip link del vtst.5; ip link del vtst"
  invalid parent-type parent_type_unsupported vtdum0.7 "${FAB_L}" \
    "ip link add vtdum0 type dummy && ip link add link vtdum0 name vtdum0.7 type vlan id 7 && ip link set vtdum0 up && ip link set vtdum0.7 up" \
    "ip link del vtdum0.7; ip link del vtdum0"
  invalid sides-overlap sides_overlap "${PUB_L}" "${PUB_L}" "" ""
  skip V18 parent-missing "the kernel cannot hold a VLAN netdevice without its parent; covered by unit tests"
  skip V18 components-disagree "no rule name to match; the harness does not drive a disagreement between components"
  skip V18 galactic-cni "the invalid cases are driven on the gateway and NAT only"
}

# cni_cluster_value prints galactic-cni's deployed cluster-wide interface
# list, as vlan-transport.sh saved it before the first change.
cni_cluster_value() {
  if [ "${DRY_RUN}" = 1 ]; then echo bond0; return; fi
  docker exec "${EDGE}" sh -c "grep '^cni_ifaces=' /galactic/vlan-transport.state | cut -d= -f2-"
}

# V19: contract section 1 rule 1. galactic-cni and galactic-nat auto-detect
# their interfaces when unset; galactic-gateway never does. In C1, unset
# matches named. In a tagged cell an edge node needs explicit selection, and
# a compute node with only a fabric side auto-detects it.
row_V19() {
  row_start V19 "auto-detection and explicit selection"
  local orig
  orig=$(cni_cluster_value)
  if [ -z "${PUB_VID}${FAB_VID}" ]; then
    if [ "${DRY_RUN}" != 1 ]; then
      side_info "${EDGE}" "${NAT_METRICS}" | sort >"${OUT}/V19-nat-named.txt"
      side_info "${EDGE}" "${CNI_METRICS}" | sort >"${OUT}/V19-cni-named.txt"
    fi
    x kube_retry docker exec "${CP}" kubectl -n galactic-system set env ds/galactic-nat -c galactic-nat GALACTIC_NAT_UPLINK_INTERFACES-
    x kube_retry docker exec "${CP}" kubectl -n galactic-system set env ds/galactic-cni --containers='*' GALACTIC_CNI_EBPF_INTERFACES-
    x kube_retry docker exec "${CP}" kubectl -n galactic-system rollout status ds/galactic-nat --timeout=180s
    x kube_retry docker exec "${CP}" kubectl -n galactic-system rollout status ds/galactic-cni --timeout=300s
    x sleep 20
    if [ "${DRY_RUN}" != 1 ]; then
      side_info "${EDGE}" "${NAT_METRICS}" | sort >"${OUT}/V19-nat-auto.txt"
      side_info "${EDGE}" "${CNI_METRICS}" | sort >"${OUT}/V19-cni-auto.txt"
    fi
    x kube_retry docker exec "${CP}" kubectl -n galactic-system set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_INTERFACES=${orig}"
    x env LAB="${LAB}" "${VT_ENV[@]}" "${VT}" apply "${BASE_CELL}" "${SELECT}"
    if [ "${DRY_RUN}" = 1 ]; then
      record V19 nat-untagged PLANNED ""
      record V19 cni-untagged PLANNED ""
      return
    fi
    # Kind routes each node's IPv6 default through its management interface,
    # eth0, so auto-detection also selects it in this lab; a host whose
    # default route uses its uplink does not. eth0 is left out of the
    # comparison for that reason.
    local same=1
    grep -v ' eth0 ' "${OUT}/V19-nat-auto.txt" >"${OUT}/V19-nat-auto-no-eth0.txt"
    [ -s "${OUT}/V19-nat-named.txt" ] && cmp -s "${OUT}/V19-nat-named.txt" "${OUT}/V19-nat-auto-no-eth0.txt" && same=0
    record V19 nat-untagged "$(verdict "${same}")" \
      "named: $(tr '\n' '|' <"${OUT}/V19-nat-named.txt"); unset: $(tr '\n' '|' <"${OUT}/V19-nat-auto.txt") (eth0, Kind's management interface carrying the default route, left out)" "V19-nat-named.txt V19-nat-auto.txt"
    # The lab names only the public side for galactic-cni on the edge, and
    # detection also finds the fabric side, so only the public side compares.
    local pub=1
    grep '^public ' "${OUT}/V19-cni-named.txt" >"${OUT}/V19-cni-named-public.txt"
    [ -s "${OUT}/V19-cni-named-public.txt" ] && grep -qxFf "${OUT}/V19-cni-named-public.txt" "${OUT}/V19-cni-auto.txt" && pub=0
    record V19 cni-untagged "$(verdict "${pub}")" \
      "named: $(tr '\n' '|' <"${OUT}/V19-cni-named.txt"); unset: $(tr '\n' '|' <"${OUT}/V19-cni-auto.txt")" "V19-cni-named.txt V19-cni-auto.txt"
    return
  fi
  record V19 edge-tagged N/A "contract section 1 rule 1: an edge node whose sides use different interfaces needs explicit selection; there is nothing to auto-detect"
  if [ "${CNI_SELECT:-copy}" != by-node ]; then
    skip V19 compute-auto "needs CNI_SELECT=by-node, so the edge keeps its own list while the compute node auto-detects"
    return
  fi
  local edge_entry="${EDGE}=${PUB_L}"
  x kube_retry docker exec "${CP}" kubectl -n galactic-system set env ds/galactic-cni --containers='*' \
    "GALACTIC_CNI_EBPF_INTERFACES_BY_NODE=${edge_entry}" GALACTIC_CNI_EBPF_INTERFACES-
  x kube_retry docker exec "${CP}" kubectl -n galactic-system rollout status ds/galactic-cni --timeout=300s
  x sleep 20
  [ "${DRY_RUN}" = 1 ] || side_info "${COMPUTE}" "${CNI_METRICS}" >"${OUT}/V19-compute-auto.txt"
  x kube_retry docker exec "${CP}" kubectl -n galactic-system set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_INTERFACES=${orig}"
  x env LAB="${LAB}" "${VT_ENV[@]}" "${VT}" apply "${BASE_CELL}" "${SELECT}"
  [ "${DRY_RUN}" = 1 ] && { record V19 compute-auto PLANNED ""; return; }
  local found=1
  awk -v i="${CPT_L}" '$2 == i {f = 1} END {exit !f}' "${OUT}/V19-compute-auto.txt" && found=0
  record V19 compute-auto "$(verdict "${found}")" \
    "${COMPUTE} with no selection resolved: $(tr '\n' '|' <"${OUT}/V19-compute-auto.txt"); want ${CPT_L}" "V19-compute-auto.txt"
}

row_V20() {
  row_start V20 "existing configuration preserved"
  if [ "${CELL}" != C1 ]; then
    return 0
  fi
  if [ -z "${PRE_CHANGE}" ]; then
    skip V20 "" "no pre-change baseline: pass --baseline with a run of this harness against the pre-epic revision"
    return
  fi
  [ "${DRY_RUN}" = 1 ] && { record V20 "" PLANNED ""; return; }
  local pre="${PRE_CHANGE}/results.tsv" diffs
  diffs=$(join -t$'\t' -a1 -a2 -e missing -o '0,1.2,2.2' \
    <(awk -F'\t' -v r="${RUN_ID}" '$1 == r && $5 ~ /^V0[1-8]$/ {print $5 "/" $6 "\t" $7}' "${RESULTS}" | sort) \
    <(awk -F'\t' -v r="${RUN_ID}" '$1 == r && $5 ~ /^V0[1-8]$/ {print $5 "/" $6 "\t" $7}' "${pre}" | sort) \
    | awk -F'\t' '$2 != $3 {printf "%s now %s, before %s; ", $1, $2, $3}')
  record V20 "" "$(verdict "$([ -z "${diffs}" ]; echo $?)")" "${diffs:-V01 to V08 match the pre-change run}" "${pre}"
}

# --- reconfiguration and recovery (V21 to V28) ---------------------------------

# events prints "ROW SIDE BASELINE-EVENT EVENT" for this cell: what to run
# and which untagged event it is compared with.
events() {
  local s v alt kind other
  for s in public fabric; do
    if [ "${s}" = public ]; then v=${PUB_VID} kind=${PUB_KIND} alt=PUB; else v=${FAB_VID} kind=${FAB_KIND} alt=FAB; fi
    if [ "${IS_BASE}" = 1 ]; then
      [ "${kind}" = bond ] && echo "V22 ${s} - apply:${BASE_CELL}:${SELECT}:${alt}_PARENT=nic"
      [ "${kind}" = bond ] && echo "V22 ${s} - apply:${BASE_CELL}:${SELECT}:${alt}_PARENT=bond"
    elif [ -n "${v}" ]; then
      other=$((v == 3999 ? 3998 : 3999))
      echo "V21 ${s} restart:all apply:${BASE_CELL}:${SELECT}:${VT_VARS}${alt}_VID=${other}"
      echo "V28 ${s} restart:all apply:${BASE_CELL}:${SELECT}:${VT_VARS}"
      if [ "${kind}" = bond ]; then
        echo "V22 ${s} apply:${BASE_REF}:${SELECT}:${alt}_PARENT=nic apply:${BASE_CELL}:${SELECT}:${VT_VARS}${alt}_PARENT=nic"
        echo "V28 ${s} apply:${BASE_REF}:${SELECT}:${alt}_PARENT=bond apply:${BASE_CELL}:${SELECT}:${VT_VARS}"
      elif [ "${kind}" = nic ]; then
        echo "V22 ${s} apply:${BASE_REF}:${SELECT}:${alt}_PARENT=nic apply:${BASE_CELL}:${SELECT}:${VT_VARS}${alt}_PARENT=bond"
        echo "V28 ${s} apply:${BASE_REF}:${SELECT}:${alt}_PARENT=bond apply:${BASE_CELL}:${SELECT}:${VT_VARS}"
      fi
      echo "V23 ${s} restart:all apply:${BASE_CELL}:${SELECT}:${VT_VARS}${alt}_VID="
      echo "V28 ${s} restart:all apply:${BASE_CELL}:${SELECT}:${VT_VARS}"
      echo "V24 ${s} restart:all recreate:${s}"
    fi
    # A plain NIC parent has no bond member to lose.
    [ "${kind}" != nic ] && echo "V25 ${s} member:${s} member:${s}"
    echo "V26 ${s} neigh:${s} neigh:${s}"
    echo "V26 ${s} route:${s} route:${s}"
  done
  [ "${IS_BASE}" = 1 ] && echo "V23 - - restart:all"
  local c
  for c in galactic-cni galactic-gateway galactic-nat; do
    echo "V27 - restart:${c} restart:${c}"
  done
}

# gap_of FILE NAME PROBE prints a probe's longest gap for one event by its
# name; base_gap FILE EVENT PROBE, for the first event spelled EVENT.
gap_of() { awk -F'\t' -v e="$2" -v p="$3" '$1 == e && $2 == p {print $5; exit}' "$1" 2>/dev/null; }
base_gap() { awk -F'\t' -v e="$2" -v p="$3" '$6 == e && $2 == p {print $5; exit}' "$1" 2>/dev/null; }

row_V21() { # V21 to V28
  row_start V21 "reconfiguration and recovery"
  local row side base event n=0
  local -a evs=()
  while read -r row side base event; do
    row_wanted "${row}" || continue
    evs+=("${event}")
  done < <(events)
  [ "${#evs[@]}" -gt 0 ] || return 0
  xo "${OUT}/V21.txt" env LAB="${LAB}" "${SCRIPT_DIR}/vlan-transport-interrupt.sh" "${OUT}/recovery" "${evs[@]}"
  # Back to the cell as applied, whatever the last event left.
  x env LAB="${LAB}" "${VT_ENV[@]}" "${VT}" apply "${BASE_CELL}" "${SELECT}"
  local tsv="${OUT}/recovery/interrupt.tsv" btsv="${BASE_DIR}/recovery/interrupt.tsv"
  while read -r row side base event; do
    row_wanted "${row}" || continue
    n=$((n + 1))
    local name case
    name=$(printf '%02d-%s' "${n}" "$(tr ':=,' '___' <<<"${event}")")
    case="${event}"
    if [ "${DRY_RUN}" = 1 ]; then
      record "${row}" "${case}" PLANNED ""
      continue
    fi
    local pub fab ten stale_txt
    pub=$(gap_of "${tsv}" "${name}" public)
    fab=$(gap_of "${tsv}" "${name}" fabric)
    ten=$(gap_of "${tsv}" "${name}" tenant)
    stale_txt=$(grep -h '^stale:' "${OUT}/recovery/${name}.stale" 2>/dev/null | tr '\n' ' ')
    local obs="gaps: public ${pub:-?} ms, fabric ${fab:-?} ms, tenant ${ten:-?} ms; ${stale_txt:-stale: not checked}"
    if [ "${IS_BASE}" = 1 ]; then
      record "${row}" "${case}" BASELINE "${obs}" "recovery/interrupt.tsv recovery/${name}.*"
      continue
    fi
    local bad=0 changed other b
    if [ ! -s "${btsv}" ] || [ -z "$(base_gap "${btsv}" "${base}" tenant)" ]; then
      record "${row}" "${case}" SKIP "no untagged baseline for ${base} in ${BASE_CELL} (${XMODE}, offload ${OFFLOAD}); ${obs}"
      continue
    fi
    case "${side}" in public) changed=${pub} other=${fab} ;; fabric) changed=${fab} other=${pub} ;; *) changed=${ten} other=0 ;; esac
    b=$(base_gap "${btsv}" "${base}" "$([ "${side}" = - ] && echo tenant || echo "${side}")")
    [ "${changed:-x}" -le $((b + 1000)) ] 2>/dev/null || bad=1
    [ "${other:-x}" = 0 ] || bad=1
    [ "${stale_txt}" = "stale: none " ] || bad=1
    record "${row}" "${case}" "$(verdict "${bad}")" "${obs}; baseline ${base} ${b} ms" "recovery/interrupt.tsv recovery/${name}.*"
  done < <(events)
}

row_POST() {
  row_start POST "sjc back to untagged after revert"
  local r1 r2 r3 r4 r5
  xo "${OUT}/POST-gw6.txt" env LAB="${LAB}" "${SCRIPT_DIR}/verify-gateway-ingress.sh" --node "${EDGE}"
  r1=$?
  xo "${OUT}/POST-gw4.txt" env LAB="${LAB}" "${SCRIPT_DIR}/verify-gateway-ingress-ipv4.sh" --node "${EDGE}"
  r2=$?
  xo "${OUT}/POST-nat.txt" task -d "${CLAB}" verify:nat-datapath SENDER_SITE=sjc SHARD_NODE="${EDGE}" SHARD_SITE=sjc
  r3=$?
  xo "${OUT}/POST-ns20.txt" "${SCRIPT_DIR}/verify-ns20.sh"
  r4=$?
  xo "${OUT}/POST-bonds.txt" task -d "${CLAB}" verify:bonds
  r5=$?
  record POST "" "$(verdict "${r1}" "${r2}" "${r3}" "${r4}" "${r5}")" \
    "gateway IPv6 ${r1}, IPv4 ${r2}, NAT ${r3}, ns20 ${r4}, bonds ${r5} (exit codes)" "POST-*.txt"
}
