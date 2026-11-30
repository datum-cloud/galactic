#!/bin/bash
# vlan-transport.sh: the tagged/untagged transport lab variant on the sjc
# site (docs/designs/vlan-transport/, issue #1401).
#
# Moves sjc's public side (sjc-worker2 bond0 <-> tr2 bond1) and fabric side
# (sjc-worker2 bond1 <-> sjc-worker bond0) between untagged and 802.1Q tagged
# transport at run time, and points galactic-gateway, galactic-nat and
# galactic-cni at the chosen interfaces. Nothing under config/ or resources/
# changes: interfaces and addresses change on the live nodes, routing config
# on tr2 changes in vtysh's running config only, and the Galactic settings
# change with kubectl on the live DaemonSets. `revert` undoes all of it from
# the state the first `apply` saved on the edge node.
#
# Usage:
#   vlan-transport.sh plan CELL [logical|parent]    print what apply would change; needs no lab
#   vlan-transport.sh apply CELL [logical|parent]   cells in ../resources/vlan-transport/cells.env
#   vlan-transport.sh revert                        back to C1 with the saved Galactic settings
#   vlan-transport.sh status                        what is applied now
#   vlan-transport.sh offload on|off                VLAN offloads on every transport member
#   vlan-transport.sh snapshot DIR                  interfaces, offloads, XDP, versions
#   vlan-transport.sh capture-start DIR NAME        tcpdump every transport link
#   vlan-transport.sh capture-stop DIR NAME         stop and summarize tags per link
#
# SELECT=logical (default) names each side's logical interface, as the
# contract requires: the VLAN netdevice on a tagged side. SELECT=parent names
# the parent instead, the misconfiguration the contract's section 4 accepts,
# which lets the unchanged XDP programs show how they treat tagged traffic.
# PUB_VID and FAB_VID override the cell's IDs.
#
# The caller holds the containerlab-manager reservation. Every change here is
# echoed with a "change:" prefix so the run's log records it exactly.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/lib.sh"

LAB=${LAB:-gvpc}
NS=galactic-system
STATE=/galactic/vlan-transport.state
CELLS="${RESOURCES_DIR}/vlan-transport/cells.env"
CNI_COPY=galactic-cni-vt-edge

# VT_SITE picks the edge node the variant re-plumbs. sjc (the default) is the
# full variant: sjc-worker2's public and fabric sides. dfw-worker3 changes
# only that node's public side, for the same-node delivery row (V10), which
# the edge conformance suite runs on dfw; dfw's NAT DaemonSet also serves
# dfw-worker2, so its settings stay as deployed there.
#
# Per side: "<node> <parent bond> <first member> <IPv6/64> <IPv4/24>" for
# both ends. Keep in step with resources/node-addresses/ and node_files/tr*.
# The side arrays are read through namerefs (side_apply, side_revert).
# shellcheck disable=SC2034
case "${VT_SITE:-sjc}" in
  sjc)
    EDGE=sjc-worker2 COMPUTE=sjc-worker CP=sjc-control-plane TR=clab-${LAB}-tr2
    PUB_EDGE=("${EDGE}" bond0 eth1 2001:db8:1:21::2/64 10.1.21.2/24)
    PUB_PEER=("${TR}" bond1 eth1 2001:db8:1:21::1/64 10.1.21.1/24)
    FAB_EDGE=("${EDGE}" bond1 eth2 2001:db8:1:20::1/64 10.1.20.1/24)
    FAB_PEER=("${COMPUTE}" bond0 eth1 2001:db8:1:20::2/64 10.1.20.2/24)
    MEMBERS=("${TR} eth1 eth5" "${EDGE} eth1 eth3 eth2 eth4" "${COMPUTE} eth1 eth2")
    SET_NAT=1
    ;;
  dfw-worker3)
    EDGE=dfw-worker3 COMPUTE=dfw-worker CP=dfw-control-plane TR=clab-${LAB}-tr1
    PUB_EDGE=("${EDGE}" bond0 eth1 2001:db8:1:12::2/64 10.1.12.2/24)
    PUB_PEER=("${TR}" bond2 eth5 2001:db8:1:12::1/64 10.1.12.1/24)
    FAB_EDGE=("${EDGE}" bond1 eth2 2001:db8:1:13::1/64 10.1.13.1/24)
    FAB_PEER=("${COMPUTE}" bond1 eth2 2001:db8:1:13::2/64 10.1.13.2/24)
    MEMBERS=("${TR} eth5 eth7" "${EDGE} eth1 eth3")
    SET_NAT=0
    ;;
  *) echo "vlan-transport: unknown VT_SITE ${VT_SITE}" >&2; exit 2 ;;
esac
# Datapath images and kubectl live on the Kind nodes; the transit routers
# have vtysh.
kc() { docker exec "${CP}" kubectl -n "${NS}" "$@"; }
on() { local n="$1"; shift; echo "change: ${n}: $*"; docker exec "${n}" "$@"; }
q() { local n="$1"; shift; docker exec "${n}" "$@"; }

die() { echo "vlan-transport: $*" >&2; exit 1; }

# ethtool runs on the Kind nodes directly. tr2's image has none, so it runs
# from the Kind node image joined to tr2's network namespace.
eth() {
  local n="$1"
  shift
  if [ "${n}" = "${TR}" ]; then
    docker run --rm --privileged --network "container:${TR}" --entrypoint ethtool kindest/node:galactic "$@"
  else
    docker exec "${n}" ethtool "$@"
  fi
}

state_get() { q "${EDGE}" sh -c "test -f ${STATE} && grep '^$1=' ${STATE} | cut -d= -f2- || true"; }
state_put() { q "${EDGE}" sh -c "grep -v '^$1=' ${STATE} 2>/dev/null > ${STATE}.new || true; echo '$1=$2' >> ${STATE}.new; mv ${STATE}.new ${STATE}"; }

ds_env() { # DS CONTAINER VAR
  kc get ds "$1" -o jsonpath="{.spec.template.spec.containers[?(@.name=='$2')].env[?(@.name=='$3')].value}"
}

gateway_ds() { kc get ds -o name | grep -E "galactic-gateway.*${EDGE}" | head -1 | cut -d/ -f2; }

# save_original records the C1 Galactic settings once, before the first change.
save_original() {
  [ -n "$(state_get gw_public)" ] && return
  local gw
  gw=$(gateway_ds)
  [ -n "${gw}" ] || die "no galactic-gateway DaemonSet for ${EDGE}"
  q "${EDGE}" sh -c ": > ${STATE}"
  state_put gw_ds "${gw}"
  state_put gw_public "$(ds_env "${gw}" galactic-gateway GALACTIC_GATEWAY_PUBLIC_INTERFACE)"
  state_put gw_internal "$(ds_env "${gw}" galactic-gateway GALACTIC_GATEWAY_INTERNAL_INTERFACES)"
  state_put nat_uplinks "$(ds_env galactic-nat galactic-nat GALACTIC_NAT_UPLINK_INTERFACES)"
  state_put cni_ifaces "$(ds_env galactic-cni credential-refresh GALACTIC_CNI_EBPF_INTERFACES)"
  q "${EDGE}" cat "${STATE}" | sed 's/^/saved: /'
}

# --- interfaces -------------------------------------------------------------

# tr2 addresses belong to FRR (node_files/tr2/frr.conf), so they move with
# vtysh; the Kind nodes' addresses are host-managed (deploy:node-addresses),
# so they move with ip.
addr_move() { # NODE FROM TO V6 V4
  local n="$1" from="$2" to="$3" v6="$4" v4="$5"
  if [ "${n}" = "${TR}" ]; then
    on "${n}" vtysh -c "configure terminal" -c "interface ${from}" -c "no ipv6 address ${v6}" -c "no ip address ${v4}" \
      -c "interface ${to}" -c "ipv6 address ${v6}" -c "ip address ${v4}"
  else
    on "${n}" ip -6 addr del "${v6}" dev "${from}" 2>/dev/null || true
    on "${n}" ip -4 addr del "${v4}" dev "${from}" 2>/dev/null || true
    on "${n}" ip -6 addr replace "${v6}" dev "${to}"
    on "${n}" ip -4 addr replace "${v4}" dev "${to}"
  fi
}

# side_apply END PARENT_KIND VID: build one end of one side and print its
# logical interface and parent as "logical parent".
side_apply() {
  local -n e="$1"
  local kind="$2" vid="$3" n="${e[0]}" bond="${e[1]}" member="${e[2]}" v6="${e[3]}" v4="${e[4]}"
  local parent="${bond}"
  if [ "${kind}" = nic ]; then
    parent="${member}"
    if q "${n}" ip -o link show dev "${member}" | grep -q " master ${bond} "; then
      on "${n}" ip link set dev "${member}" nomaster
      on "${n}" ip link set dev "${member}" mtu 1500 up
    fi
  fi
  local logical="${parent}"
  if [ -n "${vid}" ]; then
    logical="${parent}.${vid}"
    q "${n}" ip link show dev "${logical}" >/dev/null 2>&1 \
      || on "${n}" ip link add link "${parent}" name "${logical}" type vlan protocol 802.1Q id "${vid}"
    on "${n}" ip link set dev "${logical}" up
  fi
  if [ "${logical}" != "${bond}" ]; then
    addr_move "${n}" "${bond}" "${logical}" "${v6}" "${v4}"
  fi
  echo "${logical} ${parent}" >&3
}

# side_revert END: remove any VLAN and re-bond, moving the addresses home.
side_revert() {
  local -n e="$1"
  local n="${e[0]}" bond="${e[1]}" member="${e[2]}" v6="${e[3]}" v4="${e[4]}" dev
  for dev in $(q "${n}" sh -c "ip -o link show type vlan | awk -F': ' '{print \$2}' | cut -d@ -f1"); do
    case "${dev}" in
      "${bond}".* | "${member}".*)
        addr_move "${n}" "${dev}" "${bond}" "${v6}" "${v4}"
        on "${n}" ip link del dev "${dev}"
        ;;
    esac
  done
  if ! q "${n}" ip -o link show dev "${member}" | grep -q " master ${bond} "; then
    if [ "${n}" = "${TR}" ]; then
      on "${n}" /opt/lab/mkbond.sh "${bond}" "${member}"
    else
      on "${n}" /galactic/scripts/mkbond.sh "${bond}" "${member}"
    fi
  fi
  if [ "${n}" != "${TR}" ]; then
    on "${n}" ip -6 addr replace "${v6}" dev "${bond}"
    on "${n}" ip -4 addr replace "${v4}" dev "${bond}"
  fi
}

# --- Galactic settings ------------------------------------------------------

set_gateway() { # PUBLIC INTERNAL
  local gw
  gw=$(state_get gw_ds)
  echo "change: ds/${gw}: GALACTIC_GATEWAY_PUBLIC_INTERFACE=$1 GALACTIC_GATEWAY_INTERNAL_INTERFACES=$2"
  kc set env "ds/${gw}" -c galactic-gateway "GALACTIC_GATEWAY_PUBLIC_INTERFACE=$1" "GALACTIC_GATEWAY_INTERNAL_INTERFACES=$2"
}

set_nat() {
  echo "change: ds/galactic-nat: GALACTIC_NAT_UPLINK_INTERFACES=$1"
  kc set env ds/galactic-nat -c galactic-nat "GALACTIC_NAT_UPLINK_INTERFACES=$1"
}

# set_cni COMPUTE_VALUE EDGE_VALUE. One cluster-wide DaemonSet serves both
# sjc nodes, and bond0 is the public side on the edge but the fabric side on
# the compute node, so a tagged side needs different names per node. When the
# values differ, the edge gets its own copy of the DaemonSet and the original
# excludes it.
set_cni() {
  local compute="$1" edge="$2"
  if kc get ds "${CNI_COPY}" >/dev/null 2>&1; then
    cni_unsplit
  fi
  if [ "${edge}" != "${compute}" ]; then
    echo "change: ds/galactic-cni: exclude ${EDGE}; ds/${CNI_COPY} on ${EDGE} with GALACTIC_CNI_EBPF_INTERFACES=${edge}"
    kc patch ds galactic-cni --type=json -p "[{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms/0/matchExpressions/-\",\"value\":{\"key\":\"kubernetes.io/hostname\",\"operator\":\"NotIn\",\"values\":[\"${EDGE}\"]}}]"
    kc rollout status ds/galactic-cni --timeout=300s
    kc get ds galactic-cni -o json | jq --arg name "${CNI_COPY}" --arg node "${EDGE}" --arg v "${edge}" '
      {apiVersion, kind, metadata: {name: $name, namespace: .metadata.namespace, labels: .metadata.labels},
       spec: (.spec
         | .selector.matchLabels["vlan-transport.lab/copy"] = "edge"
         | .template.metadata.labels["vlan-transport.lab/copy"] = "edge"
         | .template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions
             |= map(if .key == "kubernetes.io/hostname" then .operator = "In" | .values = [$node] else . end)
         | (.template.spec.containers[], (.template.spec.initContainers // [])[]).env
             |= ((. // []) | map(if .name == "GALACTIC_CNI_EBPF_INTERFACES" then .value = $v else . end)))}' \
      | docker exec -i "${CP}" kubectl apply -f -
    kc rollout status "ds/${CNI_COPY}" --timeout=300s || echo "set_cni: ${CNI_COPY} not ready (recorded, not fatal)"
  fi
  echo "change: ds/galactic-cni: GALACTIC_CNI_EBPF_INTERFACES=${compute} (all containers)"
  kc set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_INTERFACES=${compute}"
  kc rollout status ds/galactic-cni --timeout=300s || echo "set_cni: galactic-cni not ready (recorded, not fatal)"
}

cni_unsplit() {
  echo "change: delete ds/${CNI_COPY}; ds/galactic-cni: drop the ${EDGE} exclusion"
  kc delete ds "${CNI_COPY}" --wait=true
  local idx
  idx=$(kc get ds galactic-cni -o json | jq '.spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions | map(.key) | index("kubernetes.io/hostname")')
  if [ "${idx}" != null ]; then
    kc patch ds galactic-cni --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/template/spec/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms/0/matchExpressions/${idx}\"}]"
  fi
}

wait_galactic() {
  local gw rc=0
  gw=$(state_get gw_ds)
  kc rollout status "ds/${gw}" --timeout=180s || rc=1
  if [ "${SET_NAT}" = 1 ]; then
    kc rollout status ds/galactic-nat --timeout=180s || rc=1
  fi
  return "${rc}"
}

# --- commands ---------------------------------------------------------------

# cell_values CELL SELECT sets pv, fv and kind from cells.env, applying the
# PUB_VID and FAB_VID overrides, and rejects values no transport may use.
cell_values() {
  local cell="$1" select="$2" v
  case "${cell}" in C[0-9]) ;; *) die "unknown cell ${cell}" ;; esac
  case "${select}" in logical | parent) ;; *) die "select must be logical or parent, not ${select}" ;; esac
  # shellcheck disable=SC1090
  source "${CELLS}"
  eval "pv=\${${cell}_PUB_VID-unset} fv=\${${cell}_FAB_VID-unset} kind=\${${cell}_PARENT-unset}"
  [ "${kind}" != unset ] || die "unknown cell ${cell}"
  pv=${PUB_VID-${pv}}
  fv=${FAB_VID-${fv}}
  for v in "${pv}" "${fv}"; do
    [ -z "${v}" ] && continue
    if ! [[ "${v}" =~ ^[0-9]+$ ]] || [ "${v}" -lt 1 ] || [ "${v}" -gt 4094 ]; then
      die "VLAN ID ${v} is outside 1 to 4094"
    fi
  done
}

# name_of END KIND VID prints an end's logical interface and parent, as
# side_apply builds them.
name_of() {
  local -n e="$1"
  local parent="${e[1]}"
  [ "$2" = nic ] && parent="${e[2]}"
  if [ -n "$3" ]; then echo "${parent}.$3 ${parent}"; else echo "${parent} ${parent}"; fi
}

# cmd_plan CELL [SELECT] prints what apply would change, touching nothing.
cmd_plan() {
  local cell="${1:?cell}" select="${2:-logical}" pv fv kind end l p
  cell_values "${cell}" "${select}"
  echo "plan ${cell} on ${VT_SITE:-sjc}: public VID '${pv:-none}', fabric VID '${fv:-none}', parent ${kind}, select ${select}"
  declare -A pick
  for end in PUB_PEER PUB_EDGE FAB_EDGE FAB_PEER; do
    local vid=${pv}
    [[ "${end}" == FAB_* ]] && vid=${fv}
    read -r l p <<<"$(name_of "${end}" "${kind}" "${vid}")"
    local -n arr="${end}"
    echo "  ${end}: ${arr[0]#clab-"${LAB}"-} logical ${l}, parent ${p}, addresses ${arr[3]} ${arr[4]}"
    pick[${end}]=${l}
    [ "${select}" = parent ] && pick[${end}]=${p}
    unset -n arr
  done
  echo "  galactic-gateway on ${EDGE}: PUBLIC=${pick[PUB_EDGE]} INTERNAL=${pick[FAB_EDGE]}"
  if [ "${SET_NAT}" = 1 ]; then
    echo "  galactic-nat: UPLINK_INTERFACES=${pick[PUB_EDGE]},${pick[FAB_EDGE]}"
    echo "  galactic-cni: ${COMPUTE} EBPF_INTERFACES=${pick[FAB_PEER]}; ${EDGE} EBPF_INTERFACES=${pick[PUB_EDGE]}"
  else
    echo "  galactic-cni: ${EDGE} EBPF_INTERFACES=${pick[PUB_EDGE]},${pick[FAB_EDGE]}; other nodes unchanged"
  fi
}

cmd_apply() {
  local cell="${1:?cell}" select="${2:-logical}" pv fv kind
  cell_values "${cell}" "${select}"
  save_original
  [ -z "$(state_get cell)" ] || [ "$(state_get cell)" = C1 ] || cmd_revert_interfaces
  echo "apply ${cell}: public VID '${pv:-none}', fabric VID '${fv:-none}', parent ${kind}, select ${select}"

  local pub fab cpt
  exec 3>/tmp/vlan-transport.$$
  side_apply PUB_PEER "${kind}" "${pv}"
  side_apply PUB_EDGE "${kind}" "${pv}"
  side_apply FAB_EDGE "${kind}" "${fv}"
  side_apply FAB_PEER "${kind}" "${fv}"
  exec 3>&-
  mapfile -t lines </tmp/vlan-transport.$$
  rm -f /tmp/vlan-transport.$$
  # lines: tr2, edge public, edge fabric, compute; each "logical parent".
  read -r pub_l pub_p <<<"${lines[1]}"
  read -r fab_l fab_p <<<"${lines[2]}"
  read -r cpt_l cpt_p <<<"${lines[3]}"
  if [ "${select}" = parent ]; then pub=${pub_p}; fab=${fab_p}; cpt=${cpt_p}; else pub=${pub_l}; fab=${fab_l}; cpt=${cpt_l}; fi

  set_gateway "${pub}" "${fab}"
  if [ "${SET_NAT}" = 1 ]; then
    set_nat "${pub},${fab}"
    set_cni "${cpt}" "${pub}"
  else
    # dfw names both uplinks on every node (resources/galactic-cni/dfw).
    set_cni "$(state_get cni_ifaces)" "${pub},${fab}"
  fi
  state_put cell "${cell}"
  state_put select "${select}"
  state_put public "${pub_l}/${pub_p}/${pv}"
  state_put fabric "${fab_l}/${fab_p}/${fv}"
  if ! wait_galactic; then
    echo "apply ${cell}: a Galactic DaemonSet did not become ready (recorded, not fatal)"
  fi
  cmd_status
}

cmd_revert_interfaces() {
  side_revert PUB_PEER
  side_revert PUB_EDGE
  side_revert FAB_EDGE
  side_revert FAB_PEER
}

cmd_revert() {
  if [ -z "$(state_get gw_public)" ]; then
    echo "revert: nothing applied"
    return 0
  fi
  if [ "$(state_get offload)" = off ]; then
    cmd_offload on
  fi
  cmd_revert_interfaces
  set_gateway "$(state_get gw_public)" "$(state_get gw_internal)"
  if [ "${SET_NAT}" = 1 ]; then
    set_nat "$(state_get nat_uplinks)"
  fi
  set_cni "$(state_get cni_ifaces)" "$(state_get cni_ifaces)"
  wait_galactic
  on "${EDGE}" rm -f "${STATE}"
  echo "revert: sjc back to C1"
}

# cmd_offload on|off sets rx-vlan-offload and tx-vlan-offload on every
# transport member at once. With them off a veth carries the tag in packet
# data, as a NIC without VLAN offload presents it to XDP.
cmd_offload() {
  local v="${1:?on or off}" m n i
  save_original
  for m in "${MEMBERS[@]}"; do
    read -r n i <<<"${m%% *} ${m#* }"
    for i in ${m#* }; do
      echo "change: ${n}: ethtool -K ${i} rxvlan ${v} txvlan ${v}"
      eth "${n}" -K "${i}" rxvlan "${v}" txvlan "${v}" || echo "offload: ${n} ${i} refused (recorded)"
    done
  done
  state_put offload "${v}"
}

cmd_status() {
  q "${EDGE}" sh -c "cat ${STATE} 2>/dev/null || echo 'no state: C1 as deployed'"
  local n
  for n in "${TR}" "${EDGE}" "${COMPUTE}"; do
    echo "--- ${n}"
    q "${n}" sh -c "ip -br addr show | grep -E '^(bond|eth[1-5])' || true"
  done
  kc get pods -o wide 2>/dev/null | grep -E "galactic-(gateway|nat|cni).*(${EDGE}|${COMPUTE})" || true
}

cmd_snapshot() {
  local dir="${1:?dir}" n i
  mkdir -p "${dir}"
  {
    echo "date: $(date -u +%FT%TZ)"
    echo "host kernel: $(uname -r)"
    for n in "${TR}" "${EDGE}" "${COMPUTE}"; do
      echo "=== ${n}"
      q "${n}" uname -r
      q "${n}" ip -d link show 2>/dev/null | grep -A3 -E '^[0-9]+: (bond|eth[1-5])' || true
      for i in $(q "${n}" sh -c "ls /sys/class/net | grep -E '^(bond|eth[1-5])'"); do
        echo "--- ${n} ${i} ethtool"
        { eth "${n}" -i "${i}" 2>/dev/null | head -2; eth "${n}" -k "${i}" 2>/dev/null | grep -E 'vlan|generic-receive'; } || true
      done
    done
    echo "=== galactic images"
    kc get pods -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.nodeName}{"\t"}{range .status.containerStatuses[*]}{.imageID}{" "}{end}{"\n"}{end}' \
      | grep -E "(${EDGE}|${COMPUTE})" || true
  } >"${dir}/snapshot.txt" 2>&1
  echo "snapshot: ${dir}/snapshot.txt"
}

# Capture points: the receiving end of every transport link, so frames a
# sender transmits from XDP (invisible to its own tcpdump) are still seen.
# Captures run on bond members or plain NICs, never on VLAN netdevices, so
# libpcap reports the tag whether it is in the frame or in skb metadata.
if [ "${VT_SITE:-sjc}" = sjc ]; then
  CAPS=(
    "${TR} eth1 public-at-router" "${TR} eth5 public-at-router"
    "${EDGE} eth1 public-at-edge" "${EDGE} eth3 public-at-edge"
    "${EDGE} eth2 fabric-at-edge" "${EDGE} eth4 fabric-at-edge"
    "${COMPUTE} eth1 fabric-at-compute" "${COMPUTE} eth2 fabric-at-compute"
  )
else
  CAPS=(
    "${TR} eth5 public-at-router" "${TR} eth7 public-at-router"
    "${EDGE} eth1 public-at-edge" "${EDGE} eth3 public-at-edge"
  )
fi

cmd_capture_start() {
  local dir="${1:?dir}" name="${2:?name}" c n i role
  for c in "${CAPS[@]}"; do
    read -r n i role <<<"${c}"
    q "${n}" sh -c "rm -f /tmp/vt-${name}-${i}.pcap; (timeout 300 tcpdump -i ${i} -nn -e -s 128 -w /tmp/vt-${name}-${i}.pcap >/dev/null 2>/tmp/vt-${name}-${i}.err &)"
  done
  sleep 2
}

cmd_capture_stop() {
  local dir="${1:?dir}" name="${2:?name}" c n i role f
  mkdir -p "${dir}"
  sleep 1
  for c in "${CAPS[@]}"; do
    read -r n i role <<<"${c}"
    q "${n}" sh -c "pkill -INT -f 'tcpdump -i ${i} -nn -e -s 128 -w /tmp/vt-${name}-${i}.pcap' || true"
  done
  sleep 1
  for c in "${CAPS[@]}"; do
    read -r n i role <<<"${c}"
    f="${dir}/${name}-${n#clab-"${LAB}"-}-${i}.pcap"
    docker cp "${n}:/tmp/vt-${name}-${i}.pcap" "${f}" >/dev/null 2>&1 || continue
    local tot v1 v2 un
    tot=$(tcpdump -r "${f}" -nn 2>/dev/null | wc -l)
    v1=$(tcpdump -r "${f}" -nn "vlan ${TAG_A:-101}" 2>/dev/null | wc -l)
    v2=$(tcpdump -r "${f}" -nn "vlan ${TAG_B:-202}" 2>/dev/null | wc -l)
    un=$(tcpdump -r "${f}" -nn 'not vlan' 2>/dev/null | wc -l)
    printf '%-18s %-12s %-5s total=%-6s vlan%s=%-6s vlan%s=%-6s untagged=%-6s other-tag=%s\n' "${role}" "${n#clab-"${LAB}"-}" "${i}" \
      "${tot}" "${TAG_A:-101}" "${v1}" "${TAG_B:-202}" "${v2}" "${un}" "$((tot - v1 - v2 - un))"
  done | tee "${dir}/${name}-tags.txt"
}

case "${1:-}" in
  plan) shift; cmd_plan "$@" ;;
  apply) shift; cmd_apply "$@" ;;
  revert) cmd_revert ;;
  status) cmd_status ;;
  offload) shift; cmd_offload "$@" ;;
  snapshot) shift; cmd_snapshot "$@" ;;
  capture-start) shift; cmd_capture_start "$@" ;;
  capture-stop) shift; cmd_capture_stop "$@" ;;
  *) sed -n '2,30p' "$0"; exit 2 ;;
esac
