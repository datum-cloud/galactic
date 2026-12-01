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
#   vlan-transport.sh repair                        with no saved state: every transport address back on its
#                                                   bond, transmit checksum offload back to containerlab's off
#   vlan-transport.sh status                        what is applied now
#   vlan-transport.sh offload on|off                VLAN offloads on every transport member
#   vlan-transport.sh csum on|off                   transmit checksum offload on every transport member
#   vlan-transport.sh snapshot DIR                  interfaces, offloads, XDP, versions
#   vlan-transport.sh capture-start DIR NAME        tcpdump every transport link
#   vlan-transport.sh capture-stop DIR NAME         stop and summarize tags per link
#   vlan-transport.sh tenant-capture-start DIR NAME  tcpdump sjc's ns20 tenant attachment
#   vlan-transport.sh tenant-capture-stop DIR NAME   stop and count tagged frames there
#
# SELECT=logical (default) names each side's logical interface, as the
# contract requires: the VLAN netdevice on a tagged side. SELECT=parent names
# the parent instead, the misconfiguration the contract's section 4 accepts,
# which lets the unchanged XDP programs show how they treat tagged traffic.
# PUB_VID and FAB_VID override the cell's IDs, PUB_PARENT and FAB_PARENT its
# parent kind per side (bond, nic or shared), and BOND_MODE its bond mode
# (802.3ad or active-backup). A later apply changes only the sides whose
# parent or ID differs, so one side can change while the other forwards; a
# bond mode change, or entering or leaving the shared parent, rebuilds both.
#
# CNI_SELECT picks how galactic-cni gets a different interface list on the
# edge and compute nodes: "copy" (default) gives the edge node its own copy
# of the DaemonSet; "by-node" sets GALACTIC_CNI_EBPF_INTERFACES_BY_NODE on
# the one DaemonSet (#1539), and names the edge's public side in
# GALACTIC_CNI_EBPF_PUBLIC_INTERFACE (#1542), so DSR replies leave by it.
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
# Per side: "<node> <parent bond> <first member> <IPv6/64> <IPv4/24> <second
# member> <shared parent>" for both ends. The shared parent is the interface
# vlan-transport-switch.sh gives that end for cell C5. Keep in step with
# resources/node-addresses/ and node_files/tr*.
# The side arrays are read through namerefs (side_apply, side_revert).
# shellcheck disable=SC2034
case "${VT_SITE:-sjc}" in
  sjc)
    EDGE=sjc-worker2 COMPUTE=sjc-worker CP=sjc-control-plane TR=clab-${LAB}-tr2
    PUB_EDGE=("${EDGE}" bond0 eth1 2001:db8:1:21::2/64 10.1.21.2/24 eth3 bondsw)
    PUB_PEER=("${TR}" bond1 eth1 2001:db8:1:21::1/64 10.1.21.1/24 eth5 vtsw0)
    FAB_EDGE=("${EDGE}" bond1 eth2 2001:db8:1:20::1/64 10.1.20.1/24 eth4 bondsw)
    FAB_PEER=("${COMPUTE}" bond0 eth1 2001:db8:1:20::2/64 10.1.20.2/24 eth2 vtsw0)
    MEMBERS=("${TR} eth1 eth5" "${EDGE} eth1 eth3 eth2 eth4" "${COMPUTE} eth1 eth2")
    SET_NAT=1
    ;;
  dfw-worker3)
    EDGE=dfw-worker3 COMPUTE=dfw-worker CP=dfw-control-plane TR=clab-${LAB}-tr1
    PUB_EDGE=("${EDGE}" bond0 eth1 2001:db8:1:12::2/64 10.1.12.2/24 eth3 -)
    PUB_PEER=("${TR}" bond2 eth5 2001:db8:1:12::1/64 10.1.12.1/24 eth7 -)
    FAB_EDGE=("${EDGE}" bond1 eth2 2001:db8:1:13::1/64 10.1.13.1/24 eth4 -)
    FAB_PEER=("${COMPUTE}" bond1 eth2 2001:db8:1:13::2/64 10.1.13.2/24 eth4 -)
    MEMBERS=("${TR} eth5 eth7" "${EDGE} eth1 eth3")
    SET_NAT=0
    ;;
  *) echo "vlan-transport: unknown VT_SITE ${VT_SITE}" >&2; exit 2 ;;
esac
# Datapath images and kubectl live on the Kind nodes; the transit routers
# have vtysh.
kc() { kube_retry docker exec "${CP}" kubectl -n "${NS}" "$@"; }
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
  state_put cni_by_node "$(ds_env galactic-cni credential-refresh GALACTIC_CNI_EBPF_INTERFACES_BY_NODE)"
  state_put cni_public "$(ds_env galactic-cni credential-refresh GALACTIC_CNI_EBPF_PUBLIC_INTERFACE)"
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
  [ "${kind}" = shared ] && parent="${e[6]}"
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

# addr_home END: take the end's addresses off its first member and put them
# on its bond. An untagged side on a plain NIC parent holds them on the
# member itself, which no VLAN netdevice marks: on tr2 in FRR's running
# configuration, on a Kind node in the kernel, where re-enslaving the
# member flushes its IPv6 address but keeps the IPv4 one. Each family is
# checked on its own, since vtysh refuses to remove an address it lacks.
addr_home() {
  local -n h="$1"
  local n="${h[0]}" bond="${h[1]}" member="${h[2]}" v6="${h[3]}" v4="${h[4]}" a
  local -a held=()
  for a in "${v6}" "${v4}"; do
    q "${n}" ip -o addr show dev "${member}" 2>/dev/null | grep -qwF "${a}" && held+=("${a}")
  done
  [ "${#held[@]}" -gt 0 ] || return 0
  if [ "${n}" = "${TR}" ]; then
    local -a cmds=(-c "configure terminal" -c "interface ${member}")
    for a in "${held[@]}"; do
      if [[ "${a}" == *:* ]]; then cmds+=(-c "no ipv6 address ${a}"); else cmds+=(-c "no ip address ${a}"); fi
    done
    cmds+=(-c "interface ${bond}" -c "ipv6 address ${v6}" -c "ip address ${v4}")
    on "${n}" vtysh "${cmds[@]}"
  else
    for a in "${held[@]}"; do
      on "${n}" ip addr del "${a}" dev "${member}"
    done
    on "${n}" ip -6 addr replace "${v6}" dev "${bond}"
    on "${n}" ip -4 addr replace "${v4}" dev "${bond}"
  fi
}

# side_revert END: remove any VLAN and re-bond, moving the addresses home.
side_revert() {
  local -n e="$1"
  local n="${e[0]}" bond="${e[1]}" member="${e[2]}" v6="${e[3]}" v4="${e[4]}" shared="${e[6]}" dev
  for dev in $(q "${n}" sh -c "ip -o link show type vlan | awk -F': ' '{print \$2}' | cut -d@ -f1"); do
    case "${dev}" in
      "${bond}".* | "${member}".* | "${shared}".*)
        addr_move "${n}" "${dev}" "${bond}" "${v6}" "${v4}"
        on "${n}" ip link del dev "${dev}"
        ;;
    esac
  done
  addr_home "$1"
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

# set_cni COMPUTE_VALUE EDGE_VALUE EDGE_PUBLIC. One cluster-wide DaemonSet serves both
# sjc nodes, and bond0 is the public side on the edge but the fabric side on
# the compute node, so a tagged side needs different names per node. With
# CNI_SELECT=copy, when the values differ, the edge gets its own copy of the
# DaemonSet and the original excludes it. With CNI_SELECT=by-node, the one
# DaemonSet names each node in GALACTIC_CNI_EBPF_INTERFACES_BY_NODE.
set_cni() {
  local compute="$1" edge="$2" public="${3:-}"
  if kc get ds "${CNI_COPY}" >/dev/null 2>&1; then
    cni_unsplit
  fi
  if [ "${CNI_SELECT:-copy}" = by-node ]; then
    local by_node="${EDGE}=${edge}"
    [ "${SET_NAT}" = 1 ] && by_node="${by_node};${COMPUTE}=${compute}"
    if [ "${edge}" = "${compute}" ] && [ -z "$(state_get cni_by_node)" ]; then
      echo "change: ds/galactic-cni: unset GALACTIC_CNI_EBPF_INTERFACES_BY_NODE (all containers)"
      kc set env ds/galactic-cni --containers='*' GALACTIC_CNI_EBPF_INTERFACES_BY_NODE-
    else
      echo "change: ds/galactic-cni: GALACTIC_CNI_EBPF_INTERFACES_BY_NODE=${by_node} (all containers)"
      kc set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_INTERFACES_BY_NODE=${by_node}"
    fi
    if [ -n "${public}" ]; then
      # Keep every other node's entry, and replace only this edge's.
      local pv e
      pv="${EDGE}=${public}"
      for e in $(state_get cni_public | tr ';\n' '  '); do
        [[ "${e}" == "${EDGE}="* ]] || pv="${e};${pv}"
      done
      echo "change: ds/galactic-cni: GALACTIC_CNI_EBPF_PUBLIC_INTERFACE=${pv} (all containers)"
      kc set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_PUBLIC_INTERFACE=${pv}"
    fi
    kc rollout status ds/galactic-cni --timeout=300s || echo "set_cni: galactic-cni not ready (recorded, not fatal)"
    return 0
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

# cni_restore puts galactic-cni back as deployed, whichever CNI_SELECT ran.
cni_restore() {
  if kc get ds "${CNI_COPY}" >/dev/null 2>&1; then
    cni_unsplit
  fi
  local orig
  orig=$(state_get cni_by_node)
  if [ -n "${orig}" ]; then
    echo "change: ds/galactic-cni: GALACTIC_CNI_EBPF_INTERFACES_BY_NODE=${orig} (all containers)"
    kc set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_INTERFACES_BY_NODE=${orig}"
  elif [ -n "$(ds_env galactic-cni credential-refresh GALACTIC_CNI_EBPF_INTERFACES_BY_NODE)" ]; then
    echo "change: ds/galactic-cni: unset GALACTIC_CNI_EBPF_INTERFACES_BY_NODE (all containers)"
    kc set env ds/galactic-cni --containers='*' GALACTIC_CNI_EBPF_INTERFACES_BY_NODE-
  fi
  orig=$(state_get cni_public)
  if [ -n "${orig}" ]; then
    echo "change: ds/galactic-cni: GALACTIC_CNI_EBPF_PUBLIC_INTERFACE=${orig} (all containers)"
    kc set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_PUBLIC_INTERFACE=${orig}"
  elif [ -n "$(ds_env galactic-cni credential-refresh GALACTIC_CNI_EBPF_PUBLIC_INTERFACE)" ]; then
    echo "change: ds/galactic-cni: unset GALACTIC_CNI_EBPF_PUBLIC_INTERFACE (all containers)"
    kc set env ds/galactic-cni --containers='*' GALACTIC_CNI_EBPF_PUBLIC_INTERFACE-
  fi
  echo "change: ds/galactic-cni: GALACTIC_CNI_EBPF_INTERFACES=$(state_get cni_ifaces) (all containers)"
  kc set env ds/galactic-cni --containers='*' "GALACTIC_CNI_EBPF_INTERFACES=$(state_get cni_ifaces)"
  kc rollout status ds/galactic-cni --timeout=300s || echo "cni_restore: galactic-cni not ready (recorded, not fatal)"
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

# --- BGP after a move -------------------------------------------------------

# Moving a side's addresses onto another netdevice keeps its BGP sessions
# up, so both ends keep the routes they learned with next hops on the old
# netdevice, often the untagged parent. A hard reset makes them relearn.

# frr_exec NODE ARGS...: vtysh on an end's FRR: the transit router itself,
# or the fabric-router pod on a Kind node.
frr_exec() {
  local n="$1" pod
  shift
  if [ "${n}" = "${TR}" ]; then
    docker exec "${n}" vtysh "$@"
    return
  fi
  pod=$(kc get pods -l app.kubernetes.io/name=fabric-router --field-selector "spec.nodeName=${n}" -o name)
  kc exec "${pod}" -c frr -- vtysh "$@"
}

# bgp_reset PEER_END EDGE_END: hard-reset the side's sessions from the peer.
bgp_reset() {
  local -n rp="$1"
  local -n re="$2"
  local a6=${re[3]%/*} a4=${re[4]%/*}
  echo "change: ${rp[0]#clab-"${LAB}"-}: clear bgp ${a6} and ${a4}"
  frr_exec "${rp[0]}" -c "clear bgp ${a6}" -c "clear bgp ${a4}" || echo "bgp_reset: ${rp[0]} refused (recorded)"
}

# bgp_routes NODE DEV prints how many BGP routes, IPv4 and IPv6, leave NODE
# through DEV.
bgp_routes() {
  local dev=${2//./\\.}
  q "$1" sh -c "{ ip -o -6 route; ip -o -4 route; } | grep 'proto bgp' | grep -cE 'dev ${dev}( |\\\\|\$)'" || true
}

# wait_moved END KIND VID: wait up to 180 s until END's BGP routes leave
# through its logical interface, and none through a different parent.
wait_moved() {
  local -n we="$1"
  local kind="$2" vid="$3" l p on_l on_p
  read -r l p <<<"$(name_of "$1" "${kind}" "${vid}")"
  for _ in $(seq 1 36); do
    on_l=$(bgp_routes "${we[0]}" "${l}")
    on_p=0
    [ "${p}" != "${l}" ] && on_p=$(bgp_routes "${we[0]}" "${p}")
    if [ "${on_l:-0}" -gt 0 ] && [ "${on_p:-0}" -eq 0 ]; then
      echo "routes: ${we[0]#clab-"${LAB}"-}: ${on_l} BGP routes via ${l}, none via ${p}"
      return 0
    fi
    sleep 5
  done
  echo "routes: ${we[0]#clab-"${LAB}"-}: ${on_l:-0} BGP routes via ${l}, ${on_p:-0} still via ${p} after 180 s" >&2
  return 1
}

# settle_side SIDE KIND VID: reset a moved side's BGP and wait for both ends'
# routes to follow. Returns 1 when they do not; apply then fails.
settle_side() {
  local side="$1" kind="$2" vid="$3" peer edge
  if [ "${side}" = public ]; then peer=PUB_PEER edge=PUB_EDGE; else peer=FAB_PEER edge=FAB_EDGE; fi
  bgp_reset "${peer}" "${edge}"
  wait_moved "${peer}" "${kind}" "${vid}" && wait_moved "${edge}" "${kind}" "${vid}"
}

# --- bonds ------------------------------------------------------------------

# bond_mode END MODE rebuilds one end's bond in MODE: a bond's mode changes
# only while it is down and has no members. Taking it down drops its IPv6
# addresses, so the Kind nodes get theirs back here; zebra restores tr2's.
bond_mode() {
  local -n e="$1"
  local mode="$2" n="${e[0]}" bond="${e[1]}" cur m
  cur=$(q "${n}" cat "/sys/class/net/${bond}/bonding/mode" | cut -d' ' -f1)
  [ "${cur}" = "${mode}" ] && return 0
  for m in "${e[2]}" "${e[5]}"; do
    on "${n}" ip link set dev "${m}" nomaster || true
  done
  on "${n}" ip link set dev "${bond}" down
  if [ "${mode}" = 802.3ad ]; then
    on "${n}" ip link set dev "${bond}" type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4
  else
    on "${n}" ip link set dev "${bond}" type bond mode "${mode}" miimon 100
  fi
  for m in "${e[2]}" "${e[5]}"; do
    on "${n}" ip link set dev "${m}" down
    on "${n}" ip link set dev "${m}" master "${bond}"
    on "${n}" ip link set dev "${m}" up
  done
  on "${n}" ip link set dev "${bond}" up
  if [ "${n}" != "${TR}" ]; then
    on "${n}" ip -6 addr replace "${e[3]}" dev "${bond}"
    on "${n}" ip -4 addr replace "${e[4]}" dev "${bond}"
  fi
}

# --- commands ---------------------------------------------------------------

# cell_values CELL SELECT sets pv, fv, pk, fk (parent kind per side) and bm
# (bond mode) from cells.env, applying the PUB_VID, FAB_VID, PUB_PARENT,
# FAB_PARENT and BOND_MODE overrides, and rejects values no transport may use.
cell_values() {
  local cell="$1" select="$2" v kind
  [[ "${cell}" =~ ^C[0-9][A-Z0-9]*$ ]] || die "unknown cell ${cell}"
  case "${select}" in logical | parent) ;; *) die "select must be logical or parent, not ${select}" ;; esac
  # shellcheck disable=SC1090
  source "${CELLS}"
  eval "pv=\${${cell}_PUB_VID-unset} fv=\${${cell}_FAB_VID-unset} kind=\${${cell}_PARENT-unset}"
  [ "${kind}" != unset ] || die "unknown cell ${cell}"
  eval "pk=\${${cell}_PUB_PARENT:-${kind}} fk=\${${cell}_FAB_PARENT:-${kind}} bm=\${${cell}_BOND_MODE:-802.3ad}"
  pv=${PUB_VID-${pv}}
  fv=${FAB_VID-${fv}}
  pk=${PUB_PARENT:-${pk}}
  fk=${FAB_PARENT:-${fk}}
  bm=${BOND_MODE:-${bm}}
  for v in "${pv}" "${fv}"; do
    [ -z "${v}" ] && continue
    if ! [[ "${v}" =~ ^[0-9]+$ ]] || [ "${v}" -lt 1 ] || [ "${v}" -gt 4094 ]; then
      die "VLAN ID ${v} is outside 1 to 4094"
    fi
  done
  for v in "${pk}" "${fk}"; do
    case "${v}" in bond | nic | shared) ;; *) die "parent must be bond, nic or shared, not ${v}" ;; esac
  done
  case "${bm}" in 802.3ad | active-backup) ;; *) die "bond mode must be 802.3ad or active-backup, not ${bm}" ;; esac
  if [ "${pk}" = shared ] || [ "${fk}" = shared ]; then
    if [ "${pk}" != shared ] || [ "${fk}" != shared ]; then die "shared parent is for both sides at once"; fi
    if [ -z "${pv}" ] || [ -z "${fv}" ]; then die "shared parent needs both sides tagged"; fi
    [ "${pv}" != "${fv}" ] || die "shared parent needs two different VLAN IDs"
    [ "${PUB_EDGE[6]}" != - ] || die "shared parent is not built on ${VT_SITE}"
  fi
}

# name_of END KIND VID prints an end's logical interface and parent, as
# side_apply builds them.
name_of() {
  local -n e="$1"
  local parent="${e[1]}"
  [ "$2" = nic ] && parent="${e[2]}"
  [ "$2" = shared ] && parent="${e[6]}"
  if [ -n "$3" ]; then echo "${parent}.$3 ${parent}"; else echo "${parent} ${parent}"; fi
}

# cmd_plan CELL [SELECT] prints what apply would change, touching nothing.
cmd_plan() {
  local cell="${1:?cell}" select="${2:-logical}" pv fv pk fk bm end l p
  cell_values "${cell}" "${select}"
  echo "plan ${cell} on ${VT_SITE:-sjc}: public VID '${pv:-none}' parent ${pk}, fabric VID '${fv:-none}' parent ${fk}, bonds ${bm}, select ${select}, cni ${CNI_SELECT:-copy}"
  declare -A pick
  for end in PUB_PEER PUB_EDGE FAB_EDGE FAB_PEER; do
    local vid=${pv} kind=${pk}
    [[ "${end}" == FAB_* ]] && vid=${fv} kind=${fk}
    read -r l p <<<"$(name_of "${end}" "${kind}" "${vid}")"
    local -n arr="${end}"
    echo "  ${end}: ${arr[0]#clab-"${LAB}"-} logical ${l}, parent ${p}, addresses ${arr[3]} ${arr[4]}"
    pick[${end}]=${l}
    [ "${select}" = parent ] && pick[${end}]=${p}
    unset -n arr
  done
  if [ "${pk}" = shared ]; then
    "${SCRIPT_DIR}/vlan-transport-switch.sh" plan "${pv}" "${fv}"
  fi
  echo "  galactic-gateway on ${EDGE}: PUBLIC=${pick[PUB_EDGE]} INTERNAL=${pick[FAB_EDGE]}"
  if [ "${SET_NAT}" = 1 ]; then
    echo "  galactic-nat: UPLINK_INTERFACES=${pick[PUB_EDGE]},${pick[FAB_EDGE]}"
    echo "  galactic-cni: ${COMPUTE} EBPF_INTERFACES=${pick[FAB_PEER]}; ${EDGE} EBPF_INTERFACES=${pick[PUB_EDGE]}"
    if [ "${CNI_SELECT:-copy}" = by-node ]; then
      echo "  galactic-cni: ${EDGE} EBPF_PUBLIC_INTERFACE=${pick[PUB_EDGE]}"
    fi
  else
    echo "  galactic-cni: ${EDGE} EBPF_INTERFACES=${pick[PUB_EDGE]},${pick[FAB_EDGE]}; other nodes unchanged"
  fi
}

# side_keep END KIND VID reports an unchanged end's names as side_apply would.
side_keep() { name_of "$1" "$2" "$3" >&3; }

cmd_apply() {
  local cell="${1:?cell}" select="${2:-logical}" pv fv pk fk bm
  cell_values "${cell}" "${select}"
  save_original
  local old_pub old_fab old_bm full=0 pub_changed=1 fab_changed=1
  old_pub=$(state_get pub_spec)
  old_fab=$(state_get fab_spec)
  old_bm=$(state_get bond_mode)
  old_pub=${old_pub:-bond/} old_fab=${old_fab:-bond/} old_bm=${old_bm:-802.3ad}
  [ "${old_pub}" = "${pk}/${pv}" ] && pub_changed=0
  [ "${old_fab}" = "${fk}/${fv}" ] && fab_changed=0
  if [ "${old_bm}" != "${bm}" ] || [[ "${old_pub}${pk}" == *shared* ]]; then
    if [ "${pub_changed}${fab_changed}" != 00 ] || [ "${old_bm}" != "${bm}" ]; then
      full=1 pub_changed=1 fab_changed=1
    fi
  fi
  echo "apply ${cell}: public VID '${pv:-none}' parent ${pk}, fabric VID '${fv:-none}' parent ${fk}, bonds ${bm}, select ${select}; changing public=${pub_changed} fabric=${fab_changed} rebuild=${full}"

  if [ "${full}" = 1 ]; then
    cmd_revert_interfaces
    local end
    for end in PUB_PEER PUB_EDGE FAB_EDGE FAB_PEER; do
      bond_mode "${end}" "${bm}"
    done
    state_put bond_mode "${bm}"
    if [ "${pk}" = shared ]; then
      BOND_MODE=${bm} "${SCRIPT_DIR}/vlan-transport-switch.sh" up "${pv}" "${fv}"
    fi
  else
    if [ "${pub_changed}" = 1 ]; then side_revert PUB_PEER; side_revert PUB_EDGE; fi
    if [ "${fab_changed}" = 1 ]; then side_revert FAB_EDGE; side_revert FAB_PEER; fi
  fi

  local pub fab cpt
  exec 3>/tmp/vlan-transport.$$
  if [ "${pub_changed}" = 1 ]; then
    side_apply PUB_PEER "${pk}" "${pv}"
    side_apply PUB_EDGE "${pk}" "${pv}"
  else
    side_keep PUB_PEER "${pk}" "${pv}"
    side_keep PUB_EDGE "${pk}" "${pv}"
  fi
  if [ "${fab_changed}" = 1 ]; then
    side_apply FAB_EDGE "${fk}" "${fv}"
    side_apply FAB_PEER "${fk}" "${fv}"
  else
    side_keep FAB_EDGE "${fk}" "${fv}"
    side_keep FAB_PEER "${fk}" "${fv}"
  fi
  exec 3>&-
  mapfile -t lines </tmp/vlan-transport.$$
  rm -f /tmp/vlan-transport.$$
  # lines: tr2, edge public, edge fabric, compute; each "logical parent".
  read -r pub_l pub_p <<<"${lines[1]}"
  read -r fab_l fab_p <<<"${lines[2]}"
  read -r cpt_l cpt_p <<<"${lines[3]}"
  if [ "${select}" = parent ]; then pub=${pub_p}; fab=${fab_p}; cpt=${cpt_p}; else pub=${pub_l}; fab=${fab_l}; cpt=${cpt_l}; fi

  if [ "${pub_changed}" = 1 ]; then
    settle_side public "${pk}" "${pv}" || die "public side: BGP routes did not move to ${pub_l}"
  fi
  if [ "${fab_changed}" = 1 ]; then
    settle_side fabric "${fk}" "${fv}" || die "fabric side: BGP routes did not move to ${fab_l}"
  fi

  set_gateway "${pub}" "${fab}"
  if [ "${SET_NAT}" = 1 ]; then
    set_nat "${pub},${fab}"
    set_cni "${cpt}" "${pub}" "${pub}"
  else
    # dfw names both uplinks on every node (resources/galactic-cni/dfw).
    set_cni "$(state_get cni_ifaces)" "${pub},${fab}" "${pub}"
  fi
  state_put cell "${cell}"
  state_put select "${select}"
  state_put pub_spec "${pk}/${pv}"
  state_put fab_spec "${fk}/${fv}"
  state_put public "${pub_l}/${pub_p}/${pv}"
  state_put fabric "${fab_l}/${fab_p}/${fv}"
  state_put compute "${cpt_l}/${cpt_p}/${fv}"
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
  if [ "${PUB_EDGE[6]}" != - ]; then
    "${SCRIPT_DIR}/vlan-transport-switch.sh" down
  fi
  state_put pub_spec bond/
  state_put fab_spec bond/
}

cmd_revert() {
  if [ -z "$(state_get gw_public)" ]; then
    echo "revert: nothing applied"
    return 0
  fi
  if [ "$(state_get offload)" = off ]; then
    cmd_offload on
  fi
  if [ -n "$(state_get csum)" ]; then
    csum_restore
  fi
  # Which sides the cell moved, read before the revert resets them.
  local pub_spec fab_spec
  pub_spec=$(state_get pub_spec)
  fab_spec=$(state_get fab_spec)
  cmd_revert_interfaces
  if [ "$(state_get bond_mode)" != "" ] && [ "$(state_get bond_mode)" != 802.3ad ]; then
    local end
    for end in PUB_PEER PUB_EDGE FAB_EDGE FAB_PEER; do
      bond_mode "${end}" 802.3ad
    done
  fi
  set_gateway "$(state_get gw_public)" "$(state_get gw_internal)"
  if [ "${SET_NAT}" = 1 ]; then
    set_nat "$(state_get nat_uplinks)"
  fi
  cni_restore
  wait_galactic
  # Only the sides the cell moved, and never fatal: the settings above are
  # already restored, and a revert that stops here would strand the lab.
  if [ -n "${pub_spec}" ] && [ "${pub_spec}" != bond/ ]; then
    settle_side public bond "" || echo "revert: public side's BGP routes did not move back to its bond (recorded)"
  fi
  if [ -n "${fab_spec}" ] && [ "${fab_spec}" != bond/ ]; then
    settle_side fabric bond "" || echo "revert: fabric side's BGP routes did not move back to its bond (recorded)"
  fi
  on "${EDGE}" rm -f "${STATE}"
  echo "revert: ${EDGE} back to C1"
}

# for_members CMD runs CMD NODE IFACE for every transport member, and for the
# shared parent's veths while the C5 switch is up.
for_members() {
  local m n i
  for m in "${MEMBERS[@]}"; do
    n=${m%% *}
    for i in ${m#* }; do
      "$@" "${n}" "${i}"
    done
  done
  if [ "${PUB_EDGE[6]}" != - ] && q "${EDGE}" ip link show dev vtsw1 >/dev/null 2>&1; then
    "$@" "${EDGE}" vtsw1
    "$@" "${EDGE}" vtsw2
    "$@" "${TR}" vtsw0
    "$@" "${COMPUTE}" vtsw0
  fi
}

# cmd_offload on|off sets rx-vlan-offload and tx-vlan-offload on every
# transport member at once. With them off a veth carries the tag in packet
# data, as a NIC without VLAN offload presents it to XDP.
offload_one() {
  echo "change: $1: ethtool -K $2 rxvlan ${OFFLOAD_STATE} txvlan ${OFFLOAD_STATE}"
  eth "$1" -K "$2" rxvlan "${OFFLOAD_STATE}" txvlan "${OFFLOAD_STATE}" || echo "offload: $1 $2 refused (recorded)"
}
cmd_offload() {
  OFFLOAD_STATE="${1:?on or off}"
  save_original
  for_members offload_one
  state_put offload "${OFFLOAD_STATE}"
}

# cmd_csum on|off sets transmit checksum offload on every transport member.
# A veth sender with it on hands its peer a frame whose checksum is still
# partial, and a native XDP redirect forwards those bytes as they are, so the
# far end counts a false checksum error (baseline report, probe-rig artifact).
# containerlab creates its veths with it off, which is the lab as deployed;
# the first change records each member's own setting, and revert puts that
# back (csum_restore).
csum_one() {
  local key="csum_orig_${1#clab-"${LAB}"-}_$2" cur
  key=${key//-/_}
  if [ -z "$(state_get "${key}")" ]; then
    cur=$(eth "$1" -k "$2" 2>/dev/null | awk '/^tx-checksumming:/ {print $2}')
    state_put "${key}" "${cur:-off}"
  fi
  echo "change: $1: ethtool -K $2 tx ${CSUM_STATE}"
  eth "$1" -K "$2" tx "${CSUM_STATE}" || echo "csum: $1 $2 refused (recorded)"
}
cmd_csum() {
  CSUM_STATE="${1:?on or off}"
  save_original
  for_members csum_one
  state_put csum "${CSUM_STATE}"
}

# csum_restore_one NODE IFACE puts back the member's recorded setting, or
# containerlab's default, off, when none was recorded.
csum_restore_one() {
  local key="csum_orig_${1#clab-"${LAB}"-}_$2" v
  key=${key//-/_}
  v=$(state_get "${key}" 2>/dev/null || true)
  echo "change: $1: ethtool -K $2 tx ${v:-off}"
  eth "$1" -K "$2" tx "${v:-off}" || echo "csum: $1 $2 refused (recorded)"
}
csum_restore() { for_members csum_restore_one; }

cmd_status() {
  q "${EDGE}" sh -c "cat ${STATE} 2>/dev/null || echo 'no state: C1 as deployed'"
  local n
  for n in "${TR}" "${EDGE}" "${COMPUTE}"; do
    echo "--- ${n}"
    q "${n}" sh -c "ip -br addr show | grep -E '^(bond|eth[1-5]|vtsw)' || true"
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
      q "${n}" ip -d link show 2>/dev/null | grep -A3 -E '^[0-9]+: (bond|eth[1-5]|vtsw)' || true
      for i in $(q "${n}" sh -c "ls /sys/class/net | grep -E '^(bond|eth[1-5]|vtsw)'"); do
        echo "--- ${n} ${i} ethtool"
        { eth "${n}" -i "${i}" 2>/dev/null | head -2; eth "${n}" -k "${i}" 2>/dev/null | grep -E 'vlan|generic-receive|tx-checksumming'; } || true
        q "${n}" sh -c "cat /sys/class/net/${i}/bonding/mode 2>/dev/null | sed 's/^/bond mode: /'" || true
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
# A role starting "trunk-" carries both sides' VLANs (C5's shared parent).
caps() {
  if [ "${VT_SITE:-sjc}" != sjc ]; then
    printf '%s\n' "${TR} eth5 public-at-router" "${TR} eth7 public-at-router" \
      "${EDGE} eth1 public-at-edge" "${EDGE} eth3 public-at-edge"
  elif [[ "$(state_get pub_spec)" == shared/* ]]; then
    printf '%s\n' "${TR} vtsw0 public-at-router" \
      "${EDGE} vtsw1 trunk-at-edge" "${EDGE} vtsw2 trunk-at-edge" \
      "clab-${LAB}-vtsw e1 trunk-at-switch" "clab-${LAB}-vtsw e2 trunk-at-switch" \
      "${COMPUTE} vtsw0 fabric-at-compute"
  else
    printf '%s\n' "${TR} eth1 public-at-router" "${TR} eth5 public-at-router" \
      "${EDGE} eth1 public-at-edge" "${EDGE} eth3 public-at-edge" \
      "${EDGE} eth2 fabric-at-edge" "${EDGE} eth4 fabric-at-edge" \
      "${COMPUTE} eth1 fabric-at-compute" "${COMPUTE} eth2 fabric-at-compute"
  fi
}

cmd_capture_start() {
  local dir="${1:?dir}" name="${2:?name}" c n i role
  mapfile -t CAPS < <(caps)
  for c in "${CAPS[@]}"; do
    read -r n i role <<<"${c}"
    q "${n}" sh -c "rm -f /tmp/vt-${name}-${i}.pcap; (timeout 300 tcpdump -i ${i} -nn -e -s 128 -w /tmp/vt-${name}-${i}.pcap >/dev/null 2>/tmp/vt-${name}-${i}.err &)"
  done
  sleep 2
}

# LACP, LLDP and STP frames are link-local and never tagged; they are left
# out of every count so a tagged link's "untagged" means data frames only.
L2CTL='ether proto 0x8809 or ether proto 0x88cc or stp'

# pcount FILE FILTER counts FILE's frames matching FILTER. libpcap's `vlan`
# primitive shifts the offsets of every primitive after it, so each count
# uses one filter on its own and the others are derived by subtraction.
pcount() { tcpdump -r "$1" -nn "$2" 2>/dev/null | wc -l; }

cmd_capture_stop() {
  local dir="${1:?dir}" name="${2:?name}" c n i role f
  mkdir -p "${dir}"
  mapfile -t CAPS < <(caps)
  sleep 1
  for c in "${CAPS[@]}"; do
    read -r n i role <<<"${c}"
    # The bracket keeps the pattern from matching this sh -c itself, which
    # pkill would otherwise interrupt before it stops tcpdump.
    q "${n}" sh -c "pkill -INT -f '[t]cpdump -i ${i} -nn -e -s 128 -w /tmp/vt-${name}-${i}.pcap' || true"
  done
  sleep 1
  for c in "${CAPS[@]}"; do
    read -r n i role <<<"${c}"
    f="${dir}/${name}-${n#clab-"${LAB}"-}-${i}.pcap"
    # docker cp cannot read the Kind nodes' /tmp, a tmpfs, so copy through
    # the container instead.
    if ! q "${n}" cat "/tmp/vt-${name}-${i}.pcap" >"${f}" 2>/dev/null || [ ! -s "${f}" ]; then
      printf '%-18s %-12s %-5s capture missing\n' "${role}" "${n#clab-"${LAB}"-}" "${i}"
      rm -f "${f}"
      continue
    fi
    local all anyv l2 v1 v2 un drop
    all=$(pcount "${f}" "")
    anyv=$(pcount "${f}" vlan)
    l2=$(pcount "${f}" "${L2CTL}")
    v1=$(pcount "${f}" "vlan ${TAG_A:-101}")
    v2=$(pcount "${f}" "vlan ${TAG_B:-202}")
    un=$((all - anyv - l2))
    drop=$(q "${n}" sh -c "grep -Eo '[0-9]+ packets dropped by kernel' /tmp/vt-${name}-${i}.err | cut -d' ' -f1" 2>/dev/null)
    printf '%-18s %-12s %-5s total=%-6s vlan%s=%-6s vlan%s=%-6s untagged=%-6s other-tag=%-4s capture-drops=%s\n' "${role}" "${n#clab-"${LAB}"-}" "${i}" \
      "$((all - l2))" "${TAG_A:-101}" "${v1}" "${TAG_B:-202}" "${v2}" "${un}" "$((anyv - v1 - v2))" "${drop:-unknown}"
  done | tee "${dir}/${name}-tags.txt"
}

# The tenant attachment: sjc's ns20 pod, which V05 and the NAT rows reach.
# Its own eth0 must never see a tag (wire observation rule).
tenant_pod() { pod_name "${CP}" ns20; }

cmd_tenant_capture_start() {
  local name="${2:?name}" pod
  pod=$(tenant_pod)
  docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- sh -c \
    "rm -f /tmp/vt-${name}.pcap; (timeout 300 tcpdump -i eth0 -nn -e -s 128 -w /tmp/vt-${name}.pcap >/dev/null 2>&1 &)"
  sleep 2
}

cmd_tenant_capture_stop() {
  local dir="${1:?dir}" name="${2:?name}" pod tot tagged
  pod=$(tenant_pod)
  mkdir -p "${dir}"
  docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- sh -c "pkill -INT tcpdump || true"
  sleep 1
  tot=$(docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- sh -c "tcpdump -r /tmp/vt-${name}.pcap -nn 2>/dev/null | wc -l")
  tagged=$(docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- sh -c "tcpdump -r /tmp/vt-${name}.pcap -nn vlan 2>/dev/null | wc -l")
  printf '%-18s %-12s %-5s total=%-6s tagged=%s\n' tenant "${pod}" eth0 "${tot}" "${tagged}" | tee "${dir}/${name}-tenant.txt"
}

case "${1:-}" in
  plan) shift; cmd_plan "$@" ;;
  apply) shift; cmd_apply "$@" ;;
  revert) cmd_revert ;;
  repair)
    for end in PUB_PEER PUB_EDGE FAB_EDGE FAB_PEER; do side_revert "${end}"; done
    csum_restore
    ;;
  status) cmd_status ;;
  offload) shift; cmd_offload "$@" ;;
  csum) shift; cmd_csum "$@" ;;
  snapshot) shift; cmd_snapshot "$@" ;;
  capture-start) shift; cmd_capture_start "$@" ;;
  capture-stop) shift; cmd_capture_stop "$@" ;;
  tenant-capture-start) shift; cmd_tenant_capture_start "$@" ;;
  tenant-capture-stop) shift; cmd_tenant_capture_stop "$@" ;;
  *) sed -n '2,46p' "$0"; exit 2 ;;
esac
