#!/bin/bash
# vlan-transport-switch.sh: the bridge node behind cell C5 (two VLANs on one
# parent) of the tagged transport variant (scripts/vlan-transport.sh).
#
# The lab's links are point-to-point, so no one parent reaches both tr2 and
# sjc-worker. `up` adds a node, clab-<lab>-vtsw, holding a VLAN-aware Linux
# bridge, and four new veths:
#
#   sjc-worker2 vtsw1, vtsw2  <->  vtsw e1, e2   one bond, bondsw, on each end:
#                                                 the edge's shared parent,
#                                                 a trunk of PUB_VID and FAB_VID
#   tr2 vtsw0                 <->  vtsw tr        PUB_VID only
#   sjc-worker vtsw0          <->  vtsw cpt       FAB_VID only
#
# EXTRA_VIDS (space-separated) are also trunked between the edge and tr2, for
# the unrelated-trunk row V15. The switch's edge-facing members carry the
# lab's pass-through XDP program, as every veth peer of a Galactic XDP
# transmit must (Taskfile deploy:lab-xdp-passthrough). Nothing outside the new
# node and its veths changes; vlan-transport.sh moves the addresses.
#
# Usage:
#   vlan-transport-switch.sh plan PUB_VID FAB_VID   print what up would build
#   vlan-transport-switch.sh up PUB_VID FAB_VID     build it (idempotent)
#   vlan-transport-switch.sh down                   remove the node and its veths
#
# BOND_MODE (802.3ad by default, or active-backup) sets both bondsw ends.
# Creating veths uses `containerlab tools veth create`, which needs
# passwordless sudo, as scripts/restart-node.sh does.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
LAB=${LAB:-gvpc}
SW=clab-${LAB}-vtsw
TR=clab-${LAB}-tr2
EDGE=sjc-worker2
COMPUTE=sjc-worker
# The transit routers' image: it has iproute2 with XDP object loading,
# tcpdump and the python3 the injection rows need, which the Kind node
# image lacks.
IMAGE=${VT_SWITCH_IMAGE:-fabric-router:latest}
MKBOND="${SCRIPT_DIR}/../group_files/common/mkbond.sh"
XDP_OBJ="${SCRIPT_DIR}/../node_files/common/xdp-passthrough.o"
BOND_MODE=${BOND_MODE:-802.3ad}

# node interface switch-port
LINKS=(
  "${EDGE} vtsw1 e1"
  "${EDGE} vtsw2 e2"
  "${TR} vtsw0 tr"
  "${COMPUTE} vtsw0 cpt"
)

on() { local n="$1"; shift; echo "change: ${n#clab-"${LAB}"-}: $*"; docker exec "${n}" "$@"; }
q() { docker exec "$@"; }

vid_ok() {
  if ! [[ "$1" =~ ^[0-9]+$ ]] || [ "$1" -lt 1 ] || [ "$1" -gt 4094 ]; then
    echo "vlan-transport-switch: VLAN ID '$1' is outside 1 to 4094" >&2
    exit 1
  fi
}

# mkbond NODE PATH A B: build bondsw from A and B in BOND_MODE with the
# lab's bond helper at PATH on NODE.
mkbond() {
  local n="$1" helper="$2" a="$3" b="$4"
  if ! q "${n}" ip link show dev bondsw >/dev/null 2>&1 && [ "${BOND_MODE}" != 802.3ad ]; then
    on "${n}" ip link add bondsw type bond mode "${BOND_MODE}" miimon 100
  fi
  on "${n}" "${helper}" bondsw "${a}" "${b}"
}

cmd_plan() {
  local pv="${1:?public VID}" fv="${2:?fabric VID}" l n i p
  vid_ok "${pv}"
  vid_ok "${fv}"
  echo "  switch ${SW#clab-"${LAB}"-} (${IMAGE}): bridge br0, vlan_filtering 1, no default PVID"
  for l in "${LINKS[@]}"; do
    read -r n i p <<<"${l}"
    echo "  veth ${n#clab-"${LAB}"-}:${i} <-> vtsw:${p}"
  done
  echo "  bondsw (${BOND_MODE}) on ${EDGE} (vtsw1 vtsw2) and vtsw (e1 e2): trunk VIDs ${pv} ${fv}${EXTRA_VIDS:+ ${EXTRA_VIDS}}"
  echo "  vtsw tr: VID ${pv}${EXTRA_VIDS:+ ${EXTRA_VIDS}}; vtsw cpt: VID ${fv}"
  echo "  pass-through XDP on vtsw e1 e2"
}

cmd_up() {
  local pv="${1:?public VID}" fv="${2:?fabric VID}" l n i p v
  vid_ok "${pv}"
  vid_ok "${fv}"
  for v in ${EXTRA_VIDS:-}; do vid_ok "${v}"; done
  if [ "$(docker inspect -f '{{.State.Running}}' "${SW}" 2>/dev/null)" != true ]; then
    docker rm -f "${SW}" >/dev/null 2>&1 || true
    echo "change: docker run ${SW} (${IMAGE}, network none)"
    docker run -d --name "${SW}" --hostname vtsw --network none --privileged \
      --entrypoint sleep "${IMAGE}" infinity >/dev/null
  fi
  for l in "${LINKS[@]}"; do
    read -r n i p <<<"${l}"
    if ! q "${SW}" ip link show dev "${p}" >/dev/null 2>&1; then
      echo "change: veth ${n}:${i} <-> ${SW}:${p}"
      sudo -n containerlab tools veth create -a "${n}:${i}" -b "${SW}:${p}" -m 1500 >/dev/null
    fi
    on "${n}" ip link set dev "${i}" up
  done
  docker cp "${MKBOND}" "${SW}:/mkbond.sh" >/dev/null
  mkbond "${EDGE}" /galactic/scripts/mkbond.sh vtsw1 vtsw2
  mkbond "${SW}" /mkbond.sh e1 e2

  docker cp "${XDP_OBJ}" "${SW}:/xdp-passthrough.o" >/dev/null
  for i in e1 e2; do
    on "${SW}" ip -force link set dev "${i}" xdp obj /xdp-passthrough.o sec xdp
  done

  q "${SW}" ip link show dev br0 >/dev/null 2>&1 \
    || on "${SW}" ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
  for i in bondsw tr cpt; do
    on "${SW}" ip link set dev "${i}" master br0
  done
  for v in "${pv}" "${fv}" ${EXTRA_VIDS:-}; do
    on "${SW}" bridge vlan add dev bondsw vid "${v}"
  done
  for v in "${pv}" ${EXTRA_VIDS:-}; do
    on "${SW}" bridge vlan add dev tr vid "${v}"
  done
  on "${SW}" bridge vlan add dev cpt vid "${fv}"
  for i in tr cpt bondsw br0; do
    on "${SW}" ip link set dev "${i}" up
  done
}

cmd_down() {
  if docker inspect "${SW}" >/dev/null 2>&1; then
    # Removing the node's network namespace deletes every veth pair it ends.
    echo "change: docker rm -f ${SW}"
    docker rm -f "${SW}" >/dev/null
  fi
  if q "${EDGE}" ip link show dev bondsw >/dev/null 2>&1; then
    on "${EDGE}" ip link del dev bondsw
  fi
}

case "${1:-}" in
  plan) shift; cmd_plan "$@" ;;
  up) shift; cmd_up "$@" ;;
  down) cmd_down ;;
  *) sed -n '2,28p' "$0"; exit 2 ;;
esac
