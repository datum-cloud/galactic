#!/bin/bash
# vlan-transport-interrupt.sh OUT [EVENT...]: interruption timing for the
# tagged transport variant (acceptance rows V21 to V28, and their untagged
# baselines in C1). Three probes send every 20 ms while one event happens:
#
#   public   tr2 pings sjc-worker2's public address: the public side alone
#   fabric   sjc-worker pings sjc-worker2's fabric address: the fabric side alone
#   tenant   sjc's ns20 pod pings the off-fabric host through sjc's NAT shard,
#            crossing both sides
#
# Probes start DELAY seconds (default 10) before the event and stop SETTLE
# seconds (default 10) after it returns. Each probe's interruption is its
# longest run of missing replies times 20 ms, leaving out the last five
# probes, still in flight when the probe stopped. Results go to
# OUT/interrupt.tsv as "name probe replies sent gap_ms event", where name is
# the event's position and spelling (01-restart_all), and the old netdevice
# check to OUT/<name>.stale.
#
# Events:
#   restart:COMPONENT    roll galactic-nat, galactic-gateway (the edge's own
#                        DaemonSet) or galactic-cni; restart:all rolls the three,
#                        the contract's reconfiguration step 4
#   apply:CELL[:SELECT[:VAR=VAL,...]]
#                        vlan-transport.sh apply, with PUB_VID, FAB_VID,
#                        PUB_PARENT or FAB_PARENT set for that apply only
#   revert               vlan-transport.sh revert
#   recreate:SIDE        delete the edge's VLAN netdevice on SIDE (public or
#                        fabric) and recreate it with its ID and addresses
#   member:SIDE          take the peer end's first bond member on SIDE down
#                        for MEMBER_HOLD seconds (default 10), then up
#   neigh:SIDE           flush the edge's neighbours on SIDE's logical interface
#   route:SIDE           hard-reset the BGP sessions on SIDE: tr2's toward
#                        the edge (public), the edge's toward sjc-worker (fabric)
#
# With no EVENT, runs #1401's sequence: restart:galactic-nat in C1,
# apply:C2:parent, restart:galactic-nat, recreate:public, revert.
#
# Runs inside the lab reservation. Events change the variant's state as the
# named command does; the caller reverts at the end.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/lib.sh"
OUT=${1:?out}
shift
LAB=${LAB:-gvpc}
VT="${SCRIPT_DIR}/vlan-transport.sh"
CP=sjc-control-plane
EDGE=sjc-worker2
COMPUTE=sjc-worker
TR=clab-${LAB}-tr2
NS=galactic-system
TARGET=2001:db8:1:40::2
PUB_ADDR=2001:db8:1:21::2
FAB_ADDR=2001:db8:1:20::1
INTERVAL=0.02
COUNT=${PROBE_COUNT:-30000} # at most 600 s at 20 ms; probes stop SETTLE s after the event
DELAY=${EVENT_DELAY:-10}
SETTLE=${EVENT_SETTLE:-10}
STOP_GRACE=${PROBE_STOP_GRACE:-15}
MEMBER_HOLD=${MEMBER_HOLD:-10}
mkdir -p "${OUT}"

kc() { kube_retry docker exec "${CP}" kubectl -n "${NS}" "$@"; }
field() { docker exec "${EDGE}" sh -c "grep '^$1=' /galactic/vlan-transport.state 2>/dev/null | cut -d= -f2-"; }

# side_dev SIDE prints the edge's logical interface on SIDE now.
side_dev() {
  local d
  d=$(field "$1" | cut -d/ -f1)
  if [ -n "${d}" ]; then echo "${d}"; elif [ "$1" = public ]; then echo bond0; else echo bond1; fi
}

restart() {
  local ds="$1"
  if [ "${ds}" = galactic-gateway ]; then
    ds=$(kc get ds -o name | grep -E "galactic-gateway.*${EDGE}" | head -1 | cut -d/ -f2)
  fi
  echo "change: rollout restart ds/${ds}"
  kc rollout restart "ds/${ds}"
  kc rollout status "ds/${ds}" --timeout=180s
}

recreate() {
  local dev vid addrs
  dev=$(side_dev "$1")
  vid=${dev##*.}
  [ "${dev}" != "${vid}" ] || { echo "recreate: ${1} side ${dev} is not a VLAN netdevice"; return 1; }
  addrs=$(docker exec "${EDGE}" sh -c "ip -o addr show dev ${dev} scope global | awk '{print \$4}'")
  echo "change: ${EDGE}: ip link del ${dev}; recreate it with VID ${vid} and ${addrs//$'\n'/ }"
  docker exec "${EDGE}" ip link del "${dev}"
  docker exec "${EDGE}" ip link add link "${dev%.*}" name "${dev}" type vlan id "${vid}"
  docker exec "${EDGE}" ip link set "${dev}" up
  local a
  for a in ${addrs}; do docker exec "${EDGE}" ip addr add "${a}" dev "${dev}"; done
}

# member SIDE: the peer end's first member, as vlan-transport.sh names it.
# On C5's shared parent both sides ride bondsw, whose far end is the bridge
# node's e1 and e2.
member() {
  local node dev
  if [[ "$(field pub_spec)" == shared/* ]]; then
    node=clab-${LAB}-vtsw dev=e1
  elif [ "$1" = public ]; then
    node=${TR} dev=eth1
  else
    node=${COMPUTE} dev=eth1
  fi
  echo "change: ${node}: ip link set ${dev} down; ${MEMBER_HOLD}s; up"
  docker exec "${node}" ip link set dev "${dev}" down
  sleep "${MEMBER_HOLD}"
  docker exec "${node}" ip link set dev "${dev}" up
}

neigh() {
  local dev
  dev=$(side_dev "$1")
  echo "change: ${EDGE}: ip neigh flush dev ${dev}"
  docker exec "${EDGE}" ip neigh flush dev "${dev}"
}

route() {
  if [ "$1" = public ]; then
    echo "change: tr2: clear bgp 2001:db8:1:21::2 and 10.1.21.2"
    docker exec "${TR}" vtysh -c "clear bgp 2001:db8:1:21::2" -c "clear bgp 10.1.21.2"
  else
    local pod
    pod=$(kc get pods -l app.kubernetes.io/name=fabric-router --field-selector "spec.nodeName=${EDGE}" -o name)
    echo "change: ${EDGE} FRR: clear bgp 2001:db8:1:20::2 and 10.1.20.2"
    kc exec "${pod}" -c frr -- vtysh -c "clear bgp 2001:db8:1:20::2" -c "clear bgp 10.1.20.2"
  fi
}

apply_event() { # CELL[:SELECT[:VAR=VAL,...]]
  local cell select vars kv
  IFS=: read -r cell select vars <<<"$1"
  local -a set_vars=() kvs=()
  IFS=, read -ra kvs <<<"${vars}"
  for kv in "${kvs[@]}"; do
    case "${kv%%=*}" in PUB_VID | FAB_VID | PUB_PARENT | FAB_PARENT) set_vars+=("${kv}") ;; '') ;; *) echo "apply: ignoring ${kv}" ;; esac
  done
  env "${set_vars[@]}" LAB="${LAB}" "${VT}" apply "${cell}" "${select:-logical}"
}

run_event() {
  case "$1" in
    restart:all) restart galactic-cni && restart galactic-gateway && restart galactic-nat ;;
    restart:*) restart "${1#restart:}" ;;
    apply:*) apply_event "${1#apply:}" ;;
    revert) LAB=${LAB} "${VT}" revert ;;
    recreate:*) recreate "${1#recreate:}" ;;
    member:*) member "${1#member:}" ;;
    neigh:*) neigh "${1#neigh:}" ;;
    route:*) route "${1#route:}" ;;
    *) echo "unknown event $1"; return 2 ;;
  esac
}

# links_now prints "ifindex name" for every link on the edge.
links_now() { docker exec "${EDGE}" ip -o link show | awk -F': ' '{split($2, n, "@"); print $1, n[1]}'; }

# stale NAME BEFORE: after an event, look for anything still naming a
# netdevice that went away or came back with a new ifindex.
stale() {
  local name="$1" before="$2" idx dev now
  now=$(links_now)
  {
    while read -r idx dev; do
      grep -qx "${idx} ${dev}" <<<"${now}" && continue
      echo "gone or recreated: ${dev} (old ifindex ${idx})"
      # A recreated device rightly has routes under its old name again.
      if ! awk '{print $2}' <<<"${now}" | grep -qx "${dev}"; then
        docker exec "${EDGE}" sh -c "ip route show table all; ip -6 route show table all" | grep -qw "dev ${dev}" \
          && echo "stale: a route still names ${dev}"
      fi
      docker exec "${EDGE}" sh -c "ip -d link show" | grep -E "^${idx}: " | grep -q xdp && echo "stale: XDP still on ifindex ${idx}"
      if docker exec "${EDGE}" sh -c 'command -v bpftool' >/dev/null 2>&1; then
        docker exec "${EDGE}" bpftool map dump name vlan_egress 2>/dev/null \
          | grep -Eq "\"key\": ${idx}(,|\$)" && echo "stale: vlan_egress row for ifindex ${idx}"
      else
        echo "map check: bpftool not on ${EDGE} (not checked)"
      fi
    done <<<"${before}"
  } | tee "${OUT}/${name}.stale"
  grep -q '^stale:' "${OUT}/${name}.stale" || echo "stale: none" | tee -a "${OUT}/${name}.stale"
}

gap() { # FILE PROBE NAME EVENT
  python3 -I - "$1" "$2" "$3" "$4" <<'EOF'
import re, sys
path, probe, name, event = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
text = open(path).read()
seqs = [int(m.group(1)) for m in re.finditer(r"(?:icmp_)?seq=(\d+)", text)]
seen = set(seqs)
m = re.search(r"(\d+) packets transmitted", text)
count = int(m.group(1)) if m else (max(seqs) if seqs else 0)
# busybox ping counts from 0, iputils from 1.
first = 0 if 0 in seen else 1
gap = run = 0
for s in range(first, first + max(count - 5, 0)):
    run = 0 if s in seen else run + 1
    gap = max(gap, run)
print("%s\t%s\t%d\t%d\t%d\t%s" % (name, probe, len(seen), count, gap * 20, event))
EOF
}

# probe NAME EVENT: start the probes, run EVENT after DELAY seconds, wait for
# the probes, and report each one's longest gap.
probe() {
  local name="$1" event="$2" pod before
  pod=$(pod_name "${CP}" ns20)
  local -a pids=()
  node_ping "${TR}" -- -6 -n -i "${INTERVAL}" -c "${COUNT}" -W 1 "${PUB_ADDR}" >"${OUT}/${name}.public.ping" 2>&1 &
  pids+=($!)
  docker rm -f vt-probe-fabric >/dev/null 2>&1
  node_ping "${COMPUTE}" vt-probe-fabric -- -6 -n -i "${INTERVAL}" -c "${COUNT}" -W 1 "${FAB_ADDR}" >"${OUT}/${name}.fabric.ping" 2>&1 &
  pids+=($!)
  docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- \
    ping -6 -n -i "${INTERVAL}" -c "${COUNT}" -W 1 "${TARGET}" >"${OUT}/${name}.tenant.ping" 2>&1 &
  pids+=($!)
  sleep "${DELAY}"
  before=$(links_now)
  echo "event ${name} at $(date -u +%T.%N | cut -c1-12): ${event}"
  run_event "${event}" >"${OUT}/${name}.event" 2>&1
  echo "event ${name} exit $? at $(date -u +%T.%N | cut -c1-12)" >>"${OUT}/${name}.event"
  sleep "${SETTLE}"
  docker exec "${TR}" pkill -INT -f "ping -6 -n -i ${INTERVAL} -c ${COUNT}" || true
  docker kill -s INT vt-probe-fabric >/dev/null 2>&1 || true
  docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- pkill -INT -f "ping -6 -n -i ${INTERVAL}" || true
  # An image without pkill leaves the probes running to their count, so give
  # them a short grace, then stop each ping where it runs: the fabric
  # probe's container, and by pidof on tr2 and in the tenant pod. Each
  # background job is a subshell running a docker client, so end the client
  # with its subshell rather than orphan it.
  local deadline=$((SECONDS + STOP_GRACE)) pid alive=0
  for pid in "${pids[@]}"; do
    while kill -0 "${pid}" 2>/dev/null && [ "${SECONDS}" -lt "${deadline}" ]; do
      sleep 0.5
    done
    kill -0 "${pid}" 2>/dev/null && alive=1
  done
  if [ "${alive}" = 1 ]; then
    echo "probe ${name}: a probe outlived its stop; ending it at its source"
    docker rm -f vt-probe-fabric >/dev/null 2>&1 || true
    docker exec "${TR}" sh -c 'kill -INT $(pidof ping) 2>/dev/null' || true
    docker exec "${CP}" kubectl -n ns20 exec "${pod}" -- sh -c 'kill -INT $(pidof ping) 2>/dev/null' || true
    sleep 2
    for pid in "${pids[@]}"; do
      pkill -P "${pid}" 2>/dev/null || true
      kill "${pid}" 2>/dev/null || true
    done
  fi
  wait "${pids[@]}" || true
  local p
  for p in public fabric tenant; do
    gap "${OUT}/${name}.${p}.ping" "${p}" "${name}" "${event}" | tee -a "${OUT}/interrupt.tsv"
  done
  stale "${name}" "${before}" >/dev/null
}

if [ "$#" -eq 0 ]; then
  set -- restart:galactic-nat apply:C2:parent restart:galactic-nat recreate:public revert
fi
i=0
for event in "$@"; do
  i=$((i + 1))
  probe "$(printf '%02d-%s' "${i}" "$(tr ':=,' '___' <<<"${event}")")" "${event}"
done
cat "${OUT}/interrupt.tsv"
