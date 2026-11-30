#!/bin/bash
# verify-xdp-mode.sh EXPECT — Check that every Galactic XDP attachment on
# every edge node runs in EXPECT mode, native or generic: the shared
# dispatcher (xdp_dispatch) and any program galactic-gateway or galactic-nat
# attached directly (edge_lb, edge_return, nat_ingress). It reads the mode
# from the kernel, as `ip -d link show` reports it (xdp or xdpgeneric), and
# fails on any attachment in the other mode or a node with none at all. A
# VLAN netdevice, a tagged transport side's logical interface, is expected
# in generic mode whatever EXPECT says: the kernel offers it no native XDP
# (docs/designs/vlan-transport/contract.md section 5). It
# then checks that every galactic-gateway and galactic-nat pod logged the
# same mode, and prints the source each logged (driver or forced).
#
# The lab's own pass-through program, on the transit routers and the compute
# nodes' veths, is not Galactic's and is not checked.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/lib.sh"

EXPECT="${1:-}"
case "${EXPECT}" in
  native | generic) ;;
  *)
    echo "usage: $0 native|generic" >&2
    exit 2
    ;;
esac

# check_node NODE prints NODE's Galactic XDP attachments, one per line, and
# fails unless there is at least one and every one is in EXPECT mode.
check_node() {
  local node="$1"
  docker exec "${node}" ip -j -d link show | python3 -I -c "${CHECK_LINKS}" "${node}" "${EXPECT}"
}

# CHECK_LINKS reads `ip -j -d link show` on stdin. IFLA_XDP_ATTACHED is 1 for
# driver (native), 2 for generic (SKB), 3 for offload and 4 for several.
read -r -d '' CHECK_LINKS <<'PY' || true
import json, sys
node, expect = sys.argv[1], sys.argv[2]
galactic = {"xdp_dispatch", "edge_lb", "edge_return", "nat_ingress"}
modes = {1: "native", 2: "generic", 3: "offload", 4: "multi"}
seen = bad = 0
for link in json.load(sys.stdin):
    xdp = link.get("xdp")
    if not xdp:
        continue
    if "prog" in xdp:
        progs = [xdp["prog"]]
    else:
        progs = [a["prog"] for a in xdp.get("attached", []) if "prog" in a]
    names = {p.get("name", "") for p in progs}
    if not names & galactic:
        continue
    seen += 1
    mode = modes.get(xdp.get("mode"), str(xdp.get("mode")))
    want = "generic" if link.get("linkinfo", {}).get("info_kind") == "vlan" else expect
    ok = mode == want
    bad += not ok
    verdict = "ok" if ok else "WRONG MODE"
    print("  %s %s: %s %s %s" % (node, link["ifname"], mode, ",".join(sorted(names)), verdict))
if seen == 0:
    print("  %s: no Galactic XDP attachment found" % node)
    sys.exit(1)
sys.exit(1 if bad else 0)
PY

# check_logs CONTROL_PLANE checks the latest XDP attach mode decision every
# galactic-gateway and galactic-nat pod in that cluster logged.
check_logs() {
  local cp="$1" pod line rc=0
  for pod in $(docker exec "${cp}" kubectl -n galactic-system get pods -o name |
    grep -E '^pod/galactic-(nat|gateway)-'); do
    line=$(docker exec "${cp}" kubectl -n galactic-system logs "${pod}" |
      grep 'Selected the XDP attach mode for this host' | tail -n1 || true)
    if [ -z "${line}" ]; then
      echo "  ${cp} ${pod#pod/}: logged no XDP attach mode decision"
      rc=1
      continue
    fi
    if grep -Eq "\"mode\": ?\"${EXPECT}\"|mode=${EXPECT}( |$)" <<<"${line}"; then
      echo "  ${pod#pod/}: mode ${EXPECT}, source $(grep -Eo '"source": ?"[a-z]+"|source=[a-z]+' <<<"${line}" |
        tr -d '"' | grep -Eo '[a-z]+$')"
    else
      echo "  ${pod#pod/}: WRONG MODE: ${line}"
      rc=1
    fi
  done
  return "${rc}"
}

rc=0
for site in dfw sjc iad; do
  cp=$(control_plane "${site}")
  echo "--- ${site}: XDP attachments (want ${EXPECT})"
  for node in $(docker exec "${cp}" kubectl get nodes -l galactic.datumapis.com/node=edge \
    -o jsonpath='{.items[*].metadata.name}'); do
    check_node "${node}" || rc=1
  done
  echo "--- ${site}: logged decisions"
  check_logs "${cp}" || rc=1
done

if [ "${rc}" -ne 0 ]; then
  echo "FAIL: not every Galactic XDP attachment runs in ${EXPECT} mode"
  exit 1
fi
echo "PASS: every Galactic XDP attachment runs in ${EXPECT} mode"
