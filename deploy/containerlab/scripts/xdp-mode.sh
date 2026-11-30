#!/bin/bash
# xdp-mode.sh — Switch a running lab's Galactic XDP attach mode to
# LAB_XDP_MODE (the Taskfile's XDP_MODE): "generic" or "native" forces it on
# every edge node, and empty or "auto" returns the lab to the drivers'
# choice, native on the lab's veths. Sets GALACTIC_XDP_MODE on every
# galactic-nat and galactic-gateway DaemonSet in each site together and waits
# for them to roll out (lib.sh apply_xdp_mode). Dispatch-mode links migrate in
# place, bouncing each uplink once. A later deploy:galactic-nat or
# deploy:galactic-gateway reapplies XDP_MODE, so pass the same value there or
# the lab returns to the drivers' choice.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/lib.sh"

for site in dfw sjc iad; do
  node=$(control_plane "${site}")
  echo "Setting the XDP attach mode in ${site} to ${LAB_XDP_MODE:-auto}..."
  apply_xdp_mode "${node}"
done

echo "Done."
