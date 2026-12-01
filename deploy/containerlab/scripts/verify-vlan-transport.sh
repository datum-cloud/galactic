#!/bin/bash
# verify-vlan-transport.sh: the containerlab (L) rows of the tagged and
# untagged transport acceptance matrix, docs/designs/vlan-transport/
# acceptance.md, over its configuration cells, with a row-by-row report
# (issue #1405). `task verify:vlan-transport` runs it.
#
# Usage: verify-vlan-transport.sh [--dry-run] [--cells "C1 C4 ..."]
#          [--rows "V01-V08 V11 ..."] [--xdp-modes "native generic"]
#          [--offloads "on off"] [--select logical|parent] [--csum on|off]
#          [--cni-select copy|by-node] [--baseline DIR] [--out DIR]
#
#   --cells      all (default) is C1 C2 C3 C4 C4ALT C5 C6 C1AB C4AB. C4ALT is
#                C4 with the alternate IDs ALT_PUB_VID/ALT_FAB_VID (default
#                1234/3456); C1AB and C4AB run on active-backup bonds; C5
#                adds the bridge node (vlan-transport-switch.sh). Untagged
#                cells run first: C1 is the baseline every other cell's
#                performance and recovery is compared with, C1AB for C4AB.
#   --rows       all (default) is XM NAA V01-V28 POST. XM checks the XDP
#                attach mode, NAA reproduces the verify:nat-active-active
#                finding once, POST runs sjc's untagged checks after revert.
#                V10 and V17 to V28 run once per cell and XDP mode, in the
#                first offload state: they test configuration and lifecycle,
#                or run on dfw-worker3, which the offload toggle leaves alone.
#                V18 runs in the cells in V18_CELLS (default "C1 C4").
#   --xdp-modes  host XDP modes, set with `task lab:xdp-mode` (generic,
#                native or auto); default "native generic".
#   --offloads   VLAN receive and transmit offload states; default "on off".
#   --csum       transmit checksum offload on the veth senders; default off,
#                so native redirects do not produce false checksum errors.
#   --cni-select how galactic-cni gets per-node interfaces (vlan-transport.sh
#                CNI_SELECT); by-node needs GALACTIC_CNI_EBPF_INTERFACES_BY_NODE.
#   --baseline   a pre-change run's output directory, for V20.
#   BASE_TOP     (environment) an earlier run's output directory holding the
#                untagged baselines, so a rerun of a tagged cell's V09 or
#                V21 to V28 compares against them.
#   --out        output directory; default /tmp/vlan-transport-<UTC time>.
#   ADMIT_WAIT   (environment) seconds V15 waits for Cilium to admit its
#                third VLAN before measuring; default 60.
#   --skip-cell  CELL=REASON, repeatable: record every row of CELL as SKIP
#                with REASON instead of running it, for a missing prerequisite.
#
# --dry-run prints every step and writes the report skeleton without touching
# the lab: no docker, kubectl or task call runs. Everything else needs the
# containerlab-manager reservation, and ends with the lab back at C1 in the
# XDP mode RESTORE_XDP_MODE (default empty: the drivers' choice).
#
# Output: OUT/results.tsv (one line per check), OUT/report.md (from
# vlan-transport-report.sh), OUT/<run>/ per cell, XDP mode and offload
# state with commands.log, captures, counters and each step's output.
# Exit status: 0 when every check passed, is a baseline or is excluded by
# the contract (N/A); 1 when any check failed; 3 when none failed but some
# were skipped, since a skip is not a pass. A dry run exits 0. An interrupted
# or aborted live run still reverts sjc to C1, restores the XDP mode and
# writes the report.
set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
CLAB=$(cd "${SCRIPT_DIR}/.." && pwd)
cd "${CLAB}" || exit 2
VT="${SCRIPT_DIR}/vlan-transport.sh"
LAB=${LAB:-gvpc}
ALL_CELLS="C1 C2 C3 C4 C4ALT C5 C6 C1AB C4AB"
ALT_PUB_VID=${ALT_PUB_VID:-1234}
ALT_FAB_VID=${ALT_FAB_VID:-3456}

DRY_RUN=0 CELLS=all ROWS=all XMODES="native generic" OFFLOADS="on off" SELECT=logical CSUM=off
CNI_SELECT=${CNI_SELECT:-copy} PRE_CHANGE="" TOP=""
declare -A SKIP_CELL=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --cells) CELLS="$2"; shift ;;
    --rows) ROWS="$2"; shift ;;
    --xdp-modes) XMODES="$2"; shift ;;
    --offloads) OFFLOADS="$2"; shift ;;
    --select) SELECT="$2"; shift ;;
    --csum) CSUM="$2"; shift ;;
    --cni-select) CNI_SELECT="$2"; shift ;;
    --baseline) PRE_CHANGE="$2"; shift ;;
    --out) TOP="$2"; shift ;;
    --skip-cell) SKIP_CELL[${2%%=*}]="${2#*=}"; shift ;;
    -h | --help) sed -n '2,48p' "$0"; exit 0 ;;
    *) echo "verify-vlan-transport: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "${CELLS}" ] || CELLS=all
[ -n "${ROWS}" ] || ROWS=all

die() { echo "verify-vlan-transport: $*" >&2; exit 2; }
case "${SELECT}" in logical | parent) ;; *) die "--select must be logical or parent" ;; esac
case "${CSUM}" in on | off) ;; *) die "--csum must be on or off" ;; esac
case "${CNI_SELECT}" in copy | by-node) ;; *) die "--cni-select must be copy or by-node" ;; esac
# Every apply, including the ones rows and recovery events make, selects
# galactic-cni's interfaces the same way.
export CNI_SELECT
for m in ${XMODES}; do case "${m}" in native | generic | auto) ;; *) die "unknown XDP mode ${m}" ;; esac; done
for o in ${OFFLOADS}; do case "${o}" in on | off) ;; *) die "unknown offload state ${o}" ;; esac; done

# Cells in run order: each untagged baseline before the cells compared with it.
[ "${CELLS}" = all ] && CELLS=${ALL_CELLS}
ordered=""
for c in ${ALL_CELLS}; do
  [[ " ${CELLS} " == *" ${c} "* ]] && ordered="${ordered} ${c}"
done
for c in ${CELLS}; do
  [[ " ${ALL_CELLS} " == *" ${c} "* ]] || die "unknown cell ${c} (cells: ${ALL_CELLS})"
done
CELLS=${ordered# }

# Rows: "all", IDs, or ranges such as V01-V08.
expand_rows() {
  local r a b i
  for r in $1; do
    case "${r}" in
      all) echo XM NAA; for i in $(seq 1 28); do printf 'V%02d\n' "${i}"; done; echo POST ;;
      V[0-9][0-9]-V[0-9][0-9])
        a=${r:1:2} b=${r:5:2}
        for i in $(seq "$((10#${a}))" "$((10#${b}))"); do printf 'V%02d\n' "${i}"; done ;;
      XM | NAA | POST | V[0-2][0-9]) echo "${r}" ;;
      *) die "unknown row ${r}" ;;
    esac
  done
}
WANT=" $(expand_rows "${ROWS}" | tr '\n' ' ') "
row_wanted() { [[ "${WANT}" == *" $1 "* ]]; }
any_wanted() { local r; for r in "$@"; do row_wanted "${r}" && return 0; done; return 1; }

TOP=${TOP:-/tmp/vlan-transport-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "${TOP}"
TOP=$(cd "${TOP}" && pwd)
RESULTS="${TOP}/results.tsv"
printf 'run\tcell\txdp\toffload\trow\tcase\tstatus\texpected\tobserved\tevidence\tcommands\n' >"${RESULTS}"
exec > >(tee -a "${TOP}/$([ "${DRY_RUN}" = 1 ] && echo plan || echo run).log") 2>&1

# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
# shellcheck source=vlan-transport-rows.sh
source "${SCRIPT_DIR}/vlan-transport-rows.sh"

# --- pinned revisions and configuration ----------------------------------------

meta() { printf '%s=%q\n' "$1" "$2" >>"${TOP}/meta.env"; }
: >"${TOP}/meta.env"
meta date "$(date -u +%FT%TZ)"
meta mode "$([ "${DRY_RUN}" = 1 ] && echo dry-run || echo live)"
meta commit "$(git -C "${CLAB}" rev-parse HEAD 2>/dev/null || echo unknown)"
meta describe "$(git -C "${CLAB}" describe --always --dirty 2>/dev/null || echo unknown)"
meta branch "$(git -C "${CLAB}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
meta worktree "$(git -C "${CLAB}" status --porcelain 2>/dev/null | wc -l | tr -d ' ') uncommitted paths"
meta cells "${CELLS}"
meta rows "$(echo "${WANT}" | xargs)"
meta xdp_modes "${XMODES}"
meta offloads "${OFFLOADS}"
meta select "${SELECT}"
meta csum "${CSUM}"
meta cni_select "${CNI_SELECT}"
meta alt_ids "${ALT_PUB_VID}/${ALT_FAB_VID}"
meta third_vid "${THIRD_VID}"
meta admit_wait "${ADMIT_WAIT:-60}"
meta lab "${LAB}"
meta pre_change "${PRE_CHANGE:-none}"
meta host_kernel "$(uname -r)"
meta uptime_deploy "${DEPLOY_UPTIME:-not recorded}"
meta uptime_start "$(uptime)"
if [ "${DRY_RUN}" = 1 ]; then
  meta images "not collected (dry run)"
else
  meta containerlab "$(containerlab version 2>/dev/null | awk '/version:/ {print $2; exit}')"
  meta docker "$(docker version -f '{{.Server.Version}}' 2>/dev/null)"
  for cp in dfw-control-plane sjc-control-plane iad-control-plane; do
    docker exec "${cp}" kubectl get pods -A -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.image}{"\t"}{.imageID}{"\n"}{end}{end}' 2>/dev/null \
      | grep -E 'galactic|fabric' | sed "s/^/${cp%-control-plane}\t/"
  done | sort -u >"${TOP}/images.tsv"
  meta images "images.tsv ($(wc -l <"${TOP}/images.tsv") image digests)"
fi

echo "== verify:vlan-transport $([ "${DRY_RUN}" = 1 ] && echo '(dry run: nothing runs)') -> ${TOP}"
echo "   cells: ${CELLS}; XDP modes: ${XMODES}; offloads: ${OFFLOADS}; select ${SELECT}; csum ${CSUM}; cni ${CNI_SELECT}"

# --- per cell -------------------------------------------------------------------

# cell_setup CELL sets the cell's names and comparisons from vlan-transport.sh
# plan, which needs no lab.
cell_setup() {
  local cell="$1" plan
  BASE_CELL=${cell} VT_ENV=() VT_VARS=""
  if [ "${cell}" = C4ALT ]; then
    BASE_CELL=C4
    VT_ENV=(PUB_VID="${ALT_PUB_VID}" FAB_VID="${ALT_FAB_VID}")
    VT_VARS="PUB_VID=${ALT_PUB_VID},FAB_VID=${ALT_FAB_VID},"
  fi
  BASE_REF=C1
  [[ "${cell}" == *AB ]] && BASE_REF=C1AB
  IS_BASE=0
  [ "${cell}" = "${BASE_REF}" ] && IS_BASE=1
  plan=$(env "${VT_ENV[@]}" CNI_SELECT="${CNI_SELECT}" "${VT}" plan "${BASE_CELL}" "${SELECT}") || return 1
  printf '   %s\n' "${plan//$'\n'/$'\n'   }"
  # "  END: node logical L, parent P, addresses A B"
  read -r TR_DEV TR_PAR <<<"$(awk '$1 == "PUB_PEER:" {gsub(",", ""); print $4, $6}' <<<"${plan}")"
  read -r PUB_L PUB_P <<<"$(awk '$1 == "PUB_EDGE:" {gsub(",", ""); print $4, $6}' <<<"${plan}")"
  read -r FAB_L FAB_P <<<"$(awk '$1 == "FAB_EDGE:" {gsub(",", ""); print $4, $6}' <<<"${plan}")"
  read -r CPT_L CPT_P <<<"$(awk '$1 == "FAB_PEER:" {gsub(",", ""); print $4, $6}' <<<"${plan}")"
  PUB_VID=$(sed -n "1s/.*public VID '\([^']*\)'.*/\1/p" <<<"${plan}")
  FAB_VID=$(sed -n "1s/.*fabric VID '\([^']*\)'.*/\1/p" <<<"${plan}")
  [ "${PUB_VID}" = none ] && PUB_VID=""
  [ "${FAB_VID}" = none ] && FAB_VID=""
  PUB_KIND=$(sed -n '1s/.*public VID [^ ]* parent \([a-z]*\).*/\1/p' <<<"${plan}")
  FAB_KIND=$(sed -n '1s/.*fabric VID [^ ]* parent \([a-z]*\).*/\1/p' <<<"${plan}")
  CELL_BOND_MODE=$(sed -n '1s/.*bonds \([^,]*\),.*/\1/p' <<<"${plan}")
}

run_rows() {
  local first="$1"
  row_wanted XM && row_XM
  row_wanted V06 && row_V06
  any_wanted V01 V02 && row_V01
  any_wanted V03 V04 && row_V03
  row_wanted V05 && row_V05
  row_wanted V07 && row_V07
  row_wanted V08 && row_V08
  any_wanted V11 V12 V13 && row_V11
  row_wanted V15 && row_V15
  row_wanted V09 && row_V09
  row_wanted V14 && row_V14
  row_wanted V16 && row_V16
  [ "${first}" = 1 ] || return 0
  # V10 runs on dfw-worker3, which the sjc offload toggle does not touch.
  row_wanted V10 && row_V10
  row_wanted V17 && row_V17
  # V18's invalid configurations do not depend on the cell: C1 and C4 cover
  # an untagged and a tagged parent (V18_CELLS).
  row_wanted V18 && [[ " ${V18_CELLS:-C1 C4} " == *" ${CELL} "* ]] && row_V18
  row_wanted V19 && row_V19
  row_wanted V20 && row_V20
  any_wanted V21 V22 V23 V24 V25 V26 V27 V28 && row_V21
  return 0
}

# finish reverts the lab and writes the report, once: at the normal end, or
# from the EXIT trap when a live run is interrupted or aborts.
FINISHED=0
finish() {
  [ "${FINISHED}" = 1 ] && return 0
  FINISHED=1
  echo "== cleanup"
  CELL=- XMODE=- OFFLOAD=- RUN_ID=post OUT="${TOP}/post"
  mkdir -p "${OUT}"
  row_start REVERT "back to C1"
  x env LAB="${LAB}" "${VT}" revert || record REVERT "" FAIL "vlan-transport.sh revert failed; check sjc by hand"
  x task -d "${CLAB}" lab:xdp-mode XDP_MODE="${RESTORE_XDP_MODE:-}" \
    || record REVERT xdp-mode FAIL "restoring the XDP mode failed"
  [ "${1:-}" = aborted ] && record ABORT "" FAIL "run interrupted or aborted before every row ran"
  [ "${1:-}" = aborted ] || { row_wanted POST && row_POST; }
  "${SCRIPT_DIR}/vlan-transport-report.sh" "${TOP}"
  echo "== report: ${TOP}/report.md"
}
if [ "${DRY_RUN}" != 1 ]; then
  trap 'finish aborted' EXIT
  trap 'exit 130' INT TERM
fi

naa_done=0
for XMODE in ${XMODES}; do
  CELL=- OFFLOAD=- RUN_ID="setup-${XMODE}" OUT="${TOP}/${RUN_ID}"
  mkdir -p "${OUT}"
  echo "== XDP mode ${XMODE}"
  row_start XDP "set the host XDP mode"
  x task -d "${CLAB}" lab:xdp-mode XDP_MODE="$([ "${XMODE}" = auto ] || echo "${XMODE}")"
  if row_wanted NAA && [ "${naa_done}" = 0 ]; then
    row_NAA
    naa_done=1
  fi
  for CELL in ${CELLS}; do
    echo "== ${CELL} in ${XMODE} mode"
    if ! cell_setup "${CELL}"; then
      OFFLOAD=- RUN_ID="${CELL}-${XMODE}"
      skip CELL "" "vlan-transport.sh plan refused ${BASE_CELL}"
      continue
    fi
    OUT="${TOP}/${CELL}-${XMODE}"
    mkdir -p "${OUT}"
    RUN_ID="${CELL}-${XMODE}"
    if [ -n "${SKIP_CELL[${CELL}]:-}" ]; then
      OFFLOAD=-
      for r in ${WANT}; do
        [ "${r}" = NAA ] || [ "${r}" = POST ] || [ "${r}" = XM ] || skip "${r}" "" "${SKIP_CELL[${CELL}]}"
      done
      continue
    fi
    row_start APPLY "apply ${CELL}"
    echo "   host load at ${CELL} start: $(uptime)"
    [ "${DRY_RUN}" = 1 ] || uptime >"${OUT}/uptime.txt"
    if ! x env LAB="${LAB}" "${VT_ENV[@]}" CNI_SELECT="${CNI_SELECT}" EXTRA_VIDS="${THIRD_VID}" "${VT}" apply "${BASE_CELL}" "${SELECT}"; then
      record APPLY "" FAIL "vlan-transport.sh apply ${BASE_CELL} failed; no row ran in this cell"
      continue
    fi
    first=1
    for OFFLOAD in ${OFFLOADS}; do
      RUN_ID="${CELL}-${XMODE}-offload-${OFFLOAD}"
      OUT="${TOP}/${RUN_ID}"
      BASE_DIR="${BASE_TOP:-${TOP}}/${BASE_REF}-${XMODE}-offload-${OFFLOAD}"
      mkdir -p "${OUT}"
      echo "== ${RUN_ID}"
      [ "${DRY_RUN}" = 1 ] || uptime >"${OUT}/uptime.txt"
      row_start SETUP "offloads and snapshot"
      if ! x env LAB="${LAB}" "${VT}" offload "${OFFLOAD}" || ! x env LAB="${LAB}" "${VT}" csum "${CSUM}"; then
        record SETUP "" FAIL "setting VLAN offload ${OFFLOAD} or checksum offload ${CSUM} failed; no row ran in this state"
        continue
      fi
      x env LAB="${LAB}" "${VT}" snapshot "${OUT}"
      xo "${OUT}/components.txt" docker exec sjc-control-plane kubectl -n galactic-system get pods -o wide
      run_rows "${first}"
      first=0
    done
  done
done

finish completed
trap - EXIT
[ "${DRY_RUN}" = 1 ] && exit 0
awk -F'\t' 'NR > 1 {n[$7]++}
  END {printf "== %d passed, %d failed, %d skipped, %d baseline, %d N/A\n", n["PASS"], n["FAIL"], n["SKIP"], n["BASELINE"], n["N/A"]
       exit n["FAIL"] ? 1 : (n["SKIP"] || n["PLANNED"]) ? 3 : 0}' "${RESULTS}"
