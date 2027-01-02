#!/bin/bash
# lib.sh — shared helpers for containerlab deploy-*.sh/verify-*.sh scripts. Sourced, not executed.

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RESOURCES_DIR="${SCRIPT_DIR}/../resources"
CONFIG_DIR="${SCRIPT_DIR}/../../../config"

control_plane() {
  echo "$1-control-plane"
}

# copy_to NODE SRC [DEST]
# SRC is relative to RESOURCES_DIR; DEST defaults to the same path under
# /galactic/resources/ on the node. DEST is replaced, not merged into: docker
# cp copies SRC *into* a DEST that already exists, nesting it one level down,
# so a rerun against a provisioned node would leave the old copy where
# kustomize reads it and `kubectl apply` would report it unchanged. docker cp
# also requires DEST's parent to exist, which matters once SRC nests more
# than one level deep (e.g. "tenants/ns10"), so that is created first.
copy_to() {
  local node="$1" src="$2" dest="${3:-/galactic/resources/${2}/}"
  case "${dest}" in
    *..*)
      echo "copy_to: refusing to replace ${dest}: it contains .." >&2
      return 1
      ;;
    /galactic/?*) ;;
    *)
      echo "copy_to: refusing to replace ${dest}: not under /galactic/" >&2
      return 1
      ;;
  esac
  docker exec "${node}" rm -rf "${dest}"
  docker exec "${node}" mkdir -p "$(dirname "${dest}")"
  docker cp "${RESOURCES_DIR}/${src}" "${node}:${dest}"
}

# copy_config NODE
# Copies the repo's production config/ (system, router, cni manifests) onto
# NODE at /galactic/config/, alongside /galactic/resources/. deploy-system.sh
# applies the namespace/RBAC/ServiceAccount manifests straight from here
# instead of maintaining lab copies. DaemonSet bases are handled separately
# (see deploy-cni.sh and deploy-galactic-router.sh): they're copied into a base/
# subdirectory nested under the consuming kustomization's own root, since
# kubectl apply -k refuses to load resource files from outside that root.
#
# rm -rf first: docker cp nests SRC inside an existing DEST.
copy_config() {
  local node="$1"
  docker exec "${node}" mkdir -p /galactic
  docker exec "${node}" rm -rf /galactic/config
  docker cp "${CONFIG_DIR}" "${node}:/galactic/config"
}

# copy_fabric_config NODE copies config/fabric-router/ onto NODE, nested under
# resources/fabric-router/base/ so the base overlay's "fabric" resource
# reference resolves. rm -rf first: like deploy-galactic-router.sh's
# copy_router_config, docker cp nests SRC inside an already-existing DEST
# dir instead of overwriting it, so a rerun against an already-provisioned
# node would silently keep serving the prior copy from underneath the new
# one -- kubectl would then report the DaemonSet "unchanged" even after a
# real manifest edit (found live: a fabric-lab-patch.yaml affinity fix
# never took effect on a redeploy until this guard was added).
copy_fabric_config() {
  local node="$1"
  docker exec "${node}" rm -rf /galactic/resources/fabric-router/base/fabric
  docker cp "${CONFIG_DIR}/fabric-router" "${node}:/galactic/resources/fabric-router/base/fabric"
}

apply_k() {
  local node="$1" path="$2"
  docker exec "${node}" kubectl apply -k "${path}"
}

apply_f() {
  local node="$1" path="$2"
  docker exec -i "${node}" kubectl apply -f "${path}"
}

# apply_xdp_mode NODE sets GALACTIC_XDP_MODE, from LAB_XDP_MODE (the
# Taskfile's XDP_MODE), on every DaemonSet in NODE's cluster that attaches
# Galactic XDP programs: galactic-nat and each edge node's
# galactic-gateway-<node>. Empty or "auto" removes the variable, so the
# processes decide from the NIC drivers and the lab's veths run native, as
# before the option existed; "native" or "generic" forces that mode. Every
# such DaemonSet is set together, since a gateway and a shard on one node
# refuse to start beside each other in different modes (xdpmode.Claim), and
# the call waits for each to roll out.
#
# kubectl apply -k leaves an env var set this way in place, so every deploy
# calls this, removing the variable again when XDP_MODE is unset.
apply_xdp_mode() {
  local node="$1" mode="${LAB_XDP_MODE:-}" ds
  local -a daemonsets
  case "${mode}" in
    "" | auto | native | generic) ;;
    *)
      echo "error: XDP_MODE must be empty, auto, native or generic, got \"${mode}\"" >&2
      return 1
      ;;
  esac
  mapfile -t daemonsets < <(docker exec "${node}" kubectl -n galactic-system get daemonsets \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | grep -E '^galactic-(nat|gateway-.+)$')
  for ds in "${daemonsets[@]}"; do
    if [ -z "${mode}" ] || [ "${mode}" = auto ]; then
      kube_retry docker exec "${node}" kubectl -n galactic-system set env "daemonset/${ds}" -c 'galactic-*' GALACTIC_XDP_MODE-
    else
      kube_retry docker exec "${node}" kubectl -n galactic-system set env "daemonset/${ds}" -c 'galactic-*' \
        "GALACTIC_XDP_MODE=${mode}"
    fi
  done
  for ds in "${daemonsets[@]}"; do
    docker exec "${node}" kubectl -n galactic-system rollout status "daemonset/${ds}" --timeout=300s
  done
}

ensure_namespace() {
  local node="$1" ns="$2"
  docker exec "${node}" sh -c "kubectl create namespace ${ns} --dry-run=client -o yaml | kubectl apply -f -"
}

# pod_name NODE NAMESPACE [LABEL]
# First matching pod's name. LABEL defaults to the "private" NAD's app label.
pod_name() {
  local node="$1" ns="$2" label="${3:-app=private}"
  docker exec "${node}" kubectl get pods -n "${ns}" -l "${label}" -o jsonpath='{.items[0].metadata.name}'
}

# pod_names NODE NAMESPACE [LABEL]
# Space-separated list of all matching pod names.
pod_names() {
  local node="$1" ns="$2" label="${3:-app=private}"
  docker exec "${node}" kubectl get pods -n "${ns}" -l "${label}" -o jsonpath='{.items[*].metadata.name}'
}

# pod_scheduling_node NODE NAMESPACE POD
# The Kubernetes node POD is scheduled onto (.spec.nodeName), e.g. "dfw-worker".
# Not to be confused with this helper's own NODE argument, which — as everywhere
# else in this file — is the docker container kubectl runs in (a site's Kind
# control-plane container), not a scheduling target.
pod_scheduling_node() {
  local node="$1" ns="$2" pod="$3"
  docker exec "${node}" kubectl get pod -n "${ns}" "${pod}" -o jsonpath='{.spec.nodeName}'
}

# pod_ip4 NODE NAMESPACE POD
# POD's IPv4 address on eth0 (the VPC interface). Every ns*/base/pod.yaml
# attaches its NAD via the v1.multus-cni.io/default-network annotation, which
# replaces the pod's primary interface rather than adding a net1 alongside
# it, so the VPC address always lands on eth0.
pod_ip4() {
  local node="$1" ns="$2" pod="$3"
  docker exec "${node}" kubectl exec -n "${ns}" "${pod}" \
    -- ip -4 addr show eth0 | grep 'inet ' | awk '{print $2}' | cut -d'/' -f1
}

# pod_ip6 NODE NAMESPACE POD
# POD's global (non-link-local) IPv6 address on eth0 (the VPC interface); see
# pod_ip4 for why eth0 rather than net1.
pod_ip6() {
  local node="$1" ns="$2" pod="$3"
  docker exec "${node}" kubectl exec -n "${ns}" "${pod}" \
    -- ip -6 addr show eth0 | grep 'inet6 ' | grep -v 'scope link' | awk '{print $2}' | cut -d'/' -f1
}

# ping_pod NODE NAMESPACE POD FAMILY_FLAG TARGET_IP
# Ping TARGET_IP from POD. FAMILY_FLAG is -4 or -6.
ping_pod() {
  local node="$1" ns="$2" pod="$3" family="$4" ip="$5"
  docker exec "${node}" kubectl exec -n "${ns}" "${pod}" -- ping "${family}" -c 3 -W 2 "${ip}"
}

# site_kubeconfig SITE writes a current kubeconfig for SITE's Kind cluster to
# a temporary file and prints its path, for host-side tools (helm, kubectl)
# that cannot run inside a node. The kubeconfigs `deploy:clusters` exports go
# stale whenever Kind restarts a cluster on a new API port.
site_kubeconfig() {
  local f
  f=$(mktemp "${TMPDIR:-/tmp}/${1}.kubeconfig.XXXXXX")
  kind get kubeconfig --name "$1" > "${f}"
  echo "${f}"
}

# pick_port sets PORT_PICKED to a client source port in 20000-59999 that no
# earlier call in this run returned. The VIP checks draw each flow's port at
# random rather than counting up: the gateway's flow hash maps consecutive
# ports to correlated Maglev slots, so a run of consecutive ports often lands
# on one backend and proves nothing about the spread. It sets a variable
# rather than printing, so the record of used ports survives the call.
declare -gA PORTS_USED=()
pick_port() {
  local p
  while :; do
    p=$((((RANDOM << 15) | RANDOM) % 40000 + 20000))
    [ -n "${PORTS_USED[${p}]:-}" ] || break
  done
  PORTS_USED[${p}]=1
  # shellcheck disable=SC2034 # read by the scripts that source this file
  PORT_PICKED=${p}
}

# parallel_sites FUNCTION SITE... runs independent sites, waits for every child,
# and fails if any child fails. Each child retains errexit and isolated variables.
parallel_sites() {
  local fn=$1 site pid rc=0 monitor=$- old_int old_term
  shift
  local -a pids=()
  old_int=$(trap -p INT)
  old_term=$(trap -p TERM)
  trap 'trap - INT TERM; for pid in "${pids[@]}"; do kill -TERM -- "-${pid}" 2>/dev/null || true; done; wait; exit 130' INT
  trap 'trap - INT TERM; for pid in "${pids[@]}"; do kill -TERM -- "-${pid}" 2>/dev/null || true; done; wait; exit 143' TERM
  # Give each worker a process group so cancellation reaches its commands too.
  set -m
  for site in "$@"; do
    (
      # The outer worker records failures too. The inner shell retains
      # errexit and leaves the site's EXIT trap available for cleanup.
      set +m
      set +e
      started=$SECONDS
      (set -e; "${fn}" "${site}")
      status=$?
      if [[ -n "${LAB_TIMING_DIR:-}" ]]; then
        mkdir -p "${LAB_TIMING_DIR}" || exit 1
        timing_file=$(mktemp --suffix=.tsv "${LAB_TIMING_DIR}/$(basename "$0" .sh)-${site}.XXXXXX") || exit 1
        printf '%s\t%s\t%s\n' "${site}" "$((SECONDS-started))" "${status}" \
          > "${timing_file}" || exit 1
      fi
      exit "${status}"
    ) </dev/null &
    pids+=("$!")
  done
  [[ "${monitor}" == *m* ]] || set +m
  for pid in "${pids[@]}"; do
    if ! wait "${pid}"; then
      echo "Site worker ${pid} failed" >&2
      rc=1
    fi
  done
  trap - INT TERM
  eval "${old_int}"
  eval "${old_term}"
  return "${rc}"
}

# PROBE_IMAGE: the netshoot release galactic-debug builds on. The Kind node
# image has no ping, so node_ping runs one from it in the node's network
# namespace.
PROBE_IMAGE=${PROBE_IMAGE:-nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70}

# node_ping NODE [NAME] -- PING_ARGS...: ping from NODE's network namespace.
# Transit routers (clab-*) have busybox ping; Kind nodes borrow PROBE_IMAGE's,
# in a container named NAME when given, so a caller can stop it with
# `docker kill -s INT NAME`.
node_ping() {
  local node="$1" name=""
  shift
  if [ "$1" != -- ]; then name="$1"; shift; fi
  shift
  case "${node}" in
    clab-*) docker exec "${node}" ping "$@" ;;
    *) docker run --rm ${name:+--name "${name}"} --network "container:${node}" "${PROBE_IMAGE}" ping "$@" ;;
  esac
}

# kube_retry CMD...: run a kubectl command, retrying up to five times in all
# while it fails with "etcdserver: request timed out", which a loaded host
# produces during rollouts. Any other failure returns at once. Its stdout
# and stderr pass through unchanged and apart, from the last attempt.
kube_retry() {
  local i rc out err
  out=$(mktemp) err=$(mktemp)
  for i in 1 2 3 4 5; do
    "$@" >"${out}" 2>"${err}"
    rc=$?
    if [ "${rc}" -eq 0 ] || ! grep -q 'etcdserver: request timed out' "${err}"; then
      break
    fi
    echo "kube_retry: etcd timed out (attempt ${i} of 5): $*" >&2
    sleep 5
  done
  cat "${out}"
  cat "${err}" >&2
  rm -f "${out}" "${err}"
  return "${rc}"
}
