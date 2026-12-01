#!/bin/bash
# vlan-transport-report.sh OUT: write OUT/report.md, the row-by-row report of
# a verify-vlan-transport.sh run (issue #1405), from OUT/meta.env and
# OUT/results.tsv. verify-vlan-transport.sh calls it at the end; run it again
# to re-render after editing nothing but the inputs.
#
# Sections: pinned revisions, configuration, summary, results per run
# (expected against observed, with evidence), skips, captures and counters,
# commands. A row counts as passed only with status PASS; SKIP, FAIL and
# PLANNED rows are gaps, BASELINE rows are measurements, not acceptance, and
# N/A rows are cases the contract excludes for that cell.
set -euo pipefail

OUT=${1:?output directory of a verify-vlan-transport.sh run}
[ -s "${OUT}/results.tsv" ] || { echo "vlan-transport-report: no ${OUT}/results.tsv" >&2; exit 1; }

python3 -I - "${OUT}" <<'PY'
import csv, glob, os, shlex, sys
from collections import Counter, OrderedDict

top = sys.argv[1]
meta = OrderedDict()
with open(os.path.join(top, "meta.env")) as f:
    for line in f:
        k, _, v = line.rstrip("\n").partition("=")
        meta[k] = " ".join(shlex.split(v)) if v else ""
with open(os.path.join(top, "results.tsv")) as f:
    rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))

dry = meta.get("mode") == "dry-run"
cell = lambda s: (s or "").replace("|", "\\|")
out = []
w = out.append

w("# VLAN transport acceptance run, %s" % meta.get("date", "?"))
w("")
if dry:
    w("> [!NOTE]")
    w("> Dry run. Every step below was printed, not executed. Nothing was observed, so no row has passed.")
    w("")
w("Rows and pass conditions: `docs/designs/vlan-transport/acceptance.md`. A row passes only with status PASS and its evidence. SKIP, FAIL and PLANNED are gaps; a skip is never a pass. BASELINE rows are the untagged measurements other cells are compared with, not acceptance. N/A rows are cases the contract excludes for that cell. FLAKE rows failed once in a way an open lab bug explains, and passed on their one rerun; the observed column names the bug. The harness never sets FLAKE itself: the operator reruns a failed row once and marks it after reading both results.")
w("")
w("## Pinned revisions")
w("")
w("| Item | Value |")
w("| --- | --- |")
for k, label in [("commit", "Code commit"), ("describe", "git describe"), ("branch", "Branch"),
                 ("worktree", "Worktree"), ("images", "Image digests"), ("host_kernel", "Host kernel"),
                 ("containerlab", "containerlab"), ("docker", "Docker"),
                 ("uptime_deploy", "Host load at deploy"), ("uptime_start", "Host load at run start")]:
    if k in meta:
        w("| %s | `%s` |" % (label, cell(meta[k])))
w("")
w("Per-node kernels, NIC drivers, offloads and bond modes are in each run's `snapshot.txt`.")
w("")
w("## Configuration")
w("")
w("| Setting | Value |")
w("| --- | --- |")
for k, label in [("mode", "Mode"), ("lab", "Lab"), ("cells", "Cells"), ("rows", "Rows"),
                 ("xdp_modes", "Host XDP modes"), ("offloads", "VLAN offloads"),
                 ("csum", "Sender checksum offload"), ("select", "Interface selection"),
                 ("cni_select", "galactic-cni per-node selection"), ("alt_ids", "C4ALT VLAN IDs"),
                 ("third_vid", "V15 third VLAN"), ("pre_change", "V20 pre-change run")]:
    if k in meta:
        w("| %s | `%s` |" % (label, cell(meta[k])))
w("")

counts = Counter(r["status"] for r in rows)
w("## Summary")
w("")
w("| Status | Checks |")
w("| --- | --- |")
for s in ["PASS", "FAIL", "FLAKE", "SKIP", "BASELINE", "N/A", "PLANNED"]:
    w("| %s | %d |" % (s, counts.get(s, 0)))
w("")
gaps = sum(counts.get(s, 0) for s in ("FAIL", "FLAKE", "SKIP", "PLANNED"))
if dry:
    w("**Verdict:** not run.")
elif gaps:
    w("**Verdict:** not qualified: %d checks failed, %d flaked on a known lab bug, %d were skipped." % (counts.get("FAIL", 0), counts.get("FLAKE", 0), counts.get("SKIP", 0)))
else:
    w("**Verdict:** every check passed.")
w("")

w("## Results")
runs = OrderedDict()
for r in rows:
    runs.setdefault(r["run"], []).append(r)
for run, rs in runs.items():
    w("")
    w("### %s" % run)
    w("")
    w("Cell `%s`, XDP `%s`, VLAN offload `%s`." % (rs[0]["cell"], rs[0]["xdp"], rs[0]["offload"]))
    up = os.path.join(top, run, "uptime.txt")
    if os.path.exists(up):
        with open(up) as f:
            w("")
            w("Host load at the start: `%s`." % f.read().strip())
    w("")
    w("| Row | Case | Status | Expected | Observed | Evidence |")
    w("| --- | --- | --- | --- | --- | --- |")
    for r in rs:
        w("| %s | %s | %s | %s | %s | %s |" % (r["row"], cell(r["case"]), r["status"], cell(r["expected"]),
                                              cell(r["observed"]), cell(r["evidence"])))

skips = [r for r in rows if r["status"] == "SKIP"]
w("")
w("## Skips")
w("")
if skips:
    w("Each skip is a gap in the acceptance evidence until it runs or the epic agrees a disposition.")
    w("")
    w("| Run | Row | Case | Reason |")
    w("| --- | --- | --- | --- |")
    for r in skips:
        w("| %s | %s | %s | %s |" % (r["run"], r["row"], cell(r["case"]), cell(r["observed"])))
else:
    w("None.")

w("")
w("## Captures and counters")
w("")
tags = sorted(glob.glob(os.path.join(top, "*", "*-tags.txt")))
if not tags:
    w("None recorded%s." % (" (dry run)" if dry else ""))
for t in tags:
    w("`%s`:" % os.path.relpath(t, top))
    w("")
    w("```text")
    with open(t) as f:
        w(f.read().rstrip())
    tenant = t.replace("-tags.txt", "-tenant.txt")
    if os.path.exists(tenant):
        with open(tenant) as f:
            w(f.read().rstrip())
    w("```")
    w("")
counters = sorted(glob.glob(os.path.join(top, "*", "*-counters.txt")))
if counters:
    w("Counter deltas: %s." % ", ".join("`%s`" % os.path.relpath(c, top) for c in counters))

w("")
w("## Commands")
w("")
if dry:
    w("The dry run's full plan is `plan.log`; each `plan:` line is one step.")
else:
    w("Every step, in order, is in `run.log` and per run in `<run>/commands.log`; each row's own steps are in `<run>/<row>.cmds`.")
    for run in runs:
        log = os.path.join(top, run, "commands.log")
        if os.path.exists(log):
            w("")
            w("<details><summary>%s</summary>" % run)
            w("")
            w("```sh")
            with open(log) as f:
                w(f.read().rstrip())
            w("```")
            w("")
            w("</details>")

with open(os.path.join(top, "report.md"), "w") as f:
    f.write("\n".join(out) + "\n")
print("report: %s (%s)" % (os.path.join(top, "report.md"), ", ".join("%s %d" % kv for kv in sorted(counts.items()))))
PY
