# Migration Plan, Consistency Review, and Phase 2 Execution Plan

| Field | Value |
| --- | --- |
| Document | Phase 2 planning record: changelog, consistency review, legacy migration table, implementation plan |
| Date | 2026-12-20 (updated 2026-12-22) |
| Applies to | `experiments/matrix.yaml` (`matrix_id: v2-2x3`) |
| Baseline | Tag `v0.1.0-scaffold` at `69a0539acb1a4c511815ddaffa67aec66c8b6194` (retired A–E scaffold) |
| Published design | `main` at `205b4a0c77578cdb3d5b9434d6f5ad4e11d93093` (PR #1: five research documents) |
| Status | Phase 2 in progress. No benchmark has been executed. No results exist. |

This document records the review that precedes Phase 2 implementation. It does not
replace the five authoritative documents (`README.md`, `docs/research-design.md`,
`docs/experimental-protocol.md`, `docs/preregistration.md`, `experiments/matrix.yaml`).
Where this document and those five disagree, the five win and this document is wrong.

---

## 1. Changelog

### 1.1 What changed on GitHub

| Date | Change | Commit |
| --- | --- | --- |
| 2026-12-11 | Original A–E scaffold, 37 files (Calico included, legacy scripts, templates) | `69a0539` (tagged `v0.1.0-scaffold`) |
| 2026-12-20 | PR #1 merged: `README.md` rewritten; `docs/research-design.md`, `docs/experimental-protocol.md`, `docs/preregistration.md`, `experiments/matrix.yaml` added | `205b4a0` |
| 2026-12-20 | PR #2: Phase 2 foundation P2.1 — this document, `bench/` package, `tests/` (82 unit tests), `scripts/run-experiment.sh`, `analysis/analyze.py`, `analysis/detection_parser.py`, README status/layout update | PR #2 |
| 2026-12-21 | PR #3: Phase 2.2 — experiment settings/manifest resolution, validity gates G1–G6, Prometheus client/queries, per-run state machine with archival/retry/resume, Kubernetes `ClusterBackend`, wired CLI execution subcommands, CLI execution tests (271 offline tests pass) | PR #3 |
| 2026-12-21 | PR #4: Phase 2.3 — Cilium-only setup scripts, tenant/probe-generator/Fortio manifests, matched-scope Falco values and observation-only Tetragon policy, case reconciliation (`configure-case.sh`), G2 probes, runtime log capture, extended snapshot collector, data templates, legacy deletions, offline script/manifest/generator tests | PR #4 |
| 2026-12-22 | PR #5: Phase 2.4 — Prometheus/node_exporter monitoring stack and installer, supporting stability PromQL, per-window raw `metrics.json` with supporting metrics and event-rate alignment, offline export to `windows.csv`/`events.csv`/`detections.jsonl` (`bench/export.py`, CLI `export`), export and monitoring tests, docs update | PR #5 |
| 2026-12-22 | PR #6: Phase 2.5 — QPS calibration ladder (`calibrate-qps`), Falco/Tetragon parity session (`parity-test`), shared per-window collection helper, session layout/JSONL helpers, sweep runner review, calibration/parity tests, docs update | PR #6 |
| 2026-12-22 | PR #7: Phase 2.6 pre-pilot review — reproducibility check on a fresh clone, schema cross-check against protocol §12.2, calibration failure-reason reporting, package inventory and README requirements, review record (§4.7) | PR #7 |
| 2026-12-23 | PR #8: Visual assets — architecture SVG and animated measurement-timeline SVG under `assets/`, README architecture section and protocol timeline, offline SVG validation tests | PR #8 |

### 1.2 State of each part of the repository

| Part | On GitHub `main` | State |
| --- | --- | --- |
| Five authoritative documents | Yes, at `205b4a0` | Published, byte-identical to the local handoff bundle |
| `experiments/matrix.yaml` | Yes | Validated (`v2-2x3`, 6 cases, 2 interactions, 7 secondary contrasts) |
| Legacy shell scripts (`scripts/*.sh`) | Yes, still A–E logic on `main` | **Superseded and rewritten** in PR #4 (see §3, §4.4); legacy A–E/Calico/wrk/iperf3 scripts removed |
| Legacy manifests (`manifests/**`) | Yes, includes Calico and Tetragon enforcement example | **Superseded and replaced** in PR #4; Calico, runtime-tester and Sigkill example removed |
| Legacy runtime config (`runtime/falco-values.yaml`) | Yes | **Superseded** in PR #4 by matched-scope observation-only configuration |
| Legacy analysis (`analysis/summarize.py`) | Yes | **Removed** in PR #4; superseded by `analysis/analyze.py` |
| Legacy data templates (`data/*.csv`) | Yes | **Removed** in PR #4; replaced by `data/templates/*.csv` matching protocol §12.2 |
| `docs/related-work.md`, `docs/threats-to-validity.md`, `docs/deviations.md` | No | Planned; not Phase 2 blockers |
| Visual assets (`assets/`) | Yes (PR #8) | Architecture and measurement-timeline SVGs replace the retired A–E graphic; they depict the design only, never results |
| Orchestrator core + cluster adapters (`bench/`, `tests/`, `scripts/run-experiment.sh`, `analysis/analyze.py`, `analysis/detection_parser.py`) | Yes (PR #2, PR #3) | P2.1 + P2.2 done: offline commands (`validate`, `plan-block`, `status`, `analyze`) and execution subcommands wired through the runner/cluster backend; live cluster path not yet exercised |
| Measurement pipeline and export (`bench/runner.py`, `bench/cluster.py`, `bench/prometheus.py`, `bench/export.py`, `bench/cli.py`) | Yes (PR #5) | P2.4 implemented: per-window raw `metrics.json` (window + supporting stability queries), generator/event export rules, offline `export` command; live cluster path not yet exercised |
| Calibration/parity tooling (`bench/calibration.py`, `bench/parity.py`, CLI `calibrate-qps`/`parity-test`) | Yes (PR #6) | P2.5 implemented: QPS ladder + replicate CV on `base` per topology, 100-probe parity session with strict attribution; live cluster path not yet exercised |
| Manifests, scripts, runtime config, generator program, data templates | Yes (PR #4) | P2.3 implemented with offline tests; live testbed validation of reconciliation/probes/snapshot still pending (no live cluster available) |
| Monitoring stack (`monitoring/`, `scripts/install-monitoring.sh`) | Yes (PR #5) | P2.4 implemented: Prometheus `v3.5.0` on `cp-1`, node_exporter `v1.9.1` DaemonSet, cAdvisor scrape; live rollout validation pending (no live cluster available) |
| Pilot data / confirmatory data / results / paper | No | Not started; must not exist before their phases |

---

## 2. Consistency review of the five authoritative documents

Reviewed at commit `205b4a0`: `README.md`, `docs/research-design.md`,
`docs/experimental-protocol.md`, `docs/preregistration.md`,
`experiments/matrix.yaml`. Cross-checked against the legacy repository content.

### 2.1 Canonical facts that are consistent across the documents

| Topic | Canonical value | Agreement |
| --- | --- | --- |
| Case IDs | `base`, `np`, `falco`, `tetragon`, `np-falco`, `np-tetragon` | matrix `cases`; README table; design §5.1/§5.3; protocol §2.1/§12; prereg §3.1 |
| Design | 2×3 blocked factorial: `network_policy` ∈ {off, on} × `runtime` ∈ {none, falco, tetragon} | consistent everywhere |
| Fixed CNI | Cilium only; Calico excluded | matrix `fixed.cni`; README; design §5.4; protocol §1.2; prereg §3.2 |
| Primary outcome | Inter-node HTTP p95 latency at `QPS_inter` (`inter` window) | matrix `primary_metric`; protocol §4.1; prereg §3.9 |
| Secondary outcome | Intra-node HTTP p95 at `QPS_intra` (`intra` window) | matrix `secondary_metric`; protocol §4.1; prereg §3.6/§3.9 |
| Primary estimand | `theta_falco,b`, `theta_tetragon,b` per block on log scale; `R = exp(E[theta])` | README; design §6.2; prereg §3.3; matrix `interactions` |
| Interpretive estimand | `I_falco`, `I_tetragon` in ms; 95% bootstrap CI; not used for decisions | design §7.1; prereg §3.3/§3.11 |
| Secondary contrasts | 7 contrasts, Holm-adjusted within family | matrix `secondary_contrasts`; prereg §3.3 |
| QPS calibration | `base` only, 0.60 × capacity, per topology, fixed for all cases | matrix `qps_calibration`; protocol §5; prereg §3.6 |
| Windows | sequential, never concurrent; warm-up 60 s, measurement 120 s, quiescence 60 s (max wait 180 s) | matrix `measurement_windows`; protocol §3.3/§9; prereg §3.7 |
| Window order | counterbalanced at block level; confirmatory N even, N/2 each | matrix `measurement_windows.order_rule`; protocol §8.2; prereg §3.7 |
| Runtime reference stream | `R_ref = 10 exec/s` in all six cases; nonces `evt-<run_id>-<window_id>-<seq>`; validity probes `valid-<run_id>-<seq>` | matrix `runtime_reference_stream`; protocol §4.2/§6; prereg §3.6 |
| Gates | G1 Readiness & placement, G2 Connectivity, G3 Detection path, G4 Time sync, G5 Offered load, G6 Configuration | README; protocol §10; prereg §3.8 |
| Invalid ≠ outlier | gate failure invalidates and is archived; never re-labelled | protocol §10/§14; prereg §3.7 step 6 |
| Retry limit | at most 2 retries per case per block | protocol §14.2/§15; prereg §3.7 step 6; README step 7 |
| RQ4 sweep | `np-falco` and `np-tetragon` only, inter-node only, at `QPS_inter`; rates `{10,50,100,250,500,1000}`; `T(r) = max(120, ceil(2000/r))` | matrix `event_rate_sweep`; protocol §4.3/§9.2; prereg §3.6 |
| Data root | `data/raw`, `data/processed`, `data/metadata`; `results/` not used | protocol §12.1; README layout; prereg §3.15 |
| Runtime tools | observation only; no enforcement | matrix `fixed.runtime_mode`; README; protocol §7.1; prereg §3.4/§3.14 |
| CLI entry point | `scripts/run-experiment.sh` | protocol §13.1; README layout |

### 2.2 Findings: gaps to close in Phase 2

| ID | Finding | Evidence | Resolution |
| --- | --- | --- | --- |
| F1 | Legacy `.env.example` still defines `CALICO_VERSION` and `RESULTS_DIR="results"`, while prereg §3.5 defines tool versions "as in `.env.example`" and protocol §12.1 fixes the data root at `data/`. The legacy file contradicts both. | `.env.example` (legacy) vs prereg §3.5, protocol §12.1 | Rewrite `.env.example` (drop Calico, `RESULTS_DIR` → `DATA_DIR="data"`). |
| F2 | README Safety section names `manifests/runtime/tetragon-block-python.example.yaml`, which the design excludes and Phase 2 removes. | README "Safety"; prereg §3.14/§3.15 | Update the README sentence when the file is removed; the file stays recoverable from tag `v0.1.0-scaffold`. |
| F3 | G2 requires the "expected pattern" to match "3/3 pairs, both topologies", but the documents do not enumerate the probe pairs. | protocol §10 G2; prereg §3.8 G2 | Freeze an explicit probe matrix in pre-registration v1 (Phase 2.3); candidate: in-tenant `fortio-client → web-w1`, `fortio-client → web-w2`, `tenant-b test-client → tenant-b web`, `tenant-c test-client → tenant-c web` allowed in every case; cross-tenant `tenant-b test-client → web-w2` and `tenant-c test-client → web-w2` blocked when `network_policy=on` and allowed when `off`. |
| F4 | Protocol §2.1 lists "tenant-b web + test-client" and "tenant-c web + test-client" with a "deterministic nodeSelector" but does not name the node. | protocol §2.1 | Fix the node in prereg v1 (Phase 2.3); candidate: all tenant-b/c pods on `worker-2`. |
| F5 | Two naming forms coexist: run directory `run-01-<case_id>` (protocol §12.1) and `run_id` example `b001-r03-np-falco` (protocol §6.4). | protocol §12.1 vs §6.4 | Operationally defined: run index = position of the case in the block's `case_order` (1..6); directory `run-<run_index:02d>-<case_id>`; `run_id = b<block:03d>-r<run_index:02d>-<case_id>`. No conflict; recorded here so code and data agree. |
| F6 | "At most 2 retries per case per block" is consistent in wording but the total attempt count is not stated. | protocol §14.2; prereg §3.7; README step 7 | Operational definition: 1 initial attempt + 2 retries = at most 3 attempts per case per block. To be stated explicitly in v1. |
| F7 | The within-block randomization test is described as "10,000 seeded within-block re-labelings of the six cases", but the re-labeling group is not defined. | prereg §3.11 step 4 | Phase 2 implementation (`bench/stats.py`) uses the structure-preserving re-labeling: for a tool's 2×2 sub-design, swapping the runtime labels within both NetworkPolicy strata (equivalently swapping the NetworkPolicy labels within both runtime strata) flips the sign of `theta_b` and leaves main effects unchanged. Across blocks the test is the seeded sign-flip Monte Carlo test. The exact test is listed for freezing in v1. |
| F8 | Protocol §11.1 says latency percentiles are "over the 120 s window"; sweep windows last `T(r)` seconds. | protocol §11.1 vs §4.3/§9.2 | Main-run wording. Sweep parsing uses the same Fortio parser over the sweep window duration; no change to the main-run definition. Note only. |
| F9 | README status table still shows Phase 1 "In progress" and Phase 2 "Planned"; "Repository layout (target)" does not yet list `bench/`, `tests/`. | README "Project status", "Repository layout" | Update README status/layout in the Phase 2 PR that lands each part. |
| F10 | Prereg §3.11 names NumPy, SciPy, statsmodels, pandas as analysis software; the Phase 2 orchestration core is implemented with Python 3.12+ standard library plus PyYAML only. | prereg §3.11 "Software" | Orchestrator has no scientific dependency; the reference implementation of the estimands in `bench/stats.py` is stdlib-only so it runs on any node. The analysis environment (including NumPy/SciPy when used) is pinned and recorded in v1. No contradiction with the estimands. |
| F11 | Protocol §13.1 lists candidate subcommands (`calibrate-qps`, `parity-test`, `run-block`, `run-sweep-block`, `run-pilot`, `run-confirmatory`, `status`). Phase 2 adds non-mutating helpers (`validate`, `plan-block`, `analyze`). | protocol §13.1 | Additive only; `run-block`/`run-sweep-block`/`run-pilot`/`run-confirmatory` remain the execution commands and the confirmatory path still requires a complete block. Subcommand list to be frozen in v1. |
| F12 | `docs/related-work.md`, `docs/threats-to-validity.md`, `docs/deviations.md` are referenced as "planned" but do not exist yet. | README layout; prereg §3.13/§3.16 | Intentionally planned; `related-work.md` is required before any novelty claim; `deviations.md` is required after v1 freeze. Not Phase 2 blockers. |
| F13 | Legacy shell scripts, manifests, runtime configuration, analysis, and templates contradict the new design in many places (see §2.3). | repository at `69a0539` | Migrated per §3. |

### 2.3 Legacy content that contradicts the new design

These are the concrete code-level mismatches found while reading the legacy files.
They are the reason the legacy scripts are migrated rather than patched in place.

| # | Legacy file(s) | Mismatch with the new design |
| --- | --- | --- |
| L1 | `scripts/configure-case.sh` | Accepts only `A–E`; Case A requires "no runtime tool" and Case B requires Calico; there is no representation of the 2×3 grid. |
| L2 | `scripts/run-network-tests.sh` | `EXPECT_CROSS_TENANT` defaults to `blocked` (wrong for `base`, `falco`, `tetragon` where NetworkPolicy is off); treats any `wget` failure as "blocked" without separating DNS, Service, endpoint, or application failure; only tests tenant-to-tenant, not the in-tenant measurement paths. |
| L3 | `scripts/run-runtime-probe.sh` | One benign `python -c print(...)` probe per invocation; no nonce, no rate, no ground truth, no matching. |
| L4 | `scripts/capture-runtime-logs.sh` | Free-text logs with `--since=15m`; no JSON schema, no window boundaries, no attribution rules. |
| L5 | `scripts/collect-snapshot.sh` | Takes `CASE_ID` in `A–E`; writes under `results/`; `kubectl top` snapshot only; does not record `spec.nodeName`, pod IP, Service endpoints, Helm values, `helm template`, chrony offsets, or CPU governor. |
| L6 | `scripts/run-wrk.sh`, `scripts/run-iperf3.sh` | Legacy measurement tools; Fortio is the HTTP instrument, and throughput/loss (`iperf3`) is not an outcome. |
| L7 | `scripts/apply-network-policies.sh` | Apply-only; no removal path; no idempotent reconcile contract. |
| L8 | `scripts/deploy-tenants.sh` + `manifests/workloads/tenant-workloads.yaml` | A single `web` Deployment per namespace, no `web-w1`/`web-w2`, no `fortio-client`, no `probe-generator`, no `nodeSelector` placement. |
| L9 | `manifests/runtime/tetragon-exec-observe.yaml` | No selector: emits every `execve` on the node, not the matched research scope. |
| L10 | `manifests/runtime/tetragon-block-python.example.yaml` | Enforcement (`Sigkill`) — explicitly excluded by the design. |
| L11 | `runtime/falco-values.yaml` | Keeps the default ruleset loaded and a broad rule (any `python*` in any container); not the matched-scope research ruleset; output not configured as JSON. |
| L12 | `manifests/calico-installation.yaml`, `scripts/install-calico.sh`, `scripts/install-cilium.sh` (Calico guard), `scripts/init-control-plane.sh` (`cilium|calico`), `.env.example` (`CALICO_VERSION`) | Calico is out of scope. |
| L13 | `scripts/run-runtime-probe.sh` + `manifests/workloads/runtime-tester.yaml` | Replaced by `probe-generator` (in-cluster generator, open-loop schedule, JSONL emission log). |
| L14 | `data/measurements-template.csv`, `data/experiment-metadata-template.csv` | Legacy columns (`throughput_mbps`, `packet_loss_percent`, `detection_tp/fp/fn/tn`, `blocked_attempts`, `repetition`) do not match protocol §12.2. |
| L15 | `analysis/summarize.py` | Computes per-group means/medians of legacy columns; no p95 extraction, no interaction, no bootstrap, no randomization test, no Holm, no gate handling. |
| L16 | `docs/experiment-matrix.md` | A–E matrix and contrasts; superseded by `experiments/matrix.yaml` and `docs/research-design.md` §5. |
| L17 | `.gitignore` | Ignores `/results/` only; does not ignore `data/raw`, `data/processed`, `data/metadata` artifacts. |
| L18 | `assets/kubernetes-security-architecture.svg` | Depicts the legacy A–E architecture; not referenced by the new README. |

---

## 3. Final migration table (file by file)

Decisions: **KEEP** (retain, at most cosmetic changes), **EXTEND** (retain and add
capabilities), **REWRITE** (same responsibility, new logic for the 2×3 design),
**REPLACE** (delete old file, new file takes over its responsibility), **DELETE**
(remove from the active tree; recoverable from tag `v0.1.0-scaffold`).
No file is deleted without a row in this table.

### 3.1 Root

| Legacy file | Decision | Target | Notes |
| --- | --- | --- | --- |
| `README.md` | KEEP + status/layout update | `README.md` | The published design README stays authoritative; Phase 2 updates the status table and repository layout as parts land (F9, F2). |
| `LICENSE` | KEEP | `LICENSE` | Unchanged. |
| `.gitignore` | REWRITE | `.gitignore` | Ignore generated data (`data/raw/`, `data/processed/`, `data/metadata/`), keep templates tracked, `results/` removed. |
| `.env.example` | REWRITE | `.env.example` | Remove `CALICO_VERSION`, `RESULTS_DIR`; add `DATA_DIR="data"`; keep pinned Cilium/Falco/Tetragon chart versions; add pinned workload image tags. |
| `.gitattributes` | NEW | `.gitattributes` | Force LF for `*.sh` and `*.py` so `scripts/run-experiment.sh` stays runnable from Windows checkouts with `core.autocrlf=true`. |
| `assets/kubernetes-security-architecture.svg` | DELETE | — | Depicts retired A–E; not referenced by the new README; new diagram produced at publication time. |

### 3.2 Documentation and experiments

| Legacy file | Decision | Target | Notes |
| --- | --- | --- | --- |
| `docs/experiment-matrix.md` | DELETE | `experiments/matrix.yaml`, `docs/research-design.md` §5 | Superseded; the YAML is the single source of truth. |
| `experiments/matrix.yaml` | KEEP | same | Published design; not edited in Phase 2. |
| `docs/research-design.md`, `docs/experimental-protocol.md`, `docs/preregistration.md` | KEEP | same | Authoritative; only status/version lines change when the design is actually revised (recorded in `docs/deviations.md` after v1 freeze). |

### 3.3 Scripts

| Legacy file | Decision | Target | Notes |
| --- | --- | --- | --- |
| `scripts/lib.sh` | REWRITE | `scripts/lib.sh` | `DATA_DIR` replaces `RESULTS_DIR`; drop Calico defaults; keep `log/die/need/require_cluster`; add shared helpers used by the migrated scripts. |
| `scripts/init-control-plane.sh` | REWRITE | `scripts/init-control-plane.sh` | Cilium only; no CNI argument; control-plane taint kept. |
| `scripts/install-cilium.sh` | KEEP + minor | `scripts/install-cilium.sh` | Already matches protocol §1.2 chart settings; keep Calico-absence guard. |
| `scripts/install-calico.sh` | DELETE | — | Calico excluded (L12). |
| `scripts/install-falco.sh` | REWRITE | `scripts/install-falco.sh` | No "case D" wording; refuses if Tetragon present; installs the matched-scope values file; observation only. |
| `scripts/install-tetragon.sh` | REWRITE | `scripts/install-tetragon.sh` | No "case E" wording; refuses if Falco present; installs the matched-scope TracingPolicy (observation only). |
| `scripts/print-join-command.sh` | KEEP | same | Unchanged. |
| `scripts/print-versions.sh` | REWRITE | `scripts/print-versions.sh` | Drop Calico; record actual chart versions; usable by snapshot/setup. |
| `scripts/validate-cluster.sh` | REWRITE | `scripts/validate-cluster.sh` | Cilium-only cluster sanity check (nodes Ready, Cilium healthy, no Calico, CoreDNS); feeds G1/G6 evidence. |
| `scripts/configure-case.sh` | REWRITE | `scripts/configure-case.sh` | Contract per protocol §13.3: accepts only the six authoritative IDs, rejects letters/unknown IDs; idempotently reconciles NetworkPolicy objects and runtime-tool release; verifies the other tool is absent. |
| `scripts/deploy-tenants.sh` | REWRITE | `scripts/deploy-tenants.sh` | Deploys `web-w1`, `web-w2`, `fortio-client`, `probe-generator`, `tenant-b`/`tenant-c` web + `test-client`, and waits for readiness. |
| `scripts/apply-network-policies.sh` | REWRITE | `scripts/apply-network-policies.sh` | Gains `apply`/`remove` modes (default `apply`); used by `configure-case.sh`. |
| `scripts/run-network-tests.sh` | REWRITE | `scripts/run-network-tests.sh` | Becomes the G2 connectivity probe: explicit probe matrix, separates DNS failure, Service/endpoint failure, and connection refusal; writes structured JSON evidence. Not an HTTP p95 measurement. |
| `scripts/run-wrk.sh` | DELETE | Fortio (via orchestrator) | Legacy load tool (L6). |
| `scripts/run-iperf3.sh` | DELETE | — | Throughput is not an outcome (L6). |
| `scripts/run-runtime-probe.sh` | DELETE | `probe-generator` + orchestrator validity probes | Replaced (L3, L13). |
| `scripts/capture-runtime-logs.sh` | REWRITE | `scripts/capture-runtime-logs.sh` | Collect JSON output after a window closes, within explicit `--since-time`/`--until-time`; no A–E arguments. |
| `scripts/collect-snapshot.sh` | EXTEND | `scripts/collect-snapshot.sh` | Kept and extended per protocol §11.4: placement fields (`nodeName`, `podIP`, `imageID`, `startTime`, `restartCount`), Service endpoints, Helm values and rendered templates, chrony offsets, CPU governor, MTU, orchestrator version, git commit; writes into the run's `snapshot/` directory. |
| `scripts/run-experiment.sh` | NEW | `scripts/run-experiment.sh` | Official single entry point (protocol §13.1); bash wrapper around `python -m bench`. |

### 3.4 Manifests and runtime configuration

| Legacy path | Decision | Target | Notes |
| --- | --- | --- | --- |
| `manifests/calico-installation.yaml` | DELETE | — | Calico excluded. |
| `manifests/networkpolicy/namespaces.yaml` | KEEP | same | `tenant-a`, `tenant-b`, `tenant-c` unchanged. |
| `manifests/networkpolicy/default-deny.yaml` | KEEP | same | Standard NetworkPolicy set, unchanged. |
| `manifests/networkpolicy/allow-dns.yaml` | KEEP | same | Standard NetworkPolicy set, unchanged. |
| `manifests/networkpolicy/allow-same-tenant.yaml` | KEEP | same | Standard NetworkPolicy set, unchanged. |
| `manifests/workloads/tenant-workloads.yaml` | REWRITE | `manifests/workloads/tenant-workloads.yaml` | `web-w1` on `worker-1`, `web-w2` on `worker-2`, one Service each, tenant-b/c web + `test-client` (node fixed in v1, F4). |
| `manifests/workloads/runtime-tester.yaml` | DELETE | `manifests/workloads/probe-generator.yaml` (new) | Replaced. |
| `manifests/workloads/fortio-client.yaml` | NEW | same | Fortio client pinned to `worker-1`; image and resources frozen in v1. |
| `manifests/workloads/probe-generator.yaml` | NEW | same | Generator pod pinned to `worker-1`; mounts the generator program from `workloads/probe-generator/`. |
| `manifests/runtime/tetragon-exec-observe.yaml` | REWRITE | same | Selector matches `/usr/local/bin/python` only; no `matchActions` (default observe/Post); observation only. |
| `manifests/runtime/tetragon-block-python.example.yaml` | DELETE | — | Enforcement excluded (L10); preserved in tag `v0.1.0-scaffold`. |
| `runtime/falco-values.yaml` | REWRITE | same | `modern_ebpf`; JSON output; default ruleset not loaded; single research rule scoped to `/usr/local/bin/python`; no response actions. |

### 3.5 Analysis and data

| Legacy path | Decision | Target | Notes |
| --- | --- | --- | --- |
| `analysis/summarize.py` | REPLACE | `analysis/analyze.py` | Interaction estimands, BCa bootstrap, randomization test, Holm, decision rule; implemented in `bench/stats.py`. |
| `analysis/detection_parser.py` | NEW | same | Falco/Tetragon JSON parsing, nonce matching, latency/loss/FP; implemented in `bench/detections.py`. |
| `data/experiment-metadata-template.csv` | REWRITE | `data/templates/experiment-metadata-template.csv` | New run/snapshot metadata fields (protocol §11.4/§12.2). |
| `data/measurements-template.csv` | REWRITE | `data/templates/windows-template.csv` | Protocol §12.2 `windows.csv` draft columns. |
| `data/templates/*` (other) | NEW | `data/templates/` | Templates for `events.csv`, `detections.jsonl`, `block.json`, `run.json`; JSON schema files in `schemas/`. |
| `monitoring/` | NEW | `monitoring/` | Prometheus + node_exporter + cAdvisor configuration (Phase 2.4). |

### 3.6 Retained / deleted summary

- **Deleted (10):** `assets/kubernetes-security-architecture.svg`, `docs/experiment-matrix.md`, `scripts/install-calico.sh`, `scripts/run-wrk.sh`, `scripts/run-iperf3.sh`, `scripts/run-runtime-probe.sh`, `manifests/calico-installation.yaml`, `manifests/workloads/runtime-tester.yaml`, `manifests/runtime/tetragon-block-python.example.yaml`; `analysis/summarize.py` is replaced by `analysis/analyze.py`.
- **Kept unchanged:** `LICENSE`, `experiments/matrix.yaml`, the three design documents, the three NetworkPolicy manifests, `namespaces.yaml`, `print-join-command.sh`, `install-cilium.sh` (minor).
- **Kept and extended:** `scripts/collect-snapshot.sh`.
- **Rewritten/new:** everything else listed above.

All deleted files remain available at tag `v0.1.0-scaffold`
(`git show v0.1.0-scaffold:<path>`).

---

## 4. Phase 2 execution plan

| Step | Scope | Exit criterion | Status |
| --- | --- | --- | --- |
| **P2.0** | Design reconciliation: consistency review, migration table, this document | Review recorded; open items listed for v1 | **Done** (this document) |
| **P2.1** | Core harness package `bench/`: matrix loader, block design, data layout, Fortio parser, generator/detection parsers, estimands and inference, CLI wrapper `scripts/run-experiment.sh`; unit tests | Tests pass; `validate`, `plan-block`, `status` work without a cluster; analysis reproduces the prereg formulas on synthetic inputs | **Done** (PR #2; 82 unit tests pass) |
| **P2.2** | Cluster adapters and per-run state machine (`run-block`, retries, `run.json`/`block.json`, gates G1–G6 wiring) | Dry-run state machine tests pass; gate evaluation covered by unit tests; execution path requires a live cluster (not yet exercised) | **Done** (PR #3; 271 offline tests pass incl. 166 tests across `test_settings`/`test_gates`/`test_prometheus`/`test_runner`/`test_cluster` and 23 new CLI execution tests; live cluster path deferred to P2.3/P2.4) |
| **P2.3** | Environment and workload validation: Cilium-only setup, manifests, `configure-case.sh`, new workloads, runtime matched-scope config, G1/G2/G6/G3 probes | On a live testbed: `base` and `np` reconcile; all six cases pass G1/G2/G6; runtime cases pass G3 | **Implemented** (PR #4; offline tests pass; live-testbed validation pending — no live cluster available) |
| **P2.4** | Measurement pipeline: Fortio windows, generator, Prometheus queries, snapshot collector, collection and parsing into `data/raw`; monitoring stack; offline export to `data/processed` | On a live testbed: one full run of each case produces complete raw artifacts and valid `run.json` | **Implemented** (PR #5; offline tests pass; raw `metrics.json` + supporting stability queries + `bench/export.py` export included; live-testbed validation pending — no live cluster available) |
| **P2.5** | Calibration/parity tooling: QPS ladder (`calibrate-qps`), parity test (`parity-test`), sweep runner | Ladder and parity commands run end-to-end on `base`/runtime cases; parity yields exactly one attributed record per probe | **Implemented** (PR #6; offline tests pass; sweep runner reviewed and already covered since P2.2; live-testbed validation pending — no live cluster available) |
| **P2.6** | Pre-pilot review: reproducibility check, schema validation, documentation updates | User approval before any pilot block | **Review complete** (PR #7; awaiting user approval) |

### 4.1 Acceptance criteria before moving to the pilot

1. No script, manifest, or data file uses legacy letters A–F as case IDs.
2. Calico does not appear in any active execution path.
3. Only the six authoritative case IDs are accepted by `configure-case.sh` and the orchestrator.
4. Falco and Tetragon never run together in one case; `configure-case.sh` enforces exclusivity.
5. No enforcement action is configured for either runtime tool.
6. `scripts/run-experiment.sh` is the official single entry point.
7. Confirmatory execution requires a complete block with a frozen even `N`; single-case execution is limited to calibration/parity.
8. Every run is traceable to a block, a case, an attempt, and metadata.
9. Invalid runs are archived with failed gates and reasons; never treated as outliers.
10. `scripts/collect-snapshot.sh` is retained and extended.
11. No fabricated data, results, or unexecuted measurements are committed.

### 4.2 Items to freeze in pre-registration v1 (opened by this review)

- Explicit G2 probe matrix (F3).
- Node placement for tenant-b / tenant-c pods (F4).
- Operational retry wording: 1 initial attempt + 2 retries = at most 3 attempts per case per block (F6).
- Exact within-block randomization test (F7).
- Closed subcommand list including the non-mutating helpers (F11).
- Exact Falco values, Tetragon TracingPolicy, and output collection mechanism (protocol §7.1).
- Pinned image digests, Fortio version and flags, Prometheus scrape interval and PromQL.
- Monitoring stack pins and topology: `prom/prometheus:v3.5.0` on `cp-1` (host network, 1 s scrape interval, 900 ms timeout, 15 d retention) and `prom/node-exporter:v1.9.1` DaemonSet; kubelet cAdvisor scrape path `/metrics/cadvisor` with node-role and node-name relabeling; exporter/operator pods excluded from agent-usage queries.
- Exact PromQL for the window and supporting queries: the 10 window keys and the 8 supporting stability keys (node CPU steal on `worker-1`/`worker-2`, Prometheus and node_exporter CPU/memory, control-plane CPU/memory). Supporting metrics are stability diagnostics only and are never attributed to Falco or Tetragon.
- Raw-to-processed export mapping: raw directory discovery and order, `windows.csv` (exact protocol §12.2 35-column header), `events.csv` (14 columns), `detections.jsonl` (9 fields), Fortio field extraction, generator emission parsing, detection matching/nonce/latency rules, and failure-on-corrupt-raw-input behavior.
- Calibration inputs and parity session constants: the explicit QPS ladder levels and `C_inter`/`C_intra` per topology passed to `calibrate-qps`, plus the 100-probe / 1 s parity session (`PARITY_PROBE_COUNT`, `PARITY_INTERVAL_S`).

### 4.3 P2.2 implementation record (candidate constants and contracts)

Implemented in PR #3: `bench/settings.py` (manifest + matrix resolution),
`bench/gates.py` (pure G1–G6 evaluators), `bench/prometheus.py` (Prometheus
client and PromQL builders), `bench/runner.py` (per-run state machine,
retries, archival, resume, block execution), `bench/cluster.py`
(`ClusterBackend`), and execution wiring in `bench/cli.py`. All values below
are **candidates** frozen in preregistration v1.

#### Candidate operational constants (`bench/cluster.py`, `bench/settings.py`)

| Constant | Value | Note |
| --- | --- | --- |
| Fortio image | `fortio/fortio:1.77.0` | env override `FORTIO_IMAGE` |
| Fortio Job placement | `worker-1`, label `app=fortio-client` | per-window warm-up + measurement Jobs |
| Probe-generator URL | `http://probe-generator.tenant-a.svc.cluster.local:8080` | env override `PROBE_GENERATOR_URL` |
| Prometheus URL | `http://cp-1:9090` | env override `PROMETHEUS_URL` |
| chrony source | `ssh <node> chronyc tracking` | env override `CHRONY_SSH_USER`; offset parsed to ms |
| `DETECTION_SETTLE_SECONDS` | `1.0` s | wait after measurement before collecting tool logs |
| `PROMETHEUS_INGEST_WAIT_SECONDS` | `2.5` s | wait before window metric queries |
| `POD_START_TIMEOUT_SECONDS` | `120` s | Fortio / generator pod start wait |
| `JOB_GRACE_SECONDS` | `120` s | Fortio Job completion grace |
| `VALIDITY_GRACE_SECONDS` | `60` s | validity-probe log grace |
| `GENERATOR_IDLE_TIMEOUT_SECONDS` | `30` s | wait for generator to become idle |
| `GENERATOR_POLL_SECONDS` | `0.5` s | generator `/status` poll interval |
| `QUIESCENCE_POLL_SECONDS` | `5` s | quiescence sampling interval |
| Quiescence tolerances | `0.10` CPU cores, `32` MiB memory, `5` pct | drift beyond any tolerance (or missing baseline) → not stabilized |
| Retry policy | `max_attempts = 3` (1 initial + 2 retries), backoff `30` s | failed attempts archived under `attempts/attempt-<nn>/` |
| Cooldown after run | `30` s | backend failure during cooldown is recorded as a warning, not fatal |

#### Generator HTTP and log contract (implemented in P2.3)

- `POST /run`: stream mode `{"mode":"stream","run_id","block_id","case_id","window_id","topology","rate"}`; validity mode `{"mode":"validity","run_id","count","interval_s"}`. Warm-up uses the same `window_id` with suffix `-warmup`.
- `POST /stop` returns the generator to idle; `GET /status` returns `{"state","mode","done"}` and must switch state **before** responding to `/run`; `GET /healthz` is the liveness endpoint.
- Logs are read after the window closes via `kubectl exec` from the `probe-generator` pod: `/var/log/probe-generator/stream-<run_id>-<window_id>.jsonl` and `validity-<run_id>.jsonl`.

#### Gate/observation details

- Detection-agent health and runtime logs exclude supporting operator pods by the `{tool}-operator-` name prefix even when they carry the tool label.
- `parse_networkpolicies` records only the three tenant namespaces (`tenant-a`, `tenant-b`, `tenant-c`); objects in other namespaces (e.g. `kube-system`) are ignored.
- Missing evidence is always a gate failure; `wait_quiescence` reports `stabilized: false` when the baseline sample is missing or drift exceeds tolerance.

#### CLI execution behavior

- Exit codes: `0` success, `1` execution failure, `2` usage/configuration error, `3` cluster/runtime service unavailable.
- `run-block`: pilot requires `--window-order` or `--blocks` (index within batch); confirmatory requires an even `--blocks N >= 2`, rejects `--window-order`, `--master-seed`, and all load overrides (`--qps-inter`, `--qps-intra`, `--c-inter`, `--c-intra`, `--r-ref`) with exit `2`, uses the frozen manifest seed/loads and derives counterbalanced window orders from the seeded batch assignment.
- `run-pilot`: `--blocks` 3–5 (default 3), pilot seeds/overrides allowed, orders derived per block via `assign_window_orders`.
- `run-confirmatory`: even `--blocks N >= 2`, frozen manifest required; hidden `--window-order` option exists only to produce an explicit usage error.
- `run-sweep-block`: accepts only inter-node load flags (`--qps-inter`, `--c-inter`, `--r-ref`) and a seed; sweep window duration `T(r) = max(measurement_seconds, ceil(sweep_min_events / r))`.
- Output is JSON `{"command","kind","data_root","status","preflight","blocks"}`; exit `0` only when every invoked block completed, and the batch stops after the first non-completed block. `RunnerError`/`BackendError`/`OSError` during the block loop → exit `1`; `BackendUnavailable` from the backend factory or `preflight()` → message on stderr ("no experiment was executed"), exit `3`, no data directory created; other `BackendError`/`OSError` from the factory or `preflight()` → exit `1`. `backend.close()` runs in `finally`.
- `calibrate-qps --topology inter|intra --connections C --ladder ...` and `parity-test --case <runtime case>` execute the P2.5 sessions (§4.6); they print a JSON summary (`command`, `kind`, `data_root`, `status`, `preflight`, `session_id`, `session_dir`, `report`, `passed`, plus `topology`/`case_id`), exit `0` only on a passing session and `1` on a failed session. `parity-test` without a runtime case exits `2`.

### 4.4 P2.3 implementation record (candidate manifests, scripts, generator)

Implemented in PR #4: Cilium-only setup scripts, tenant/probe-generator/Fortio
manifests, matched-scope runtime configuration, case reconciliation, G2
connectivity probes, runtime log capture, the extended snapshot collector,
data templates, and legacy deletions. All values below are **candidates**
frozen in pre-registration v1. No live Kubernetes cluster was available, so
the live testbed path is implemented but not yet exercised.

#### Runtime configuration

- Falco chart `9.2.2` (`runtime/falco-values.yaml`): `modern_ebpf` driver; `falco.rules_files: ["/etc/falco/rules.d"]` (the chart mounts `customRules` there; the plural key is required by Falco >= 0.38); JSON output with JSON fields/tags, unbuffered, ISO-8601 timestamps; stdout only (syslog/file/http/program outputs disabled); webserver enabled; `falcoctl.artifact.install.enabled=false` and `falcoctl.artifact.follow.enabled=false`; `falcosidekick.enabled=false`; `responseActions.enabled=false`. Single custom rule `Research Python Runtime Probe` (matches `bench.detections.DEFAULT_FALCO_RULE`): `evt.type = execve and evt.dir = < and proc.exepath = "/usr/local/bin/python" and container`, output includes `%proc.cmdline`. Chart 9.2.2 rejects `falco.grpc`/`falco.grpc_output` (removed keys); they are intentionally absent.
- Tetragon chart `1.8.0` policy `manifests/runtime/tetragon-exec-observe.yaml`: `TracingPolicy` name `research-python-exec-observe` (matches `bench.detections.DEFAULT_TETRAGON_POLICY` and G6); kprobe `sys_execve` with `syscall: true`, selector `matchArgs` index 0 `Equal` `/usr/local/bin/python`, no `matchActions` (Post/observe only, never blocks). Live-test caveat: verify whether a kprobe on `sys_execve` emits `process_kprobe` with caller attribution versus `process_exec` with target `process.binary`/`process.arguments` as expected by `parse_tetragon_line`; if attribution differs, adjust the hook/policy before the pilot and record the frozen choice.
- `scripts/install-falco.sh` and `scripts/install-tetragon.sh` require Cilium and refuse to install when the other runtime tool is present; the Tetragon installer waits for `tracingpolicies.cilium.io`, deletes non-research policies, and applies the observation-only policy.
- `scripts/init-control-plane.sh` accepts no CNI argument (Cilium only) and keeps the control-plane taint; `scripts/install-cilium.sh` keeps the pinned Cilium settings, rejects Calico, and disables Hubble (core, relay, UI).

#### Manifests and workloads

- `manifests/workloads/tenant-workloads.yaml`: 6 Deployments and 4 Services matching `PLACEMENT_PLAN`/`EXPECTED_DEPLOYMENTS`/`EXPECTED_SERVICES` minus the separately deployed generator: tenant-a `web-w1` (`worker-1`), `web-w2` (`worker-2`); tenant-b/c `web` and `test-client` (`worker-2`); pinned images `nginx:1.27.5-alpine`, `busybox:1.36.1`; `strategy: Recreate`; readiness probes; tenant-a has no `test-client`.
- `manifests/workloads/probe-generator.yaml` + `manifests/workloads/probe-generator/probe_generator.py`: Deployment `probe-generator` in `tenant-a` on `worker-1` and Service port 8080; image `python:3.13-slim`; requests 250m/128Mi, limits 2 CPU/512Mi; code ConfigMap `probe-generator-code` mounted read-only at `/opt/probe-generator`; `emptyDir` at `/var/log/probe-generator`; env `POD_NAME`/`POD_IP`/`NODE_NAME`; readiness `/healthz`; **no liveness probe** (a restart during a window would invalidate it); `strategy: Recreate`.
- `manifests/workloads/fortio-client.yaml`: template only (never applied by scripts); records namespace `tenant-a`, label `app=fortio-client`, node `worker-1`, container `fortio`, pinned image `fortio/fortio:1.77.0`, requests 250m/128Mi, limits 2 CPU/1Gi, matching `bench.cluster.build_fortio_job_manifest()`.
- `scripts/deploy-tenants.sh` applies namespaces, creates the generator ConfigMap from the source, applies the workload manifests, and waits for all seven Deployments; it does not apply the Fortio template.
- `scripts/apply-network-policies.sh apply|remove`: `apply` verifies CoreDNS `k8s-app=kube-dns`, applies the three standard policy manifests, and removes unexpected NetworkPolicies from the tenant namespaces; `remove` deletes all NetworkPolicies in the tenant namespaces.
- `scripts/configure-case.sh <case_id>` validates the six descriptive IDs, explicitly rejects legacy letters, requires Cilium and rejects Calico; reconciles NetworkPolicies and uninstalls the non-desired runtime tool before installing the desired one; verifies final runtime exclusivity, the exact NetworkPolicy set in every tenant namespace, and the exact TracingPolicy set.

#### G2 probes, runtime logs, snapshot

- `scripts/run-network-tests.sh --case-id <case_id> --out <json>` implements the candidate G2 probe matrix kept in sync with `bench.gates.G2_PROBES` and `G2_DNS_CLIENTS`: in-tenant `fortio-client -> web-w1`, `fortio-client -> web-w2`, tenant-b/c `test-client -> web` always allowed; cross-tenant tenant-b/c `test-client -> web-w2` expected blocked when `network_policy=on` (allowed when `off`); DNS resolution via `nslookup` from `tenant-a/fortio-client`, `tenant-b/test-client`, `tenant-c/test-client`. The tenant-a logical `fortio-client` source is an ephemeral busybox probe pod pinned to `worker-1` created and deleted by the script; tenant-b/c use the long-lived `test-client` Deployments. Service endpoints are prechecked; HTTP outcomes are classified as `allowed`, `blocked`, `connection_refused`, `timeout`, `dns_failure`, `service_unavailable`, or `error`. The script exits 0 whenever evidence is written (the gate evaluates the pattern) and non-zero only for usage or cluster inability. Evidence JSON: `case_id`, `network_policy`, `captured_at_ns`, `service_endpoints`, `probes`, `dns`.
- `scripts/capture-runtime-logs.sh --tool falco|tetragon --out <file> --since-time <RFC3339|epoch-ns> --until-time <RFC3339|epoch-ns> [--meta <file>]` collects logs after the window closes with `kubectl logs --since-time`, from running/terminated containers, skipping `{tool}-operator-` pods; lines are parsed with `bench.detections.parse_falco_line`/`parse_tetragon_line`, filtered to the inclusive `[since, until]` interval, sorted by timestamp, and written as pure JSONL (meta JSON optional).
- `scripts/collect-snapshot.sh --out <dir> --run-id <id> --case-id <case_id>` extends the legacy snapshot collector: `metadata.json` (run/case IDs, capture/finish times, host/kernel/OS, git commit/dirty, `bench.__version__` = `0.3.0-dev`, kubectl/helm versions), `nodes.json`, `pods.json`, `deployments.json`, `endpoints.json`, `placement.tsv`/`placement.json` (`nodeName`, `podIP`, `imageID`, `containerID`, `startTime`, `restartCount` plus namespace/pod/app/phase/container/image), `networkpolicies.yaml`, `helm-releases.json`/`.txt`, per-release best-effort `helm get values` and `helm get manifest` under `helm/`, `chrony.json` (parsed via `bench.cluster.parse_chrony_tracking`), `cpu.json` (governor, turbo, vulnerabilities), `mtu.json`, `nodes-top.txt`, `pods-top.txt`, `events.txt`, per-node YAML, and `print-versions.txt`.
- `scripts/print-versions.sh` records actual Helm releases (`helm list -A`), configured Cilium/Falco/Tetragon versions, and pinned nginx/busybox/python/Fortio images; `scripts/validate-cluster.sh` checks `cp-1`/`worker-1`/`worker-2` Ready, Cilium DaemonSet fully ready, CoreDNS present, and no Calico.

#### Probe generator service

- `ThreadingHTTPServer` on port 8080; states `idle`/`streaming`/`validity`/`stopping`/`done`; state switches under lock **before** `/run` responds; busy -> HTTP 409; invalid payload -> HTTP 400; `/healthz`; `/status` returns `ok`, `state`, `mode`, `done`, `run_id`, `window_id`, `counts`, `node`, `pod_ip`.
- Stream mode: open-loop absolute schedule `t_k = t0 + k/r` (monotonic anchor, wall epoch for `scheduled_ns`), `seq` starts at 1, nonce `evt-<run_id>-<window_id>-<seq>`, bounded worker pool (default 64) and queue (default 256); each emission waits for `[python_bin, "-c", "pass", nonce]`; skipped/failed emissions carry `reason`; ordered append JSONL log `stream-<run_id>-<window_id>.jsonl`.
- Validity mode: `count` emissions spaced by `interval_s`, nonce `valid-<run_id>-<seq>`, `block_id=""`, `case_id=""`, `window_id="validity"`, `topology="validity"`, log `validity-<run_id>.jsonl`; completes in state `done`.
- JSONL fields: `run_id`, `block_id`, `case_id`, `window_id`, `topology`, `seq`, `nonce`, `target_rate`, `scheduled_ns`, `emit_before_ns`, `emit_after_ns`, `node`, `pod_ip`, `status` (+ `reason`).
- Identifiers match `^[A-Za-z0-9][A-Za-z0-9._-]*$` (max 128); default interpreter is `/usr/local/bin/python` when present else `sys.executable` (env override `PROBE_GENERATOR_PYTHON_BIN`); env configuration `PROBE_GENERATOR_HOST`/`PORT`/`LOG_DIR`/`MAX_WORKERS`/`QUEUE_SIZE`, `NODE_NAME`, `POD_IP`, `POD_NAME`.
- `/stop`: streaming/validity -> `stopping`; the controller drains the queue, joins workers, closes the log, and returns to `idle`; done/idle normalize to `idle`.

#### Legacy removals (recoverable from `v0.1.0-scaffold`)

`assets/kubernetes-security-architecture.svg`, `docs/experiment-matrix.md`, `scripts/install-calico.sh`, `scripts/run-wrk.sh`, `scripts/run-iperf3.sh`, `scripts/run-runtime-probe.sh`, `manifests/calico-installation.yaml`, `manifests/workloads/runtime-tester.yaml`, `manifests/runtime/tetragon-block-python.example.yaml`, `analysis/summarize.py`, `data/experiment-metadata-template.csv`, `data/measurements-template.csv`.

Replaced by `data/templates/experiment-metadata-template.csv` and `data/templates/windows-template.csv` (exact protocol §12.2 `windows.csv` header); `.env.example` uses `DATA_DIR="data"` and pinned image tags with no `CALICO_VERSION`/`RESULTS_DIR`; `.gitignore` ignores `data/raw/`, `data/processed/`, `data/metadata/` and tracks `data/templates/`. `.gitattributes` forces LF for `*.sh`, `*.py`, `*.yaml`, `*.csv`.

#### Offline verification

- `tests/test_scripts_manifests.py` (24 tests): `bash -n` for every script when bash is available, LF line endings, YAML parsing, matrix-to-shell case factors, G2 probe/DNS matrix sync with `bench.gates`, workload placement/service/image/name sync with `bench.settings`, Fortio template sync with `bench.cluster`, Falco/Tetragon observation-only safety and scope, script CLI contracts, env/gitignore/templates, README and this document.
- `tests/test_probe_generator.py` (7 tests): ephemeral server on port 0 with the current interpreter and a temporary log dir; `/healthz`, `/status`, 404, stream start/immediate state/busy 409/stop/ordered JSONL/nonces/fields, invalid payload 400s, validity completion and log fields, validity stop midway, `/stop` normalization, env configuration validation.
- Full suite: **302 offline tests pass** (`python -m unittest discover -s tests`). Live cluster validation of `configure-case.sh`, G2 probes, snapshot collection, runtime log capture and the full window pipeline remains for P2.4/P2.5 on a live testbed. `calibrate-qps` and `parity-test` were still P2.5 stubs at that point (implemented in §4.6).

### 4.5 P2.4 implementation record (monitoring stack, raw metrics, offline export)

Implemented in PR #5: the monitoring stack under `monitoring/`, supporting
stability PromQL, per-window raw `metrics.json` capture, and the offline export
pipeline (`bench/export.py`, CLI `export`). All values below are **candidates**
frozen in pre-registration v1. No live Kubernetes cluster was available, so the
monitoring rollout, live scraping, and live window pipeline are implemented but
not yet exercised.

#### Monitoring stack (`monitoring/`, `scripts/install-monitoring.sh`)

- `monitoring/prometheus/prometheus.yml`: global `scrape_interval: 1s`, `scrape_timeout: 900ms`. Jobs: `prometheus` (static `127.0.0.1:9090`), `kubelet-cadvisor` (HTTPS `/metrics/cadvisor`, bearer token from `/var/run/secrets/kubernetes.io/serviceaccount/token`, `insecure_skip_verify: true`, node SD relabeling `instance` and `node` from `__meta_kubernetes_node_name`), and `node-exporter` (node SD with `__address__` rewritten to `${1}:9100`, plus `instance`/`node` labels).
- `monitoring/kubernetes/namespace.yaml` creates namespace `monitoring`. `rbac.yaml` defines ServiceAccount `prometheus`, ClusterRole `research-prometheus` (nodes get/list/watch, nodes/metrics get, nonResourceURLs `/metrics` get), and its ClusterRoleBinding.
- `monitoring/kubernetes/prometheus.yaml`: Deployment `prometheus` pinned to `cp-1` (control-plane tolerations, host network, `ClusterFirstWithHostNet`, `Recreate`), image `prom/prometheus:v3.5.0`, args `--config.file=/etc/prometheus/prometheus.yml`, `--storage.tsdb.path=/prometheus`, `--storage.tsdb.retention.time=15d`, `--web.listen-address=:9090`; requests 200m/256Mi, limits 1 CPU/1Gi; readiness `/-/ready`; ConfigMap `prometheus-config` mounted read-only plus emptyDir storage; Service port 9090.
- `monitoring/kubernetes/node-exporter.yaml`: DaemonSet `node-exporter` (toleration `Exists`, host network/PID, `ClusterFirstWithHostNet`), image `prom/node-exporter:v1.9.1`, host path mounts `/proc`, `/sys`, `/` read-only, port 9100, requests 20m/32Mi, limits 100m/128Mi.
- `scripts/install-monitoring.sh` applies namespace and RBAC, generates ConfigMap `prometheus-config` from `prometheus.yml` (`kubectl create configmap ... --dry-run=client -o yaml | kubectl apply -f -`), applies node-exporter and Prometheus, waits for both rollouts, and verifies the API proxy query `vector(1)` returns `"status":"success"`. `PROMETHEUS_IMAGE` and `NODE_EXPORTER_IMAGE` pins are kept in sync across `.env.example`, `scripts/lib.sh`, `scripts/print-versions.sh`, and the manifests. `monitoring/README.md` documents the stack.

#### Supporting PromQL (stability diagnostics only)

- `bench/prometheus.py` adds public builders and the 8-key `build_supporting_metric_queries(window_seconds)` map: `node_cpu_steal_pct_worker1`, `node_cpu_steal_pct_worker2`, `monitor_cpu_cores_prometheus`, `monitor_memory_mib_prometheus`, `monitor_cpu_cores_node_exporter`, `monitor_memory_mib_node_exporter`, `control_plane_cpu_cores`, `control_plane_memory_mib`. Monitoring components are identified by pod regexes under namespace `monitoring`; control-plane components by `kube-apiserver-*`, `etcd-*`, `kube-controller-manager-*`, `kube-scheduler-*` in `kube-system`.
- These supporting metrics are recorded only to diagnose cluster stability/headroom. They are **never attributed to Falco or Tetragon**, and the 10-key window query map remains unchanged.

#### Raw metrics and event-rate alignment (`bench/cluster.py`, `bench/runner.py`)

- `ClusterBackend._collect_supporting_metrics` runs after the window metric queries; `run_window` evidence includes `supporting_metrics` and `metrics_at_epoch`.
- For each window the runner writes raw `metrics.json` with: `run_id`, `block_id`, `case_id`, `window_id`, `topology`, `phase`, `attempt`, `measurement_seconds`, `started_at_ns`, `ended_at_ns`, `metrics_at_epoch`, `queries`, `metrics`, `supporting_queries`, `supporting_metrics`, `headroom`. `window.json` also carries `supporting_metrics`.
- `event_rate_achieved` is computed as emitted events divided by the nominal `measurement_seconds` (not elapsed wall time, and `None` when duration is non-positive), so G5 compares achieved event rate against the intended window length.

#### Offline export (`bench/export.py`, CLI `export`)

- Schemas: `WINDOWS_COLUMNS` is the exact 35-column protocol §12.2 header (identical to `data/templates/windows-template.csv`); `EVENTS_COLUMNS` has 14 columns; `DETECTIONS_FIELDS` has 9 fields.
- Raw discovery: `raw/blocks` then `raw/sweep`, only `block-*` directories containing `block.json`, then only `run-*` directories containing `run.json`; only runs with status `valid` or `invalid` are exported. Windows are emitted in `inter` then `intra` order; a missing `window.json` is skipped.
- Strictness: missing optional raw artifacts (`fortio.json`, `metrics.json`) leave the corresponding fields blank; corrupt or structurally invalid JSON in required raw artifacts raises `ExportError` with context (including line numbers for invalid generator JSONL records). `tool-events.jsonl` is parsed leniently (non-UTF-8 bytes replaced, non-JSON lines skipped, parse errors skipped). Missing `block.json` in a `block-*` directory, missing `block.json` index, or a non-object `metrics` mapping fails the export.
- Events come from generator emission records parsed with `parse_emission_line`; `events_emitted` counts emitted `evt-` records. Runtime `falco`/`tetragon` detections are parsed with `parse_falco_line`/`parse_tetragon_line` and matched to generator ground truth by nonce, `window_id`, `status == "emitted"`, and `emit_before_ns`; latency is `(ts - emit_before_ns) / 1e6` ms; `raw_ref` is the data-root-relative POSIX path plus `:line`. Detection summaries (`events_matched`, `event_loss_pct`, detection latency p50/p95, `fp_count`) are emitted only when the runtime tool and both generator/tool-event artifacts exist and window boundaries are present.
- Outputs are written atomically after deterministic sorting: `windows.csv`, `events.csv`, `detections.jsonl`. The CLI `export` subcommand is offline (`--out` relative to repo root, default `<data>/processed`), returns a JSON summary (`status`, `data_root`, `out`, `counts`, `files`), and exits 1 on `ExportError`/`OSError`. `scripts/run-experiment.sh` documents `export --out data/processed` in its header.

#### Offline verification

- `tests/test_export.py` (17 tests): schema vs `windows-template.csv`, full fixture with blocks, sweep, archived attempts, pending windows, in-progress/failed runs and orphan blocks, runtime Falco/Tetragon matching, missing/vs corrupt raw files, determinism/idempotency/read-only behavior, empty raw tree, and end-to-end Runner + FakeBackend export.
- `tests/test_cli.py` adds 4 offline export CLI tests (default processed path, custom relative output, corrupt `run.json` and invalid window JSON exit 1).
- `tests/test_prometheus.py`, `tests/test_cluster.py`, and `tests/test_runner.py` cover the supporting query map, the 31-query window sequence, raw `metrics.json` fields, and event-rate alignment; `tests/test_scripts_manifests.py` (27 tests) adds monitoring manifest/pin, installer contract, LF, and documentation checks.
- Full suite: **331 offline tests pass** (`python -m unittest discover -s tests`). Live cluster validation of monitoring rollout/scraping and the full window pipeline remains for a live testbed; `calibrate-qps` and `parity-test` were still P2.5 stubs at that point (implemented in §4.6).

### 4.6 P2.5 implementation record (calibration, parity, sweep review)

Implemented in PR #6: `bench/calibration.py` (QPS ladder session),
`bench/parity.py` (tagged-probe parity session), the shared per-window
collection helper `bench.runner.collect_window_artifacts`, public
`bench.settings.resolve_windows`/`resolve_thresholds`, session directory
helpers and `write_jsonl` in `bench/layout.py`, and the CLI wiring for
`calibrate-qps`/`parity-test`. The RQ4 sweep runner already existed from P2.2
(`plan_sweep_block`, `Runner.run_sweep_block`, `WindowSpec.phase="sweep"`,
`sweep_measurement_seconds`) and was reviewed again without changes. All values
below are **candidates** frozen in pre-registration v1.

#### Calibration session (`calibrate-qps --topology inter|intra --connections C --ladder ...`)

- Input: `--ladder` is an explicit comma-separated list of at least 8 positive, finite, strictly increasing QPS levels; `--connections` is a positive integer. The calibrated case is `qps_calibration.calibrated_case` (`base`), validated as the baseline (runtime none, NetworkPolicy off).
- Matrix values: factor `0.60`, HTTP error rate strictly `< 1%`, saturation-knee p95 ratio `<= 1.25`, replicate windows `3`, replicate p95 CV `<= 5%`, rounding to `10` RPS, worker-1 CPU `<= 80%`, Fortio CPU `<= 60%` of its limit with `0` throttled periods.
- Per level: one calibration window (warm-up 60 s + measurement 120 s, `phase="calibration"`, `window_id` = topology, generator at `R_ref = 10 exec/s`, `block_id` = session ID, unique `run_id = <session>-level-NN`). A level passes only when G4/G5 pass and every criterion passes; criteria are embedded in `window.json` and a failed criterion adds `"criteria"` to `failed_gates`.
- `QPS_max` is the highest level of the contiguous passing prefix; `wait_quiescence` runs between windows and a non-stabilized result fails the session. `QPS_max` is repeated 3 times; the replicate p95 CV uses the sample standard deviation (`ddof=1`) over the mean.
- `QPS = round_half_up(0.60 x QPS_max, 10)` (decimal half-up) and must be positive.
- Artifacts: `data/raw/calibration/cal-<topology>-<UTC stamp>/` (lowercase `YYYYMMDDTHHMMSSZ`, `-02` collision suffix) with `snapshot/cluster-state.json`, `ladder/level-NN/{window.json,metrics.json,fortio.json,generator.jsonl}`, `replicates/replicate-NN/...`, `calibration.json`, and `manifest-fragment.json` only on pass. The fragment contains `matrix_id`, `loads: {"QPS_<topology>": ..., "C_<topology>": ...}` and calibration metadata; the tool never edits the matrix or the manifest.

#### Parity session (`parity-test --case <runtime case>`)

- `--case` is required and must be one of the runtime cases; an omitted or non-runtime case exits `2` with a message mentioning "runtime case".
- Flow: reconcile case -> snapshot + G1/G2/G6 -> 100 validity probes at 1/s with no HTTP load -> archive `validity/validity.json`, `validity/generator.jsonl`, `validity/tool-events.jsonl` -> post state + G1/G6 -> `parity.json`.
- Strict evaluator: the tool must match the case runtime; the tool must be healthy with no errors; exactly 100 emitted records with 1-based seqs `1..100`, nonces `valid-<run_id>-<seq>`, emitted status and `emit_before_ns`; every expected nonce appears in exactly one in-scope tool record; no missing, duplicate, misattributed or unexpected `valid-<run_id>-` nonces; tool JSON is parsed with `bench.gates._parse_tool_events` and any parse error fails. Matching latencies are summarized (min/mean/p50/p95/max).
- Artifacts: `data/raw/parity/parity-<case>-<UTC stamp>/` with the before/after snapshot, validity archives, and `parity.json` (gates, artifact references, evaluation, status).

#### CLI behavior

- `calibrate-qps`/`parity-test` output: JSON `{"command","kind","data_root","status","preflight","session_id","session_dir","report","passed"}` plus `topology`/`case_id`; exit `0` only on a passing session, `1` on a failed session, `2` on usage/configuration errors, and `3` when the cluster or a runtime service is unavailable (no data directory created). Gate/parity failures print no stderr; the backend is closed in `finally`.

#### Offline verification

- `tests/test_calibration.py` (18 tests): ladder parsing, matrix defaults, baseline-case validation, half-up rounding, strict/inclusive criteria boundaries, knee rule, passing session artifacts, first failing level, pre-gate failure, backend error, quiescence failure, replicate CV failure, worker CPU criterion, session directory collisions, and JSONL writing.
- `tests/test_parity.py` (19 tests): runtime-case validation, session directory collisions, full attribution, Tetragon case, missing tool record/emission, 0-based seqs, duplicates, misattribution, unexpected nonces, parse errors, rejected emissions, tool health/identity, non-runtime case, passing session archive, pre-gate failure, mismatch, and backend error.
- `tests/test_cli.py` adds 9 calibration/parity CLI tests (session success, gate failure, backend error, preflight exit codes, argument validation, runtime-case requirement, parity mismatch) replacing the two P2.5 stub tests; the `tests/test_runner.py` validity fixture now numbers probes from 1 like the real generator.
- Full suite: **376 offline tests pass** (`python -m unittest discover -s tests`). Live cluster validation of calibration and parity sessions remains for a live testbed.

### 4.7 P2.6 pre-pilot review record

Review performed on `main` after PR #6. No benchmark data exists; no results or novelty claims are made.

#### Reproducibility

- Working tree clean; no generated data tracked (`data/` contains only `data/templates/*.csv`; `data/raw`, `data/processed`, `data/metadata` are gitignored and absent).
- Fresh `git clone` of `main`: **377 offline tests pass** (`python -m unittest discover -s tests`) with no cluster, network access, or untracked files.
- `python -m bench validate` accepts `experiments/matrix.yaml` (`v2-2x3`, 6 cases, 2 interactions, 7 secondary contrasts); `python -m bench status` on an empty data root is clean.
- Tag `v0.1.0-scaffold` still points at `69a0539` (retired scaffold recoverable).
- Requirements are Python >= 3.12 plus PyYAML (now stated in the README); `scripts/run-experiment.sh` probes both before running.

#### Schema validation

- `data/templates/windows-template.csv` equals the 35-column `bench.export.WINDOWS_COLUMNS` (tested); the 14-column `EVENTS_COLUMNS` and 9-field `DETECTIONS_FIELDS` equal protocol §12.2 exactly.
- `block.json` and `run.json` writers contain the protocol §12.2 draft fields (block identity, order, seeds, version, commit, start time, runs; run identity, attempt, status, failed gates, window order, placements, snapshot reference, timestamps) and are exercised by the runner tests.
- No separate `schemas/` tree exists: the draft schemas are encoded as code constants and dataclasses and validated by tests. Standalone JSON Schema files for `block.json`/`run.json` remain a pre-registration v1 item (§3.5 target partially deferred by this decision).
- Manifest schema is enforced by `bench.settings` when loads/seed/freeze values are required; no manifest exists yet (it is created during the pilot).

#### Documentation

- README status/measurement stack/layout, the migration-plan changelog/status/§4.3–§4.6, and the wrapper header reflect P2.1–P2.5; all relative links resolve; no results or novelty claims appear anywhere.
- `bench/__init__.py` module inventory now lists `bench.calibration`/`bench.parity`.
- Calibration sessions now copy each failing window's gate reasons into `calibration.json` (previously only the per-level records carried them).

#### Open items before the pilot

- Live testbed validation of case reconciliation, G2 probes, snapshot collection, monitoring scraping, runtime log capture, full windows, the calibration ladder, and the parity session (no live cluster in this environment).
- Tetragon live caveat (§4.4): confirm whether the `sys_execve` kprobe emits `process_kprobe` with caller attribution or `process_exec`; adjust the policy/parser before the pilot if needed.
- Protocol §13.2 lists `post_checks (G1, G4, G6)` while preregistration §3.8 defines G4 per measurement window (start and end). The runner follows the preregistration (G4 per window; G1/G6 as post checks); the wording is to be resolved in pre-registration v1.
- The explicit calibration ladder levels, `C_inter`/`C_intra`, and the frozen parity constants are recorded when calibration runs on the testbed.

#### Status

Review complete (PR #7); **awaiting user approval before any pilot block**.

### 4.8 Visual assets (architecture and measurement timeline)

Added in PR #8, after the P2.6 review:

- `assets/architecture.svg`: testbed topology following `bench.settings.PLACEMENT_PLAN` — `cp-1` (Prometheus, node_exporter DaemonSet), `worker-1` (`web-w1`, per-window `fortio-client`, `probe-generator`), `worker-2` (`web-w2`, tenant-b/c `web`/`test-client`), Cilium in every node box, and exactly one observation-only runtime tool. Arrows distinguish HTTP load (solid), runtime exec events (dashed), and metrics scrape (dash-dot).
- `assets/layered-security.svg`: layered view of the same design — workload layer, kernel eBPF layer (Cilium datapath with `NetworkPolicy: off | on`, and `Falco XOR Tetragon` consuming the same syscall stream), telemetry/evidence, then G1–G6 gates, offline export and the estimands. A 2×3 grid shows the six case IDs and a side panel separates what differs (NetworkPolicy, runtime observer) from what is fixed (Cilium, workloads, loads, window sequence).
- `assets/measurement-window.svg`: animated timeline of one run (CSS keyframes only, no scripts) — warm-up/measurement for window 1, quiescence, warm-up/measurement for window 2 — with an animated playhead and recording dots. Durations are the candidate values from `experiments/matrix.yaml`; `prefers-reduced-motion` disables the motion.
- README: the layered figure in the design section, a "Testbed architecture" subsection with the topology, the timeline next to the protocol steps, and `assets/` in the repository layout.
- `tests/test_scripts_manifests.py`: the three SVG assets are well-formed XML with `<title>`/`<desc>`, LF endings, no external references or scripts; the architecture diagram contains every `PLACEMENT_PLAN` app; the layered diagram contains all six case IDs and the two kernel-layer contracts; the timeline contains the matrix window durations and the animation hooks.
- Full suite: **378 offline tests pass**.
