# Kubernetes Layered Security Benchmark

**Measuring the Cumulative Performance Overhead and Interaction Effects of Layered Security in Kubernetes**
*A Controlled Evaluation of Cilium Network Policies with Falco and Tetragon*

[![Research status](https://img.shields.io/badge/status-research%20design%20%2F%20pre--registration-0f766e?style=flat-square)](#project-status)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[Research question](#research-question) · [Design](#experimental-design) · [Architecture](#layered-security-model) · [Estimand](#primary-estimand-performance-interaction) · [Protocol](#experimental-protocol) · [Status](#project-status) · [Repository layout](#repository-layout)

---

## Project status

> **This repository is at the research-design and pre-registration stage.** No measurements have been collected, no results exist, and no novelty claims are made. Values marked `TO BE FROZEN IN v1` in [`docs/preregistration.md`](docs/preregistration.md) will be fixed from pilot data before any confirmatory run. The earlier A–E comparison scaffold is retired and will be preserved under the git tag `v0.1.0-scaffold`. Phase 2 infrastructure (P2.1 core harness, P2.2 runner/gates/cluster backend, P2.3 manifests/scripts/runtime configuration, P2.4 monitoring and raw-data export, P2.5 calibration/parity tooling) is implemented and covered by offline tests; live-cluster validation is pending.

## Research question

Kubernetes clusters commonly stack several eBPF-based security layers: a CNI that enforces Kubernetes `NetworkPolicy` at the network layer, and a runtime security tool that observes process behavior from the kernel. Each layer has been benchmarked in isolation. Much less is known about what happens **when the layers are enabled together**:

1. What does each layer cost on its own?
2. Is the cost of the combined configuration **more than the product of the individual costs**, or is it simply multiplicative/additive?
3. How do detection latency, event loss, and resource use behave as the monitored event rate increases?

The study is a **2 × 3 blocked factorial experiment**. The CNI is held constant (Cilium). The two experimental factors are:

- **NetworkPolicy**: `off` / `on`
- **Runtime observation**: `none` / `falco` / `tetragon`

The **primary contribution** is a pre-registered estimate of the *interaction* between the two layers, not a ranking of tools.

### Research questions

| ID | Research question |
| --- | --- |
| **RQ1** | What is the performance overhead of enabling Kubernetes `NetworkPolicy` with Cilium? |
| **RQ2** | What is the resource overhead introduced by Falco and Tetragon individually (observation mode only)? |
| **RQ3** | Does combining network security and runtime observation introduce additional performance overhead beyond their individual costs? |
| **RQ4** | How does the runtime event rate affect the trade-off between detection effectiveness and system performance? |

Testable hypotheses (H1–H4, plus an exploratory mechanism hypothesis H5) and the full analysis plan are in [`docs/preregistration.md`](docs/preregistration.md).

## Experimental design

| Case ID | NetworkPolicy | Runtime | Role |
| --- | --- | --- | --- |
| `base` | off | none | Cilium baseline |
| `np` | on | none | Isolates the NetworkPolicy layer |
| `falco` | off | falco | Isolates Falco (observation only) |
| `tetragon` | off | tetragon | Isolates Tetragon (observation only) |
| `np-falco` | on | falco | Combined layer: NetworkPolicy × Falco |
| `np-tetragon` | on | tetragon | Combined layer: NetworkPolicy × Tetragon |

- **Interaction cells for Falco:** `base`, `np`, `falco`, `np-falco`.
- **Interaction cells for Tetragon:** `base`, `np`, `tetragon`, `np-tetragon`.
- **Factor levels:** `network_policy` ∈ {off, on}; `runtime` ∈ {none, falco, tetragon}.
- The machine-readable single source of truth for the matrix is [`experiments/matrix.yaml`](experiments/matrix.yaml); scripts and documentation must read case definitions from it.
- **Calico is excluded from the primary design.** It is deferred to a separate extension so that CNI choice does not confound the layered-interaction question.
- Legacy case letters `A–E` are retired and must not be reused.

![Layered security architecture: the workload layer feeds the kernel eBPF layer where Cilium NetworkPolicy (off/on) and exactly one runtime observer (Falco or Tetragon) consume the same syscall stream; telemetry and evidence flow into the G1–G6 gates and the estimands. The six cases form the 2×3 grid on the right.](assets/layered-security.svg)

### What is held constant across all cases

- **Cilium** in every condition (`CILIUM_VERSION` pinned in `.env`; default `1.20.5`), `kubeProxyReplacement=false`, `routingMode=tunnel`, `tunnelProtocol=vxlan`, pod CIDR `10.244.0.0/16`.
- **Hubble is disabled during measurement windows.**
- **The same standard `NetworkPolicy` set** is applied in every `on` case: default-deny (ingress + egress), DNS egress to CoreDNS, same-namespace allow.
- **Runtime tools run in observation mode only** (no blocking actions). The optional Tetragon `Sigkill` example is excluded from every case.
- **Same workloads, deterministic pod placement, topology-specific fixed HTTP loads, reference runtime event stream, and monitoring stack** in all cases.
- **Two topology windows per run, executed sequentially (never concurrently):** `inter` (client on worker-1 → `web-w2` on worker-2; **primary**) and `intra` (client on worker-1 → `web-w1` on worker-1; secondary), each warm-up + measurement at its own baseline-calibrated offered load (`QPS_inter`, `QPS_intra`), separated by a quiescence period. Window order is counterbalanced at block level.
- **Kernel, container runtime, Kubernetes version, and hardware** are identical across conditions and recorded per run.

### Testbed architecture

![Testbed architecture: cp-1 runs Prometheus, worker-1 runs web-w1, the per-window Fortio client and the probe generator, worker-2 runs web-w2 and the tenant-b/c probe workloads, Cilium runs in every case, and exactly one observation-only runtime tool is installed](assets/architecture.svg)

The diagram follows the placement constants in `bench/settings.py` (`PLACEMENT_PLAN`): `web-w1`, `probe-generator` and the per-window Fortio Job on `worker-1`; `web-w2` and the tenant-b/c probe workloads on `worker-2`; Prometheus on `cp-1`. Cilium runs in every case, and exactly one runtime tool (Falco or Tetragon, observation only) is installed per case.

### Layered security model

![Layered security model: fixed Cilium datapath, optional Kubernetes NetworkPolicy enforcement, optional Falco or Tetragon runtime observation, and the measurement pipeline across all six factorial conditions](assets/layered-security-architecture.svg)

The model separates the two experimental factors rather than treating the tools as interchangeable controls:

- **Network layer:** Cilium is the fixed CNI in every case. The standard Kubernetes NetworkPolicy set is either off or on; it changes network-flow enforcement, not runtime process observation.
- **Runtime layer:** no runtime observer, Falco, or Tetragon. When present, exactly one tool runs in observation-only mode and records process-execution events; neither tool is configured to block or signal workloads.
- **Measurement path:** Fortio supplies topology-specific fixed-QPS HTTP load. The probe generator emits nonce-tagged execution events and a ground-truth log. Prometheus collects infrastructure metrics; archived runtime JSON and generator logs are matched offline by the parsers.
- **Factorial comparison:** the six cells are `base`, `np`, `falco`, `tetragon`, `np-falco`, and `np-tetragon`. The combined cells support the pre-registered interaction contrasts; the diagram does not imply measured outcomes.

The diagram is a conceptual view of the experimental factors and evidence paths. Node placement and workload details remain defined by `bench/settings.py`, `experiments/matrix.yaml`, and the protocol documents.

## Primary estimand: performance interaction

Let $Y_{c,b}$ be the run-level primary outcome — **inter-node HTTP p95 latency (ms)** at `QPS_inter` — for case $c$ in block $b$. A secondary topology outcome $Y^{\text{intra}}_{c,b}$ is defined identically for the intra-node window at `QPS_intra`. Cases are referenced only by their descriptive IDs.

**Additive interaction** (reported in milliseconds; interpretive only):

$$I_{\text{falco}} = Y(\text{np-falco}) - Y(\text{np}) - Y(\text{falco}) + Y(\text{base})$$

$$I_{\text{tetragon}} = Y(\text{np-tetragon}) - Y(\text{np}) - Y(\text{tetragon}) + Y(\text{base})$$

**Multiplicative interaction** (primary inference, on the log scale; block-indexed $\theta$):

$$\theta_{\text{falco},b} = \ln Y_{\text{np-falco},b} - \ln Y_{\text{np},b} - \ln Y_{\text{falco},b} + \ln Y_{\text{base},b}, \qquad R_{\text{falco}} = \exp\!\big(\mathbb{E}[\theta_{\text{falco},b}]\big)$$

$$\theta_{\text{tetragon},b} = \ln Y_{\text{np-tetragon},b} - \ln Y_{\text{np},b} - \ln Y_{\text{tetragon},b} + \ln Y_{\text{base},b}, \qquad R_{\text{tetragon}} = \exp\!\big(\mathbb{E}[\theta_{\text{tetragon},b}]\big)$$

On a single block, $\exp(\theta_{\text{falco},b})$ equals the ratio of ratios $(Y_{\text{np-falco}} \times Y_{\text{base}}) / (Y_{\text{np}} \times Y_{\text{falco}})$, and likewise for Tetragon.

| Value (latency; higher is worse) | Interpretation |
| --- | --- |
| $R_{\text{falco}} > 1$ or $R_{\text{tetragon}} > 1$ | **Super-additive cost** — layering both controls costs more than the product of their individual costs |
| $R_{\text{falco}} = 1$ or $R_{\text{tetragon}} = 1$ | **No interaction** (multiplicative) — combined cost equals the product of individual costs |
| $R_{\text{falco}} < 1$ or $R_{\text{tetragon}} < 1$ | **Sub-additive cost** — combined cost is lower than expected |

For throughput (secondary; higher is better) the direction of interpretation reverses; **latency is the primary outcome**. Both additive and multiplicative interaction are estimated; inference is on the interaction contrast itself (block-bootstrap 95% CI on $\theta_{\text{falco}}, \theta_{\text{tetragon}}$ and a within-block randomization test, Holm-adjusted across the two tests), never by comparing separate significance tests. A null interaction is informative: if the 95% CI of $R_{\text{falco}}$ or $R_{\text{tetragon}}$ lies entirely within the pre-specified SESOI bounds $[1/S, S]$, the study reports "no interaction beyond SESOI" (equivalence), not merely "not significant".

The **intra-node p95** is analyzed with the same contrasts and decision rule as a **secondary estimand**. Because `QPS_inter` and `QPS_intra` are calibrated separately, absolute latencies are never compared across topologies; every comparison is within a topology against its own `base`.

## Measurement stack

| Instrument | Purpose |
| --- | --- |
| **Fortio** (per-window Kubernetes Job pinned to worker-1) | Topology-specific fixed-QPS open-loop HTTP: `QPS_inter` for the inter-node window (primary) and `QPS_intra` for the intra-node window (secondary), each 60% of `base` capacity calibrated separately per topology. A fresh Job is created for warm-up and measurement of every window and deleted after its logs are read; windows run sequentially, never concurrently. |
| **Probe generator** (in-cluster pod on worker-1) | Executes `/usr/local/bin/python` with a unique nonce per event at a controlled open-loop rate (`R_ref`); runs during warm-up and measurement of both windows in all six cases; provides ground-truth emission timestamps. |
| **Prometheus + node_exporter + cAdvisor** (`monitoring/`, `scripts/install-monitoring.sh`) | Time-series CPU and memory for security agents, nodes, and pods over the measurement window (replaces `kubectl top` as evidence). Prometheus `v3.5.0` runs on `cp-1` with a 1 s scrape interval and 900 ms timeout; node_exporter `v1.9.1` runs as a DaemonSet and kubelet cAdvisor is scraped over HTTPS. Supporting queries cover node CPU steal, monitoring-stack usage, and control-plane usage for stability diagnostics only and are never attributed to a security tool. Raw query results are stored per window in `metrics.json`. |
| **JSON event parsers** | Parse Falco and Tetragon JSON output; compute detection latency, event loss, TP/FP/FN/TN against generator ground truth. |
| **Offline export** (`bench/export.py`, `scripts/run-experiment.sh export`) | Derives `data/processed/windows.csv`, `events.csv`, and `detections.jsonl` strictly from archived raw artifacts, without touching a cluster or re-running anything. The 35-column windows header matches `data/templates/windows-template.csv`. |
| **Snapshot collector** (`collect-snapshot.sh`, retained and extended) | Per-run inventory: versions, image digests, Helm releases/values/manifests, placement, endpoints, NetworkPolicies, chrony offsets, CPU governor/turbo/mitigations, pod MTU, and cluster state. |
| **Calibration & parity tooling** (`bench/calibration.py`, `bench/parity.py`) | `calibrate-qps` runs an explicit QPS ladder on the calibrated case per topology: contiguous passing prefix → `QPS_max`, 3 replicate windows with a p95 CV check, then `QPS = 60% × QPS_max` rounded to 10 RPS. `parity-test` emits 100 tagged probes at 1/s on a runtime case with no HTTP load and requires exactly one correctly attributed tool record per probe. Artifacts stay under `data/raw/calibration/` and `data/raw/parity/`. |
| **chrony** | Clock synchronization across nodes; offset logged on every run. |
| **`bpftool`** (exploratory sub-study only) | Per-program eBPF `run_time` / `run_cnt` with `kernel.bpf_stats_enabled=1`, enabled identically across the sub-study runs only. |

Each measurement window stores its raw query map in `metrics.json` (including the supporting stability queries) alongside the Fortio, generator, and runtime-event artifacts. `scripts/run-experiment.sh export --out data/processed` is an offline step: it reads only `data/raw/` and writes `data/processed/windows.csv`, `events.csv`, and `detections.jsonl`. Missing raw files yield blank fields, while corrupt or structurally invalid raw JSON fails the export instead of being silently repaired.

## Experimental protocol

1. **Environment setup** — prepare/verify the testbed, record versions and image digests, verify clock sync and node readiness.
2. **Configure case** — reconcile the cluster to the case state (`base`, `np`, `falco`, `tetragon`, `np-falco`, `np-tetragon`); verify placement and configuration (G1, G2, G6) and run tagged validity probes in runtime cases (G3).
3. **Window 1** — warm-up (candidate 60 s, discarded) then measurement (candidate 120 s, recorded) for the first window in the block's order (`inter` or `intra`) at that topology's fixed QPS plus the reference runtime event stream (`R_ref`).
4. **Quiescence** — stop load and generator; wait a quiescence period (candidate 60 s) and verify resource stabilization before the second window.
5. **Window 2** — warm-up and measurement for the other topology window; gates G4 and G5 are checked in both windows.
6. **Collect metrics** — Fortio JSON, Prometheus time series, generator emission log, Falco/Tetragon JSON events, metadata snapshot; collection happens after the window closes, never by `kubectl exec` into measurement pods during an active window.
7. **Repeat & randomize** — one block contains all six cases in a seeded random order; window order (`inter → intra` or `intra → inter`) is counterbalanced at block level (confirmatory N even, N/2 each). Invalid runs are recorded as invalid and retried (candidate: at most 2 retries per case per block); valid runs are never treated as outliers.
8. **Analyze** — pre-registered contrasts with CIs, randomization tests, Holm correction, effect sizes; raw data and analysis scripts are released with the paper.

The detailed protocol is in [`docs/experimental-protocol.md`](docs/experimental-protocol.md); the research design is in [`docs/research-design.md`](docs/research-design.md).

![Measurement timeline of one run: warm-up and measurement for window 1, quiescence, warm-up and measurement for window 2, with G4/G5 evaluated in each window (animated playhead; durations are candidates and not to scale)](assets/measurement-window.svg)

The animated timeline shows one run's window sequence (the SVG animates in a browser; `prefers-reduced-motion` disables the motion). Durations are the candidate values in `experiments/matrix.yaml`.

### Validity gates (summary)

A run is **invalid** (not an outlier) if any gate G1–G6 fails; every invalid run is stored with its failed gate and reason and retried per the retry policy. The authoritative gate table is in [`docs/experimental-protocol.md`](docs/experimental-protocol.md) §10.

- **G1 Readiness & placement** — nodes Ready; pods Running/Ready on their planned nodes (`spec.nodeName`) with recorded pod IPs and matching Service endpoints; no unexpected restarts.
- **G2 Connectivity** — allowed in-tenant paths succeed for both `web-w1` and `web-w2`; cross-tenant paths are blocked when NetworkPolicy is `on` and succeed when `off`; DNS resolves.
- **G3 Detection path** — tagged validity probes are observed with correct attribution in runtime cases (candidate: 100% of 20 probes); tool pods healthy.
- **G4 Time sync** — chrony offset within threshold (candidate: 5 ms) at window start and end.
- **G5 Offered load** — achieved HTTP QPS and event rate within tolerance of targets (candidate: ±5%); Fortio client and probe generator stay within CPU/throttling headroom.
- **G6 Configuration** — recorded state matches the intended case exactly.

## Project status

| Phase | Content | State |
| --- | --- | --- |
| **1. Research redesign** | Title, RQs, hypotheses, estimands, research design (`docs/research-design.md`), experimental protocol (`docs/experimental-protocol.md`), pre-registration v0, `matrix.yaml` | **Done** (published; related work and threats-to-validity documents still planned) |
| **2. Repository refactoring & measurement infrastructure** | Descriptive case IDs, Falco/Tetragon configuration fixes, Fortio, Prometheus/cAdvisor, parsers, orchestrator, infrastructure-as-code | **In progress** (P2.1 core harness, P2.2 runner/gates/cluster backend, P2.3 manifests/scripts/runtime configuration, P2.4 monitoring/per-window raw metrics/offline export, and P2.5 calibration/parity/sweep tooling implemented with offline tests; P2.6 pre-pilot review complete, awaiting approval) |
| **3. Pilot experiments** | 3–5 blocks; calibration of `QPS_inter`, `QPS_intra`, `C_inter`, `C_intra`, `R_ref`, sweep levels, window lengths; estimate interaction variance | Planned |
| **4. Pre-registration v1 & full experiments** | Freeze SESOI and sample size from pilot; confirmatory randomized blocks; archive raw data | Planned |
| **5. Analysis & publication** | Statistical analysis, figures, paper, Zenodo artifact | Planned |

## Repository layout (target)

```
kubernetes-security-benchmark/
│
├── README.md                          # this file
├── LICENSE
├── assets/                            # testbed, layered-security, and measurement-timeline diagrams (SVG)
├── .env.example                       # pinned tool versions
├── docs/
│   ├── research-design.md             # research design (what and why)
│   ├── preregistration.md             # v0 (pilot phase); frozen v1 before confirmatory runs
│   ├── related-work.md                # planned
│   ├── experimental-protocol.md       # experimental protocol (how, step by step)
│   ├── migration-plan.md              # consistency review, legacy migration decisions, Phase 2 plan
│   ├── threats-to-validity.md         # planned
│   └── deviations.md                  # planned
├── experiments/
│   ├── matrix.yaml                    # single source of truth for cases
│   ├── workloads.yaml                 # planned
│   └── profiles.yaml                  # planned
├── bench/                             # orchestrator core: matrix, design, layout, parsers, stats, export, calibration/parity, CLI
├── tests/                             # unit tests: python -m unittest discover -s tests
├── infrastructure/                    # planned: terraform/, ansible/, kubernetes/
├── manifests/                         # network policies, tenant workloads, runtime policy
├── runtime/                           # pinned Falco values and Tetragon observation policy
├── scripts/                           # setup-cluster.sh, configure-case.sh, install-monitoring.sh, run-experiment.sh, ...
├── monitoring/                        # Prometheus config and Kubernetes manifests (Prometheus on cp-1, node_exporter DaemonSet)
├── analysis/                          # analyze.py, detection_parser.py (statistical_analysis.py, visualize_results.py planned)
├── data/
│   ├── templates/                     # tracked CSV schemas (data/templates/) for windows.csv and run metadata
│   ├── raw/                           # planned; gitignored; archived on release
│   ├── metadata/                      # planned; gitignored (experiment manifest and freeze marker)
│   └── processed/                     # gitignored; derived by `scripts/run-experiment.sh export` (windows.csv, events.csv, detections.jsonl)
└── .github/workflows/                 # planned: lint (shellcheck, yamllint, kubeconform)
```

> Legacy scaffold scripts are migrated, not deleted wholesale: `collect-snapshot.sh` is retained and extended, while the legacy A–E scripts and Calico assets are removed with a documented decision in `docs/migration-plan.md`.

> The orchestrator requires Python >= 3.12 and PyYAML (run the offline suite with `python -m unittest discover -s tests`); `scripts/run-experiment.sh` wraps `python -m bench` and probes both requirements.

## Related work and positioning (preliminary)

Adjacent work already covers individual layers and tool comparisons, for example: performance evaluation of Kubernetes CNI network policies (IEEE Access, 2025), in-depth analysis of eBPF-based runtime security tools including Falco and Tetragon (IEEE Access, 2025), comparative evaluation of runtime monitoring tools on detection time and resource use (SCITEPRESS, 2025), and eBPF tools for container breakout detection and mitigation (ECMS, 2026). Earlier CNI/policy performance studies include EuCNC 2021 and CloudNet 2019.

The positioning of this study is **not** "which tool is faster". It is the factorial measurement of the **interaction** between a CNI-enforced `NetworkPolicy` layer and an eBPF runtime-observation layer on the same testbed. Whether this framing is genuinely unaddressed will be verified by a documented literature search in `docs/related-work.md` (planned); until then, no claim of being first is made.

## Threats to validity (summary)

- **Construct:** Falco and Tetragon differ architecturally (hook points, rule evaluation, export paths); "matched observation scope" is attempted and the residual asymmetry is documented. Only standard `NetworkPolicy` is tested.
- **Internal:** resource drift across blocks (mitigated by blocked design and randomization), clock skew (chrony + logged offset), shared-host virtualization noise, single operator.
- **External:** one CNI, pinned versions, one kernel/runtime, two workers, one workload family; results do not automatically generalize to other CNIs, L7 policies, encryption, or clouds.
- **Conclusion:** a null interaction can still be informative if the confidence interval is narrow enough to be bounded by the SESOI; otherwise it is reported as inconclusive with the minimum detectable effect.

Full analysis is planned in `docs/threats-to-validity.md`.

## Out of scope for the primary study

Calico comparisons; Cilium L7 (`CiliumNetworkPolicy`); WireGuard/IPsec encryption; Tetragon enforcement (`Sigkill`); service mesh; multi-cloud or multi-CNI setups; IPv6/dual-stack. Each requires a separate design and is deferred.

## Safety

All workloads and probes are benign. No attack tooling is included or executed. Experimental policies are applied only to disposable lab clusters. The only Tetragon policy shipped here (`manifests/runtime/tetragon-exec-observe.yaml`) is observation-only: it selects `/usr/local/bin/python` executions and has no `matchActions`, so it cannot block or signal a process. The destructive legacy `Sigkill` example is deleted.

## License

Code is released under the MIT License. Experimental data and documentation will be released under CC-BY-4.0 upon publication.
