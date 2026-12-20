# Pre-registration — Layered Security Performance Interaction in Kubernetes

**Study title:** Measuring the Cumulative Performance Overhead and Interaction Effects of Layered Security in Kubernetes: A Controlled Evaluation of Cilium Network Policies with Falco and Tetragon

| Field | Value |
| --- | --- |
| Registration version | **v0 — pilot phase (not frozen)** |
| Date | 2026-12-18 |
| Repository | https://github.com/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark |
| Matrix | `experiments/matrix.yaml` (`matrix_id: v2-2x3`) |
| Authors | [to be completed before v1 registration] |
| Contact | [to be completed before v1 registration] |
| Stage at writing | No confirmatory data collected; repository is a research-design scaffold |

> **Status and versioning.** This document is the pilot-phase pre-registration (v0). It fixes the research questions, experimental design, estimands, workload concept, validity gates, and analysis plan. Parameters that depend on pilot measurements are marked **`TO BE FROZEN IN v1`**. Before any confirmatory data are collected, v1 will be frozen with the pilot-derived values, registered publicly (OSF) with a timestamped DOI, and mirrored by the git tag `prereg-v1`. Pilot data are used only for calibration and are excluded from confirmatory inference. Any change after v1 is recorded in `docs/deviations.md` with a timestamp and justification. The legacy A–E scaffold (tag `v0.1.0-scaffold`) is retired.

---

## 1. Background and research gap

Kubernetes security guidance commonly recommends defense in depth: restrict pod-to-pod traffic with Kubernetes `NetworkPolicy` enforced by the CNI, and observe workload behavior at runtime with a kernel-level (eBPF) security tool. In a Cilium-based cluster both layers may share the same underlying kernel instrumentation technology. The cost of each layer in isolation has been studied (e.g., CNI/NetworkPolicy performance studies and runtime-security tool benchmarks from 2021–2026). However, when both layers are enabled together:

- the combined latency and resource cost may equal the product of the individual costs (no interaction),
- may exceed it (**super-additive cost**), or
- may be smaller than expected (sub-additive, e.g., shared overhead).

Whether a **performance interaction** exists between the network-policy layer and the runtime-observation layer, and how it changes with workload and event intensity, is the gap this study targets. The gap is treated as a hypothesis to be verified by a documented literature review (`docs/related-work.md`, planned); no claim of being first is made in this document.

## 2. Research questions and hypotheses

**RQ1.** What is the performance overhead of enabling Kubernetes `NetworkPolicy` with Cilium (on allowed, in-tenant traffic)?

- **H1.** Enabling the NetworkPolicy set (`np` vs `base`) increases inter-node HTTP p95 latency. The expected direction is positive (higher latency); the effect, if present, is expected to be small (within the SESOI; see §3.9).

**RQ2.** What is the resource overhead introduced by Falco and Tetragon individually (observation mode only)?

- **H2a.** Relative to `base`, `falco` increases worker-node agent CPU use and application latency.
- **H2b.** Relative to `base`, `tetragon` increases worker-node agent CPU use and application latency.
- The magnitude for the two tools is not assumed equal.

**RQ3.** Does combining network security and runtime observation introduce additional performance overhead beyond their individual costs? *(primary research question)*

- **H3.** The combined cost is super-additive on the ratio scale for the primary outcome: $R_{\text{falco}} > 1$ and $R_{\text{tetragon}} > 1$ (definitions in §3.3). Tested two-sided via the interaction contrast; directional wording does not imply one-sided testing.

**RQ4.** How does the runtime event rate affect the trade-off between detection effectiveness and system performance?

- **H4.** As the runtime event rate increases, (a) event loss increases and becomes non-zero above a tool-specific saturation rate, (b) detection latency increases, (c) agent CPU use increases, and (d) inter-node HTTP p95 latency does not decrease.

**H5 (exploratory mechanism hypothesis, not confirmatory).** With `kernel.bpf_stats_enabled=1` enabled identically across a separate mechanism sub-study, per-program eBPF `run_time` of Cilium's own programs does not change when Falco or Tetragon is layered on top, while total program runtime increases by approximately the added tools' runtime. A systematic deviation is recorded as candidate evidence for in-kernel interference; absence of a deviation limits mechanistic claims to resource sharing and user-space agent cost.

## 3. Design

### 3.1 Factorial structure (2 × 3) and cases

| Case ID | NetworkPolicy | Runtime | Role |
| --- | --- | --- | --- |
| `base` | off | none | Baseline |
| `np` | on | none | NetworkPolicy effect |
| `falco` | off | falco | Falco individual effect |
| `tetragon` | off | tetragon | Tetragon individual effect |
| `np-falco` | on | falco | Combined (Falco interaction cells: `base`, `np`, `falco`, `np-falco`) |
| `np-tetragon` | on | tetragon | Combined (Tetragon interaction cells: `base`, `np`, `tetragon`, `np-tetragon`) |

- **Cilium is present and identical in all cases.** Calico is excluded from the primary design (future extension).
- The primary design is a **blocked factorial**: every block contains exactly one valid run of each of the six cases, executed in a seeded random order (§3.7).
- Case definitions are defined authoritatively in `experiments/matrix.yaml`; any discrepancy between documents is resolved in favor of the matrix and reported as an erratum.

### 3.2 Fixed experimental conditions

Held constant across all cases, blocks, and runs:

- **Cilium:** version `CILIUM_VERSION` (pinned; default `1.20.5`), Helm values fixed in `manifests/cilium/`; `kubeProxyReplacement=false` (kube-proxy remains active for Services); `routingMode=tunnel`; `tunnelProtocol=vxlan`; IPAM `cluster-pool`; pod CIDR `10.244.0.0/16`; MTU auto-detected identically on identical nodes and recorded.
- **Hubble:** disabled during all measurement windows.
- **NetworkPolicy set (all `on` cases):** identical manifests — `default-deny-all` (ingress + egress) in `tenant-a`, `tenant-b`, `tenant-c`; `allow-dns-egress` to CoreDNS (`k8s-app=kube-dns` in `kube-system`); `allow-same-tenant` (ingress and egress only within the same namespace).
- **Runtime tools in observation mode only:** no blocking, no `Sigkill`, no enforcement actions. `manifests/runtime/tetragon-block-python.example.yaml` is excluded from every case.
- **Workloads, pod placement, HTTP load profile, reference runtime event stream, and monitoring stack:** identical in all cases (details in §3.5–3.6).

### 3.3 Estimands

Let $Y_{c,b}$ be the run-level primary outcome — **inter-node HTTP p95 latency (ms)** at offered load `QPS_inter` — for case $c$ in block $b$, and let $Y^{\text{intra}}_{c,b}$ be the run-level secondary topology outcome — **intra-node HTTP p95 latency (ms)** at offered load `QPS_intra`. Cases are referenced only by their descriptive IDs (`base`, `np`, `falco`, `tetragon`, `np-falco`, `np-tetragon`); retired letters never appear in formulas, scripts, or data.

**Additive interaction (interpretive, reported in milliseconds):**

$$I_{\text{falco}} = Y(\text{np-falco}) - Y(\text{np}) - Y(\text{falco}) + Y(\text{base})$$

$$I_{\text{tetragon}} = Y(\text{np-tetragon}) - Y(\text{np}) - Y(\text{tetragon}) + Y(\text{base})$$

**Multiplicative interaction (primary inferential estimand, on the log scale):**

$$\theta_{\text{falco},b} = \ln Y_{\text{np-falco},b} - \ln Y_{\text{np},b} - \ln Y_{\text{falco},b} + \ln Y_{\text{base},b}, \qquad R_{\text{falco}} = \exp\!\big(\mathbb{E}[\theta_{\text{falco},b}]\big)$$

$$\theta_{\text{tetragon},b} = \ln Y_{\text{np-tetragon},b} - \ln Y_{\text{np},b} - \ln Y_{\text{tetragon},b} + \ln Y_{\text{base},b}, \qquad R_{\text{tetragon}} = \exp\!\big(\mathbb{E}[\theta_{\text{tetragon},b}]\big)$$

On a single block, $\exp(\theta_{\text{falco},b}) = (Y_{\text{np-falco},b} \cdot Y_{\text{base},b}) / (Y_{\text{np},b} \cdot Y_{\text{falco},b})$, and likewise for Tetragon. Interpretation for latency (higher is worse):

- $R_{\text{falco}} > 1$ or $R_{\text{tetragon}} > 1$: **super-additive cost** (combined cost exceeds the product of individual costs);
- $R_{\text{falco}} = 1$ or $R_{\text{tetragon}} = 1$: **no interaction** (multiplicative);
- $R_{\text{falco}} < 1$ or $R_{\text{tetragon}} < 1$: **sub-additive cost**.

The multiplicative (log-scale) contrast is the **primary** estimand; the additive contrast is reported for interpretation only (point estimate with 95% CI) and is not used for primary decisions. Identifiers follow `experiments/matrix.yaml`: `I_falco`, `I_tetragon` (additive), `theta_falco`, `theta_tetragon` (log contrast), `R_falco`, `R_tetragon` (multiplicative). All contrasts in this section are defined identically on $Y^{\text{intra}}$ as secondary estimands (§3.11).

**Secondary contrasts (reported with 95% CIs, Holm-adjusted within their family):**

| Contrast ID | Definition |
| --- | --- |
| `effect_np` | $Y_{\text{np}} - Y_{\text{base}}$ |
| `effect_falco` | $Y_{\text{falco}} - Y_{\text{base}}$ |
| `effect_tetragon` | $Y_{\text{tetragon}} - Y_{\text{base}}$ |
| `incremental_np_on_falco` | $Y_{\text{np-falco}} - Y_{\text{falco}}$ |
| `incremental_np_on_tetragon` | $Y_{\text{np-tetragon}} - Y_{\text{tetragon}}$ |
| `incremental_falco_on_np` | $Y_{\text{np-falco}} - Y_{\text{np}}$ |
| `incremental_tetragon_on_np` | $Y_{\text{np-tetragon}} - Y_{\text{np}}$ |

Inference is always performed directly on the contrast of interest. Separate significance tests are never compared to infer an interaction.

### 3.4 Runtime observation configuration (matched scope)

Both runtime tools must meet the following equivalence criteria. The **exact configuration files** (Falco values, custom rules, Tetragon TracingPolicy, export settings) are validated during Phase 2 and **`TO BE FROZEN IN v1`**.

1. **Observation only** — no enforcement actions for either tool.
2. **Same monitored scope** — processes executing the monitored interpreter path (`/usr/local/bin/python`, used by the probe generator) inside the benchmark's containerized workloads.
3. **Same event class** — process execution (`execve`-level) events. The hook mechanisms differ (Falco `modern_ebpf` driver vs. Tetragon tracing policy) and the difference is documented as a construct limitation. Where technically supported, hooks are aligned to the same class (tracepoint rather than kprobe).
4. **Equivalent filtering intent** — Falco loads only the research ruleset for the primary configuration (default ruleset disabled); Tetragon loads a single observation `TracingPolicy` whose selector matches the same target as closely as its selector semantics allow. Any residual asymmetry (e.g., base sensors that cannot be disabled) is documented and quantified in the config appendices.
5. **Equivalent output capture** — JSON output written to node-local files or stdout captured by the same collection mechanism for both tools, so that export/ingest delays are comparable.
6. **Pinned and recorded** — Falco chart version (`FALCO_CHART_VERSION`, default `9.2.2`), driver (`modern_ebpf`), Tetragon chart version (`TETRAGON_CHART_VERSION`, default `1.8.0`), and all values are recorded per run; `helm template` output is archived.

An "as-shipped default ruleset" configuration may be reported only as a clearly labelled exploratory comparison, not as the confirmatory primary configuration.

### 3.5 Testbed

- **Topology:** 1 control-plane node + 2 worker nodes (target; a third worker is optional if available). All nodes run identical OS, kernel, container runtime, and Kubernetes version, recorded per run.
- **Hardware:** if the cluster runs as virtual machines on a single physical host, each VM's vCPUs must be pinned to disjoint physical cores with no CPU overcommit; otherwise bare-metal hosts or VMs on separate physical hosts are required. CPU model, core count, RAM, disk, NIC, CPU governor, turbo state, and mitigation settings are recorded and identical across conditions. Pilot sensitivity checks (pilot phase only) decide whether the host noise floor is acceptable.
- **Software:** kubeadm-provisioned Kubernetes, containerd, kubeadm/kubelet/kubectl versions pinned and recorded. Tool versions as in `.env.example`; exact image digests (`imageID`) recorded per run. Calico is not installed.
- **Monitoring placement:** Prometheus, node_exporter, cAdvisor scraping, and (optional) Grafana run on the control-plane node; the control-plane is not counted as a workload node. The monitoring stack is identical in all conditions and its resource usage is never attributed to any security tool.
- **Cluster provisioning:** reproducible provisioning is scripted (infrastructure-as-code, Phase 2). A clean cluster is created or restored before each block; between runs, the cluster is reconciled to the target case state by the idempotent case-configuration script and verified by the validity gate.
- **Time synchronization:** chrony on all nodes; the measured offset is recorded in every run and is a validity-gate criterion (§3.8).

### 3.6 Workloads

All workload pods are identical across cases and are placed deterministically with node affinity/selectors (not merely anti-affinity) so that placement is fixed by design.

**(P1) HTTP workload (topology-specific fixed QPS, open loop).**

- **Servers:** pinned nginx deployments in `tenant-a` — `web-w1` on worker-1 and `web-w2` on worker-2 — each exposed by a dedicated Kubernetes Service. Placement is enforced with `nodeSelector` and verified before every window (`spec.nodeName`, pod IP, Service endpoints).
- **Client:** Fortio pod `fortio-client` in `tenant-a`, pinned to worker-1.
- **Primary window (`inter`, inter-node):** `fortio-client` (worker-1) → Service `web-w2` (pod on worker-2) at offered load `QPS_inter`.
- **Secondary window (`intra`, intra-node):** `fortio-client` (worker-1) → Service `web-w1` (pod on worker-1) at offered load `QPS_intra`.
- **Topology-specific offered load (fixed for all cases):**

  $$QPS_{\text{inter}} = 0.60 \times QPS_{\max,\text{inter}}^{\text{base}}, \qquad QPS_{\text{intra}} = 0.60 \times QPS_{\max,\text{intra}}^{\text{base}}$$

  Each capacity is calibrated independently during the pilot using the `base` configuration only (protocol §5) and frozen in v1. Candidate rule for $QPS_{\max,t}^{\text{base}}$: highest offered level with HTTP error rate < 1%, no saturation knee (p95 ≤ 1.25 × previous level), Fortio client below 60% of its CPU limit with zero throttling, and worker-1 CPU below 80% (**`TO BE FROZEN IN v1`**). Connection counts `C_inter`, `C_intra` are fixed per topology and **`TO BE FROZEN IN v1`**. Loads are never recalibrated per case.
- **Fortio is not the bottleneck:** Fortio client CPU and throttling are monitored in every window and are part of validity gate G5; if Fortio saturates before the server during calibration, client resources/connections are increased and documented before restarting the ladder (protocol §5.3).
- **Sequential windows, never concurrent:** each run executes the `inter` window and the `intra` window one after the other, in the block-level order (§3.7), separated by a quiescence period and resource-stabilization check (candidate 60 s, maximum wait 180 s; **`TO BE FROZEN IN v1`**). Each window has a 60 s warm-up (discarded) followed by a 120 s measurement window (candidates; **`TO BE FROZEN IN v1`**).
- **No cross-topology comparison:** because `QPS_inter` and `QPS_intra` differ by design, absolute latencies are never compared across topologies. Every confirmatory comparison is within a topology, against that topology's own `base`. The `inter` window gives the run-level primary outcome; the `intra` window gives the secondary topology outcome.
- **Outputs:** Fortio JSON per window (p50/p95/p99, achieved QPS, error rate, histogram); raw output archived.

**(P2) Reference runtime event stream.**

- **Probe generator:** an in-cluster pod `probe-generator` pinned to worker-1 executes the monitored interpreter (`/usr/local/bin/python`) with a unique nonce argument per event at a fixed target rate on an open-loop schedule. It runs during the warm-up and measurement phases of **both** topology windows in **all six cases**, including `base` and `np` (where no runtime tool is installed), so the offered workload is identical across conditions. It is paused during quiescence, reconfiguration, and collection.
- `R_ref` is **`TO BE FROZEN IN v1`** (candidate: 10 exec/s). Generator CPU must stay below its headroom threshold (candidate: < 25% of its CPU limit; **`TO BE FROZEN IN v1`**) and is part of G5.
- The generator logs every emission: nonce, scheduled time, actual emission time, target rate, node, pod, status. Emissions are open-loop; missed emissions are recorded as skipped, never silently requeued. Nonces follow `evt-<run_id>-<window_id>-<seq>`; validity probes use `valid-<run_id>-<seq>` (protocol §6).
- Events from this stream that match the configured scope are **expected detections** (true positives), not false positives.

**(P3) RQ4 event-rate sweep (separate blocks).**

- **Cases:** `np-falco` and `np-tetragon` only, with the **inter-node** HTTP workload fixed at `QPS_inter` (the intra-node window is not part of the RQ4 sweep).
- **Rates:** candidate levels `{10, 50, 100, 250, 500, 1000}` exec/s, **`TO BE FROZEN IN v1`** after the pilot saturation test; the chosen set must include the reference rate 10 exec/s and at least one rate with non-zero loss for each tool if reachable.
- **Blocks:** separate randomized blocks containing both cases × all levels in random order; sweep blocks are not mixed with the main six-case blocks.
- **Windows:** warm-up 60 s at rate $r$, then a measurement window of $T(r) = \max(120\,\text{s}, \lceil 2000 / r \rceil\,\text{s})$ so that each window contains at least ~2,000 emitted events (**`TO BE FROZEN IN v1`**).

### 3.7 Run procedure, randomization, drift

1. **Block:** one block contains all six cases in a seeded random order (seed recorded). The **window order is fixed per block** — either `inter → intra` or `intra → inter` — and is counterbalanced at block level: confirmatory blocks require an even number $N$, with exactly $N/2$ blocks assigned `inter-first` and $N/2$ `intra-first` by a seeded random permutation of block indices. Every case in a block uses the same window order. Pilot blocks (3–5) alternate window order with a seeded coin flip for the starting order. No order is chosen after seeing outcomes.
2. **Before each run:** reconcile the cluster to the case state (install/remove NetworkPolicy set and runtime tool as required, wait for readiness), take a metadata snapshot, verify pod placement (`spec.nodeName`, pod IP, Service endpoints), run the pre-run gates (G1, G2, G6; and G3 for runtime cases via 20 candidate tagged validity probes at ~1/s outside measurement windows), then start the first window.
3. **Sequential windows:** for each of the two windows in the block's order — warm-up (candidate 60 s, discarded) followed immediately by measurement (candidate 120 s, recorded) at that topology's fixed QPS (`QPS_inter` or `QPS_intra`) while the P2 generator runs at `R_ref`; window-level gates G4 and G5 are evaluated per window. The two windows are **never concurrent**.
4. **Between windows:** stop load and generator; quiescence period (candidate 60 s; **`TO BE FROZEN IN v1`**) with a stabilization check (agent and node CPU/memory return to within tolerance of the pre-window baseline; maximum wait candidate 180 s; **`TO BE FROZEN IN v1`**); failure to stabilize invalidates the run.
5. **Between runs:** cool-down (candidate 60 s; **`TO BE FROZEN IN v1`**) and cluster health check.
6. **Invalid runs:** any failed gate G1–G6 marks the run invalid; the failed gate, cause, and attempt are recorded; the stored run is excluded from analysis and the same case is retried within the same block (at most 2 retries per case per block; **`TO BE FROZEN IN v1`**). If the case still fails, the block is marked failed and a replacement block with a new index is scheduled. Invalid runs are never re-labelled as outliers.
7. **Drift monitoring:** the `base` cell across blocks is used to detect resource drift over time (no extra drift runs). If `base` drifts beyond the pilot noise floor, this is flagged and reported; block effects are accounted for in the analysis model.
8. **Pilot vs confirmatory:** pilot blocks (3–5 in Phase 3) are calibration-only. After v1 is frozen, confirmatory blocks are executed with the frozen even $N$; **no data-dependent stopping or peeking** is permitted during confirmatory collection.

### 3.8 Validity gates

A run is valid only if all gates pass. Gates are automated by the orchestrator; the gate results are stored per run.

| Gate | Criterion |
| --- | --- |
| G1 Readiness & placement | all nodes Ready; expected pods Running/Ready; every workload pod on its planned node (`spec.nodeName`) with recorded Pod IP; Service endpoints match the expected pods; no unexpected restarts during the run |
| G2 Connectivity | allowed in-tenant path succeeds for both `web-w1` and `web-w2`; cross-tenant path is blocked when NetworkPolicy is `on` and succeeds when `off`; DNS resolves from test clients |
| G3 Detection path | for runtime cases, tagged validity probes (`valid-…`) are observed by the configured tool with the correct attribution (candidate: 100% of 20 probes; **`TO BE FROZEN IN v1`**); tool pods healthy with no errors; not applicable to non-runtime cases (absence verified by G6) |
| G4 Time sync | measured chrony offset within threshold on every node, logged at the start and end of each measurement window (candidate: 5 ms; **`TO BE FROZEN IN v1`**) |
| G5 Offered load | achieved HTTP QPS within tolerance of the topology target (`QPS_inter` for `inter`, `QPS_intra` for `intra`) and event emission rate within tolerance of the target (`R_ref` for main blocks, $r$ for sweep runs) (candidate: ±5%; **`TO BE FROZEN IN v1`**); Fortio client and probe generator stay within headroom thresholds (candidate: Fortio < 60% CPU limit with zero throttling; generator < 25% CPU limit; **`TO BE FROZEN IN v1`**) |
| G6 Configuration | recorded state matches the intended case exactly: tool versions and Helm values; expected NetworkPolicy objects present/absent; expected runtime-tool DaemonSet present/absent; expected pods and Service endpoints |

Gate results are stored per run and per window; a run is valid only if all applicable gates pass for both windows. A window-level failure (G4, G5) invalidates the whole run.

### 3.9 Metrics and definitions

| Metric | Definition | Source | Level | Role |
| --- | --- | --- | --- | --- |
| `http_p95_latency_ms` | p95 HTTP latency of the `inter` (inter-node) window at `QPS_inter`, parsed from Fortio histogram | Fortio JSON | run | **Global primary outcome** |
| `http_p50_latency_ms`, `http_p99_latency_ms` | p50/p99 from the same `inter` window histogram | Fortio JSON | run | Secondary |
| `intra_http_p95_latency_ms` | p95 of the `intra` (intra-node) window at `QPS_intra`; same contrasts and decision rule applied as a secondary estimand | Fortio JSON | run | Secondary (confirmatory) |
| `http_error_pct`, `qps_target`, `qps_achieved` | error rate, target and achieved throughput per window | Fortio JSON | window | Secondary / validity (G5) |
| `agent_cpu_cores` | time-average over the window of $\sum \text{rate}(\texttt{container\_cpu\_usage\_seconds\_total})$ for the relevant agent containers (reported separately for Falco, Tetragon, and Cilium) | Prometheus + cAdvisor | run | Secondary (confirmatory for H2) |
| `agent_memory_mib` | time-average of $\sum \texttt{container\_memory\_working\_set\_bytes}$ for the same containers | Prometheus + cAdvisor | run | Secondary |
| `node_cpu_cores`, `node_cpu_saturation` | node-level CPU usage and throttling/steal indicators for the worker nodes | Prometheus + node_exporter | run | Secondary / stability |
| `detection_latency_ms` | $t_{\text{tool event}} - t_{\text{generator emit}}$ for each matched nonce (matched by unique nonce; tool JSON timestamp fields) | tool JSON + generator log | event | RQ4 primary; secondary elsewhere |
| `event_loss_pct` | $100 \times (1 - \text{unique matched nonces} / \text{emitted nonces})$ | generator log + tool JSON | window | RQ4 primary |
| `fp_count`, `fp_rate` | detection records not attributable to an injected ground-truth event (per 1,000 emitted events and per 10 min), by rule/policy identity | tool JSON | window | Secondary |
| `fn_count` | tagged validity probes not detected (validity only) | validity gate | run | Gate |
| `reported recorded drops` | tool-internal drop counters reported by Falco/Tetragon metrics endpoints | tool metrics | window | Supporting evidence for loss |

Exact PromQL expressions, timestamp field names, and parser mapping are frozen with `analysis/detection_parser.py` in v1 and archived in the registration appendices.

### 3.10 Sample size and power (pilot → v1)

- **Pilot:** 3–5 blocks (excluded from confirmatory inference) provide calibration for `QPS_inter`, `QPS_intra`, `C_inter`, `C_intra`, `R_ref`, sweep levels, window lengths, quiescence, and headroom thresholds, and estimate the variance of the primary contrast.
- **QPS calibration:** performed on `base` only and independently per topology (protocol §5): $QPS_{\text{inter}} = 0.60 \times QPS_{\max,\text{inter}}^{\text{base}}$ and $QPS_{\text{intra}} = 0.60 \times QPS_{\max,\text{intra}}^{\text{base}}$, where $QPS_{\max,t}^{\text{base}}$ is the highest offered level meeting the error-rate, saturation-knee, Fortio-headroom, and worker-CPU criteria. Each capacity is confirmed with 3 replicate windows (candidate: p95 CV < 5%) and rounded to a fixed precision (candidate: nearest 10 RPS) before freezing. Fortio client CPU and throttling are checked at the calibrated value so that Fortio is not the bottleneck (candidate: < 60% of CPU limit, zero throttled periods).
- **Variance estimate:** from the pilot, estimate $\sigma_{\theta}$ = standard deviation of the per-block log interaction contrast $\theta_{\text{falco},b}$ and $\theta_{\text{tetragon},b}$ for the primary outcome (and, optionally, for the intra-node secondary outcome).
- **SESOI (smallest effect size of interest):** **`TO BE FROZEN IN v1`**. Candidate: $|\theta| = \ln(1.05)$ (5% super- or sub-additivity on the ratio scale), subject to being practically meaningful and distinguishable from the measured noise floor. The SESOI for equivalence bounds is $S = 1.05$ ($[1/S, S]$).
- **Power simulation:** choose the number of confirmatory blocks $N$ as the smallest **even** value (required by block-level window-order counterbalancing: $N/2$ `inter-first`, $N/2$ `intra-first`; if the smallest value is odd, round up to the next even value) giving ≥ 80% power, in a 10,000-replication simulation, to detect a true interaction of magnitude $|\theta| = \ln(S)$ under the pilot-estimated noise, using the two-test Holm procedure at family-wise $\alpha = 0.05$. If that $N$ is infeasible, v1 records the achievable minimum detectable effect (MDE), drops equivalence claims, and proceeds with the declared precision.
- **Freezing:** $N$ (even), SESOI, `QPS_inter`, `QPS_intra`, `C_inter`, `C_intra`, `R_ref`, sweep levels, window lengths, quiescence, and headroom thresholds are frozen in v1 before confirmatory data collection.

### 3.11 Statistical analysis plan

**Confirmatory (RQ3 — primary).**

1. For each tool (falco, tetragon) and block $b$, compute $\theta_{\text{falco},b}$ and $\theta_{\text{tetragon},b}$ from the four cells on log scale.
2. Point estimate: $\hat{\theta}_{\text{falco}}$, $\hat{\theta}_{\text{tetragon}}$ = means of the per-block contrasts; report $R_{\text{falco}} = \exp(\hat{\theta}_{\text{falco}})$ and $R_{\text{tetragon}} = \exp(\hat{\theta}_{\text{tetragon}})$.
3. 95% CI: block bootstrap (BCa, 10,000 resamples, seeded) over blocks.
4. Test: within-block randomization test (Monte Carlo, 10,000 seeded within-block re-labelings of the six cases); two-sided.
5. Multiplicity: Holm correction across the two primary interaction tests (Falco, Tetragon) at family-wise $\alpha = 0.05$.
6. Decision rule per tool: if the 95% CI of $R_{\text{falco}}$ (or $R_{\text{tetragon}}$) is entirely above 1 → super-additive; entirely below 1 → sub-additive; entirely within $[1/S, S]$ → "no interaction beyond SESOI" (equivalence); otherwise inconclusive.
7. Cross-check model: OLS of $\ln Y$ on `network_policy * runtime + block`; if invalid runs prevent a balanced design, a REML mixed model with random block intercept; the interaction contrast from the regression must reproduce $\hat{\theta}_{\text{falco}}$ and $\hat{\theta}_{\text{tetragon}}$ (report both).

**Secondary intra-node estimand.** The same contrasts, confidence intervals, randomization test, and decision rule are applied to $Y^{\text{intra}}$ (intra-node HTTP p95 at `QPS_intra`), reported as secondary and labelled as such. Absolute latencies are never compared across topologies; each topology is compared only against its own `base`.

**RQ1 and RQ2.** Secondary contrasts (`effect_np`, `effect_falco`, `effect_tetragon`, incremental contrasts) estimated with 95% block-bootstrap CIs and randomization tests, Holm-adjusted within the secondary family; resource metrics (`agent_cpu_cores`, `agent_memory_mib`) analyzed analogously on log scale for H2.

**Interpretive.** Additive interaction $I_{\text{falco}}, I_{\text{tetragon}}$ in milliseconds: mean with 95% bootstrap CI; clearly labelled interpretive.

**RQ4 (sweep).** For each tool and rate: `event_loss_pct`, detection latency p50/p95 over matched events, `agent_cpu_cores`, inter-node `http_p95_latency_ms` at `QPS_inter` (descriptive curves). Pre-specified summaries: saturation rate = lowest tested rate with loss > 1%; log-log regression slope of detection latency on rate over rates with loss ≤ 1% (95% CI). Holm across the two tools per endpoint. Exploratory unless powered otherwise in v1.

**Outlier and missing-data policy.** Valid runs are never excluded as outliers; the primary analysis uses all valid runs. Pre-specified sensitivity analyses: median-based summaries and winsorization (clearly reported as sensitivity, not primary). Invalid runs and their reasons are reported in full.

**Blinding.** Conditions cannot be blinded to the experimenter during execution. Analyst degrees of freedom are constrained by pre-specified scripts in `analysis/`; analysis runs on recorded case IDs and run metadata without manual edits.

**Software.** Python 3.12+, NumPy, SciPy, statsmodels, pandas; analysis code versioned in `analysis/`; all random seeds recorded.

### 3.12 Exploratory mechanism sub-study (not confirmatory)

After the main validity of the harness is confirmed: dedicated runs on a subset of cases (`base`, `falco`, `tetragon`, `np-falco`, `np-tetragon`) with `kernel.bpf_stats_enabled=1` enabled identically across these runs only (to avoid contaminating main runs). Per worker, `bpftool prog show` snapshots (`run_cnt`, `run_time`) are taken before and after the measurement window, with program-to-component attribution (Cilium, Falco, Tetragon) where possible. Purpose: attribute overhead to in-kernel program execution versus user-space agent processing, and support or qualify any interaction result (H5). Not part of confirmatory inference and reported separately.

### 3.13 Threats to validity (planned full analysis in `docs/threats-to-validity.md`)

- **Construct:** architectural asymmetry between Falco and Tetragon (hook points, filtering, export path); observation scope equivalence is an approximation; only standard `NetworkPolicy` is tested; workload is benign and synthetic.
- **Internal:** resource drift and thermal effects across blocks (mitigated by blocking, randomization, base-cell drift monitoring); clock skew (chrony, offset gate); virtualization/host noise (pinning rules, pilot noise-floor check); configuration leakage between cases (idempotent reconciliation, validity gate G6).
- **External:** one CNI, pinned versions (Cilium 1.20.5, Falco chart 9.2.2, Tetragon 1.8.0), one kernel/runtime, two workers, one workload family; generalization to other CNIs, L7 policies, encryption, scales, and clouds is out of scope.
- **Conclusion:** null interaction is informative only within equivalence bounds; otherwise reported as inconclusive with the MDE. RQ4 dose–response relationships are limited to tested rates.

### 3.14 Out of scope for this registration

Calico comparisons; Cilium L7 (`CiliumNetworkPolicy`); WireGuard/IPsec encryption; Tetragon enforcement (`Sigkill`); service mesh; multi-cloud/multi-CNI; IPv6/dual-stack; other workload families. Adding any of these requires a new pre-registration version or explicit exploratory labelling.

### 3.15 Data, artifact, and ethics

- **Data:** raw Fortio JSON, Prometheus exports, generator logs, tool JSON, metadata snapshots, and analysis outputs are archived; released on Zenodo with a DOI at publication. Code is MIT licensed; data and documentation are CC-BY-4.0.
- **Safety:** all workloads and probes are benign; no attack tooling is included or executed; experiments run only on disposable lab clusters; the destructive Tetragon `Sigkill` example is never applied.
- **Authorship, funding, conflicts:** to be declared before v1. No vendor funding or affiliation is assumed; vendor neutrality (Cilium/Tetragon and Calico are vendor-backed projects) is stated explicitly in the paper.

### 3.16 Registration and deviations

- **v0 (this document):** pilot phase; parameters marked `TO BE FROZEN IN v1` are provisional.
- **v1 (frozen):** includes pilot-derived values, final configuration files (Falco values, Tetragon policy, Helm values), parser field mappings, PromQL definitions, SESOI, and N. Registered on OSF (timestamped DOI) and mirrored by git tag `prereg-v1` before the first confirmatory block.
- **Deviations:** every post-v1 change is recorded in `docs/deviations.md` with date, reason, and affected analyses, and is disclosed in the paper.
