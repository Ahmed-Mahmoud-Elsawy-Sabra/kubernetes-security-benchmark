# Research Design — Layered Security Performance Interaction in Kubernetes

| Field | Value |
| --- | --- |
| Document | Research design (what we study and why) |
| Version | 1.0 — design baseline, 2026-12-18 |
| Authority | Case definitions: `experiments/matrix.yaml` (`matrix_id: v2-2x3`). Statistical commitments: `docs/preregistration.md` (v0 → frozen v1). Operational detail: `docs/experimental-protocol.md`. |
| Status | Design stage. No measurements exist; no results are reported; no novelty claim is made in this document. |

---

## 1. Research Problem and Motivation

Kubernetes security guidance commonly recommends *defense in depth*: restrict pod-to-pod communication with Kubernetes `NetworkPolicy`, enforced by the Container Network Interface (CNI), and observe workload behavior at runtime with a kernel-level (eBPF-based) security tool. In a Cilium-based cluster, both layers may share the same underlying kernel instrumentation technology: Cilium attaches eBPF programs at the pod network interface for connectivity and policy enforcement, while runtime security tools attach eBPF programs at system-call or scheduling hooks to observe process activity.

Operational decisions about these layers are usually made one layer at a time. A platform team estimates the cost of enforcing `NetworkPolicy` from a CNI benchmark, estimates the cost of a runtime sensor from a tool benchmark, and assumes the cost of enabling both is approximately the sum — or the product — of the two individual costs. If the layers interact (for example, if the combined configuration costs more than the product of the individual costs, or less), single-layer measurements systematically mispredict stacked deployments.

The technical mechanisms that could produce an interaction are plausible: the layers share CPUs, memory bandwidth, kernel data structures, and process and packet paths; multiple eBPF programs may attach to overlapping execution paths and run sequentially in the kernel. However, the existence of a plausible mechanism is **not** evidence that a practically relevant interaction exists. Whether layering Cilium `NetworkPolicy` with eBPF runtime observation (Falco or Tetragon) produces super-additive, additive, or sub-additive application and resource cost is an empirical question. It is the question this study is designed to answer.

The motivation is threefold:

1. **Capacity planning.** Teams need to know whether single-layer benchmarks compose, and by how much they may over- or under-estimate the cost of a layered security posture.
2. **Trade-off transparency.** Detection load is not free: event rate drives tool CPU, detection latency, and event loss. The relationship between security value and system performance needs to be measured, not assumed.
3. **Reproducibility.** Layered-security claims should rest on a pre-registered protocol, fair configurations, archived raw data, and an executable artifact that others can rerun.

## 2. Research Gap and Positioning

### 2.1 What is already known

Two bodies of literature are adjacent to this study:

- **CNI and network-policy performance.** Earlier work evaluated overlay scalability and policy enforcement (CloudNet 2019; EuCNC 2021) and compared CNI plugins on L3/L4 and L7 policy processing, policy complexity, and pod scalability (IEEE Access, 2025). This literature quantifies the cost of the *network layer* itself.
- **Runtime-security tool evaluation.** Recent work analyzed eBPF-based system security tools including Falco and Tetragon for architecture, micro-benchmark overhead, policy enforcement latency, and log loss (IEEE Access, 2025); compared runtime monitoring tools on detection time, accuracy, and resource use (SCITEPRESS, 2025); evaluated eBPF tools for container-breakout detection and mitigation (ECMS, 2026); and examined iptables vs. eBPF data planes under zero-trust policy configurations including service mesh (2026 thesis). Practitioner benchmarks also compare Falco and Tetragon on attack-like behaviors.

### 2.2 What remains open

These studies evaluate layers in isolation, or compare tools within the same layer. They do not, to our current knowledge, estimate a **pre-registered interaction contrast** between a CNI-enforced `NetworkPolicy` layer and an eBPF runtime-observation layer on the same testbed, workload, and fairness constraints, nor do they quantify how that interaction behaves under a controlled runtime-event-rate sweep. The gap is stated here as a hypothesis to be verified, not as an established fact: a documented literature search (`docs/related-work.md`, planned) with explicit search strings, databases, inclusion criteria, and a comparison matrix will confirm or narrow it before any publication.

### 2.3 Positioning

- **Not a tool ranking.** The study does not aim to answer "which CNI is faster" or "which runtime tool is better". The individual-tool contrasts are measured because the interaction estimand requires them.
- **Not a new security mechanism.** No new enforcement or detection technique is proposed. The contribution is empirical, methodological, and artifact-based.
- **Interaction first.** The primary inferential target is the interaction contrast between the two layers, estimated directly with confidence intervals and a pre-specified smallest effect size of interest (SESOI). A null interaction is a publishable result if it is bounded narrowly enough to be informative.
- **Fair comparison as a design constraint.** Falco and Tetragon are architecturally different; the protocol defines an explicit, auditable matched-observation configuration and documents residual asymmetry rather than assuming equivalence.

## 3. Research Questions

| ID | Research question |
| --- | --- |
| **RQ1** | What is the performance overhead of enabling Kubernetes `NetworkPolicy` with Cilium? |
| **RQ2** | What is the resource overhead introduced by Falco and Tetragon individually (observation mode only)? |
| **RQ3** | Does combining network security and runtime observation introduce additional performance overhead beyond their individual costs? *(primary)* |
| **RQ4** | How does the runtime event rate affect the trade-off between detection effectiveness and system performance? |

| RQ | Estimand / contrast | Primary outcome | Decision use |
| --- | --- | --- | --- |
| RQ1 | `effect_np` $= Y(\text{np}) - Y(\text{base})$ | Inter-node HTTP p95 latency | Magnitude and CI of the NetworkPolicy cost |
| RQ2 | `effect_falco` $= Y(\text{falco}) - Y(\text{base})$; `effect_tetragon` $= Y(\text{tetragon}) - Y(\text{base})$; plus `agent_cpu_cores`, `agent_memory_mib` | Inter-node HTTP p95 latency; agent CPU/memory | Individual tool costs |
| RQ3 | Additive $I_{\text{falco}}, I_{\text{tetragon}}$; multiplicative $R_{\text{falco}}, R_{\text{tetragon}}$ | Inter-node HTTP p95 latency (primary); intra-node p95 (secondary estimand) | Super-additive, additive, or sub-additive cost; equivalence bounds |
| RQ4 | Rate–response across event rates for stacked cases | `event_loss_pct`, `detection_latency_ms`, `agent_cpu_cores`, inter-node p95 | Saturation region and performance cost of detection load |

## 4. Hypotheses

The hypotheses are stated identically in `docs/preregistration.md` §2.

| ID | Hypothesis | Linked RQ |
| --- | --- | --- |
| **H1** | Enabling the standard NetworkPolicy set (`np` vs `base`) increases inter-node HTTP p95 latency. The expected direction is positive; the effect, if present, is expected to be small (within the SESOI). | RQ1 |
| **H2a** | Relative to `base`, `falco` increases worker-node agent CPU use and application latency. | RQ2 |
| **H2b** | Relative to `base`, `tetragon` increases worker-node agent CPU use and application latency. The magnitude is not assumed equal to Falco's. | RQ2 |
| **H3** *(primary)* | The combined cost is super-additive on the ratio scale for the primary outcome: $R_{\text{falco}} > 1$ and $R_{\text{tetragon}} > 1$. Tested two-sided; the directional wording does not imply one-sided testing. | RQ3 |
| **H4** | As the runtime event rate increases: (a) event loss increases and becomes non-zero above a tool-specific saturation rate; (b) detection latency increases; (c) agent CPU use increases; (d) inter-node HTTP p95 latency does not decrease. | RQ4 |
| **H5** *(exploratory mechanism)* | With `kernel.bpf_stats_enabled=1` enabled identically in a separate sub-study, per-program eBPF `run_time` of Cilium's own programs does not change when Falco or Tetragon is layered on top, while total program runtime increases by approximately the added tools' runtime. A systematic deviation is candidate evidence of in-kernel interference. | RQ3 mechanism |

A null result for H3 is interpretable through equivalence bounds: if the 95% CI of $R$ lies inside the SESOI interval, the study reports "no interaction beyond SESOI"; otherwise the result is reported as inconclusive together with its minimum detectable effect.

## 5. Factorial Experimental Design

### 5.1 2 × 3 factorial matrix

The study is a **2 × 3 blocked factorial experiment**. The CNI is held constant (Cilium). The factors are **NetworkPolicy** (`off`, `on`) and **Runtime observation** (`none`, `falco`, `tetragon`).

| Case ID | NetworkPolicy | Runtime | Role |
| --- | --- | --- | --- |
| `base` | off | none | Cilium baseline |
| `np` | on | none | NetworkPolicy effect |
| `falco` | off | falco | Falco individual effect |
| `tetragon` | off | tetragon | Tetragon individual effect |
| `np-falco` | on | falco | Combined layer (NetworkPolicy × Falco) |
| `np-tetragon` | on | tetragon | Combined layer (NetworkPolicy × Tetragon) |

The two interaction contrasts are read from the same six cells:

- **Falco slice:** `base`, `np`, `falco`, `np-falco`.
- **Tetragon slice:** `base`, `np`, `tetragon`, `np-tetragon`.

The two slices share `base` and `np`. All six cells are therefore analyzed in **one factorial model** (`log Y ~ network_policy * runtime + block`) rather than as two separate 2 × 2 experiments. This preserves the shared cells, uses the pooled residual variance, and keeps the two interaction contrasts in a single, coherent family for multiplicity control.

### 5.2 Why this design

- **Cilium is fixed** in every condition so that CNI choice is not a hidden factor; the estimand is the effect of layering policies and runtime observation on one data plane, not a CNI comparison.
- **Calico is excluded** from the primary design. Adding it would multiply the number of conditions and confound the interaction question with a CNI-selection question. It is deferred to a separate extension.
- **Runtime tools run in observation mode only** (no blocking, no `Sigkill`). Enforcement is a different treatment with a different outcome; it is out of scope.
- **Blocking** (a block = all six cases) removes block-to-block drift from the contrasts of interest, and randomization of case order within each block protects against order and thermal effects.
- **The two topology windows are sequential, never concurrent** (see §6.4 and the protocol). Running inter-node and intra-node loads at the same time would create a third interaction — between the two loads — and confound attribution.

### 5.3 Authoritative identifiers and compatibility table

In all new files, scripts, and data, cases are referenced **only** by their descriptive IDs. The retired letters appear nowhere else and must not be used in scripts or datasets. Because three naming schemes existed during planning, this table records their correspondence once:

| Authoritative case ID | Superseded 6-case planning letter | Legacy scaffold (`v0.1.0-scaffold`, retired) |
| --- | --- | --- |
| `base` | A | A (Cilium only — same condition) |
| `np` | B | C (legacy B was Calico + NP — unrelated) |
| `falco` | C | no direct equivalent (legacy D was NP + Falco) |
| `tetragon` | D | no direct equivalent (legacy E was NP + Tetragon) |
| `np-falco` | E | D |
| `np-tetragon` | F | E |

Interaction identifiers follow `experiments/matrix.yaml`: `I_falco`, `I_tetragon` (additive interaction, ms), `theta_falco`, `theta_tetragon` (per-block log contrast), `R_falco`, `R_tetragon` (multiplicative interaction, primary). The subscripts name the runtime tool (Falco, Tetragon), never a retired case letter.

### 5.4 Fixed conditions

Held identical across all cases, blocks, and runs: Cilium version and Helm values (`kubeProxyReplacement=false`, tunnel/VXLAN, pod CIDR `10.244.0.0/16`, Hubble disabled during measurement); the standard NetworkPolicy set in all `on` cases; observation-only runtime configuration; workloads, deterministic pod placement, topology-specific HTTP loads (`QPS_inter`, `QPS_intra`) executed in sequential (never concurrent) windows, reference runtime event stream (`R_ref`), and monitoring stack; kernel, container runtime, Kubernetes version, and hardware.

### 5.5 Structured design summary

The machine-readable design is `experiments/matrix.yaml`. It defines the cases, the primary and secondary metrics, the measurement windows, the QPS calibration rule, the reference runtime stream, the interaction contrasts (`I_*`, `theta_*`, `R_*`), the secondary contrasts, and the event-rate sweep, and is the single source of truth consumed by scripts, analysis, and documentation.

## 6. Variables and Estimands

### 6.1 Notation

- $c$: case, one of the six case IDs; $b$: block index.
- $Y_{c,b}$: run-level **primary outcome** — inter-node HTTP p95 latency (ms) — measured in the run's `inter` window at fixed offered load `QPS_inter`.
- $Y^{\text{intra}}_{c,b}$: run-level **secondary topology outcome** — intra-node HTTP p95 latency (ms) — measured in the run's `intra` window at fixed offered load `QPS_intra`.
- A run is one case configuration executed once in one block. The run is the unit of analysis; requests within a run are summarized into one run-level percentile per window so that the analysis does not pretend that thousands of correlated requests are independent observations.

### 6.2 Interaction estimands

With the descriptive case IDs (subscripts name the runtime tool, never a retired case letter):

$$I_{\text{falco}} = Y(\text{np-falco}) - Y(\text{np}) - Y(\text{falco}) + Y(\text{base})$$

$$I_{\text{tetragon}} = Y(\text{np-tetragon}) - Y(\text{np}) - Y(\text{tetragon}) + Y(\text{base})$$

Per block $b$:

$$\theta_{\text{falco},b} = \ln Y_{\text{np-falco},b} - \ln Y_{\text{np},b} - \ln Y_{\text{falco},b} + \ln Y_{\text{base},b}, \qquad R_{\text{falco}} = \exp\!\big(\mathbb{E}[\theta_{\text{falco},b}]\big)$$

$$\theta_{\text{tetragon},b} = \ln Y_{\text{np-tetragon},b} - \ln Y_{\text{np},b} - \ln Y_{\text{tetragon},b} + \ln Y_{\text{base},b}, \qquad R_{\text{tetragon}} = \exp\!\big(\mathbb{E}[\theta_{\text{tetragon},b}]\big)$$

On a single block $b$, the exponential of the log contrast equals the ratio of ratios:

$$\exp(\theta_{\text{falco},b}) = \frac{Y_{\text{np-falco},b} \times Y_{\text{base},b}}{Y_{\text{np},b} \times Y_{\text{falco},b}}, \qquad \exp(\theta_{\text{tetragon},b}) = \frac{Y_{\text{np-tetragon},b} \times Y_{\text{base},b}}{Y_{\text{np},b} \times Y_{\text{tetragon},b}}$$

Identifiers follow `experiments/matrix.yaml`: `I_falco`, `I_tetragon` (additive), `theta_falco`, `theta_tetragon` (log contrast), `R_falco`, `R_tetragon` (multiplicative). The same contrasts are defined identically on $Y^{\text{intra}}$ as secondary estimands.

### 6.3 Estimand hierarchy

| Level | Estimand | Scale | Inference |
| --- | --- | --- | --- |
| **Primary (confirmatory)** | $R_{\text{falco}}$, $R_{\text{tetragon}}$ on inter-node HTTP p95 | Multiplicative (log scale) | 95% block-bootstrap CI, within-block randomization test, Holm across the two tests; equivalence rule against SESOI |
| Secondary confirmatory | Same interaction contrasts on intra-node HTTP p95 ($Y^{\text{intra}}$); `agent_cpu_cores`, `agent_memory_mib` for H2 | Log scale | 95% CIs; reported as secondary |
| Secondary interpretive | $I_{\text{falco}}$, $I_{\text{tetragon}}$ in milliseconds | Additive (ms) | Point estimate + 95% bootstrap CI |
| Secondary contrasts | `effect_np`, `effect_falco`, `effect_tetragon`, incremental contrasts (see `matrix.yaml`) | Additive or log as appropriate | 95% CIs, Holm within family |
| RQ4 | Rate–response of loss, detection latency, agent CPU, HTTP p95 | As defined in protocol | Descriptive curves, saturation summaries, pre-specified slopes |
| Exploratory | Mechanism sub-study, sensitivity analyses, default-ruleset comparison | — | Clearly labelled exploratory |

### 6.4 Topology-specific loads and estimand separation

Each topology is calibrated independently on `base` during the pilot:

$$QPS_{\text{inter}} = 0.60 \times QPS_{\max,\text{inter}}^{\text{base}}, \qquad QPS_{\text{intra}} = 0.60 \times QPS_{\max,\text{intra}}^{\text{base}}$$

and each value is then fixed for all six cases. This keeps each topology at a comparable level of relative pressure (60% of its own baseline capacity) instead of testing intra-node at a much lighter absolute load. Because the two topologies run at different absolute request rates, **latencies are never compared across topologies as if the load were the same**. Every confirmatory comparison is *within* a topology, against that topology's own `base`. The inter-node window is primary; the intra-node window is a secondary estimand analyzed with the same contrasts and decision rules.

### 6.5 Decision rule (primary)

For each tool (Falco, Tetragon), using $R_{\text{falco}}$ or $R_{\text{tetragon}}$ respectively:

- 95% CI of $R_{\text{falco}}$ (or $R_{\text{tetragon}}$) entirely above 1 → **super-additive**;
- entirely below 1 → **sub-additive**;
- entirely within $[1/S, S]$ → **no interaction beyond SESOI** (equivalence), with $S$ the SESOI ratio (candidate $S = 1.05$);
- otherwise → **inconclusive**, reported with the minimum detectable effect.

## 7. Additive and Multiplicative Interaction

### 7.1 Two scales, one primary

Latency is positive and right-skewed, and security overheads are naturally discussed as relative changes. For these reasons:

- The **multiplicative interaction** on the log scale is the primary inferential estimand.
- The **additive interaction** in milliseconds is reported as an interpretive secondary summary.

### 7.2 Interpretation of the multiplicative interaction

Define the individual cost factors relative to the baseline:

$$F_{\text{NP}} = \frac{Y(\text{np})}{Y(\text{base})}, \qquad F_{\text{falco}} = \frac{Y(\text{falco})}{Y(\text{base})}, \qquad F_{\text{tetragon}} = \frac{Y(\text{tetragon})}{Y(\text{base})}$$

If the two layers composed multiplicatively with no interaction, the expected combined latency for the Falco stack would be:

$$Y_{\text{expected}}(\text{np-falco}) = Y(\text{base}) \cdot F_{\text{NP}} \cdot F_{\text{falco}} = \frac{Y(\text{np}) \cdot Y(\text{falco})}{Y(\text{base})}$$

and analogously for the Tetragon stack. The ratio of observed to expected combined latency is therefore the ratio-of-ratios:

$$R_{\text{falco}} = \frac{Y(\text{np-falco})}{Y_{\text{expected}}(\text{np-falco})} = \frac{Y(\text{np-falco}) \cdot Y(\text{base})}{Y(\text{np}) \cdot Y(\text{falco})}, \qquad R_{\text{tetragon}} = \frac{Y(\text{np-tetragon}) \cdot Y(\text{base})}{Y(\text{np}) \cdot Y(\text{tetragon})}$$

| Value (latency; higher is worse) | Interpretation |
| --- | --- |
| $R_{\text{falco}} > 1$ or $R_{\text{tetragon}} > 1$ | **Super-additive cost** — the combined configuration costs more than the product of the individual costs |
| $R_{\text{falco}} = 1$ or $R_{\text{tetragon}} = 1$ | **No interaction** (multiplicative) |
| $R_{\text{falco}} < 1$ or $R_{\text{tetragon}} < 1$ | **Sub-additive cost** — the combined configuration costs less than expected |

For the additive contrast, $I_{\text{falco}} > 0$ or $I_{\text{tetragon}} > 0$ means super-additive cost in milliseconds, and $I_{\text{falco}} < 0$ or $I_{\text{tetragon}} < 0$ means sub-additive cost. For throughput (a secondary outcome where higher is better) the direction of interpretation reverses; latency is the primary outcome, so the table above governs confirmatory conclusions.

### 7.3 Why not rely on separate significance tests

An interaction is a property of a contrast between four cells. Concluding "there is an interaction" because one combined case is significant and another is not — or because two separate tests differ in significance — is invalid. The analysis therefore estimates the contrast directly (per-block on the log scale), attaches a confidence interval and a randomization test to that contrast, and controls multiplicity across the two interaction tests with Holm's procedure.

## 8. Primary and Secondary Outcomes

### 8.1 Outcome hierarchy

| Tier | Outcome | Definition |
| --- | --- | --- |
| **Primary** | Inter-node HTTP p95 latency (`http_p95_latency_ms`) | Run-level p95 over the 120 s `inter` measurement window at `QPS_inter`, inter-node placement (client on worker-1 → `web-w2` on worker-2) |
| Secondary (confirmatory) | Intra-node HTTP p95 latency (`intra_http_p95_latency_ms`) | Run-level p95 over the 120 s `intra` measurement window at `QPS_intra`, intra-node placement (client → `web-w1` on worker-1) |
| Secondary (confirmatory) | Agent CPU and memory (`agent_cpu_cores`, `agent_memory_mib`) | Time-averaged cAdvisor metrics for Falco, Tetragon, and Cilium containers over the measurement window (Prometheus) |
| Secondary (interpretive) | Additive interaction $I_{\text{falco}}, I_{\text{tetragon}}$ | Milliseconds; 95% bootstrap CI |
| Secondary (descriptive) | p50/p99 latency, error rate, achieved QPS, node CPU, detection latency, event loss, false positives | Definitions in `docs/experimental-protocol.md` §11 |
| Exploratory | `bpftool` per-program runtime, sensitivity analyses, as-shipped default rulesets | Not confirmatory; reported separately |

### 8.2 Primary vs secondary declarations

- One **global primary outcome** exists: inter-node HTTP p95 latency. The primary confirmatory inference concerns only the two multiplicative interaction contrasts ($R_{\text{falco}}, R_{\text{tetragon}}$) on this outcome.
- Intra-node HTTP p95 answers the same interaction question on the second topology and is reported as a **secondary estimand**, with the same contrasts, CIs, and decision rule, clearly labelled secondary.
- Throughput, p50/p99, error rate, memory, node CPU, detection latency, loss, and false positives are secondary or descriptive; they do not change the primary conclusion.
- RQ4 endpoints (`event_loss_pct`, `detection_latency_ms`) are primary *within RQ4* and are analysed in a separate pre-specified family (Holm across the two tools per endpoint).

### 8.3 Measurement units and timing

- Each measurement window has a 60 s warm-up (discarded) followed by a 120 s measurement window (recorded), with the offered load fixed by the topology's calibrated QPS (candidate values; frozen in v1).
- The two windows are executed sequentially within a run, separated by a quiescence period that verifies resource stabilization (candidate 60 s, maximum wait 180 s; frozen in v1); they are never concurrent.
- The order of the two windows is counterbalanced at the block level: confirmatory blocks must be even in number, with half running `inter → intra` and half running `intra → inter`, assigned by a recorded random permutation. This removes order effects from the within-block contrasts while keeping all six cases in a block on the same order.

## 9. Scope and Contributions

### 9.1 In scope

- Cilium as the fixed CNI; standard Kubernetes `NetworkPolicy` as the network-security factor.
- Falco and Tetragon in observation-only mode as the runtime-security factor.
- 2 × 3 factorial design with blocked randomization; one control-plane and two worker nodes; deterministically placed pods.
- Inter-node (primary) and intra-node (secondary) HTTP load at independently calibrated, fixed QPS values; sequential windows.
- RQ4 event-rate sweep on the two stacked configurations (`np-falco`, `np-tetragon`).
- An exploratory mechanism sub-study (`bpftool` runtime statistics) to support or qualify the performance findings.
- Pre-registration (v0 pilot → v1 frozen), reproducible artifact, archived raw data.

### 9.2 Out of scope (for now)

Calico comparisons; Cilium L7 (`CiliumNetworkPolicy`); WireGuard/IPsec encryption; Tetragon enforcement (`Sigkill`); service mesh; multi-cloud or multi-CNI setups; IPv6/dual-stack. Each would require its own design and pre-registration.

### 9.3 Intended contributions

1. **A reproducible benchmark design** for layered Kubernetes network and runtime security: factorial matrix, matched-observation configuration, calibration procedure, validity gates, instrumentation, and an executable artifact.
2. **A pre-registered quantitative estimate of the interaction** between NetworkPolicy enforcement and eBPF runtime observation for two widely used runtime tools — with confidence intervals and equivalence bounds, so that both the presence and the bounded absence of an interaction are informative.
3. **A performance–security trade-off analysis** (RQ4): how detection latency, event loss, and resource cost evolve with runtime event rate under stacked layers.
4. **Mechanistic support (exploratory):** attribution of overhead to in-kernel eBPF program runtime versus user-space agent processing.

These contributions are planned, not claimed as achieved. They become claims only after confirmatory data and analysis exist.

## 10. Limitations and Novelty Claims

### 10.1 Anticipated limitations

- **Construct:** Falco and Tetragon are architecturally different (hook points, filtering location, export path); "matched observation scope" is an approximation whose residual asymmetry is documented. Only standard L3/L4 `NetworkPolicy` is tested, so results do not cover L7 policies or encryption.
- **Internal:** resource drift and thermal effects across blocks (mitigated by blocking, randomization, and `base`-cell drift monitoring); clock skew (chrony with a logged offset gate); virtualization noise if VMs share a physical host (mitigated by CPU pinning rules and a pilot noise-floor check).
- **External:** one CNI, pinned versions (Cilium 1.20.5, Falco chart 9.2.2, Tetragon chart 1.8.0), one kernel/runtime, two workers, one synthetic benign workload family; generalization to other CNIs, versions, scales, clouds, or production traffic is not claimed.
- **Conclusion:** a null interaction is informative only if the CI is narrower than the SESOI; otherwise the study reports the minimum detectable effect and draws no equivalence conclusion. RQ4 trends are limited to the tested rates.
- **Measurement:** run-level percentiles from a finite window; timer and export path latencies are part of what is measured and are identical in intent across tools.

### 10.2 Novelty claim policy

- **No claim of being first is made in any file until** `docs/related-work.md` documents a systematic search (databases, search strings, dates, inclusion criteria, comparison matrix) and confirms the gap statement in §2.2.
- After that search, the strongest permitted phrasing is scoped and dated, e.g. *"To our knowledge, following a search of IEEE Xplore, ACM DL, Scopus, and Google Scholar on <date> with the query set in Appendix <X>, the interaction between Cilium NetworkPolicy enforcement and eBPF runtime observation has not been quantified with a pre-registered factorial design."*
- The word **interference** is reserved for mechanism-level evidence (e.g., per-program eBPF runtime deviation in the exploratory sub-study). Performance results are described as **interaction** and **cumulative overhead**.
- Single-layer overhead results are reported as **replications with CIs**, never as novel findings.
- A null interaction is reported as bounded absence via equivalence bounds, not as "no effect"; an inconclusive result is reported with its minimum detectable effect.

### 10.3 References (preliminary)

- Kim et al., "Exploring Security Enhancements in Kubernetes CNI: A Deep Dive Into Network Policies," *IEEE Access*, 2025.
- "An In-Depth Analysis of eBPF-Based System Security Tools in Cloud-Native Environments," *IEEE Access*, 2025.
- Syairozi and Arizal, "Comparative Analysis of eBPF-Based Runtime Security Monitoring Tools in Monitoring and Threat Detection on Kubernetes," *SCITEPRESS*, 2025.
- Cherepiuk and Plichta, "Using eBPF-Based Tools for Detection and Mitigation of Container Breakouts and Privilege Escalation," *ECMS*, 2026.
- "Network Policies in Kubernetes: Performance Evaluation and Security Analysis," *EuCNC*, 2021.
- "Scalability of Container Overlays for Policy Enforcement in Digital Marketplaces," *CloudNet*, 2019.

The final, verified reference list is maintained in `docs/related-work.md` (planned).
