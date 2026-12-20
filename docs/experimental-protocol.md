# Experimental Protocol — Layered Security Performance Interaction in Kubernetes

| Field | Value |
| --- | --- |
| Document | Experimental protocol (how the experiment is executed, step by step) |
| Version | 1.0 — protocol baseline for pilot, 2026-12-18 |
| Applies to | `experiments/matrix.yaml` (`matrix_id: v2-2x3`) |
| Companions | `docs/research-design.md` (why), `docs/preregistration.md` (statistical commitments), `README.md` |
| Status | Design stage; implementation follows in Phase 2. Values marked *candidate* are pilot defaults frozen in pre-registration v1. |

**Conventions.** Case identifiers are the authoritative descriptive IDs from `experiments/matrix.yaml` (`base`, `np`, `falco`, `tetragon`, `np-falco`, `np-tetragon`). Retired letters must not appear in scripts or data. "MUST/SHOULD/MAY" state requirements on the orchestrator and measurement harness. All timestamps are UTC epoch nanoseconds unless stated otherwise.

---

## 1. Testbed Architecture

### 1.1 Nodes

| Node | Role | Components |
| --- | --- | --- |
| `cp-1` | control plane | kube-apiserver, etcd, scheduler, controller-manager, kube-proxy, kubelet, containerd, Prometheus, node_exporter, optional Grafana. Tainted so workloads do not schedule here. |
| `worker-1` | worker | kubelet, containerd, kube-proxy, Cilium agent, runtime-tool DaemonSet pods (when the case enables one), measurement pods (see §2). |
| `worker-2` | worker | kubelet, containerd, kube-proxy, Cilium agent, runtime-tool DaemonSet pods (when the case enables one), `web-w2`. |

All nodes run the same OS, kernel, container runtime, and Kubernetes version (kubeadm provisioned). Hardware and OS parameters are recorded per run. If the nodes are virtual machines on a single physical host, every VM's vCPUs MUST be pinned to disjoint physical cores with no CPU overcommit; otherwise separate hosts are required. CPU governor, turbo state, and mitigations are recorded and identical across conditions.

### 1.2 Software baseline

| Component | Version / setting | Notes |
| --- | --- | --- |
| Kubernetes | pinned; recorded from snapshot | kubeadm; kube-proxy retained |
| Cilium | `CILIUM_VERSION` (default `1.20.5`) | `kubeProxyReplacement=false`, `routingMode=tunnel`, `tunnelProtocol=vxlan`, IPAM `cluster-pool`, pod CIDR `10.244.0.0/16` |
| Hubble | disabled during measurement windows | not used as an instrument during windows |
| Falco | chart `FALCO_CHART_VERSION` (`9.2.2`), driver `modern_ebpf` | observation only; matched configuration (§7) |
| Tetragon | chart `TETRAGON_CHART_VERSION` (`1.8.0`) | observation only; matched configuration (§7) |
| Calico | not installed | out of scope |
| Monitoring | Prometheus, node_exporter, cAdvisor (kubelet), optional Grafana | runs on `cp-1` only (§1.3) |
| Images | pinned by digest in pre-registration v1 | digests recorded per run via snapshot |

### 1.3 Monitoring placement and isolation

The monitoring stack runs on `cp-1` with tolerations. It is identical in every case and block; its resource usage is never attributed to any security tool. Control-plane and monitoring traffic is constant across conditions. No other workloads, DaemonSets, or operators run on the workers during measurement beyond those listed in §1.1–1.2 and §2.

### 1.4 Provisioning and state

- Infrastructure-as-code (Phase 2) provisions or restores a clean testbed per block: kubeadm init/join, Cilium install, namespaces, service accounts, pinned images pre-pulled, monitoring deployed.
- A block starts from a verified clean baseline state: Cilium only, no NetworkPolicy objects in tenant namespaces, no runtime-tool release installed.
- `scripts/configure-case.sh <case_id>` MUST be idempotent and reconcile the live cluster to the target case (apply/remove NetworkPolicy manifests; install/remove the Falco or Tetragon Helm release; verify the other runtime tool is absent). Residual cluster-scoped objects (e.g., Tetragon CRDs) after uninstall are documented and identical for every run of that case.
- Every run stores a snapshot: `kubectl version`, node info, `helm list -A`, Helm values, rendered `helm template` for installed charts, image IDs (`imageID`) for all containers, NetworkPolicy objects, pods with nodes and pod IPs, Service endpoints, kernel version, CPU governor, pod MTU, chrony offsets.

### 1.5 Time synchronization

chronyd runs on every node. The measured offset is logged at the start and end of every measurement window and is a validity gate (G4). Nodes MUST have converged before a block starts.

---

## 2. Node and Pod Placement

### 2.1 Workload placement (fixed by design)

Placement is deterministic via `nodeSelector` / required node affinity — never left to the scheduler or to anti-affinity alone.

| Workload | Namespace | Node | Replicas | Image | Purpose |
| --- | --- | --- | --- | --- | --- |
| `web-w1` (Deployment + Service) | `tenant-a` | `worker-1` | 1 | nginx, pinned | Intra-node HTTP server |
| `web-w2` (Deployment + Service) | `tenant-a` | `worker-2` | 1 | nginx, pinned | Inter-node HTTP server |
| `fortio-client` | `tenant-a` | `worker-1` | 1 | Fortio, pinned | P1 HTTP load generator |
| `probe-generator` | `tenant-a` | `worker-1` | 1 | `python:3.13-slim` + generator | P2 runtime event stream (§6) |
| `tenant-b` web + `test-client` | `tenant-b` | deterministic nodeSelector | 1 each | nginx / busybox, pinned | Cross-tenant connectivity gate (G2) |
| `tenant-c` web + `test-client` | `tenant-c` | deterministic nodeSelector | 1 each | nginx / busybox, pinned | Cross-tenant connectivity gate (G2) |

- All measurement pods live in `tenant-a` so the same standard NetworkPolicy set (`default-deny-all`, `allow-dns-egress`, `allow-same-tenant`) selects them in every `on` case. Nothing in the workload manifests differs between cases.
- Resource requests and limits for `fortio-client` and `probe-generator` are fixed in their manifests (values frozen in pre-registration v1) with enough CPU headroom that neither becomes the bottleneck (§5.3, G5).
- `web-w1`, `web-w2`, and the tenant-b/c pods exist in every case; only the NetworkPolicy objects and the runtime tool differ between cases.

### 2.2 Placement verification (before every measurement window and after)

For every workload pod, the harness MUST verify and record:

1. `spec.nodeName` equals the planned node;
2. Pod phase `Running`, Ready condition true, and pod IP recorded;
3. the Service endpoint backing the window's target (`web-w1` or `web-w2`) resolves to the expected pod IP;
4. no pod restart occurred since the snapshot.

Any mismatch, reschedule, or IP change in a run makes the run invalid (G1). `kubectl get pod -o wide` alone is not sufficient evidence; the recorded fields (nodeName, podIP, imageID, startTime, restartCount) are stored in the run metadata.

### 2.3 Forbidden placement and activity

- Measurement pods MUST NOT run on `cp-1`.
- No `kubectl exec`, `kubectl cp`, log streaming, or port-forward into measurement pods while a measurement window is active; window lifecycle is driven through the Kubernetes API (Job/ConfigMap/Deployment changes) and results are collected from node-local files after the window closes. This avoids injecting extra runtime events and API latency into the window.

---

## 3. Network Topology

### 3.1 Data paths

**Inter-node path (`inter` window):**

```
fortio-client (worker-1)
  → pod veth / egress hook (Cilium tc eBPF: egress policy)
  → worker-1 host stack (kube-proxy iptables DNAT for Service web-w2)
  → Cilium VXLAN tunnel (cilium_vxlan)
  → worker-2 host stack (VXLAN decap)
  → server pod veth / ingress hook (Cilium tc eBPF: ingress policy)
  → web-w2 nginx (worker-2)
```

**Intra-node path (`intra` window):**

```
fortio-client (worker-1)
  → pod veth / egress hook (Cilium tc eBPF: egress policy)
  → worker-1 host stack (kube-proxy iptables DNAT for Service web-w1; Cilium local endpoint delivery)
  → web-w1 nginx (worker-1)
```

- Both windows target Kubernetes Services by DNS name (`web-w2.tenant-a.svc.cluster.local` for `inter`, `web-w1.tenant-a.svc.cluster.local` for `intra`), so Service resolution, DNAT, and session affinity behavior are identical in spirit across topologies and cases.
- Policy enforcement points on both paths are the client-side egress hook and the server-side ingress hook; the same NetworkPolicy objects select the pods in every `on` case.
- The two paths differ by encapsulation/tunnel traversal only; no other topology or manifest difference exists between them.

### 3.2 Fixed network settings

Cilium tunnel mode VXLAN; kube-proxy iptables retained (`kubeProxyReplacement=false`); pod CIDR `10.244.0.0/16`; MNL/MTU auto-detected identically on identical nodes and recorded from a pod interface; CoreDNS in `kube-system` unchanged. Underlay is the same for all nodes (same bridge/L2 segment).

### 3.3 Why the topology windows are sequential

Inter-node and intra-node loads would otherwise share the same client pod, `worker-1` CPU, security-agent CPU, and node network stack. Concurrent execution would introduce a third interaction — between the two loads — and make attribution to a topology ambiguous. Therefore:

- one run executes **one** active HTTP workload at a time;
- the `inter` window and `intra` window run sequentially with a quiescence period between them (§9);
- the window order is counterbalanced at block level (§8).

The `inter` window uses `QPS_inter` and the `intra` window uses `QPS_intra`, each calibrated separately on `base` (§5).

---

## 4. Workload Profiles

| Profile | Cases | Windows | Load | Purpose |
| --- | --- | --- | --- | --- |
| **P1** HTTP load | All six | `inter` then `intra` (or balanced reverse) | Fixed-QPS open-loop HTTP at `QPS_inter` / `QPS_intra` | Primary/secondary performance outcomes (RQ1–RQ3) |
| **P2** Reference runtime stream | All six | During both windows (and warm-ups) | Generator spawning monitored interpreter at `R_ref` = 10 exec/s | Identical runtime activity in every case; expected detections (TP), detection latency in main blocks |
| **P3** Event-rate sweep | `np-falco`, `np-tetragon` | Single `inter` window per run | HTTP at `QPS_inter` + generator at sweep rate `r` | RQ4 trade-off: loss, detection latency, CPU, HTTP p95 |

### 4.1 P1 — HTTP workload

- **Generator:** Fortio running in the `fortio-client` pod (worker-1), open-loop constant target QPS, HTTP/1.1 keep-alive (Fortio default), connections fixed per topology (`C_inter`, `C_intra`, candidate; frozen in v1).
- **Targets:** `http://web-w2.tenant-a.svc.cluster.local/` for `inter`; `http://web-w1.tenant-a.svc.cluster.local/` for `intra`.
- **Per-window timing:** warm-up 60 s (results discarded) followed immediately by the measurement window 120 s (recorded). Both values are confirmed/frozen in v1.
- **Offered QPS:** `QPS_inter = 0.60 × QPS_max,inter^base` and `QPS_intra = 0.60 × QPS_max,intra^base` (§5). Both are constants for all six cases and all blocks; they are never recalibrated per case.
- **Outputs:** Fortio JSON per window (p50/p95/p99 latency, histogram, achieved QPS, error rate, connection errors); raw JSON archived; the parser and exact Fortio CLI flags are frozen in v1.
- **Validity:** achieved QPS must be within ±5% of target and the Fortio client must show headroom (G5). HTTP error percentage is an outcome, not a gate, except that a run with zero successful requests fails G5.

### 4.2 P2 — Reference runtime event stream

- A single `probe-generator` pod (worker-1) runs during the warm-up and measurement phases of **both** windows in **all six cases**, including `base` and `np` where no runtime tool is installed. The workload is therefore identical across conditions; in runtime cases the events are expected detections, not false positives.
- Rate: `R_ref = 10 exec/s` during the pilot (candidate; frozen in v1).
- Each event executes `/usr/local/bin/python` with a unique nonce argument (specification in §6). Emitted records provide the ground truth for event-rate, event-loss, and detection-latency computation in the main blocks.
- The generator is paused outside measurement phases (during quiescence, reconfiguration, and collection).
- Validity probes are separate, tagged emissions outside measurement windows used only by gate G3 (see §6.5).

### 4.3 P3 — Event-rate sweep (RQ4)

- **Cases:** `np-falco` and `np-tetragon` only.
- **HTTP load:** inter-node HTTP window only, at the fixed `QPS_inter`; intra-node is not part of the RQ4 confirmatory sweep.
- **Rates:** candidate set `{10, 50, 100, 250, 500, 1000}` exec/s; final levels frozen in v1 after the pilot saturation test. The final set MUST include the reference rate 10 exec/s and at least one rate with non-zero loss for each tool if achievable.
- **Window duration:** $T(r) = \max\big(120\,\text{s},\ \lceil 2000 / r\rceil\,\text{s}\big)$ (candidate; frozen in v1) so every window contains at least ~2,000 emitted events. Warm-up 60 s at rate $r$ precedes each window.
- **Block structure:** separate sweep blocks; each block contains the 2 cases × K rates in seeded random order. Sweep blocks are not mixed with the main six-case blocks.

---

## 5. QPS Calibration Procedure

### 5.1 Purpose and rule

Calibration determines the two fixed offered loads during the pilot, using the **`base` configuration only**:

$$QPS_{\text{inter}} = 0.60 \times QPS_{\max,\text{inter}}^{\text{base}}, \qquad QPS_{\text{intra}} = 0.60 \times QPS_{\max,\text{intra}}^{\text{base}}$$

Each topology is calibrated independently because intra-node and inter-node capacities differ. The calibration runs and data are pilot-phase artifacts and are excluded from confirmatory inference.

### 5.2 Calibration procedure (per topology $t \in \{\text{inter}, \text{intra}\}$)

1. Provision the clean `base` testbed (Cilium only; no NetworkPolicy; no runtime tool) with monitoring, placement, and manifests identical to the main runs. Verify G1, G2, and G6.
2. Select a fixed connection count `C_t` and a step-up ladder of offered QPS levels spanning well below to well above expected capacity (candidate: geometric ladder of ≥ 8 levels; values recorded in the calibration report).
3. For each level run 60 s warm-up + 120 s measurement window; record achieved QPS, HTTP error rate, p50/p95/p99 latency, Fortio client CPU utilization and CPU throttling, worker CPU utilization, and node CPU.
4. Define $QPS_{\max,t}^{\text{base}}$ as the highest offered level that satisfies all of:
   - HTTP error rate < 1%;
   - no saturation knee: p95 latency does not rise sharply relative to the previous lower level (candidate rule: p95 ≤ 1.25 × the previous level's p95; frozen in v1);
   - **the Fortio client is not the bottleneck:** Fortio client CPU below 60% of its limit with zero throttled periods (candidate; frozen in v1);
   - worker-1 CPU below 80% (candidate; frozen in v1).
5. Re-run the chosen $QPS_{\max,t}^{\text{base}}$ for 3 replicate windows to confirm stability (candidate: p95 coefficient of variation across replicates < 5%; frozen in v1).
6. Compute `QPS_inter` and `QPS_intra`, round to a fixed precision (candidate: nearest 10 RPS), record the ladder, chosen values, and calibration manifest, and freeze both values in pre-registration v1.

### 5.3 Fortio-as-bottleneck safeguards

- If Fortio saturates before the server does at any ladder level, increase the Fortio client's CPU limit (or number of client replicas pinned to `worker-1`, or connection count), document the change, and restart the ladder for that topology.
- During measurement runs the Fortio client's CPU and throttling are monitored and are part of G5; a run where the load generator sits at its saturation threshold is invalid.
- The generator pod (§6) is subject to the same requirement: headroom verified during calibration and per-run (G5).

---

## 6. Runtime Event Generator

### 6.1 Role

The `probe-generator` provides ground-truth runtime events for P2 (all main runs), P3 (sweep runs), and the validity probes used by G3. It is the only source of injected runtime events during a run.

### 6.2 Pod and command contract

- Pod `probe-generator` in `tenant-a`, pinned to `worker-1`; image based on `python:3.13-slim` (digest pinned in v1) containing the generator program from this repository; generator process started as container entrypoint.
- Each emission forks/execs `/usr/local/bin/python -c "pass" <nonce>`, waits for the child (no zombie accumulation), and records the event before and after the spawn.
- Nonce format: `evt-<run_id>-<window_id>-<seq>` for measured streams; `valid-<run_id>-<seq>` for validity probes. Every nonce is globally unique. The nonce is passed in argv so both runtime tools and the parser can attribute events unambiguously.
- The generator does not perform any other process execution during a measurement window. The orchestrator MUST NOT `kubectl exec` into the generator pod while a window is active.

### 6.3 Scheduling and rate accuracy

- Emitted on an open-loop absolute schedule $t_k = t_0 + k/r$ using a bounded worker pool sized for the maximum target rate (1000 exec/s in P3). Rate accuracy is verified in calibration and is part of G5.
- Rejection/requeue is not allowed: a missed emission is recorded as a skipped `seq` with its reason; the ground truth is the set of observed emission records, not the nominal schedule.
- Generator CPU utilization must remain below its headroom threshold (candidate: < 25% of its CPU limit; frozen in v1); the generator MUST NOT become the bottleneck at any sweep rate.
- Required calibration checks (pilot): achieved rate within ±5% of target at 10 exec/s and at the maximum sweep rate; emission timing error distribution recorded.

### 6.4 Emission log

Append-only JSONL, one record per emission, written to node-local storage on `worker-1` and collected after the window closes:

```json
{"run_id":"b001-r03-np-falco","block_id":"001","case_id":"np-falco","window_id":"inter",
 "topology":"inter-node","seq":17,"nonce":"evt-b001-r03-np-falco-inter-17",
 "target_rate":10,"scheduled_ns":1790000000000000000,
 "emit_before_ns":1790000000012000000,"emit_after_ns":1790000000031000000,
 "node":"worker-1","pod_ip":"10.244.1.23","status":"emitted"}
```

### 6.5 Validity probes

- Before each run's first measurement window, runtime cases (`falco`, `tetragon`, `np-falco`, `np-tetragon`) receive 20 candidate tagged validity probes (`valid-…`) spaced far enough apart not to saturate the tool (candidate: 1 probe/s; frozen in v1).
- G3 requires all validity probes to be observed by the configured tool with correct attribution (candidate: 100%; frozen in v1). Validity probes occur outside measurement windows and are excluded from detection metrics.
- Non-runtime cases skip validity probes (nothing to detect).

---

## 7. Falco / Tetragon Fairness

### 7.1 Equivalence criteria

| Criterion | Falco configuration | Tetragon configuration | Verification |
| --- | --- | --- | --- |
| Mode | Observation only: alert rules only; no response engine | Observation only: `action: Post` only; no `Sigkill`/`Override` | Manifest/CRD inspection; G6 |
| Monitored scope | `/usr/local/bin/python` process execution in benchmark containers, research ruleset only (default ruleset disabled in the primary configuration) | Single observation `TracingPolicy` whose selector matches `/usr/local/bin/python` execution (`matchArgs` or `matchBinaries`; exact YAML frozen in v1) | Parity test (§7.3); config snapshot |
| Event class | Process execution (`execve`) via `modern_ebpf` driver | Process execution via tracing policy hook (kprobe or equivalent tracepoint; aligned where supported) | Documented hook difference; config snapshot |
| Filtering location | User-space rule engine after the kernel probe (asymmetric by architecture) | In-kernel selector matching | Documented as construct limitation; unmatched-event counts recorded |
| Output | JSON, written to the same node-local collection path | JSON, written to the same node-local collection path | Same collector and schema mapping |
| Versions | chart `FALCO_CHART_VERSION` (`9.2.2`), driver `modern_ebpf` | chart `TETRAGON_CHART_VERSION` (`1.8.0`) | Snapshot (`helm list`, values, `helm template`) |
| Base sensors | only the research rule loaded | base sensors that cannot be disabled are left on and their event counts recorded | Snapshot; parity test |

The exact configuration files are validated during Phase 2 and **frozen in pre-registration v1**. An "as-shipped default ruleset" comparison may be reported only as a clearly labelled exploratory analysis.

### 7.2 What counts as a detection

A detection is a tool output record whose rule/policy identity belongs to the configured research scope and whose payload contains a generator nonce. Records that do not match any injected nonce during a measurement window are counted as false positives (normalized per 1,000 emitted events and per 10 minutes). Tensor field names and matching rules are fixed with the parser in v1 (§11.3).

### 7.3 Parity test (pilot, before any confirmatory block)

Run a dedicated parity session on a runtime-case configuration: emit 100 tagged validity probes at 1/s (candidate) with no HTTP load, parse both tool outputs, and verify that each tool yields exactly one correctly attributed record per nonce. Any mismatch is investigated and resolved (or documented) before the pilot proceeds. Parity results are archived as protocol validation, not as study results.

---

## 8. Block Randomization

### 8.1 Seeds and case order

- A master seed is recorded in the experiment manifest; a per-block seed is derived deterministically from it (derivation frozen in v1).
- Each main block contains the six cases in a seeded random permutation (Fisher–Yates). The block's `case_order` and seed are written to `block.json` before the block starts.
- The orchestrator executes in the recorded order. Manual overrides are forbidden; any intervention is logged as a deviation.

### 8.2 Window order (counterbalanced at block level)

- Within a run, the two topology windows execute in the block-level order: either `inter → intra` or `intra → inter`.
- For confirmatory blocks, the number of blocks `N` must be even; exactly `N/2` block indices receive `inter-first` and `N/2` receive `intra-first`, assigned by a seeded random permutation of block indices. Every case in a block uses the same order, so within-block contrasts are matched on order and across blocks the order is balanced.
- Pilot blocks (3–5) use an alternating order with a seeded coin flip for the starting order (calibration only).
- If power calculation yields an odd `N`, round up to the next even value.

### 8.3 Sweep blocks (P3)

Each sweep block contains the 2 cases × K rates in a seeded random permutation; order and seeds follow the same recording rules.

### 8.4 Recording

`block.json` stores `block_id`, `block_index`, `case_order`, `window_order`, `case_seed`, `order_seed`, `matrix_id`, git commit, orchestrator version, and start time. No order is ever chosen after seeing outcomes.

---

## 9. Warm-up and Measurement Windows

### 9.1 Main run timeline

```
t0   reconcile cluster to case state; wait readiness
t1   snapshot metadata; run pre-run gates (G1, G2, G6)
t2   validity probes (runtime cases only; G3)            [outside measurement windows]
t3   window 1 warm-up     60 s   (HTTP at topology QPS + generator at R_ref; discarded)
t4   window 1 measurement 120 s  (recorded: Fortio, Prometheus, generator log, tool JSON)
t5   stop load; quiescence (candidate 60 s) + stabilization check
t6   window 2 warm-up     60 s
t7   window 2 measurement 120 s  (recorded)
t8   stop load; post-run gates and checks; collect artifacts; cool-down
```

- Window 1 and window 2 follow the block's `window_order` (§8.2); their IDs are always `inter` and `intra` respectively in the data, independent of execution order.
- **Warm-up:** 60 s (candidate; frozen in v1) at the window's own load; data discarded. It settles connection pools, caches, eBPF state, and agent behavior.
- **Measurement:** 120 s recorded window (candidate; frozen in v1). The generator runs at `R_ref` during both warm-up and measurement of both windows; only measurement-window events count toward metrics.
- **Quiescence between windows:** load stopped; Fortio job finished and no in-flight requests; generator paused. The harness waits the quiescence period (candidate 60 s) and verifies stabilization: agent and node CPU/memory return to within tolerance of the pre-window baseline (tolerance frozen in v1). If stabilization does not occur within a maximum wait (candidate 180 s; frozen in v1), the run is invalid.
- **Window order is fixed within a block** and counterbalanced across blocks (§8.2); it is never chosen per case after outcomes are observed.

### 9.2 Sweep run timeline (P3)

```
t0  reconcile case state; snapshot; gates
t1  validity probes (G3)
t2  warm-up at rate r: 60 s (HTTP at QPS_inter + generator at r; discarded)
t3  measurement window: T(r) = max(120 s, ceil(2000 / r) s) (recorded: inter topology only)
t4  stop load; post-run checks; collect; cool-down
```

### 9.3 Batch effects

Blocks are executed back-to-back within a session. `base`-cell values across blocks are monitored for drift; block effects are part of the pre-specified regression cross-check. No extra drift runs are added.

---

## 10. Validity Gates G1–G6

Gates are automated by the orchestrator. A run in which **any** gate fails is invalid; the failed gate and reason are stored in `run.json` and the run is retried under §14.

| Gate | Requirement | Evidence | Evaluation timing | Candidate threshold |
| --- | --- | --- | --- | --- |
| **G1 Readiness & placement** | All nodes Ready; expected pods Running/Ready; each workload pod on its planned node (`spec.nodeName`) with recorded Pod IP; no unexpected restarts | `kubectl get nodes/pods -o json`; recorded nodeName, podIP, containerID, restartCount, startTime | Before warm-up and after window closes | Exact match to placement plan; restartCount unchanged during run |
| **G2 Connectivity** | Allowed in-tenant path succeeds for both `web-w1` and `web-w2`; cross-tenant path blocked when NetworkPolicy `on`, succeeds when `off`; DNS resolves from test clients | Connectivity probe results (HTTP/DNS) recorded per run | Pre-run gate phase | Expected pattern matches case exactly (3/3 pairs, both topologies) |
| **G3 Detection path** | In runtime cases, tagged validity probes are observed by the configured tool with correct attribution; tool pods healthy with no errors. Non-runtime cases: not applicable (absence verified by G6) | Parity of `valid-…` nonces in tool JSON; tool DaemonSet status | Pre-run gate phase | 100% of validity probes attributed (candidate; frozen in v1) |
| **G4 Time sync** | chrony offset within threshold on every node | `chronyc tracking`/`sources` output at window start and end | Start and end of each measurement window | ≤ 5 ms (candidate; frozen in v1) |
| **G5 Offered load** | Achieved HTTP QPS within tolerance of the topology target; achieved event emission rate within tolerance of target; Fortio client and generator not saturated | Fortio achieved QPS; generator emission log; cAdvisor CPU/throttling for both pods | During each measurement window | ±5% of `QPS_inter`/`QPS_intra`/`R_ref`/`r`; generator headroom thresholds frozen in v1 |
| **G6 Configuration** | Recorded state matches the intended case: tool versions/Helm values; expected NetworkPolicy objects present/absent; expected runtime-tool DaemonSet present/absent; expected pods and Service endpoints | Metadata snapshot compared against `experiments/matrix.yaml` and frozen config files | Before warm-up and after window closes | Exact match |

Gate results are stored per run and per window; a run is valid only if all applicable gates pass for both windows. A window-level failure (G4, G5) invalidates the whole run.

---

## 11. Metrics Collection

### 11.1 Application metrics (Fortio)

- Parsed from Fortio JSON per measurement window: p50/p95/p99 latency (ms), achieved QPS, HTTP error percentage, connection errors, histogram.
- The run-level outcome for each window is the Fortio-reported percentile over the 120 s window. No request-level filtering, trimming, or manual re-computation of percentiles is performed. Parser field mapping is frozen in v1.

### 11.2 Resource metrics (Prometheus + cAdvisor + node_exporter)

Scrape interval candidate 1 s (frozen in v1). Draft queries (final PromQL frozen in v1 with the parser):

- **Agent CPU (separately for Falco, Tetragon, Cilium)** — time-average over the window of the summed container CPU usage rate for the relevant agent containers, in cores:

  `avg_over_time( ( sum(rate(container_cpu_usage_seconds_total{namespace="<tool-ns>", container!="", container!="POD"}[1m])) )[120s:1s] )`

  Tool scoping selectors (draft): Falco pods in namespace `falco`; Tetragon pods in `kube-system` labelled `app.kubernetes.io/name=tetragon`; Cilium agent containers in `kube-system` labelled `k8s-app=cilium`.

- **Agent memory** — time-average of summed working set, in MiB:

  `avg_over_time( ( sum(container_memory_working_set_bytes{...same selectors...}) )[120s:1s] ) / 1048576`

- **Node CPU** — per worker: utilization from `node_cpu_seconds_total`, plus throttling/steal indicators; **node memory** from `node_memory_*`.
- Monitor-stack and control-plane usage are recorded for stability only and are never attributed to any security tool.

### 11.3 Runtime detection metrics

- **Ground truth:** generator emission log (§6.4). `emitted` count = records with status `emitted` in the measurement window.
- **Matching:** a tool record matches when its rule/policy identity belongs to the research configuration and its payload contains a generator nonce. Matching fields (Falco output fields / Tetragon process arguments) are fixed with `analysis/detection_parser.py` in v1.
- **Detection latency:** `latency_ms = (tool_event_timestamp_ns − emit_before_ns) / 1e6`, per matched event; summarized per window as p50 and p95 over matched events.
- **Event loss:** `event_loss_pct = 100 × (1 − unique_matched_nonces / emitted_nonces)`, per window.
- **False positives:** tool records during the measurement window that match no injected nonce; reported as count per 1,000 emitted events and per 10 minutes by rule/policy identity.
- **Equivalent raw evidence:** tool-internal drop counters (Falco metrics endpoint, Tetragon metrics) are collected when available and reported as supporting evidence, not as the primary loss definition.
- **Clock sources:** generator timestamps come from the `probe-generator` pod clock (worker-1); tool timestamps come from node clocks; chrony offset is recorded and gated by G4.

### 11.4 Snapshot inventory (per run)

Kubernetes server/client versions, node list and labels, kernel (`uname -r`), OS, containerd version, CPU governor/turbo/mitigations, pod MTU, `helm list -A`, Helm values and rendered templates for installed releases, NetworkPolicy objects, Pods (`nodeName`, `podIP`, `imageID`, `restartCount`), Service endpoints, chrony offsets, `kubectl top` (informational only, not evidence), orchestrator version and git commit.

---

## 12. Data Schema

### 12.1 Directory layout (target)

```
data/
  raw/
    calibration/                    # QPS calibration runs and report
    parity/                         # parity-test artifacts
    blocks/block-001/
      block.json                    # order, seeds, versions, git commit
      run-01-<case_id>/
        run.json                    # metadata, placement, gates, attempts, status
        snapshot/                   # §11.4
        inter/                      # fortio.json, generator.jsonl, tool-events.jsonl, metrics.json
        intra/
      run-02-<case_id>/ ...
    sweep/block-001/run-01-<case_id>-r<rate>/ ...
  processed/
    windows.csv                     # one row per window (draft columns below)
    detections.jsonl                # one row per parsed tool record
    events.csv                      # one row per generator emission
  metadata/
    experiment-manifest.json        # master seed, matrix_id, versions, freeze status
```

`data/raw/` is append-only: raw artifacts are never edited, and missing values stay empty (no imputation).

### 12.2 Draft schemas (finalized with the parsers in v1)

**`windows.csv` (one row per measured window):**

`run_id, block_id, block_index, case_id, network_policy, runtime, topology, window_id, order_in_run, attempt, started_at_ns, ended_at_ns, qps_target, qps_achieved, http_error_pct, latency_p50_ms, latency_p95_ms, latency_p99_ms, agent_cpu_cores_falco, agent_cpu_cores_tetragon, agent_cpu_cores_cilium, agent_memory_mib_falco, agent_memory_mib_tetragon, node_cpu_pct_worker1, node_cpu_pct_worker2, event_rate_target, event_rate_achieved, events_emitted, events_matched, event_loss_pct, detection_latency_p50_ms, detection_latency_p95_ms, fp_count, gate_status, notes`

**`events.csv` / `generator.jsonl`:** `run_id, block_id, case_id, window_id, topology, seq, nonce, target_rate, scheduled_ns, emit_before_ns, emit_after_ns, node, pod_ip, status`

**`detections.jsonl`:** `run_id, window_id, tool, rule_or_policy, event_ts_ns, matched_nonce, matched, latency_ms, raw_ref`

**`block.json`:** `block_id, block_index, case_order, window_order, case_seed, order_seed, matrix_id, orchestrator_version, git_commit, started_at_ns`

**`run.json`:** `run_id, block_id, block_index, case_id, attempt, status (valid|invalid|failed), failed_gates, window_order, placements[] (pod, node, pod_ip, image, restart_count), snapshot_ref, timestamps`

Analysis outputs (`summary`, `estimates`, bootstrap samples, figures) live under `data/processed/` and are regenerated from raw data by scripts in `analysis/`.

---

## 13. Run Orchestration

### 13.1 Orchestrator interface

Single entry point `scripts/run-experiment.sh`, reading case definitions from `experiments/matrix.yaml` (no hard-coded case names or IDs in scripts). Candidate subcommands (frozen in v1):

| Subcommand | Purpose |
| --- | --- |
| `calibrate-qps` | Run the §5 calibration on `base` for a topology and write the calibration report |
| `parity-test` | Run the §7.3 parity session on a runtime case |
| `run-block --index <n>` | Execute one main six-case block in seeded order per §8 |
| `run-sweep-block --index <n>` | Execute one RQ4 sweep block |
| `run-pilot --blocks <k>` | Pilot blocks (3–5), calibration only |
| `run-confirmatory --blocks <N>` | Confirmatory blocks with frozen N (even) |
| `status` | Show block/run completion state from `data/` |

### 13.2 Per-run state machine

`reconcile → snapshot → verify_placement → gate_pre (G1, G2, G6; G3 if runtime) → [window_1: warmup → measure] → gate_window_1 (G4, G5) → quiescence → [window_2: warmup → measure] → gate_window_2 → post_checks (G1, G4, G6) → collect → done`

with terminal states `invalid` (gate failure; retry per §14) and `failed` (infrastructure/orchestrator error).

### 13.3 Requirements

- **Idempotent and resumable:** completed valid runs are never overwritten; an interrupted block resumes from the first incomplete step using the stored `block.json`.
- **No hidden decisions:** the orchestrator never edits data, never excludes runs beyond the automated gates, and never runs analysis code. Gate outcomes and reasons are machine-recorded.
- **No in-window interference:** lifecycle control through the Kubernetes API; no `kubectl exec`/`cp` into measurement pods while a window is active; collection happens after the window closes.
- **Versioned:** every artifact records the git commit and orchestrator version; the orchestrator refuses to run a confirmatory block if the pre-registration v1 freeze is not recorded in `experiment-manifest.json` (candidate enforcement; frozen in v1).
- **`configure-case.sh` contract:** accepts only the six authoritative case IDs (rejects letters and unknown IDs); reconciles NetworkPolicy objects, runtime-tool release, and cluster readiness; idempotent; verified by G6.

---

## 14. Failure and Retry Policy

### 14.1 Failure taxonomy

| Class | Examples | Action | Recording |
| --- | --- | --- | --- |
| Invalid run | Any gate G1–G6 failure; placement mismatch; clock offset; load/tolerance failure; quiescence timeout | Mark `invalid`; keep artifacts; retry the same case immediately after remediation within the same block | `run.json` with `failed_gates` and reason; attempt number |
| Infrastructure failure | Node NotReady, API server unavailable, image pull failure, network outage | Abort current run/block; remediate; mark block failed; schedule a replacement block with a new index | Block status file; incident log |
| Orchestrator/script error | Bug, crash, missing dependency | Halt; do not auto-continue; fix and resume | Incident log; deviation entry if after v1 freeze |
| Drift warning | `base` cell drifts beyond pilot noise floor across blocks | Flag and report; analysis retains block effects; no silent exclusion | Reported in analysis and paper |
| Quiescence failure | Resources do not stabilize between windows within maximum wait | Run invalid (as above) | `run.json` |

### 14.2 Rules

- **Retry limit:** at most **2 retries per case per block** (candidate; frozen in v1). If the case still fails, the block is marked failed and a replacement block is scheduled.
- A retry re-executes the same case slot after remediation and is recorded as a new `attempt` of that run; the invalid attempt remains archived and is excluded from analysis with its reason.
- **Invalid is not outlier:** invalid runs are excluded by the pre-specified gate rule, never re-labelled as outliers; valid runs are never manually removed.
- No manual edits to raw files; all retries, aborts, and schedule changes are counted and reported (number of valid blocks, invalid attempts by gate, replacement blocks).
- Any change to this protocol after pre-registration v1 is frozen is recorded in `docs/deviations.md` (date, reason, affected analyses) and disclosed in the paper.

---

## 15. Open Parameters to Freeze in Pre-registration v1

| Parameter | Pilot value / candidate | Status |
| --- | --- | --- |
| `QPS_inter`, `QPS_intra` | 60% of `base` capacity per topology (§5) | TO BE FROZEN IN v1 |
| `QPS_max` calibration criteria | error rate < 1%; p95 ≤ 1.25 × previous level; 3 confirmation replicates with p95 CV < 5%; round to nearest 10 RPS; worker-1 CPU < 80% | TO BE FROZEN IN v1 |
| `C_inter`, `C_intra` (Fortio connections) | determined in calibration | TO BE FROZEN IN v1 |
| Warm-up / measurement / quiescence | 60 s / 120 s / 60 s (quiescence max wait 180 s) | TO BE FROZEN IN v1 |
| `R_ref` | 10 exec/s | TO BE FROZEN IN v1 |
| Sweep rates | 10, 50, 100, 250, 500, 1000 exec/s | TO BE FROZEN IN v1 |
| Sweep window / minimum events | `max(120 s, ceil(2000/r) s)` / ~2,000 events | TO BE FROZEN IN v1 |
| SESOI | ratio bounds within ±5% ($S = 1.05$) | TO BE FROZEN IN v1 |
| Chrony threshold | 5 ms | TO BE FROZEN IN v1 |
| Load tolerance | ±5% | TO BE FROZEN IN v1 |
| Validity probe count / threshold | 20 probes / 100% | TO BE FROZEN IN v1 |
| Retry limit | 2 per case per block | TO BE FROZEN IN v1 |
| Prometheus scrape interval | 1 s | TO BE FROZEN IN v1 |
| Fortio / generator headroom thresholds | Fortio < 60% CPU limit, 0 throttling; generator < 25% CPU limit | TO BE FROZEN IN v1 |
| Confirmatory block count `N` | even; from power simulation on pilot variance | TO BE FROZEN IN v1 |
