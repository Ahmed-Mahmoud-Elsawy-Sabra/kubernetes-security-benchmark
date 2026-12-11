<div align="center">

# Kubernetes Microservices Security Benchmark

**A reproducible lab for comparing Kubernetes network isolation and runtime security controls.**

<p>
  <a href="https://github.com/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark">
    <img src="https://img.shields.io/badge/research-lab-0f766e?style=flat-square" alt="Research lab">
  </a>
  <a href="https://github.com/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark?style=flat-square" alt="MIT License">
  </a>
  <a href="https://github.com/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark/commits/main">
    <img src="https://img.shields.io/github/last-commit/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark?style=flat-square" alt="Last commit">
  </a>
  <img src="https://img.shields.io/badge/Kubernetes-lab-326CE5?style=flat-square&logo=kubernetes&logoColor=white" alt="Kubernetes">
  <img src="https://img.shields.io/badge/Bash-automation-4EAA25?style=flat-square&logo=gnubash&logoColor=white" alt="Bash">
</p>

[Architecture](#architecture) · [Experiment matrix](#experiment-matrix) · [Run the lab](#run-the-lab) · [Methodology](#methodology) · [Repository layout](#repository-layout)

</div>

---

## The idea

Kubernetes NetworkPolicy can restrict pod-to-pod communication, while runtime security tools observe activity inside workloads. This project provides a small, repeatable test environment for studying both layers and the overhead they introduce.

The benchmark compares five configurations across isolated runs. It is designed to keep the workload and policy manifests consistent, capture raw evidence, and make the limits of each comparison explicit.

> **Research status:** this repository is an experiment scaffold. It contains setup scripts, manifests, test helpers, and data templates — **it does not contain benchmark measurements or experimental conclusions yet.**

## Architecture

The diagram shows how the test scripts and traffic sources interact with the cluster, where network and runtime controls sit, and how evidence is collected for later analysis. The moving signal lines are visual cues only; they do not represent measured traffic.

<p align="center">
  <img src="assets/kubernetes-security-architecture.svg" alt="Animated architecture diagram of the Kubernetes security benchmark" width="100%">
</p>

### Experiment flow

```mermaid
flowchart TD
    A["Define one case: A–E"] --> B["Create a clean Kubernetes cluster"]
    B --> C{"Choose one CNI"}
    C -->|"A, C, D, E"| D["Install Cilium"]
    C -->|"B"| E["Install Calico"]
    D --> F["Deploy the same tenant workloads"]
    E --> F
    F --> G{"Configure the selected case"}
    G -->|"A"| H["No NetworkPolicy; no runtime tool"]
    G -->|"B"| I["Standard NetworkPolicy"]
    G -->|"C"| J["Standard NetworkPolicy"]
    G -->|"D"| K["Standard NetworkPolicy + Falco"]
    G -->|"E"| L["Standard NetworkPolicy + Tetragon"]
    H --> M["Warm up and run the test protocol"]
    I --> M
    J --> M
    K --> M
    L --> M
    M --> N["Save raw logs, snapshots and CSV"]
    N --> O["Summarize recorded measurements"]
```

Each case is a separate test condition. Do not switch the primary CNI in place or layer Calico and Cilium in the same cluster.

## Experiment matrix

| Case | CNI | Standard Kubernetes NetworkPolicy | Runtime tool | Purpose |
|:---:|---|:---:|---|---|
| **A** | Cilium | No | None | Baseline: Cilium networking without additional policy |
| **B** | Calico | Yes | None | Calico policy enforcement |
| **C** | Cilium | Yes | None | Cilium policy enforcement |
| **D** | Cilium | Yes | Falco | Add runtime observation with Falco |
| **E** | Cilium | Yes | Tetragon | Add runtime observation with Tetragon |

**Fair-comparison rule:** B, C, D, and E use the same Kubernetes-standard NetworkPolicy manifests. The primary comparison does not add Cilium-specific L7 policies.

### What each comparison can tell us

| Comparison | Research question |
|---|---|
| A vs C | What changes when standard NetworkPolicies are added to the Cilium baseline? |
| B vs C | How do Calico and Cilium compare with the same standard policies and workload? |
| C vs D | What additional runtime observations and resource overhead appear with Falco? |
| C vs E | What additional runtime observations and resource overhead appear with Tetragon? |
| D vs E | How do Falco and Tetragon compare when observing the same benign runtime probe? |

Falco and Tetragon are compared on equivalent observation events. Tetragon's optional process-blocking example is a separate enforcement test, not an equivalent outcome to Falco alerting.

## Methodology

The experiment is intended to use the same node resources, Kubernetes version, kernel, container runtime, workload images, traffic profile, and measurement window across conditions. Record exact versions and image digests for every run.

### Evidence to collect

| Area | Examples |
|---|---|
| Network enforcement | Expected vs observed same-tenant and cross-tenant connectivity |
| Runtime observation | Probe event, alert/event output, detection delay |
| Performance | Throughput, requests per second, average and tail latency |
| Resource use | CPU and memory over the measurement window |
| Reproducibility | Cluster versions, node details, image IDs, policy manifests, raw logs |

The protocol proposes a warm-up period followed by repeated trials (30 repetitions as the initial target), with the baseline repeated at the end to help identify host drift. These are **planned protocol settings**, not completed runs.

### Interpretation guardrails

- A still requires a CNI. It means Cilium is installed as the base CNI, but no NetworkPolicy or runtime tool is added.
- Build a clean cluster when changing between Calico and Cilium.
- Keep the policy YAML identical for B–E, and verify CoreDNS labels before applying the DNS egress rule.
- Install only the runtime tool assigned to the current case. D and E are separate runs.
- A failed request is initially recorded as `blocked_or_failed`. Check DNS, service readiness, and application health before counting it as a policy block.
- Use time-series monitoring for final CPU and memory analysis. `kubectl top` is a spot check, not a substitute for a measurement window.
- Preserve raw outputs. Do not replace missing measurements with estimates or report expected outcomes as observed results.

## Run the lab

### 1. Prepare the nodes

Install compatible versions of `kubeadm`, `kubelet`, `kubectl`, `containerd`, and Helm on every node. Configure the container runtime and kernel networking prerequisites for the Kubernetes version you select.

Example baseline preparation on Debian/Ubuntu-based nodes:

```bash
sudo swapoff -a
sudo modprobe overlay
sudo modprobe br_netfilter

cat <<'EOF' | sudo tee /etc/modules-load.d/k8s.conf
overlay
br_netfilter
EOF

cat <<'EOF' | sudo tee /etc/sysctl.d/99-kubernetes-cri.conf
net.bridge.bridge-nf-call-iptables = 1
net.ipv4.ip_forward = 1
net.bridge.bridge-nf-call-ip6tables = 1
EOF

sudo sysctl --system
```

Review the official Kubernetes and CNI installation guides before using this on a real host. The commands above are a starting point, not a complete production hardening procedure.

### 2. Configure the experiment

Clone the repository and create a local environment file:

```bash
git clone https://github.com/Ahmed-Mahmoud-Elsawy-Sabra/kubernetes-security-benchmark.git
cd kubernetes-security-benchmark

cp .env.example .env
```

Initialize a clean control plane for **one** CNI:

```bash
# Cases A, C, D or E
./scripts/init-control-plane.sh cilium

# Case B — use a separate clean cluster
./scripts/init-control-plane.sh calico
```

Join worker nodes using the `kubeadm join` command printed during initialization. Then install the matching CNI:

```bash
# Cilium cluster
./scripts/install-cilium.sh

# OR — Calico cluster
./scripts/install-calico.sh
```

Deploy the tenant workloads:

```bash
./scripts/deploy-tenants.sh
```

### 3. Configure one case

Run the matching command on the cluster prepared for that condition:

```bash
./scripts/configure-case.sh A
./scripts/configure-case.sh B
./scripts/configure-case.sh C
./scripts/configure-case.sh D
./scripts/configure-case.sh E
```

These commands are alternatives, not a sequence to run on one cluster. B requires a Calico cluster; A, C, D, and E require Cilium. Use a fresh, correctly prepared cluster for each condition.

### 4. Validate and capture evidence

```bash
./scripts/validate-cluster.sh
./scripts/print-versions.sh
./scripts/collect-snapshot.sh C 1
```

Run the connectivity checks for the selected case:

```bash
CASE_ID=C ./scripts/run-network-tests.sh 1
```

For the runtime cases, execute the benign probe and capture the corresponding tool output:

```bash
# Case D
./scripts/run-runtime-probe.sh D 1
./scripts/capture-runtime-logs.sh falco D 1

# Case E — on its own Cilium cluster
./scripts/run-runtime-probe.sh E 1
./scripts/capture-runtime-logs.sh tetragon E 1
```

The optional `run-wrk.sh` and `run-iperf3.sh` helpers expect separately provisioned load generators. See each script's usage and comments before running it.

### 5. Summarize actual measurements

Use `data/measurements-template.csv` to organize measurements, then pass a populated CSV to the summary utility:

```bash
python3 analysis/summarize.py path/to/measurements.csv
```

The helper summarizes the rows you provide. It does not run the benchmark, validate the experimental setup, or create missing measurements.

## Repository layout

```text
.
├── analysis/                 # Python summary utility
├── assets/                   # Architecture diagram
├── data/                     # Metadata and measurement templates
├── docs/                     # Experiment matrix and interpretation notes
├── manifests/
│   ├── networkpolicy/        # Tenant isolation and DNS policies
│   ├── runtime/              # Tetragon observation / optional enforcement
│   └── workloads/            # Tenant workloads and test client
├── runtime/                  # Falco configuration and research rule
└── scripts/                  # Cluster setup, test and evidence collection
```

## Safety notes

The optional `manifests/runtime/tetragon-block-python.example.yaml` sends SIGKILL to a matched process. It is excluded from the default Case E setup. Use it only in a disposable test environment after confirming exactly which process it can match.

Do not run experimental enforcement policies on shared or production clusters. Review every manifest and script before applying it.

## References

- [Kubernetes — Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes — Creating a cluster with kubeadm](https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/create-cluster-kubeadm/)
- [Cilium — Kubernetes compatibility](https://docs.cilium.io/en/stable/network/kubernetes/compatibility/)
- [Cilium — kubeadm installation](https://docs.cilium.io/en/stable/installation/k8s-install-kubeadm/)
- [Calico — Self-managed Kubernetes installation](https://docs.tigera.io/calico/latest/getting-started/kubernetes/self-managed-onprem/onpremises)
- [Falco documentation](https://falco.org/docs/)
- [Tetragon — Kubernetes installation](https://tetragon.io/docs/installation/kubernetes/)

## License

Released under the [MIT License](LICENSE).
