# Kubernetes Microservices Security Benchmark

Reproducible experiment scaffold comparing Kubernetes security configurations A–E.

## Experimental matrix

| Case | CNI | Standard NetworkPolicy | Runtime tool |
|---|---|---|---|
| A | Cilium | None (baseline) | None |
| B | Calico | Yes | None |
| C | Cilium | Yes | None |
| D | Cilium | Yes | Falco |
| E | Cilium | Yes | Tetragon |

**Research integrity:** this repository contains scripts, manifests, and data templates, not measured results. Do not report expected outcomes as experimental measurements.

## Repository layout

- `scripts/`: cluster setup, CNI/runtime installation, case configuration, validation, tests, and snapshots.
- `manifests/networkpolicy/`: tenant namespaces, default-deny, DNS, and same-tenant policies.
- `manifests/workloads/`: tenant web service and runtime-test workload.
- `manifests/runtime/`: Tetragon observation policy and a clearly marked optional enforcement example.
- `runtime/`: Falco chart values and a research detection rule.
- `data/`: experiment metadata and measurement CSV templates.
- `analysis/`: Python summary utility.
- `docs/`: experiment matrix and interpretation boundaries.

## Compatibility baseline

The starter defaults use Kubernetes 1.36.x, Cilium 1.20.5, Calico v3.33.1, Falco chart 9.2.2, and Tetragon chart 1.8.0. Verify vendor compatibility before deployment and record exact patch/chart versions for every run. All versions are configurable through `.env.example`.

Official references:
- [Kubernetes kubeadm](https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/create-cluster-kubeadm/)
- [Cilium compatibility](https://docs.cilium.io/en/stable/network/kubernetes/compatibility/)
- [Cilium kubeadm installation](https://docs.cilium.io/en/stable/installation/k8s-install-kubeadm/)
- [Calico installation](https://docs.tigera.io/calico/latest/getting-started/kubernetes/self-managed-onprem/onpremises)
- [Falco documentation](https://falco.org/docs/)
- [Tetragon installation](https://tetragon.io/docs/installation/kubernetes/)

## Experimental controls

1. Never install Cilium and Calico as competing primary CNIs in the same cluster. Rebuild a clean cluster when changing CNI.
2. Keep Kubernetes patch, kernel, containerd, node resources, MTU, workloads, image digests, and traffic profiles constant.
3. A still needs a CNI for Pod networking; it means no additional NetworkPolicy and no runtime tool.
4. Apply identical Kubernetes-standard NetworkPolicy manifests to B–E.
5. Compare Falco and Tetragon using equivalent observation events. Evaluate Tetragon's optional blocking policy as a separate enforcement sub-test; alerting and blocking are not equivalent outcomes.
6. Install only one runtime tool per primary D/E condition.
7. Verify CoreDNS labels before applying the DNS egress policy.
8. Use time-series monitoring for final CPU/memory analysis; `kubectl top` is only a spot check.
9. Run warm-ups and repeated trials (the protocol proposes 30 repetitions), preserve raw logs/CSV, and repeat A at the end to check host drift.
10. Resolve workload image tags to immutable digests for publication.

## Host prerequisites

Install compatible `kubeadm`, `kubelet`, `kubectl`, `containerd`, and Helm on all nodes. Configure containerd with the systemd cgroup driver. Configure required kernel modules and IP forwarding. Disable swap persistently or explicitly configure kubelet swap support.

Example kernel setup:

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

## Quick start

```bash
cp .env.example .env
```

Initialize a clean control plane for the selected CNI:

```bash
./scripts/init-control-plane.sh cilium
# OR, on a separate clean cluster:
./scripts/init-control-plane.sh calico
```

Join workers using the `kubeadm join` command printed by kubeadm, then install exactly one CNI:

```bash
./scripts/install-cilium.sh
# OR:
./scripts/install-calico.sh
```

Deploy the tenants:

```bash
./scripts/deploy-tenants.sh
```

Configure one case:

```bash
./scripts/configure-case.sh A
./scripts/configure-case.sh B
./scripts/configure-case.sh C
./scripts/configure-case.sh D
./scripts/configure-case.sh E
```

Run only the applicable command for the cluster currently under test. B requires a Calico cluster; A/C/D/E require Cilium. D and E must be separate clean runs. For details, see `docs/experiment-matrix.md` and the comments in each script/manifest.

## Measurement workflow

Validate the cluster and record versions:

```bash
./scripts/validate-cluster.sh
./scripts/print-versions.sh
./scripts/collect-snapshot.sh C 1
```

Run network checks and a benign runtime probe:

```bash
CASE_ID=C ./scripts/run-network-tests.sh 1
./scripts/run-runtime-probe.sh D 1
./scripts/capture-runtime-logs.sh falco D 1
./scripts/capture-runtime-logs.sh tetragon E 1
```

Use `run-wrk.sh` and `run-iperf3.sh` with separately provisioned load generators. Store measurements in `data/measurements-template.csv`; summarize actual numeric rows with:

```bash
python3 analysis/summarize.py path/to/measurements.csv
```

The scripts do not create benchmark result claims. The researcher must capture actual measurement windows and preserve raw outputs.

## Safety and interpretation

The optional `tetragon-block-python.example.yaml` sends SIGKILL to a matched process; it is intentionally excluded from the default case E setup. Test it only in a disposable lab after verifying the exact executable path. The default Tetragon policy is observation-only.

The network test script records failed connectivity as `blocked_or_failed`; DNS, service readiness, and application errors can also cause failure. Verify the reason before counting a failed request as a successful security block.

## License

MIT. See [LICENSE](LICENSE).
