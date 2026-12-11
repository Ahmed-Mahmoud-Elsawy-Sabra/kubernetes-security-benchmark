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

**Research integrity:** This repository contains scripts, manifests, and data templates. It contains no fabricated benchmark results. Measurements must be collected on the target cluster and reported with environment metadata.

## Package contents

The complete starter project is provided in [the source archive](./artifacts/kubernetes-security-benchmark.tar.gz). It includes:
- kubeadm/CNI setup and validation scripts;
- tenant namespaces, workloads, and standard NetworkPolicies;
- Falco and Tetragon setup plus a sample Tetragon observation policy;
- experiment configuration scripts and runtime probes;
- CSV templates and a Python summary utility.

## Important experimental controls

1. Rebuild a clean cluster when switching between Calico and Cilium; never install both as primary CNIs in one cluster.
2. Use the same Kubernetes patch, kernel, containerd, node resources, MTU, workloads, and traffic profile in all conditions.
3. A still requires a CNI for Pod networking; it means no additional NetworkPolicy and no runtime agent.
4. Apply identical Kubernetes-standard NetworkPolicy manifests to B–E.
5. Compare Falco and Tetragon on equivalent observation events. Report Tetragon enforcement as a separate sub-test; do not equate alerting with blocking.
6. Run each runtime tool separately. Do not co-install Falco and Tetragon in the primary comparisons.
7. Verify CoreDNS labels before applying the DNS egress policy.
8. Use time-series metrics for final CPU/memory analysis; `kubectl top` alone is only a spot check.
9. Pin all versions and workload image digests. Repeat scenarios and preserve raw CSV/log files.
10. Keep A's baseline configuration separate from the policy-enabled configurations.

## Quick start

Extract the archive, then:

```bash
cd kubernetes-security-benchmark
cp .env.example .env
```

Follow the full procedure in the packaged `README.md`. Typical commands are:

```bash
./scripts/init-control-plane.sh cilium   # or calico on a clean cluster
./scripts/install-cilium.sh              # or install-calico.sh
./scripts/deploy-tenants.sh
./scripts/configure-case.sh C             # A, B, C, D, or E
./scripts/validate-cluster.sh
```

Join worker nodes using the `kubeadm join` command printed by kubeadm. For D and E, use separate clean Cilium test runs.

## License

MIT. See [LICENSE](./LICENSE).
