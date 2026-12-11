# Experiment matrix and interpretation

| Case | CNI | Standard Kubernetes NetworkPolicy | Runtime tool | Primary comparison |
|---|---|---|---|---|
| A | Cilium | No | None | Baseline |
| B | Calico | Yes | None | Calico network enforcement |
| C | Cilium | Yes | None | Cilium network enforcement |
| D | Cilium | Yes | Falco | Incremental runtime monitoring overhead |
| E | Cilium | Yes | Tetragon | Incremental runtime observability overhead |

## Contrasts

- A vs C: effect of standard NetworkPolicies on Cilium baseline.
- B vs C: Calico vs Cilium under the same standard NetworkPolicy manifests.
- C vs D: incremental cost and detection coverage of Falco.
- C vs E: incremental cost and detection coverage of Tetragon.
- D vs E: runtime detection comparison for the same probe event.

## Important interpretation boundary

The primary D/E comparison is observation/detection. Tetragon's optional Sigkill experiment is reported separately as an enforcement capability test; it is not a directly equivalent Falco treatment. If active enforcement is part of the primary hypothesis, add a separately defined enforcement outcome and a matching blocking control rather than folding it into alert detection.
