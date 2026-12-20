"""Phase 2 benchmark harness for the Kubernetes layered security benchmark.

The package implements the deterministic, offline-testable parts of the
experimental protocol (docs/experimental-protocol.md) for matrix v2-2x3:

- matrix loading and validation          (bench.matrix)
- seeded block plans and randomization   (bench.design)
- data/ directory layout and JSON I/O    (bench.layout)
- Fortio JSON parsing                    (bench.fortio)
- generator / Falco / Tetragon parsing   (bench.detections)
- estimands and inference                (bench.stats, bench.analysis)
- command line interface                 (bench.cli, scripts/run-experiment.sh)

No module in this package talks to a Kubernetes cluster in the P2.1
foundation. Cluster adapters arrive in P2.2.
"""

__version__ = "0.2.0-dev"
