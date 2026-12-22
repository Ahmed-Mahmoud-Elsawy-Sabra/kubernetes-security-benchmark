"""Phase 2 benchmark harness for the Kubernetes layered security benchmark.

The package implements the deterministic, offline-testable parts of the
experimental protocol (docs/experimental-protocol.md) for matrix v2-2x3:

- matrix loading and validation          (bench.matrix)
- seeded block plans and randomization   (bench.design)
- data/ directory layout and JSON I/O    (bench.layout)
- Fortio JSON parsing                    (bench.fortio)
- generator / Falco / Tetragon parsing   (bench.detections)
- estimands and inference                (bench.stats, bench.analysis)
- experiment settings and the manifest   (bench.settings)
- validity gates G1-G6                   (bench.gates)
- per-run state machine and retries      (bench.runner)
- Kubernetes/Prometheus adapters         (bench.cluster, bench.prometheus)
- raw-to-processed data export           (bench.export)
- QPS calibration / parity sessions     (bench.calibration, bench.parity)
- command line interface                 (bench.cli, scripts/run-experiment.sh)

Cluster adapters (bench.cluster, bench.prometheus) are imported only by the
execution subcommands; the rest of the package stays importable without a
cluster or kubectl.
"""

__version__ = "0.3.0-dev"
