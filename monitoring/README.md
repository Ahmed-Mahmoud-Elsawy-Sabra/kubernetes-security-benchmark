# Monitoring stack (candidate configuration, frozen in pre-registration v1)

The measurement windows read resource metrics from an in-cluster Prometheus
(protocol §11.2). This directory contains the candidate deployment used in the
pilot; the scrape interval, PromQL, and pinned images are recorded for freezing
in pre-registration v1.

| Component | Placement | Image (pinned) | Port |
| --- | --- | --- | --- |
| Prometheus | Deployment on `cp-1` (control-plane toleration, `hostNetwork`, `Recreate`) | `prom/prometheus:v3.5.0` (`PROMETHEUS_IMAGE`) | 9090 |
| node_exporter | DaemonSet on every node (`hostNetwork`, `hostPID`, all tolerations) | `prom/node-exporter:v1.9.1` (`NODE_EXPORTER_IMAGE`) | 9100 |
| cAdvisor | kubelet `/metrics/cadvisor` scraped over HTTPS by Prometheus | built into Kubernetes | 10250 |
| Grafana | not included in the measurement stack | — | — |

## Files

- `prometheus/prometheus.yml`: Prometheus configuration. Global
  `scrape_interval: 1s`, `scrape_timeout: 900ms`; jobs `prometheus`,
  `kubelet-cadvisor` (HTTPS, bearer service-account token,
  `insecure_skip_verify: true`, node service discovery) and `node-exporter`
  (node service discovery relabeled to port 9100). Both node jobs relabel
  `instance` and `node` to the Kubernetes node name so `bench/prometheus.py`
  selectors match (`instance=~"worker-1(:.*)?"`).
- `kubernetes/namespace.yaml`: namespace `monitoring`.
- `kubernetes/rbac.yaml`: Prometheus ServiceAccount, ClusterRole (node list/watch
  and `nodes/metrics`/`/metrics` read access), and ClusterRoleBinding.
- `kubernetes/prometheus.yaml`: Prometheus Deployment (pinned to `cp-1`,
  `hostNetwork`, port 9090, config mounted read-only from ConfigMap
  `prometheus-config`, 200m/256Mi requests, 1 CPU/1Gi limits) and Service
  `monitoring/prometheus:9090`.
- `kubernetes/node-exporter.yaml`: node_exporter DaemonSet (all nodes,
  host `/proc`, `/sys`, `/` mounted read-only, 20m/32Mi requests,
  100m/128Mi limits).

## Install

```bash
scripts/install-monitoring.sh
```

The script applies the namespace, RBAC and workloads, generates the
`prometheus-config` ConfigMap from `monitoring/prometheus/prometheus.yml`,
waits for both rollouts, and verifies the query API through the Kubernetes API
server proxy (`/api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/query?query=vector%281%29`).
`ClusterBackend` reads `PROMETHEUS_URL` (default `http://cp-1:9090`).

## PromQL (candidate)

`bench/prometheus.py` builds the ten window queries used for `metrics.json`
(agent CPU/memory for Falco, Tetragon, Cilium; node CPU/memory for
`worker-1` and `worker-2`) plus eight supporting stability-only queries
(node CPU steal for both workers, monitor-stack CPU/memory for Prometheus and
node_exporter, and control-plane CPU/memory in `kube-system`). Monitor-stack
and control-plane usage is recorded for stability only and is never attributed
to a security tool. Grafana dashboards are intentionally omitted from the
measurement path: no dashboard queries run during measurement windows.
