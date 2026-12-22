"""Offline consistency tests for scripts, manifests, runtime config and docs.

No Kubernetes cluster is required. The tests parse every manifest/value file,
synchronize it with the Python design constants (``bench.settings``,
``bench.gates``, ``bench.detections``, ``bench.cluster``), check the shell
scripts' CLI contracts and safety guards, and verify line endings/syntax.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from pathlib import Path
from typing import Any

import yaml

from bench import gates, settings
from bench.cluster import (
    DEFAULT_FORTIO_IMAGE,
    FORTIO_APP,
    FORTIO_CONTAINER,
    FORTIO_NAMESPACE,
    GENERATOR_LOG_DIR,
    TOOL_NAMESPACES,
    TOOL_SELECTORS,
)
from bench.detections import (
    DEFAULT_FALCO_RULE,
    DEFAULT_SCOPE_BINARY,
    DEFAULT_TETRAGON_POLICY,
    NONCE_RE,
)
from bench.matrix import load_design

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
MANIFESTS = REPO_ROOT / "manifests"
RUNTIME = REPO_ROOT / "runtime"
MONITORING = REPO_ROOT / "monitoring"
DATA_TEMPLATES = REPO_ROOT / "data" / "templates"
ASSETS = REPO_ROOT / "assets"

# Pinned monitoring images (must match .env.example, scripts/lib.sh and the
# monitoring manifests).
PROMETHEUS_IMAGE = "prom/prometheus:v3.5.0"
NODE_EXPORTER_IMAGE = "prom/node-exporter:v1.9.1"

WINDOWS_HEADER = (
    "run_id,block_id,block_index,case_id,network_policy,runtime,topology,window_id,"
    "order_in_run,attempt,started_at_ns,ended_at_ns,qps_target,qps_achieved,"
    "http_error_pct,latency_p50_ms,latency_p95_ms,latency_p99_ms,"
    "agent_cpu_cores_falco,agent_cpu_cores_tetragon,agent_cpu_cores_cilium,"
    "agent_memory_mib_falco,agent_memory_mib_tetragon,node_cpu_pct_worker1,"
    "node_cpu_pct_worker2,event_rate_target,event_rate_achieved,events_emitted,"
    "events_matched,event_loss_pct,detection_latency_p50_ms,"
    "detection_latency_p95_ms,fp_count,gate_status,notes"
)

METADATA_HEADER = (
    "run_id,block_id,block_index,case_id,attempt,matrix_id,master_seed,"
    "orchestrator_version,git_commit,captured_at,kubernetes_version,kernel_version,"
    "containerd_version,cni,cni_version,node_count,node_cpu,node_memory,pod_cidr,"
    "pod_mtu,cpu_governor,turbo,cpu_mitigations,chrony_offset_cp1_ms,"
    "chrony_offset_worker1_ms,chrony_offset_worker2_ms,workload_image_digests,"
    "network_policies,tracing_policies,helm_releases,operator,notes"
)

DELETED_LEGACY_FILES = (
    "assets/kubernetes-security-architecture.svg",
    "docs/experiment-matrix.md",
    "scripts/install-calico.sh",
    "scripts/run-wrk.sh",
    "scripts/run-iperf3.sh",
    "scripts/run-runtime-probe.sh",
    "manifests/calico-installation.yaml",
    "manifests/workloads/runtime-tester.yaml",
    "manifests/runtime/tetragon-block-python.example.yaml",
    "analysis/summarize.py",
    "data/experiment-metadata-template.csv",
    "data/measurements-template.csv",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _yaml_docs(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        docs = [doc for doc in yaml.safe_load_all(handle) if doc is not None]
    return docs


def _script(name: str) -> str:
    return _read(SCRIPTS / name)


def _find_bash() -> str | None:
    found = shutil.which("bash")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Git\bin\bash.exe"),
        Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
        Path("/bin/bash"),
        Path("/usr/bin/bash"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _parse_case_function(lib_text: str, name: str) -> dict[str, str]:
    match = re.search(rf"^{re.escape(name)}\(\)\s*\{{(.*?)^\}}", lib_text, re.M | re.S)
    if match is None:
        raise AssertionError(f"function {name} not found in scripts/lib.sh")
    mapping: dict[str, str] = {}
    for alternatives, value in re.findall(
        r"^\s*([a-z|-]+)\)\s*printf\s+'([^']+)'", match.group(1), re.M
    ):
        for case_id in alternatives.split("|"):
            mapping[case_id] = value.replace("\\n", "")
    return mapping


def _parse_shell_array(text: str, variable: str) -> list[tuple[str, ...]]:
    match = re.search(rf"^{re.escape(variable)}=\((.*?)^\)", text, re.M | re.S)
    if match is None:
        raise AssertionError(f"array {variable} not found")
    entries: list[tuple[str, ...]] = []
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not (line.startswith('"') and line.endswith('"')):
            raise AssertionError(f"unexpected array entry in {variable}: {line!r}")
        entries.append(tuple(line[1:-1].split("|")))
    return entries


def _parse_env_example(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator:
            continue
        values[key.strip()] = value.strip().strip('"')
    return values


class ScriptsAndManifestsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.design = load_design()

    # -- syntax / line endings -------------------------------------------
    def test_shell_scripts_have_valid_bash_syntax(self) -> None:
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash is not available")
        scripts = sorted(SCRIPTS.glob("*.sh"))
        self.assertGreaterEqual(len(scripts), 15)
        for path in scripts:
            with self.subTest(script=path.name):
                result = subprocess.run(
                    [bash, "-n", path.name],
                    cwd=SCRIPTS,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    result.returncode,
                    0,
                    f"bash -n failed for {path.name}: {result.stderr or result.stdout}",
                )

    def test_text_files_use_lf_line_endings(self) -> None:
        paths = sorted(SCRIPTS.glob("*.sh"))
        paths += sorted(MANIFESTS.rglob("*.yaml"))
        paths += sorted(MANIFESTS.rglob("*.py"))
        paths += sorted(RUNTIME.glob("*.yaml"))
        paths += sorted(MONITORING.rglob("*.yaml"))
        paths += sorted(MONITORING.rglob("*.yml"))
        paths += sorted(DATA_TEMPLATES.glob("*.csv"))
        self.assertIn("*.yml text eol=lf", _read(REPO_ROOT / ".gitattributes"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                raw = path.read_bytes()
                self.assertNotIn(b"\r", raw, f"CRLF found in {path}")

    # -- legacy removals / no legacy case letters -------------------------
    def test_deleted_legacy_files_are_absent(self) -> None:
        for relative in DELETED_LEGACY_FILES:
            self.assertFalse(
                (REPO_ROOT / relative).exists(),
                f"legacy file should be deleted: {relative}",
            )

    def test_no_script_or_manifest_uses_legacy_case_letters(self) -> None:
        files = sorted(SCRIPTS.glob("*.sh"))
        files += sorted(MANIFESTS.rglob("*.yaml"))
        files += sorted(MANIFESTS.rglob("*.py"))
        files += sorted(RUNTIME.glob("*.yaml"))
        files += sorted(MONITORING.rglob("*.yaml"))
        files += sorted(MONITORING.rglob("*.yml"))
        for path in files:
            text = _read(path)
            self.assertIsNone(
                re.search(r"^\s*[A-E]\)", text, re.M),
                f"legacy case branch in {path}",
            )
            self.assertIsNone(
                re.search(r"CASE_ID=[A-E]\b", text),
                f"legacy CASE_ID assignment in {path}",
            )
            for number, line in enumerate(text.splitlines(), 1):
                if "[A-E]" not in line:
                    continue
                allowed = (
                    ("^[A-E]$" in line and line.strip().startswith("if "))
                    or "Legacy letter case IDs are not valid" in line
                )
                self.assertTrue(
                    allowed,
                    f"{path.name}:{number} uses legacy case letters: {line.strip()}",
                )

    def test_removed_calico_install_path_and_legacy_deleted_file_references(self) -> None:
        forbidden_tokens = (
            "CALICO_VERSION",
            "RESULTS_DIR",
            "install-calico.sh",
            "calico-installation.yaml",
            "run-wrk.sh",
            "run-iperf3.sh",
            "run-runtime-probe.sh",
            "summarize.py",
            "runtime-tester.yaml",
            "tetragon-block-python.example.yaml",
            "experiment-matrix.md",
            "measurements-template.csv",
        )
        files = sorted(SCRIPTS.glob("*.sh")) + sorted(MANIFESTS.rglob("*.yaml"))
        files += sorted(RUNTIME.glob("*.yaml")) + [REPO_ROOT / ".env.example"]
        for path in files:
            text = _read(path)
            for token in forbidden_tokens:
                with self.subTest(path=path.name, token=token):
                    self.assertNotIn(token, text)

    # -- matrix / shell case factor sync ----------------------------------
    def test_case_factors_in_shell_match_matrix(self) -> None:
        lib_text = _script("lib.sh")
        network_policy = _parse_case_function(lib_text, "case_network_policy")
        runtime = _parse_case_function(lib_text, "case_runtime")
        expected_np = {case.id: case.network_policy for case in self.design.cases}
        expected_rt = {case.id: case.runtime for case in self.design.cases}
        self.assertEqual(network_policy, expected_np)
        self.assertEqual(runtime, expected_rt)
        self.assertEqual(
            list(self.design.case_ids),
            ["base", "np", "falco", "tetragon", "np-falco", "np-tetragon"],
        )
        self.assertIn("base|np|falco|tetragon|np-falco|np-tetragon", lib_text)

    def test_require_case_id_rejects_legacy_letters(self) -> None:
        lib_text = _script("lib.sh")
        self.assertIn("Legacy letter case IDs are not valid", _script("configure-case.sh"))
        self.assertIn("Legacy letter case IDs are not valid", _script("run-network-tests.sh"))
        self.assertIn("Legacy letter case IDs are not valid", _script("collect-snapshot.sh"))
        self.assertIn("require_case_id", lib_text)
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash is not available")
        result = subprocess.run(
            [
                bash,
                "-c",
                'source scripts/lib.sh >/dev/null 2>&1; require_case_id "np-falco"',
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(
            [bash, "-c", 'source scripts/lib.sh >/dev/null 2>&1; require_case_id "A"'],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Legacy letter case IDs are not valid", result.stderr)

    # -- manifests --------------------------------------------------------
    def test_networkpolicy_manifests_match_design(self) -> None:
        namespaces_docs = _yaml_docs(MANIFESTS / "networkpolicy" / "namespaces.yaml")
        names = {doc["metadata"]["name"] for doc in namespaces_docs}
        self.assertEqual(names, set(settings.TENANT_NAMESPACES))
        for doc in namespaces_docs:
            self.assertEqual(doc["kind"], "Namespace")
            self.assertEqual(doc["metadata"]["labels"]["research-tenant"], doc["metadata"]["name"])

        policy_files = {
            "default-deny.yaml": "default-deny-all",
            "allow-dns.yaml": "allow-dns-egress",
            "allow-same-tenant.yaml": "allow-same-tenant",
        }
        observed: dict[str, set[str]] = {namespace: set() for namespace in settings.TENANT_NAMESPACES}
        for filename, expected_name in policy_files.items():
            docs = _yaml_docs(MANIFESTS / "networkpolicy" / filename)
            self.assertEqual(len(docs), 3, filename)
            for doc in docs:
                self.assertEqual(doc["kind"], "NetworkPolicy")
                self.assertEqual(doc["metadata"]["name"], expected_name)
                namespace = doc["metadata"]["namespace"]
                self.assertIn(namespace, observed)
                observed[namespace].add(expected_name)
                self.assertEqual(doc["spec"]["podSelector"], {})
                if filename == "default-deny.yaml":
                    self.assertEqual(
                        set(doc["spec"]["policyTypes"]), {"Ingress", "Egress"}
                    )
                if filename == "allow-dns.yaml":
                    self.assertEqual(doc["spec"]["policyTypes"], ["Egress"])
                    egress = doc["spec"]["egress"]
                    self.assertEqual(len(egress), 1)
                    to = egress[0]["to"][0]
                    self.assertEqual(
                        to["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                        "kube-system",
                    )
                    self.assertEqual(
                        to["podSelector"]["matchLabels"]["k8s-app"], "kube-dns"
                    )
                    ports = {(p["protocol"], p["port"]) for p in egress[0]["ports"]}
                    self.assertEqual(ports, {("UDP", 53), ("TCP", 53)})
                if filename == "allow-same-tenant.yaml":
                    self.assertEqual(set(doc["spec"]["policyTypes"]), {"Ingress", "Egress"})
                    self.assertEqual(doc["spec"]["ingress"], [{"from": [{"podSelector": {}}]}])
                    self.assertEqual(doc["spec"]["egress"], [{"to": [{"podSelector": {}}]}])
        expected_set = set(settings.NETWORK_POLICY_SET)
        self.assertEqual(expected_set, set(policy_files.values()))
        for namespace in settings.TENANT_NAMESPACES:
            self.assertEqual(observed[namespace], expected_set)

    def test_tenant_workloads_match_placement_and_services(self) -> None:
        docs = _yaml_docs(MANIFESTS / "workloads" / "tenant-workloads.yaml")
        deployments: dict[tuple[str, str], dict[str, Any]] = {}
        services: dict[tuple[str, str], dict[str, Any]] = {}
        for doc in docs:
            key = (doc["metadata"]["namespace"], doc["metadata"]["name"])
            if doc["kind"] == "Deployment":
                deployments[key] = doc
            elif doc["kind"] == "Service":
                services[key] = doc
            else:
                self.fail(f"unexpected kind in tenant-workloads.yaml: {doc['kind']}")

        expected_deployments = {
            (placement.namespace, placement.app): placement
            for placement in settings.PLACEMENT_PLAN
            if (placement.namespace, placement.app) != ("tenant-a", "probe-generator")
        }
        self.assertEqual(set(deployments), set(expected_deployments))
        self.assertEqual(
            set(expected_deployments),
            set(settings.EXPECTED_DEPLOYMENTS) - {("tenant-a", "probe-generator")},
        )
        self.assertEqual(set(services), set(settings.EXPECTED_SERVICES))

        expected_images = {
            "nginx": "nginx:1.27.5-alpine",
            "busybox": "busybox:1.36.1",
        }
        for key, deployment in deployments.items():
            namespace, name = key
            placement = expected_deployments[key]
            with self.subTest(deployment=f"{namespace}/{name}"):
                spec = deployment["spec"]
                self.assertEqual(spec["replicas"], 1)
                self.assertEqual(spec["strategy"]["type"], "Recreate")
                template = spec["template"]
                self.assertEqual(template["metadata"]["labels"]["app"], name)
                self.assertEqual(spec["selector"]["matchLabels"]["app"], name)
                pod_spec = template["spec"]
                self.assertEqual(
                    pod_spec["nodeSelector"]["kubernetes.io/hostname"], placement.node
                )
                containers = pod_spec["containers"]
                self.assertEqual(len(containers), 1)
                container = containers[0]
                self.assertEqual(container["name"], "nginx" if name.startswith("web") else "busybox")
                self.assertEqual(container["image"], expected_images[container["name"]])
                self.assertEqual(container["resources"]["requests"], {"cpu": "50m" if container["name"] == "nginx" else "10m", "memory": "64Mi" if container["name"] == "nginx" else "16Mi"})
                self.assertEqual(container["resources"]["limits"], {"cpu": "250m" if container["name"] == "nginx" else "100m", "memory": "128Mi" if container["name"] == "nginx" else "64Mi"})
                if container["name"] == "nginx":
                    self.assertEqual(container["ports"][0]["containerPort"], 80)
                    self.assertIn("readinessProbe", container)

        self.assertNotIn(("tenant-a", "test-client"), deployments)
        self.assertNotIn(("tenant-a", "fortio-client"), deployments)

        for (namespace, name), service in services.items():
            with self.subTest(service=f"{namespace}/{name}"):
                self.assertEqual(service["metadata"]["labels"]["app"], name)
                self.assertEqual(service["spec"]["selector"]["app"], name)
                self.assertEqual(service["spec"]["ports"][0]["port"], 80)
                self.assertEqual(service["spec"]["ports"][0]["targetPort"], "http")

    def test_probe_generator_manifest_matches_contract(self) -> None:
        docs = _yaml_docs(MANIFESTS / "workloads" / "probe-generator.yaml")
        self.assertEqual(len(docs), 2)
        deployment = next(doc for doc in docs if doc["kind"] == "Deployment")
        service = next(doc for doc in docs if doc["kind"] == "Service")
        self.assertEqual(deployment["metadata"]["namespace"], "tenant-a")
        self.assertEqual(deployment["metadata"]["name"], "probe-generator")
        self.assertEqual(deployment["metadata"]["labels"]["app"], "probe-generator")
        spec = deployment["spec"]
        self.assertEqual(spec["replicas"], 1)
        self.assertEqual(spec["strategy"]["type"], "Recreate")
        template = spec["template"]
        self.assertEqual(template["metadata"]["labels"]["app"], "probe-generator")
        pod_spec = template["spec"]
        self.assertEqual(
            pod_spec["nodeSelector"]["kubernetes.io/hostname"], "worker-1"
        )
        containers = pod_spec["containers"]
        self.assertEqual(len(containers), 1)
        container = containers[0]
        self.assertEqual(container["name"], "probe-generator")
        self.assertEqual(container["image"], "python:3.13-slim")
        self.assertEqual(
            container["command"],
            ["/usr/local/bin/python", "-u", "/opt/probe-generator/probe_generator.py"],
        )
        self.assertEqual(
            container["ports"], [{"name": "http", "containerPort": 8080}]
        )
        env = {entry["name"]: entry for entry in container["env"]}
        self.assertEqual(
            env["POD_NAME"]["valueFrom"]["fieldRef"]["fieldPath"], "metadata.name"
        )
        self.assertEqual(
            env["POD_IP"]["valueFrom"]["fieldRef"]["fieldPath"], "status.podIP"
        )
        self.assertEqual(
            env["NODE_NAME"]["valueFrom"]["fieldRef"]["fieldPath"], "spec.nodeName"
        )
        self.assertNotIn("livenessProbe", container)
        self.assertEqual(container["readinessProbe"]["httpGet"]["path"], "/healthz")
        self.assertEqual(container["readinessProbe"]["httpGet"]["port"], "http")
        self.assertEqual(
            container["resources"]["requests"], {"cpu": "250m", "memory": "128Mi"}
        )
        self.assertEqual(
            container["resources"]["limits"], {"cpu": "2", "memory": "512Mi"}
        )
        mounts = {mount["mountPath"]: mount for mount in container["volumeMounts"]}
        self.assertTrue(mounts["/opt/probe-generator"]["readOnly"])
        self.assertEqual(mounts[GENERATOR_LOG_DIR]["name"], "generator-logs")
        volumes = {volume["name"]: volume for volume in pod_spec["volumes"]}
        self.assertEqual(
            volumes["probe-generator-code"]["configMap"]["name"],
            "probe-generator-code",
        )
        self.assertEqual(volumes["generator-logs"], {"name": "generator-logs", "emptyDir": {}})

        self.assertEqual(service["metadata"]["namespace"], "tenant-a")
        self.assertEqual(service["metadata"]["name"], "probe-generator")
        self.assertEqual(service["metadata"]["labels"]["app"], "probe-generator")
        self.assertEqual(service["spec"]["selector"]["app"], "probe-generator")
        self.assertEqual(
            service["spec"]["ports"],
            [{"name": "http", "port": 8080, "targetPort": "http"}],
        )

        generator_source = _read(
            MANIFESTS / "workloads" / "probe-generator" / "probe_generator.py"
        )
        self.assertIn('DEFAULT_LOG_DIR = "/var/log/probe-generator"', generator_source)
        self.assertIn("IDENTIFIER_RE", generator_source)
        self.assertIn("evt-", generator_source)
        self.assertIn("valid-", generator_source)
        self.assertIn("IDENTIFIER_RE = re.compile(r\"^[A-Za-z0-9][A-Za-z0-9._-]*$\")", generator_source)

    def test_fortio_template_matches_cluster_constants(self) -> None:
        docs = _yaml_docs(MANIFESTS / "workloads" / "fortio-client.yaml")
        self.assertEqual(len(docs), 1)
        pod = docs[0]
        self.assertEqual(pod["kind"], "Pod")
        self.assertEqual(pod["metadata"]["namespace"], FORTIO_NAMESPACE)
        self.assertEqual(pod["metadata"]["labels"]["app"], FORTIO_APP)
        pod_spec = pod["spec"]
        self.assertEqual(pod_spec["nodeSelector"]["kubernetes.io/hostname"], "worker-1")
        container = pod_spec["containers"][0]
        self.assertEqual(container["name"], FORTIO_CONTAINER)
        self.assertEqual(container["image"], DEFAULT_FORTIO_IMAGE)
        self.assertEqual(
            container["resources"]["requests"], {"cpu": "250m", "memory": "128Mi"}
        )
        self.assertEqual(
            container["resources"]["limits"], {"cpu": "2", "memory": "1Gi"}
        )
        self.assertEqual(container["args"][:3], ["load", "-json", "-"])
        self.assertIn("-qps", container["args"])
        self.assertIn("-labels", container["args"])
        template_text = _read(MANIFESTS / "workloads" / "fortio-client.yaml")
        self.assertIn("Template only", template_text)

    def test_falco_values_are_observation_only_and_matched_scope(self) -> None:
        values = yaml.safe_load(_read(RUNTIME / "falco-values.yaml"))
        self.assertEqual(values["driver"]["kind"], "modern_ebpf")
        falco = values["falco"]
        self.assertEqual(falco["rules_files"], ["/etc/falco/rules.d"])
        self.assertIs(falco["json_output"], True)
        self.assertIs(falco["json_include_output_property"], True)
        self.assertIs(falco["json_include_output_fields_property"], True)
        self.assertIs(falco["json_include_tags_property"], True)
        self.assertIs(falco["buffered_outputs"], False)
        self.assertIs(falco["time_format_iso_8601"], True)
        self.assertIs(falco["stdout_output"]["enabled"], True)
        for disabled in ("syslog_output", "file_output", "http_output", "program_output"):
            self.assertIs(falco[disabled]["enabled"], False, disabled)
        self.assertIs(falco["webserver"]["enabled"], True)
        self.assertIs(falco["log_stderr"], True)
        self.assertIs(falco["log_syslog"], False)
        # Chart 9.2.2 removed grpc keys and fails rendering if they are present.
        self.assertNotIn("grpc", falco)
        self.assertNotIn("grpc_output", falco)
        self.assertEqual(
            values["falcoctl"],
            {"artifact": {"install": {"enabled": False}, "follow": {"enabled": False}}},
        )
        self.assertEqual(values["falcosidekick"], {"enabled": False})
        self.assertEqual(values["responseActions"], {"enabled": False})

        custom_rules = values["customRules"]
        self.assertEqual(list(custom_rules), ["research-runtime.yaml"])
        rules = yaml.safe_load(custom_rules["research-runtime.yaml"])
        self.assertIsInstance(rules, list)
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule["rule"], DEFAULT_FALCO_RULE)
        condition = rule["condition"]
        self.assertIn("evt.type = execve", condition)
        self.assertIn("evt.dir = <", condition)
        self.assertIn(f'proc.exepath = "{DEFAULT_SCOPE_BINARY}"', condition)
        self.assertIn("container", condition)
        self.assertIn("%proc.cmdline", rule["output"])
        self.assertEqual(rule["priority"], "NOTICE")
        self.assertIn("research", rule["tags"])

        raw = _read(RUNTIME / "falco-values.yaml")
        self.assertIsNone(re.search(r"^\s*grpc(?:_output)?:", raw, re.M))

    def test_tetragon_policy_is_observation_only(self) -> None:
        doc = yaml.safe_load(_read(MANIFESTS / "runtime" / "tetragon-exec-observe.yaml"))
        self.assertEqual(doc["apiVersion"], "cilium.io/v1alpha1")
        self.assertEqual(doc["kind"], "TracingPolicy")
        self.assertEqual(doc["metadata"]["name"], DEFAULT_TETRAGON_POLICY)
        spec = doc["spec"]
        self.assertNotIn("matchActions", spec)
        self.assertEqual(len(spec["kprobes"]), 1)
        kprobe = spec["kprobes"][0]
        self.assertEqual(kprobe["call"], "sys_execve")
        self.assertIs(kprobe["syscall"], True)
        self.assertEqual(kprobe["args"], [{"index": 0, "type": "string"}])
        self.assertNotIn("matchActions", kprobe)
        self.assertEqual(len(kprobe["selectors"]), 1)
        selector = kprobe["selectors"][0]
        self.assertNotIn("matchActions", selector)
        self.assertEqual(
            selector["matchArgs"],
            [{"index": 0, "operator": "Equal", "values": [DEFAULT_SCOPE_BINARY]}],
        )
        self.assertNotIn("Sigkill", _read(MANIFESTS / "runtime" / "tetragon-exec-observe.yaml"))
        self.assertNotIn("matchActions:", _read(MANIFESTS / "runtime" / "tetragon-exec-observe.yaml"))

    # -- G2 evidence script sync -----------------------------------------
    def test_g2_script_matrix_matches_gates(self) -> None:
        text = _script("run-network-tests.sh")
        probe_rows = _parse_shell_array(text, "PROBES")
        self.assertEqual(
            probe_rows,
            [(spec.id, spec.category, spec.src, spec.dst) for spec in gates.G2_PROBES],
        )
        dns_rows = _parse_shell_array(text, "DNS_CLIENTS")
        expected_clients = [client for client, _ in gates.G2_DNS_CLIENTS]
        self.assertEqual([row[0] for row in dns_rows], expected_clients)
        for row, (client, targets) in zip(dns_rows, gates.G2_DNS_CLIENTS):
            namespace = client.split("/", 1)[0]
            expected_targets = [
                f"{target}.{namespace}.svc.cluster.local" for target in targets
            ]
            self.assertEqual(row[1].split(","), expected_targets)
        for token in (
            "--case-id",
            "--out",
            "allowed",
            "blocked",
            "connection_refused",
            "timeout",
            "dns_failure",
            "service_unavailable",
            '"error"',
            "nslookup",
            "worker-1",
            "bench.gates.G2_PROBES",
            "G2_DNS_CLIENTS",
        ):
            self.assertIn(token, text)
        self.assertNotIn("fortio/fortio", text)

    # -- script contracts -------------------------------------------------
    def test_configure_case_contract(self) -> None:
        text = _script("configure-case.sh")
        for token in (
            "require_cluster",
            "require_cilium",
            "require_case_id",
            "Legacy letter case IDs are not valid",
            "case_network_policy",
            "case_runtime",
            "apply-network-policies.sh",
            "install-falco.sh",
            "install-tetragon.sh",
            "uninstall_falco",
            "uninstall_tetragon",
            "clear_tracing_policies",
            "tracingpolicies.cilium.io",
            "research-python-exec-observe",
            "Verification failed",
            "tenant-a tenant-b tenant-c",
        ):
            self.assertIn(token, text)
        for policy in settings.NETWORK_POLICY_SET:
            self.assertIn(policy, text)
        self.assertIn('apply-network-policies.sh" apply', text)
        self.assertIn('apply-network-policies.sh" remove', text)

    def test_apply_network_policies_contract(self) -> None:
        text = _script("apply-network-policies.sh")
        for token in (
            "apply|remove",
            "k8s-app=kube-dns",
            "manifests/networkpolicy/default-deny.yaml",
            "manifests/networkpolicy/allow-dns.yaml",
            "manifests/networkpolicy/allow-same-tenant.yaml",
            "Deleted unexpected NetworkPolicy",
            "tenant-a tenant-b tenant-c",
        ):
            self.assertIn(token, text)

    def test_runtime_log_capture_contract(self) -> None:
        text = _script("capture-runtime-logs.sh")
        for token in (
            "--tool",
            "--out",
            "--since-time",
            "--until-time",
            "--meta",
            "falco|tetragon",
            "bench.detections",
            "parse_falco_line",
            "parse_tetragon_line",
            'operator_prefix = f"{tool}-operator-"',
            "--since-time=",
            "--tail=-1",
            "handle.write(text + \"\\n\")",
            TOOL_NAMESPACES["falco"],
            TOOL_NAMESPACES["tetragon"],
            TOOL_SELECTORS["falco"],
            TOOL_SELECTORS["tetragon"],
        ):
            self.assertIn(token, text)
        self.assertIn('NAMESPACE="falco"', text)
        self.assertIn('NAMESPACE="kube-system"', text)

    def test_collect_snapshot_contract(self) -> None:
        text = _script("collect-snapshot.sh")
        for token in (
            "--out",
            "--run-id",
            "--case-id",
            "metadata.json",
            "nodes.json",
            "pods.json",
            "deployments.json",
            "endpoints.json",
            "placement.tsv",
            "placement.json",
            "networkpolicies.yaml",
            "helm-releases.json",
            "chrony.json",
            "cpu.json",
            "mtu.json",
            "events.txt",
            "print-versions.txt",
            "parse_chrony_tracking",
            "orchestrator_version",
            "helm get values",
            "helm get manifest",
            "chronyc tracking",
            "scaling_governor",
            "no_turbo",
            "vulnerabilities",
            "/sys/class/net/eth0/mtu",
            'nodeName',
            'podIP',
            'imageID',
            'containerID',
            'startTime',
            'restartCount',
        ):
            self.assertIn(token, text)
        self.assertIn("bench.cluster", text)
        for placement in settings.PLACEMENT_PLAN:
            self.assertIn(f'"{placement.namespace}/{placement.app}"', text)

    def test_deploy_tenants_contract(self) -> None:
        text = _script("deploy-tenants.sh")
        for token in (
            "manifests/networkpolicy/namespaces.yaml",
            "probe-generator-code",
            "manifests/workloads/probe-generator/probe_generator.py",
            "--from-file=probe_generator.py",
            "manifests/workloads/tenant-workloads.yaml",
            "manifests/workloads/probe-generator.yaml",
            "kubectl rollout status",
            "fortio-client.yaml is a template only",
        ):
            self.assertIn(token, text)
        for namespace, name in settings.EXPECTED_DEPLOYMENTS:
            self.assertIn(f'"{namespace}/{name}"', text)
        self.assertNotIn("kubectl apply -f \"${REPO_ROOT}/manifests/workloads/fortio-client.yaml\"", text)

    def test_cluster_setup_scripts_contract(self) -> None:
        init = _script("init-control-plane.sh")
        self.assertIn("[[ $# -eq 0 ]]", init)
        self.assertNotIn("pod-network-cidr", init)
        self.assertNotIn("calico", init.lower())

        cilium = _script("install-cilium.sh")
        for token in (
            "has_calico",
            "hubble.enabled=false",
            "hubble.relay.enabled=false",
            "hubble.ui.enabled=false",
            "$CILIUM_VERSION",
            "kubeProxyReplacement=false",
            "routingMode=tunnel",
            "tunnelProtocol=vxlan",
            "ipam.mode=cluster-pool",
            "POD_CIDR",
            "daemonset/cilium",
        ):
            self.assertIn(token, cilium)
        self.assertNotIn("helm upgrade --install calico", cilium)

        falco = _script("install-falco.sh")
        for token in (
            "require_cilium",
            "has_tetragon",
            "$FALCO_CHART_VERSION",
            "runtime/falco-values.yaml",
            "daemonset/falco",
        ):
            self.assertIn(token, falco)

        tetragon = _script("install-tetragon.sh")
        for token in (
            "require_cilium",
            "has_falco",
            "$TETRAGON_CHART_VERSION",
            'TETRAGON_POLICY="research-python-exec-observe"',
            "tracingpolicies.cilium.io",
            "manifests/runtime/tetragon-exec-observe.yaml",
            "Deleted non-research TracingPolicy",
        ):
            self.assertIn(token, tetragon)

        versions = _script("print-versions.sh")
        for token in (
            "helm list -A",
            "CILIUM_VERSION",
            "FALCO_CHART_VERSION",
            "TETRAGON_CHART_VERSION",
            "NGINX_IMAGE",
            "BUSYBOX_IMAGE",
            "PYTHON_IMAGE",
            "FORTIO_IMAGE",
            "PROMETHEUS_IMAGE",
            "NODE_EXPORTER_IMAGE",
        ):
            self.assertIn(token, versions)

        validate = _script("validate-cluster.sh")
        for token in (
            "cp-1 worker-1 worker-2",
            "has_calico",
            "daemonset cilium",
            "k8s-app=kube-dns",
            "desiredNumberScheduled",
            "numberReady",
        ):
            self.assertIn(token, validate)

    # -- env / gitignore / templates / docs ------------------------------
    def test_env_example_and_gitignore(self) -> None:
        env_text = _read(REPO_ROOT / ".env.example")
        env = _parse_env_example(env_text)
        self.assertEqual(env["DATA_DIR"], "data")
        self.assertEqual(env["NGINX_IMAGE"], "nginx:1.27.5-alpine")
        self.assertEqual(env["BUSYBOX_IMAGE"], "busybox:1.36.1")
        self.assertEqual(env["PYTHON_IMAGE"], "python:3.13-slim")
        self.assertEqual(env["FORTIO_IMAGE"], DEFAULT_FORTIO_IMAGE)
        self.assertEqual(env["PROMETHEUS_IMAGE"], PROMETHEUS_IMAGE)
        self.assertEqual(env["NODE_EXPORTER_IMAGE"], NODE_EXPORTER_IMAGE)
        self.assertNotIn("CALICO_VERSION", env)
        self.assertNotIn("RESULTS_DIR", env)
        lib_text = _script("lib.sh")
        for key in (
            "POD_CIDR",
            "CONTAINERD_SOCKET",
            "CILIUM_VERSION",
            "FALCO_CHART_VERSION",
            "TETRAGON_CHART_VERSION",
            "DATA_DIR",
            "NGINX_IMAGE",
            "BUSYBOX_IMAGE",
            "PYTHON_IMAGE",
            "FORTIO_IMAGE",
            "PROMETHEUS_IMAGE",
            "NODE_EXPORTER_IMAGE",
        ):
            self.assertIn(key, env)
            self.assertIn(f': "${{{key}:=', lib_text)
        self.assertIn(f': "${{PROMETHEUS_IMAGE:={PROMETHEUS_IMAGE}}}"', lib_text)
        self.assertIn(f': "${{NODE_EXPORTER_IMAGE:={NODE_EXPORTER_IMAGE}}}"', lib_text)

        gitignore = _read(REPO_ROOT / ".gitignore")
        lines = {line.strip() for line in gitignore.splitlines() if line.strip()}
        for entry in ("/.env", "data/raw/", "data/processed/", "data/metadata/", "__pycache__/"):
            self.assertIn(entry, lines)
        self.assertFalse(any(line.startswith("/results") or line == "results/" for line in lines))

    def test_data_template_headers(self) -> None:
        windows = _read(DATA_TEMPLATES / "windows-template.csv").splitlines()
        metadata = _read(DATA_TEMPLATES / "experiment-metadata-template.csv").splitlines()
        self.assertEqual(windows, [WINDOWS_HEADER])
        self.assertEqual(metadata, [METADATA_HEADER])
        self.assertEqual(len(WINDOWS_HEADER.split(",")), 35)
        self.assertEqual(windows[0].split(",").count("case_id"), 1)
        self.assertIn("network_policy,runtime", windows[0])

    # -- monitoring stack -------------------------------------------------
    def test_monitoring_manifests_and_pins(self) -> None:
        config = yaml.safe_load(_read(MONITORING / "prometheus" / "prometheus.yml"))
        self.assertEqual(config["global"]["scrape_interval"], "1s")
        self.assertEqual(config["global"]["scrape_timeout"], "900ms")
        jobs = {job["job_name"]: job for job in config["scrape_configs"]}
        self.assertEqual(set(jobs), {"prometheus", "kubelet-cadvisor", "node-exporter"})

        self.assertEqual(jobs["prometheus"]["static_configs"][0]["targets"], ["127.0.0.1:9090"])

        cadvisor = jobs["kubelet-cadvisor"]
        self.assertEqual(cadvisor["scheme"], "https")
        self.assertEqual(cadvisor["metrics_path"], "/metrics/cadvisor")
        self.assertEqual(
            cadvisor["bearer_token_file"],
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        )
        self.assertIs(cadvisor["tls_config"]["insecure_skip_verify"], True)
        self.assertEqual(cadvisor["kubernetes_sd_configs"], [{"role": "node"}])
        self.assertIn(
            {"source_labels": ["__meta_kubernetes_node_name"], "target_label": "instance"},
            cadvisor["relabel_configs"],
        )
        self.assertIn(
            {"source_labels": ["__meta_kubernetes_node_name"], "target_label": "node"},
            cadvisor["relabel_configs"],
        )

        node_exporter_job = jobs["node-exporter"]
        self.assertEqual(node_exporter_job["kubernetes_sd_configs"], [{"role": "node"}])
        relabel = node_exporter_job["relabel_configs"]
        self.assertIn(
            {
                "source_labels": ["__meta_kubernetes_node_name"],
                "regex": "(.+)",
                "target_label": "__address__",
                "replacement": "${1}:9100",
            },
            relabel,
        )
        self.assertIn(
            {"source_labels": ["__meta_kubernetes_node_name"], "target_label": "instance"},
            relabel,
        )
        self.assertIn(
            {"source_labels": ["__meta_kubernetes_node_name"], "target_label": "node"},
            relabel,
        )

        namespace_docs = _yaml_docs(MONITORING / "kubernetes" / "namespace.yaml")
        self.assertEqual(len(namespace_docs), 1)
        self.assertEqual(namespace_docs[0]["kind"], "Namespace")
        self.assertEqual(namespace_docs[0]["metadata"]["name"], "monitoring")

        rbac_docs = _yaml_docs(MONITORING / "kubernetes" / "rbac.yaml")
        self.assertEqual(
            [doc["kind"] for doc in rbac_docs],
            ["ServiceAccount", "ClusterRole", "ClusterRoleBinding"],
        )
        service_account, cluster_role, binding = rbac_docs
        self.assertEqual(service_account["metadata"]["name"], "prometheus")
        self.assertEqual(service_account["metadata"]["namespace"], "monitoring")
        self.assertEqual(cluster_role["metadata"]["name"], "research-prometheus")
        self.assertIn(
            {
                "apiGroups": [""],
                "resources": ["nodes"],
                "verbs": ["get", "list", "watch"],
            },
            cluster_role["rules"],
        )
        self.assertIn(
            {"apiGroups": [""], "resources": ["nodes/metrics"], "verbs": ["get"]},
            cluster_role["rules"],
        )
        self.assertIn(
            {"nonResourceURLs": ["/metrics"], "verbs": ["get"]},
            cluster_role["rules"],
        )
        self.assertEqual(binding["roleRef"]["name"], "research-prometheus")
        self.assertEqual(
            binding["subjects"],
            [{"kind": "ServiceAccount", "name": "prometheus", "namespace": "monitoring"}],
        )

        prometheus_docs = _yaml_docs(MONITORING / "kubernetes" / "prometheus.yaml")
        self.assertEqual([doc["kind"] for doc in prometheus_docs], ["Deployment", "Service"])
        deployment, service = prometheus_docs
        self.assertEqual(deployment["metadata"]["name"], "prometheus")
        self.assertEqual(deployment["metadata"]["namespace"], "monitoring")
        self.assertEqual(deployment["spec"]["replicas"], 1)
        self.assertEqual(deployment["spec"]["strategy"], {"type": "Recreate"})
        pod_spec = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], "prometheus")
        self.assertEqual(pod_spec["nodeSelector"], {"kubernetes.io/hostname": "cp-1"})
        toleration_keys = {t.get("key") for t in pod_spec["tolerations"]}
        self.assertIn("node-role.kubernetes.io/control-plane", toleration_keys)
        self.assertIn("node-role.kubernetes.io/master", toleration_keys)
        self.assertIs(pod_spec["hostNetwork"], True)
        self.assertEqual(pod_spec["dnsPolicy"], "ClusterFirstWithHostNet")
        container = pod_spec["containers"][0]
        self.assertEqual(container["image"], PROMETHEUS_IMAGE)
        for arg in (
            "--config.file=/etc/prometheus/prometheus.yml",
            "--storage.tsdb.path=/prometheus",
            "--storage.tsdb.retention.time=15d",
            "--web.listen-address=:9090",
        ):
            self.assertIn(arg, container["args"])
        self.assertEqual(container["ports"][0]["containerPort"], 9090)
        self.assertEqual(container["readinessProbe"]["httpGet"]["path"], "/-/ready")
        self.assertEqual(container["resources"]["requests"], {"cpu": "200m", "memory": "256Mi"})
        self.assertEqual(container["resources"]["limits"], {"cpu": "1", "memory": "1Gi"})
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        self.assertEqual(mounts["config"]["mountPath"], "/etc/prometheus")
        self.assertIs(mounts["config"]["readOnly"], True)
        self.assertEqual(mounts["data"]["mountPath"], "/prometheus")
        volumes = {volume["name"]: volume for volume in pod_spec["volumes"]}
        self.assertEqual(volumes["config"]["configMap"]["name"], "prometheus-config")
        self.assertIn("emptyDir", volumes["data"])
        self.assertEqual(service["metadata"]["name"], "prometheus")
        self.assertEqual(service["metadata"]["namespace"], "monitoring")
        self.assertEqual(service["spec"]["ports"][0]["port"], 9090)
        self.assertEqual(service["spec"]["ports"][0]["targetPort"], 9090)

        exporter_docs = _yaml_docs(MONITORING / "kubernetes" / "node-exporter.yaml")
        self.assertEqual([doc["kind"] for doc in exporter_docs], ["DaemonSet"])
        daemonset = exporter_docs[0]
        self.assertEqual(daemonset["metadata"]["name"], "node-exporter")
        self.assertEqual(daemonset["metadata"]["namespace"], "monitoring")
        exporter_spec = daemonset["spec"]["template"]["spec"]
        self.assertIn({"operator": "Exists"}, exporter_spec["tolerations"])
        self.assertIs(exporter_spec["hostNetwork"], True)
        self.assertIs(exporter_spec["hostPID"], True)
        self.assertEqual(exporter_spec["dnsPolicy"], "ClusterFirstWithHostNet")
        exporter_container = exporter_spec["containers"][0]
        self.assertEqual(exporter_container["image"], NODE_EXPORTER_IMAGE)
        self.assertEqual(exporter_container["ports"][0]["containerPort"], 9100)
        for arg in (
            "--path.procfs=/host/proc",
            "--path.sysfs=/host/sys",
            "--path.rootfs=/host/root",
        ):
            self.assertIn(arg, exporter_container["args"])
        self.assertTrue(
            any(
                arg.startswith("--collector.filesystem.mount-points-exclude=")
                for arg in exporter_container["args"]
            )
        )
        self.assertEqual(
            exporter_container["resources"]["requests"], {"cpu": "20m", "memory": "32Mi"}
        )
        self.assertEqual(
            exporter_container["resources"]["limits"], {"cpu": "100m", "memory": "128Mi"}
        )
        exporter_mounts = {mount["name"]: mount for mount in exporter_container["volumeMounts"]}
        self.assertEqual(
            {name: mount["mountPath"] for name, mount in exporter_mounts.items()},
            {"proc": "/host/proc", "sys": "/host/sys", "root": "/host/root"},
        )
        self.assertTrue(all(mount["readOnly"] for mount in exporter_mounts.values()))
        exporter_volumes = {volume["name"]: volume for volume in exporter_spec["volumes"]}
        self.assertEqual(exporter_volumes["proc"]["hostPath"], {"path": "/proc", "type": "Directory"})
        self.assertEqual(exporter_volumes["sys"]["hostPath"], {"path": "/sys", "type": "Directory"})
        self.assertEqual(exporter_volumes["root"]["hostPath"], {"path": "/", "type": "Directory"})

        # Pinned images stay in sync between manifests, .env.example and lib.sh.
        env = _parse_env_example(_read(REPO_ROOT / ".env.example"))
        self.assertEqual(env["PROMETHEUS_IMAGE"], container["image"])
        self.assertEqual(env["NODE_EXPORTER_IMAGE"], exporter_container["image"])
        lib_text = _script("lib.sh")
        self.assertIn(f': "${{PROMETHEUS_IMAGE:={container["image"]}}}"', lib_text)
        self.assertIn(f': "${{NODE_EXPORTER_IMAGE:={exporter_container["image"]}}}"', lib_text)

        readme = _read(MONITORING / "README.md")
        for token in (
            "prom/prometheus:v3.5.0",
            "prom/node-exporter:v1.9.1",
            "scripts/install-monitoring.sh",
            "stability",
        ):
            self.assertIn(token, readme)

    def test_install_monitoring_script_contract(self) -> None:
        text = _script("install-monitoring.sh")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        for token in (
            "source \"${SCRIPT_DIR}/lib.sh\"",
            "need kubectl",
            "require_cluster",
            "monitoring/prometheus/prometheus.yml",
            "monitoring/kubernetes",
            "namespace.yaml",
            "rbac.yaml",
            "node-exporter.yaml",
            "prometheus.yaml",
            "kubectl create configmap prometheus-config",
            "--namespace monitoring",
            "--from-file=prometheus.yml=",
            "--dry-run=client -o yaml | kubectl apply -f -",
            "kubectl rollout status daemonset/node-exporter -n monitoring",
            "kubectl rollout status deployment/prometheus -n monitoring",
            "services/prometheus:9090/proxy/api/v1/query?query=vector%281%29",
            '"status":"success"',
            "PROMETHEUS_IMAGE",
            "NODE_EXPORTER_IMAGE",
        ):
            self.assertIn(token, text)

    def test_readme_and_migration_plan_reflect_p2_4(self) -> None:
        readme = _read(REPO_ROOT / "README.md")
        for token in (
            "P2.4",
            "scripts/install-monitoring.sh",
            "monitoring/",
            "export",
            "data/processed/",
        ):
            self.assertIn(token, readme)
        plan = _read(REPO_ROOT / "docs" / "migration-plan.md")
        for token in (
            "PR #5",
            "### 4.5 P2.4 implementation record",
            "| **P2.4** |",
            "monitoring/prometheus/prometheus.yml",
            "bench/export.py",
        ):
            self.assertIn(token, plan)
        wrapper = _script("run-experiment.sh")
        self.assertIn("export --out data/processed", wrapper)
        self.assertIn("export", _script("run-experiment.sh"))

    def test_readme_and_migration_plan_reflect_p2_6(self) -> None:
        readme = _read(REPO_ROOT / "README.md")
        for token in ("P2.6", "PyYAML"):
            self.assertIn(token, readme)
        plan = _read(REPO_ROOT / "docs" / "migration-plan.md")
        for token in (
            "### 4.7 P2.6 pre-pilot review record",
            "| **P2.6** |",
            "awaiting user approval",
        ):
            self.assertIn(token, plan)

    def test_readme_and_migration_plan_reflect_p2_5(self) -> None:
        readme = _read(REPO_ROOT / "README.md")
        for token in ("P2.5", "calibrate-qps", "parity-test"):
            self.assertIn(token, readme)
        plan = _read(REPO_ROOT / "docs" / "migration-plan.md")
        for token in (
            "PR #6",
            "### 4.6 P2.5 implementation record",
            "| **P2.5** |",
            "bench/calibration.py",
            "bench/parity.py",
        ):
            self.assertIn(token, plan)
        wrapper = _script("run-experiment.sh")
        self.assertIn("calibrate-qps", wrapper)
        self.assertIn("parity-test", wrapper)

    def test_readme_and_migration_plan_reflect_p2_3(self) -> None:
        readme = _read(REPO_ROOT / "README.md")
        self.assertIn("P2.3", readme)
        self.assertIn("per-window Kubernetes Job", readme)
        self.assertIn("data/templates/", readme)
        self.assertNotIn("tetragon-block-python.example.yaml", readme)
        self.assertNotIn("Measurement stack (planned)", readme)
        self.assertNotIn("being refactored", readme)
        self.assertNotIn("Legacy scaffold scripts remain in place", readme)
        plan = _read(REPO_ROOT / "docs" / "migration-plan.md")
        self.assertIn("PR #4", plan)
        self.assertIn("### 4.4 P2.3 implementation record", plan)
        self.assertIn("| **P2.3** |", plan)

    # -- visual assets ----------------------------------------------------
    def test_svg_assets_are_well_formed_synced_and_animated(self) -> None:
        import xml.etree.ElementTree as element_tree

        assets = sorted(ASSETS.glob("*.svg"))
        self.assertEqual(
            {path.name for path in assets},
            {"architecture.svg", "layered-security.svg", "measurement-window.svg"},
        )
        for path in assets:
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                self.assertNotIn(b"\r", raw, f"CRLF found in {path}")
                text = raw.decode("utf-8")
                root = element_tree.fromstring(text)
                self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
                self.assertIsNotNone(root.get("viewBox"))
                self.assertIn("<title", text)
                self.assertIn("<desc", text)
                self.assertNotIn("href=", text)
                self.assertNotIn("<script", text)
                self.assertNotIn("<foreignObject", text)
                self.assertNotIn("@import", text)

        architecture = (ASSETS / "architecture.svg").read_text(encoding="utf-8")
        for placement in settings.PLACEMENT_PLAN:
            self.assertIn(placement.app, architecture)
        for token in ("fortio-client", "Cilium agent", "Prometheus"):
            self.assertIn(token, architecture)

        timeline = (ASSETS / "measurement-window.svg").read_text(encoding="utf-8")
        windows = settings.resolve_windows(self.design)
        for seconds in (
            windows.warmup_seconds,
            windows.measurement_seconds,
            windows.quiescence_seconds,
        ):
            self.assertIn(f"{seconds:g} s", timeline)
        self.assertIn('class="playhead"', timeline)
        self.assertIn("@keyframes sweep", timeline)

        layered = (ASSETS / "layered-security.svg").read_text(encoding="utf-8")
        for case_id in self.design.case_ids:
            self.assertIn(case_id, layered)
        for token in ("Cilium datapath", "Falco XOR Tetragon", "NetworkPolicy: off | on"):
            self.assertIn(token, layered)

        readme = _read(REPO_ROOT / "README.md")
        for name in (
            "assets/architecture.svg",
            "assets/layered-security.svg",
            "assets/measurement-window.svg",
        ):
            self.assertIn(name, readme)

    # -- parser constant sync ---------------------------------------------
    def test_detection_constants_and_nonce_schema(self) -> None:
        self.assertEqual(DEFAULT_FALCO_RULE, "Research Python Runtime Probe")
        self.assertEqual(DEFAULT_TETRAGON_POLICY, "research-python-exec-observe")
        self.assertEqual(DEFAULT_SCOPE_BINARY, "/usr/local/bin/python")
        self.assertEqual(GENERATOR_LOG_DIR, "/var/log/probe-generator")
        matrix = self.design.raw["runtime_reference_stream"]
        self.assertEqual(matrix["nonce_schema"], "evt-<run_id>-<window_id>-<seq>")
        self.assertEqual(matrix["validity_probe_nonce_schema"], "valid-<run_id>-<seq>")
        for nonce in (
            "evt-b001-r03-np-falco-inter-1",
            "evt-run_1-inter-warmup-42",
            "valid-b001-r03-1",
        ):
            self.assertIsNotNone(NONCE_RE.fullmatch(nonce), nonce)
        self.assertIsNone(NONCE_RE.fullmatch("evt-"))
        self.assertIsNone(NONCE_RE.fullmatch("evt-run-"))


if __name__ == "__main__":
    unittest.main()
