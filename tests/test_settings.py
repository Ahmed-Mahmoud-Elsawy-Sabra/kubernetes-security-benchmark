"""Tests for bench.settings: manifest resolution, freeze enforcement, loads."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.layout import write_json
from bench.matrix import load_design
from bench.settings import (
    CHRONY_OFFSET_MAX_MS,
    COOLDOWN_SECONDS,
    MAX_ATTEMPTS,
    NETWORK_POLICY_SET,
    PLACEMENT_PLAN,
    RETRY_BACKOFF_SECONDS,
    SettingsError,
    build_settings,
    load_manifest,
    manifest_path,
)

PILOT_OVERRIDES = {
    "QPS_inter": 60,
    "QPS_intra": 40,
    "C_inter": 8,
    "C_intra": 4,
}

FROZEN_MANIFEST = {
    "matrix_id": "v2-2x3",
    "master_seed": "frozen-seed-1",
    "preregistration": {"version": "v1", "frozen": True},
    "loads": {
        "QPS_inter": 60,
        "QPS_intra": 40,
        "C_inter": 8,
        "C_intra": 4,
    },
}


def write_manifest(root: Path, payload: object) -> Path:
    path = manifest_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class SettingsConstantTests(unittest.TestCase):
    def test_candidate_constants(self) -> None:
        self.assertEqual(MAX_ATTEMPTS, 3)
        self.assertEqual(RETRY_BACKOFF_SECONDS, 30.0)
        self.assertEqual(COOLDOWN_SECONDS, 30.0)
        self.assertEqual(CHRONY_OFFSET_MAX_MS, 5.0)
        self.assertEqual(
            NETWORK_POLICY_SET,
            ("default-deny-all", "allow-dns-egress", "allow-same-tenant"),
        )

    def test_placement_plan_matches_protocol(self) -> None:
        plan = {(p.namespace, p.app): p.node for p in PLACEMENT_PLAN}
        self.assertEqual(plan[("tenant-a", "web-w1")], "worker-1")
        self.assertEqual(plan[("tenant-a", "web-w2")], "worker-2")
        self.assertEqual(plan[("tenant-a", "probe-generator")], "worker-1")
        for namespace in ("tenant-b", "tenant-c"):
            self.assertEqual(plan[(namespace, "web")], "worker-2")
            self.assertEqual(plan[(namespace, "test-client")], "worker-2")
        self.assertNotIn(("tenant-a", "fortio-client"), plan)
        self.assertEqual(len(PLACEMENT_PLAN), 7)


class SettingsResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.design = load_design()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_pilot_with_cli_overrides(self) -> None:
        settings = build_settings(
            self.design,
            kind="pilot",
            data_root=self.root,
            master_seed="pilot-seed",
            load_overrides=PILOT_OVERRIDES,
        )
        self.assertEqual(settings.kind, "pilot")
        self.assertEqual(settings.matrix_id, "v2-2x3")
        self.assertEqual(settings.master_seed, "pilot-seed")
        self.assertEqual(settings.loads.qps_inter, 60.0)
        self.assertEqual(settings.loads.qps_intra, 40.0)
        self.assertEqual(settings.loads.connections_inter, 8)
        self.assertEqual(settings.loads.connections_intra, 4)
        self.assertEqual(settings.loads.r_ref_exec_per_s, 10.0)
        self.assertFalse(settings.prereg_frozen)
        self.assertIsNone(settings.manifest_path)

        # Windows and thresholds come from experiments/matrix.yaml.
        self.assertEqual(settings.windows.warmup_seconds, 60)
        self.assertEqual(settings.windows.measurement_seconds, 120)
        self.assertEqual(settings.windows.quiescence_seconds, 60)
        self.assertEqual(settings.windows.quiescence_max_wait_seconds, 180)
        self.assertEqual(settings.windows.sweep_warmup_seconds, 60)
        self.assertEqual(settings.windows.sweep_min_events, 2000)
        self.assertEqual(settings.thresholds.fortio_cpu_limit_pct_max, 60.0)
        self.assertEqual(settings.thresholds.fortio_throttled_periods_max, 0)
        self.assertEqual(settings.thresholds.generator_cpu_limit_pct_max, 25.0)
        self.assertEqual(settings.thresholds.load_tolerance_pct, 5.0)
        self.assertEqual(settings.thresholds.chrony_offset_max_ms, 5.0)
        self.assertEqual(settings.thresholds.validity_probe_count, 20)
        self.assertEqual(settings.thresholds.max_attempts, 3)

    def test_to_dict_is_json_serialisable(self) -> None:
        settings = build_settings(
            self.design,
            kind="pilot",
            data_root=self.root,
            master_seed="s",
            load_overrides=PILOT_OVERRIDES,
        )
        payload = settings.to_dict()
        json.dumps(payload)
        self.assertEqual(payload["loads"]["QPS_inter"], 60.0)
        self.assertEqual(payload["windows"]["measurement_seconds"], 120.0)

    def test_missing_loads_raise_for_pilot(self) -> None:
        with self.assertRaises(SettingsError) as ctx:
            build_settings(
                self.design,
                kind="pilot",
                data_root=self.root,
                master_seed="s",
            )
        message = str(ctx.exception)
        self.assertIn("QPS_inter", message)
        self.assertIn("experiment-manifest.json", message)

    def test_master_seed_required_for_pilot(self) -> None:
        with self.assertRaises(SettingsError) as ctx:
            build_settings(
                self.design,
                kind="pilot",
                data_root=self.root,
                load_overrides=PILOT_OVERRIDES,
            )
        self.assertIn("master seed", str(ctx.exception))

    def test_pilot_reads_seed_and_loads_from_manifest(self) -> None:
        write_manifest(
            self.root,
            {
                "matrix_id": "v2-2x3",
                "master_seed": "from-manifest",
                "loads": {
                    "QPS_inter": 55,
                    "QPS_intra": 35,
                    "C_inter": 6,
                    "C_intra": 3,
                },
            },
        )
        settings = build_settings(self.design, kind="pilot", data_root=self.root)
        self.assertEqual(settings.master_seed, "from-manifest")
        self.assertEqual(settings.loads.qps_inter, 55.0)
        self.assertEqual(settings.loads.qps_intra, 35.0)
        self.assertEqual(settings.loads.connections_inter, 6)
        self.assertEqual(settings.loads.connections_intra, 3)
        self.assertIsNotNone(settings.manifest_path)

    def test_pilot_overrides_take_precedence_over_manifest(self) -> None:
        write_manifest(
            self.root,
            {
                "master_seed": "from-manifest",
                "loads": {
                    "QPS_inter": 55,
                    "QPS_intra": 35,
                    "C_inter": 6,
                    "C_intra": 3,
                },
            },
        )
        settings = build_settings(
            self.design,
            kind="pilot",
            data_root=self.root,
            load_overrides=PILOT_OVERRIDES,
        )
        self.assertEqual(settings.loads.qps_inter, 60.0)
        self.assertEqual(settings.loads.connections_intra, 4)

    def test_manifest_matrix_mismatch_rejected(self) -> None:
        write_manifest(self.root, {"matrix_id": "v1-legacy"})
        with self.assertRaises(SettingsError) as ctx:
            build_settings(
                self.design,
                kind="pilot",
                data_root=self.root,
                master_seed="s",
                load_overrides=PILOT_OVERRIDES,
            )
        self.assertIn("matrix_id", str(ctx.exception))

    def test_invalid_numbers_rejected(self) -> None:
        bad_cases = [
            {"QPS_inter": 0},
            {"QPS_inter": -5},
            {"QPS_inter": float("nan")},
            {"C_inter": 0},
            {"C_inter": "eight"},
            {"r_ref_exec_per_s": 0},
            {"qps_inter": 60},
        ]
        for override in bad_cases:
            with self.subTest(override=override):
                write_manifest(
                    self.root,
                    {
                        "master_seed": "s",
                        "loads": {
                            "QPS_inter": 60,
                            "QPS_intra": 40,
                            "C_inter": 8,
                            "C_intra": 4,
                        },
                    },
                )
                with self.assertRaises(SettingsError):
                    build_settings(
                        self.design,
                        kind="pilot",
                        data_root=self.root,
                        load_overrides=override,
                    )

    def test_load_manifest_rejects_non_object(self) -> None:
        path = manifest_path(self.root)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("[1, 2, 3]", encoding="utf-8")
        with self.assertRaises(SettingsError):
            load_manifest(self.root)

    def test_sweep_needs_only_inter_loads(self) -> None:
        settings = build_settings(
            self.design,
            kind="sweep",
            data_root=self.root,
            master_seed="sweep-seed",
            load_overrides={"QPS_inter": 60, "C_inter": 8},
        )
        self.assertEqual(settings.loads.qps_inter, 60.0)
        self.assertEqual(settings.loads.connections_inter, 8)
        self.assertEqual(settings.loads.qps_intra, 0.0)
        self.assertEqual(settings.loads.connections_intra, 1)
        self.assertEqual(settings.loads.r_ref_exec_per_s, 10.0)

    def test_sweep_window_duration_formula(self) -> None:
        settings = build_settings(
            self.design,
            kind="sweep",
            data_root=self.root,
            master_seed="s",
            load_overrides={"QPS_inter": 60, "C_inter": 8},
        )
        self.assertEqual(settings.windows.sweep_measurement_seconds(10), 200.0)
        self.assertEqual(settings.windows.sweep_measurement_seconds(50), 120.0)
        self.assertEqual(settings.windows.sweep_measurement_seconds(1000), 120.0)
        with self.assertRaises(SettingsError):
            settings.windows.sweep_measurement_seconds(0)

    def test_sweep_missing_inter_loads(self) -> None:
        with self.assertRaises(SettingsError) as ctx:
            build_settings(self.design, kind="sweep", data_root=self.root, master_seed="s")
        self.assertIn("QPS_inter", str(ctx.exception))


class ConfirmatoryFreezeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.design = load_design()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_confirmatory_requires_frozen_manifest_and_seed(self) -> None:
        # Empty manifest -> missing seed / missing freeze.
        with self.assertRaises(SettingsError) as ctx:
            build_settings(self.design, kind="confirmatory", data_root=self.root)
        self.assertIn("master_seed", str(ctx.exception))

        # Seed present but no freeze marker -> rejected.
        write_manifest(self.root, {"master_seed": "conf-seed"})
        with self.assertRaises(SettingsError) as ctx:
            build_settings(self.design, kind="confirmatory", data_root=self.root)
        self.assertIn("frozen", str(ctx.exception).lower())
        self.assertIn("pre-registration v1", str(ctx.exception))

        # Unfrozen manifest is rejected even with seed and loads.
        write_manifest(
            self.root,
            {
                "master_seed": "conf-seed",
                "preregistration": {"version": "v1", "frozen": False},
                "loads": FROZEN_MANIFEST["loads"],
            },
        )
        with self.assertRaises(SettingsError):
            build_settings(self.design, kind="confirmatory", data_root=self.root)

        # Wrong version is rejected.
        write_manifest(
            self.root,
            {
                "master_seed": "conf-seed",
                "preregistration": {"version": "v2", "frozen": True},
                "loads": FROZEN_MANIFEST["loads"],
            },
        )
        with self.assertRaises(SettingsError):
            build_settings(self.design, kind="confirmatory", data_root=self.root)

    def test_confirmatory_with_frozen_manifest_succeeds(self) -> None:
        write_manifest(self.root, FROZEN_MANIFEST)
        settings = build_settings(self.design, kind="confirmatory", data_root=self.root)
        self.assertEqual(settings.master_seed, "frozen-seed-1")
        self.assertTrue(settings.prereg_frozen)
        self.assertEqual(settings.loads.qps_inter, 60.0)
        self.assertEqual(settings.loads.qps_intra, 40.0)
        self.assertEqual(settings.loads.connections_inter, 8)
        self.assertEqual(settings.loads.connections_intra, 4)
        self.assertEqual(
            settings.manifest_path, self.root / "metadata" / "experiment-manifest.json"
        )

    def test_confirmatory_rejects_master_seed_override(self) -> None:
        write_manifest(self.root, FROZEN_MANIFEST)
        # Same value is tolerated (it is the frozen seed) ...
        settings = build_settings(
            self.design,
            kind="confirmatory",
            data_root=self.root,
            master_seed="frozen-seed-1",
        )
        self.assertEqual(settings.master_seed, "frozen-seed-1")
        # ... a different value is not.
        with self.assertRaises(SettingsError) as ctx:
            build_settings(
                self.design,
                kind="confirmatory",
                data_root=self.root,
                master_seed="other-seed",
            )
        self.assertIn("--master-seed", str(ctx.exception))

    def test_confirmatory_rejects_load_overrides(self) -> None:
        write_manifest(self.root, FROZEN_MANIFEST)
        with self.assertRaises(SettingsError) as ctx:
            build_settings(
                self.design,
                kind="confirmatory",
                data_root=self.root,
                load_overrides={"QPS_inter": 60},
            )
        self.assertIn("CLI load overrides are not allowed", str(ctx.exception))

    def test_confirmatory_requires_frozen_loads(self) -> None:
        manifest = {
            "master_seed": "conf-seed",
            "preregistration": {"version": "v1", "frozen": True},
        }
        write_manifest(self.root, manifest)
        with self.assertRaises(SettingsError) as ctx:
            build_settings(self.design, kind="confirmatory", data_root=self.root)
        self.assertIn("frozen loads", str(ctx.exception))

    def test_confirmatory_requires_master_seed(self) -> None:
        write_manifest(
            self.root,
            {
                "preregistration": {"version": "v1", "frozen": True},
                "loads": FROZEN_MANIFEST["loads"],
            },
        )
        with self.assertRaises(SettingsError) as ctx:
            build_settings(self.design, kind="confirmatory", data_root=self.root)
        self.assertIn("master_seed", str(ctx.exception))

    def test_invalid_kind_rejected(self) -> None:
        with self.assertRaises(SettingsError):
            build_settings(
                self.design,
                kind="calibration",
                data_root=self.root,
                master_seed="s",
            )


if __name__ == "__main__":
    unittest.main()
