import csv
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from fastapi.testclient import TestClient

from server import dashboard_api
from scripts.benchmark_selection import (
    compute_gini_coefficient,
    persist_progress,
)


class TestBenchmarkPersistenceAndAPI(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="fedthreat_bench_test_")
        self.results_dir = os.path.join(self.tmp_dir, "results")
        self.runs_dir = os.path.join(self.results_dir, "runs")
        os.makedirs(self.runs_dir, exist_ok=True)
        self.client = TestClient(dashboard_api.app)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_gini_coefficient_bounds(self):
        self.assertAlmostEqual(compute_gini_coefficient([5, 5, 5, 5]), 0.0, places=5)
        self.assertGreater(compute_gini_coefficient([10, 0, 0, 0]), 0.7)
        self.assertEqual(compute_gini_coefficient([]), 0.0)
        self.assertEqual(compute_gini_coefficient([0, 0, 0]), 0.0)

    def test_empty_results_returns_no_fake_data(self):
        with mock.patch.object(dashboard_api, "RESULTS_DIR", self.results_dir), \
             mock.patch.object(dashboard_api, "RUNS_DIR", self.runs_dir):
            resp = self.client.get("/api/server/benchmark")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertFalse(body["has_data"])
            self.assertEqual(body["rows"], [])
            self.assertEqual(body["summary"], [])
            self.assertEqual(body["runs"], [])

            resp_list = self.client.get("/api/server/benchmarks")
            self.assertEqual(resp_list.status_code, 200)
            self.assertEqual(resp_list.json()["count"], 0)

    def test_per_round_save_partial_and_completed_runs_via_api(self):
        import time

        # 1) Create a PARTIAL run (only 1 of 3 rounds completed)
        partial_id = "test_partial_c10_p20"
        partial_dir = os.path.join(self.runs_dir, partial_id)
        p_rows = [
            {
                "mode": "ta_csfedavg_pp",
                "round_num": 1,
                "num_clients": 10,
                "selection_fraction": 0.20,
                "participation_pct": 20.0,
                "selected_count": 3,
                "num_hunters": 2,
                "num_anchors": 1,
                "overall_accuracy": 0.31,
                "macro_f1": 0.22,
                "rare_class_recall": 0.15,
                "common_class_recall": 0.38,
                "benign_recall": 0.90,
                "global_loss": 1.62,
                "noisy_selected_rate": 0.0,
                "gini_coefficient": 0.70,
                "max_consecutive_streak": 1,
                "agg_ms": 2.4,
                "hunters": "org-cloud-rare,org-web-rare",
                "anchors": "org-01-common",
                "selected_clients": "org-cloud-rare,org-web-rare,org-01-common",
                "round_seconds": 5.5,
                "seed": 42,
                "completion_status": "running",
                "timestamp": "2026-12-26 19:00:00",
            }
        ]
        persist_progress(
            output_dir=partial_dir,
            metadata={
                "run_id": partial_id,
                "rounds": 3,
                "num_clients": 10,
                "use_dynamic": True,
                "selection_fraction": 0.20,
                "participation_pct": 20.0,
                "k_per_round": 3,
                "modes": ["random", "csfedavg", "threat_only", "ta_csfedavg_pp"],
                "seed": 42,
            },
            all_rows=p_rows,
            all_timelines={"ta_csfedavg_pp": []},
            client_kinds={"org-01-common": "common"},
            class_counts_map={"org-01-common": {"0": 10}},
            modes=["random", "csfedavg", "threat_only", "ta_csfedavg_pp"],
            completion_status="partial",
            run_start_time=time.time() - 5.5,
        )

        # 2) Create a COMPLETED run with 25 clients (30%) for comparison
        comp_id = "test_done_c25_p30"
        comp_dir = os.path.join(self.runs_dir, comp_id)
        c_rows = [
            {
                **p_rows[0],
                "mode": m,
                "round_num": 1,
                "num_clients": 25,
                "selection_fraction": 0.30,
                "participation_pct": 30.0,
                "selected_count": 8,
                "num_hunters": 7 if m == "ta_csfedavg_pp" else 8,
                "num_anchors": 1 if m == "ta_csfedavg_pp" else 0,
                "overall_accuracy": 0.42 if m == "ta_csfedavg_pp" else 0.28,
                "noisy_selected_rate": 0.0 if m == "ta_csfedavg_pp" else 0.125,
                "gini_coefficient": 0.55 if m == "ta_csfedavg_pp" else 0.62,
                "agg_ms": 3.1,
            }
            for m in ["random", "csfedavg", "threat_only", "ta_csfedavg_pp"]
        ]
        persist_progress(
            output_dir=comp_dir,
            metadata={
                "run_id": comp_id,
                "rounds": 1,
                "num_clients": 25,
                "use_dynamic": True,
                "selection_fraction": 0.30,
                "participation_pct": 30.0,
                "k_per_round": 8,
                "modes": ["random", "csfedavg", "threat_only", "ta_csfedavg_pp"],
                "seed": 42,
            },
            all_rows=c_rows,
            all_timelines={m: [] for m in ["random", "csfedavg", "threat_only", "ta_csfedavg_pp"]},
            client_kinds={"org-01-common": "common"},
            class_counts_map={"org-01-common": {"0": 10}},
            modes=["random", "csfedavg", "threat_only", "ta_csfedavg_pp"],
            completion_status="completed",
            run_start_time=time.time() - 10.0,
        )

        with mock.patch.object(dashboard_api, "RESULTS_DIR", self.results_dir), \
             mock.patch.object(dashboard_api, "RUNS_DIR", self.runs_dir):
            # List endpoint discovers both runs with honest status
            listing = self.client.get("/api/server/benchmarks").json()
            self.assertEqual(listing["count"], 2)
            by_id = {r["run_id"]: r for r in listing["runs"]}
            self.assertEqual(by_id[partial_id]["completion_status"], "partial")
            self.assertEqual(by_id[partial_id]["total_rounds_completed"], 1)
            self.assertEqual(by_id[partial_id]["total_rounds_expected"], 12)
            self.assertEqual(by_id[comp_id]["completion_status"], "completed")
            self.assertEqual(by_id[comp_id]["num_clients"], 25)
            self.assertEqual(by_id[comp_id]["k_per_round"], 8)

            # Single run endpoint returns real best_by_metric
            detail = self.client.get(f"/api/server/benchmarks/{comp_id}").json()
            self.assertTrue(detail["has_data"])
            self.assertEqual(detail["best_by_metric"]["final_accuracy"]["mode"], "ta_csfedavg_pp")
            self.assertEqual(detail["best_by_metric"]["noisy_selected_rate"]["mode"], "ta_csfedavg_pp")

            # Compare endpoint aligns both runs
            cmp_res = self.client.get(f"/api/server/benchmarks/compare?run_ids={partial_id},{comp_id}").json()
            self.assertEqual(len(cmp_res["runs"]), 2)
            self.assertEqual(len(cmp_res["scaling_series"]), 2)
            self.assertEqual(cmp_res["scaling_series"][0]["num_clients"], 10)
            self.assertEqual(cmp_res["scaling_series"][1]["num_clients"], 25)

            # Missing run returns 404
            missing = self.client.get("/api/server/benchmarks/does_not_exist")
            self.assertEqual(missing.status_code, 404)

    def test_existing_real_legacy_run_loads_cleanly(self):
        resp = self.client.get("/api/server/benchmarks/legacy_c6_k3_r5")
        if resp.status_code == 200:
            body = resp.json()
            self.assertTrue(body["has_data"])
            self.assertEqual(body["metadata"]["num_clients"], 6)
            self.assertEqual(body["metadata"]["k_per_round"], 3)
            self.assertEqual(body["metadata"]["completion_status"], "completed")
            self.assertIsNotNone(body["summary"][0]["gini_coefficient"])
            # Legacy run did not record agg_ms — must stay None (never faked)
            self.assertIsNone(body["summary"][0]["avg_agg_ms"])


if __name__ == "__main__":
    unittest.main()
