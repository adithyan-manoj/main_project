import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
from fastapi.testclient import TestClient

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server import dashboard_api
from server.model_store import GlobalModelStore
from server.server_registry import ServerRegistry


class TestDashboardPhase2APIs(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="fedthreat_dash_p2_")
        self.db_path = os.path.join(self.tmp_dir, "empty.db")
        self.ckpt_dir = os.path.join(self.tmp_dir, "ckpts")
        self.registry = ServerRegistry(db_path=self.db_path)
        self.store = GlobalModelStore(base_dir=self.ckpt_dir, registry=self.registry)
        self.client = TestClient(dashboard_api.app)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_empty_state_all_dashboard_endpoints(self):
        with mock.patch.object(dashboard_api, "registry", self.registry), \
             mock.patch.object(dashboard_api, "model_store", self.store), \
             mock.patch.object(dashboard_api, "DB_PATH", self.db_path):
            ov = self.client.get("/api/server/overview")
            self.assertEqual(ov.status_code, 200)
            ov_j = ov.json()
            self.assertEqual(ov_j["total_clients"], 0)
            self.assertIsNone(ov_j["connected_clients"])
            self.assertIsNone(ov_j["latest_global_version"])
            self.assertEqual(ov_j["pending_model_syncs"], 0)
            self.assertEqual(ov_j["successful_aggregations"], 0)
            self.assertEqual(ov_j["failed_aggregations"], 0)

            cl = self.client.get("/api/server/clients").json()
            self.assertEqual(cl["clients"], [])
            self.assertIsNone(cl["latest_global_version"])

            ms = self.client.get("/api/server/models/summary").json()
            self.assertIsNone(ms["latest_version"])
            self.assertEqual(ms["total_versions"], 0)
            self.assertEqual(ms["versions"], [])

            ts = self.client.get("/api/server/training/summary").json()
            self.assertEqual(ts["total_rounds"], 0)
            self.assertEqual(ts["rounds"], [])
            self.assertEqual(ts["client_training_status"], "not_tracked_live")

            tm = self.client.get("/api/server/threat_models").json()
            self.assertEqual(len(tm["client_side"]["xgboost_sensors"]), 5)
            self.assertEqual(tm["client_side"]["rag_ollama"]["status"], "Not reported")
            self.assertNotIn("text", str(tm["client_side"]["cti_splits"]))

            sh = self.client.get("/api/server/system/health").json()
            self.assertEqual(sh["api_status"], "healthy")
            self.assertTrue(sh["db_accessible"])
            self.assertIsNone(sh["heartbeat_failures"])

    def test_populated_clients_models_training_and_no_raw_data(self):
        self.registry.register_or_update_client("org-a", "Org A", "masked")
        self.registry.register_or_update_client("org-b", "Org B", "masked")
        self.registry.record_selection_scores(1, [
            {"client_id": "org-a", "role": "hunter", "final_score": 0.85, "reason": "Rare"},
            {"client_id": "org-b", "role": "anchor", "final_score": 0.62, "reason": "Anchor"},
        ])
        self.registry.record_contribution(1, "org-a", 50, 0.4)
        self.registry.record_contribution(1, "org-b", 50, 0.2)
        self.registry.record_round_completion(1, 2, 120.5, 0.45)
        self.registry.log_event("UPDATE_DROPPED", "Round 1: Dropped NaN/Inf LoRA update from org-bad.", level="WARNING")
        self.registry.log_event("ROUND_FAILED", "Round 2: No client results received.", level="ERROR")

        meta_v1 = self.store.save_version([np.ones((2, 3), dtype=np.float32)], round_num=1, num_clients=2, total_samples=100, global_loss=0.45)
        meta_v2 = self.store.save_version([np.ones((2, 3), dtype=np.float32) * 2], round_num=2, num_clients=2, total_samples=100, global_loss=0.31)
        self.registry.record_model_distribution(meta_v2["version"], "org-a", status="downloaded")
        self.registry.record_model_distribution(meta_v1["version"], "org-b", status="downloaded")
        self.registry.record_model_distribution(meta_v2["version"], "org-b", status="failed", details="timeout")

        with mock.patch.object(dashboard_api, "registry", self.registry), \
             mock.patch.object(dashboard_api, "model_store", self.store), \
             mock.patch.object(dashboard_api, "DB_PATH", self.db_path):
            ov = self.client.get("/api/server/overview").json()
            self.assertEqual(ov["total_clients"], 2)
            self.assertEqual(ov["latest_global_version"], 2)
            self.assertEqual(ov["pending_model_syncs"], 1)
            self.assertEqual(ov["successful_aggregations"], 1)
            self.assertEqual(ov["failed_aggregations"], 1)

            cl = self.client.get("/api/server/clients").json()["clients"]
            by_id = {c["client_id"]: c for c in cl}
            self.assertEqual(by_id["org-a"]["sync_status"], "synced")
            self.assertEqual(by_id["org-b"]["sync_status"], "outdated")
            self.assertIsNone(by_id["org-a"]["local_model_version"])
            self.assertEqual(by_id["org-a"]["last_participation_round"], 1)

            ms = self.client.get("/api/server/models/summary").json()
            self.assertEqual(ms["latest_version"], 2)
            self.assertEqual(ms["clients_synced"], 1)
            self.assertEqual(ms["clients_outdated"], 1)
            self.assertEqual(ms["download_failures"], 1)
            self.assertEqual(ms["total_versions"], 2)

            ts = self.client.get("/api/server/training/summary").json()
            self.assertEqual(ts["total_rounds"], 1)
            self.assertEqual(ts["failed_aggregations"], 1)
            self.assertEqual(ts["rounds"][0]["updates_accepted"], 2)
            self.assertEqual(ts["rounds"][0]["updates_rejected"], 1)
            self.assertEqual(ts["rounds"][0]["model_version"], 1)
            self.assertEqual(ts["rounds"][0]["hunters"], ["org-a"])
            self.assertEqual(ts["rounds"][0]["anchors"], ["org-b"])

            sh = self.client.get("/api/server/system/health").json()
            self.assertGreaterEqual(len(sh["recent_errors"]), 2)
            self.assertEqual(len(sh["sync_errors"]), 1)

    def test_live_existing_db_endpoints_respond_cleanly(self):
        for path in [
            "/api/server/overview",
            "/api/server/clients",
            "/api/server/selection/latest",
            "/api/server/selection/history",
            "/api/server/class_distribution",
            "/api/server/rounds",
            "/api/server/logs",
            "/api/server/config",
            "/api/server/benchmarks",
            "/api/server/models/summary",
            "/api/server/training/summary",
            "/api/server/threat_models",
            "/api/server/system/health",
        ]:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Endpoint failed: {path}")


if __name__ == "__main__":
    unittest.main()
