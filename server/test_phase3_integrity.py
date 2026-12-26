import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import numpy as np
from fastapi.testclient import TestClient

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server import dashboard_api
from server.model_store import GlobalModelStore
from server.server_registry import ServerRegistry


class TestPhase3DataIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="fedthreat_p3_")
        self.db_path = os.path.join(self.tmp_dir, "p3.db")
        self.ckpt_dir = os.path.join(self.tmp_dir, "ckpts")
        self.registry = ServerRegistry(db_path=self.db_path)
        self.store = GlobalModelStore(base_dir=self.ckpt_dir, registry=self.registry)
        self.server_tc = TestClient(dashboard_api.app)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_client_freshness_and_stale_expiration(self):
        now = datetime.now(timezone.utc)
        fresh_ts = (now - timedelta(seconds=30)).isoformat()
        stale_ts = (now - timedelta(seconds=900)).isoformat()
        self.assertEqual(dashboard_api._classify_client_freshness(fresh_ts, stale_seconds=300), "recently_seen")
        self.assertEqual(dashboard_api._classify_client_freshness(stale_ts, stale_seconds=300), "stale")
        self.assertEqual(dashboard_api._classify_client_freshness(None, stale_seconds=300), "unknown")
        self.assertEqual(dashboard_api._classify_client_freshness("not-a-timestamp", stale_seconds=300), "unknown")

        # Register two clients in SQLite and force one to be stale
        self.registry.register_or_update_client("org-fresh", "Fresh Org", "masked")
        self.registry.register_or_update_client("org-stale", "Stale Org", "masked")
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE clients SET last_active = ? WHERE client_id = 'org-stale'", (stale_ts,))
        conn.commit()
        conn.close()

        with mock.patch.object(dashboard_api, "registry", self.registry), \
             mock.patch.object(dashboard_api, "model_store", self.store):
            body = self.server_tc.get("/api/server/clients").json()
            by_id = {c["client_id"]: c for c in body["clients"]}
            self.assertEqual(by_id["org-fresh"]["connection_status"], "recently_seen")
            self.assertFalse(by_id["org-fresh"]["is_stale"])
            self.assertEqual(by_id["org-stale"]["connection_status"], "stale")
            self.assertTrue(by_id["org-stale"]["is_stale"])
            self.assertEqual(body["recently_seen_count"], 1)
            self.assertEqual(body["stale_count"], 1)

    def test_failed_rounds_not_counted_as_successful_and_version_consistency(self):
        self.registry.record_round_completion(1, 3, 55.0, 0.42)
        self.registry.log_event("ROUND_FAILED", "Round 2: No client results received.", level="ERROR")
        # No checkpoint saved yet -> latest_global_version MUST remain None!
        with mock.patch.object(dashboard_api, "registry", self.registry), \
             mock.patch.object(dashboard_api, "model_store", self.store):
            ov = self.server_tc.get("/api/server/overview").json()
            self.assertEqual(ov["successful_aggregations"], 1)
            self.assertEqual(ov["failed_aggregations"], 1)
            self.assertIsNone(ov["latest_global_version"])

            # Privacy & security flags must be honest (no fake DP/TLS/SecAgg claims)
            self.assertFalse(ov["dp_enabled"])
            self.assertFalse(ov["tls_enabled"])
            self.assertFalse(ov["secure_aggregation_enabled"])

            ps = self.server_tc.get("/api/server/privacy_sample").json()["sample_payload"]
            self.assertFalse(ps["dp_enabled"])
            self.assertFalse(ps["tls_enabled"])
            self.assertFalse(ps["secure_aggregation_enabled"])
            self.assertIsNone(ps["lora_tensors_in_checkpoint"])

            # Once v1 checkpoint is actually saved, overview and privacy sample reflect it
            self.store.save_version([np.ones((2, 3), dtype=np.float32)], round_num=1, num_clients=3, total_samples=90, global_loss=0.42)
            ov2 = self.server_tc.get("/api/server/overview").json()
            self.assertEqual(ov2["latest_global_version"], 1)
            ps2 = self.server_tc.get("/api/server/privacy_sample").json()["sample_payload"]
            self.assertEqual(ps2["lora_tensors_in_checkpoint"], 1)

    def test_server_threat_models_real_mitre_count_and_no_hardcoded_858(self):
        with mock.patch.object(dashboard_api, "registry", self.registry), \
             mock.patch.object(dashboard_api, "model_store", self.store):
            tm = self.server_tc.get("/api/server/threat_models").json()
            chunks = tm["client_side"]["mitre_knowledge_base"]["mitre_enterprise_chunks"]
            if chunks is not None:
                self.assertNotEqual(chunks, 858)
                self.assertGreater(chunks, 800)

    def test_server_api_error_responses(self):
        self.assertEqual(self.server_tc.get("/api/server/benchmarks/nonexistent-run").status_code, 404)
        self.assertEqual(self.server_tc.get("/api/server/model/latest").status_code, 401)
        self.assertEqual(self.server_tc.get("/api/server/model/versions/999/download").status_code, 401)

    def test_client_api_static_audit_fixes(self):
        """Static + runtime contract check for client/edge/main.py fixes without launching heavy ChromaDB/RAG."""
        main_path = os.path.join(PROJECT_ROOT, "client", "edge", "main.py")
        with open(main_path, "r", encoding="utf-8") as f:
            src = f.read()

        # No hardcoded misleading values remain in client API
        for forbidden in [
            "Normal • 48°C",
            "\"vram_usage\": 3.1",
            "99.82%",
            "99.41%",
            "99.18%",
            "99.64%",
            "99.55%",
            "858 STIX 2.1",
            "\"dp_epsilon\": 0.5",
            "gRPC (HTTP/2 Encrypted Tunnel)",
            "Adithyan's MacBook Air",
            "890118",
            "3.55",
            "dispatched to central Federation Hub",
        ]:
            self.assertNotIn(forbidden, src, f"Forbidden hardcoded value still present: {forbidden}")

        # Honest 501 response present for unimplemented push_weights button
        self.assertIn("status_code=501", src)
        # Honest privacy flags present
        self.assertIn("\"dp_enabled\": False", src)
        self.assertIn("\"tls_enabled\": False", src)
        self.assertIn("\"secure_aggregation_enabled\": False", src)


if __name__ == "__main__":
    unittest.main()
