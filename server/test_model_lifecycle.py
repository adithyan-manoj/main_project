import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import numpy as np
import torch
from fastapi.testclient import TestClient
from flwr.common import Code, FitRes, GetPropertiesRes, Status, ndarrays_to_parameters, parameters_to_ndarrays

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server import dashboard_api
from server.flora_strategy import FLoRAStrategy
from server.model_store import GlobalModelStore, compute_file_sha256
from server.server_registry import ServerRegistry
from client.edge.model_sync import LocalModelManager


class _FakeProxy:
    def __init__(self, cid: str, props: dict):
        self.cid = cid
        self._props = props

    def get_properties(self, ins, timeout=None, group_id=None):
        return GetPropertiesRes(status=Status(code=Code.OK, message="OK"), properties=self._props)


class _FakeCM:
    def __init__(self, proxies):
        self._proxies = {p.cid: p for p in proxies}

    def num_available(self):
        return len(self._proxies)

    def all(self):
        return dict(self._proxies)

    def sample(self, num_clients, min_num_clients=None):
        return list(self._proxies.values())[:num_clients]


class _TinyClientModel(torch.nn.Module):
    def __init__(self):
        super().__init__()
        self.fc = torch.nn.Linear(4, 2, bias=True)
        with torch.no_grad():
            self.fc.weight.zero_()
            self.fc.bias.zero_()

    def forward(self, x):
        return self.fc(x)


class _FastAPISessionAdapter:
    """Adapts FastAPI TestClient to requests-like .get() interface for LocalModelManager."""
    def __init__(self, test_client: TestClient, corrupt_download: bool = False, fail_download: bool = False):
        self._client = test_client
        self._corrupt = corrupt_download
        self._fail = fail_download

    def get(self, url: str, headers=None, timeout=15.0):
        path = url.split("http://testserver", 1)[-1]
        if self._fail and "/download" in path:
            raise ConnectionError("Simulated server disconnect during download")
        resp = self._client.get(path, headers=headers)
        if self._corrupt and "/download" in path and resp.status_code == 200:
            class _CorruptResp:
                status_code = 200
                headers = dict(resp.headers)
                content = b"CORRUPTED_BYTES_" + resp.content[:20]
            return _CorruptResp()
        return resp


class TestGlobalModelLifecyclePhase1(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="fedthreat_phase1_")
        self.db_path = os.path.join(self.tmp_dir, "server.db")
        self.ckpt_dir = os.path.join(self.tmp_dir, "global_versions")
        self.token_file = os.path.join(self.tmp_dir, "token.txt")
        self.test_token = "phase1-secret-test-token-12345"

        self.registry = ServerRegistry(db_path=self.db_path)
        self.store = GlobalModelStore(base_dir=self.ckpt_dir, registry=self.registry)
        self.client_api = TestClient(dashboard_api.app)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _run_round(self, strategy, cm, round_num, updates_by_cid):
        fit_ins = strategy.configure_fit(round_num, strategy.global_adapter_weights, cm)
        results = []
        for proxy, ins in fit_ins:
            arrs = updates_by_cid[proxy.cid]
            res = FitRes(
                status=Status(code=Code.OK, message="OK"),
                parameters=ndarrays_to_parameters(arrs),
                num_examples=int(proxy._props["num_samples"]),
                metrics={**proxy._props, "train_loss": 0.4 / round_num},
            )
            results.append((proxy, res))
        return fit_ins, strategy.aggregate_fit(round_num, results, [])

    def test_persistence_versioning_restart_and_corrupt_fallback(self):
        proxies = [
            _FakeProxy("p-sel", {
                "client_id": "org-selected",
                "novelty_score": 0.90,
                "quality_score": 0.90,
                "local_loss": 1.1,
                "num_samples": 50,
                "class_counts_json": json.dumps({"0": 10, "5": 40}),
            }),
            _FakeProxy("p-anc", {
                "client_id": "org-anchor",
                "novelty_score": 0.25,
                "quality_score": 0.85,
                "local_loss": 0.3,
                "num_samples": 50,
                "class_counts_json": json.dumps({"0": 35, "1": 15}),
            }),
        ]
        cm = _FakeCM(proxies)

        s1 = FLoRAStrategy(
            registry=self.registry,
            model_store=self.store,
            min_fit_clients=1,
            min_available_clients=1,
            selection_fraction=1.0,
            min_clients_per_round=2,
        )
        self.assertIsNone(s1.initialize_parameters(cm))

        w_r1 = [np.ones((2, 4), dtype=np.float32) * 1.0, np.ones((2,), dtype=np.float32) * 0.5]
        _, (agg1, m1) = self._run_round(s1, cm, 1, {"p-sel": w_r1, "p-anc": w_r1})
        self.assertIsNotNone(agg1)
        self.assertEqual(m1["model_version"], 1)
        self.assertTrue(os.path.exists(os.path.join(self.ckpt_dir, "latest.json")))

        # Round 2 increments version to v2
        w_r2_a = [np.ones((2, 4), dtype=np.float32) * 2.0, np.ones((2,), dtype=np.float32) * 1.0]
        w_r2_b = [np.ones((2, 4), dtype=np.float32) * 4.0, np.ones((2,), dtype=np.float32) * 3.0]
        fit_r2, (agg2, m2) = self._run_round(s1, cm, 2, {"p-sel": w_r2_a, "p-anc": w_r2_b})
        self.assertEqual(m2["model_version"], 2)
        self.assertEqual(fit_r2[0][1].config["model_version"], 1)

        # Verify SHA-256 passes for v1 and v2
        ok1, meta1, _ = self.store.verify_checkpoint(1)
        ok2, meta2, _ = self.store.verify_checkpoint(2)
        self.assertTrue(ok1 and ok2)
        self.assertNotEqual(meta1["sha256"], meta2["sha256"])

        # Simulate SERVER RESTART -> restores v2 automatically!
        s_restarted = FLoRAStrategy(registry=self.registry, model_store=self.store)
        restored_params = s_restarted.initialize_parameters(cm)
        self.assertIsNotNone(restored_params)
        self.assertEqual(s_restarted.current_model_version, 2)
        restored_arrs = parameters_to_ndarrays(restored_params)
        self.assertTrue(np.allclose(restored_arrs[0], np.ones((2, 4), dtype=np.float32) * 3.0))

        # Corrupt v2 artifact -> restart safely falls back to valid v1!
        art_v2, _ = self.store.get_artifact_path(2)
        with open(art_v2, "wb") as f:
            f.write(b"corrupted-checkpoint-bytes")
        ok2_bad, _, reason2 = self.store.verify_checkpoint(2)
        self.assertFalse(ok2_bad)
        self.assertIn("sha256_mismatch", reason2)

        s_fallback = FLoRAStrategy(registry=self.registry, model_store=self.store)
        fb_params = s_fallback.initialize_parameters(cm)
        self.assertIsNotNone(fb_params)
        self.assertEqual(s_fallback.current_model_version, 1)
        self.assertTrue(np.allclose(parameters_to_ndarrays(fb_params)[0], w_r1[0]))

    def test_failed_aggregation_does_not_create_version(self):
        s = FLoRAStrategy(registry=self.registry, model_store=self.store)
        # 1) Empty results
        params, metrics = s.aggregate_fit(1, [], [])
        self.assertIsNone(params)
        self.assertIsNone(self.store.get_latest_metadata())

        # 2) Valid Round 1 -> creates v1
        p1 = _FakeProxy("p1", {"client_id": "org-1", "num_samples": 10})
        good_res = FitRes(
            status=Status(code=Code.OK, message="OK"),
            parameters=ndarrays_to_parameters([np.ones((2, 4), dtype=np.float32)]),
            num_examples=10,
            metrics={"client_id": "org-1", "local_loss": 0.5},
        )
        s.aggregate_fit(1, [(p1, good_res)], [])
        self.assertEqual(self.store.get_latest_metadata()["version"], 1)

        # 3) Round 2 all NaN -> must NOT increment to v2
        bad_nan = FitRes(
            status=Status(code=Code.OK, message="OK"),
            parameters=ndarrays_to_parameters([np.full((2, 4), float("nan"), dtype=np.float32)]),
            num_examples=10,
            metrics={"client_id": "org-1"},
        )
        _, m_nan = s.aggregate_fit(2, [(p1, bad_nan)], [])
        self.assertEqual(m_nan["num_clients"], 0)
        self.assertEqual(self.store.get_latest_metadata()["version"], 1)

        # 4) Round 3 shape mismatch -> must NOT increment to v2
        bad_shape = FitRes(
            status=Status(code=Code.OK, message="OK"),
            parameters=ndarrays_to_parameters([np.ones((3, 5), dtype=np.float32)]),
            num_examples=10,
            metrics={"client_id": "org-1"},
        )
        _, m_shape = s.aggregate_fit(3, [(p1, bad_shape)], [])
        self.assertEqual(m_shape["skipped_bad"], 1)
        self.assertEqual(self.store.get_latest_metadata()["version"], 1)

    def test_distribution_auth_selected_and_non_selected_clients_and_inference(self):
        # Register 2 clients: org-selected (participated) and org-observer (NOT selected for training)
        self.registry.register_or_update_client("org-selected", "Org Selected", "masked")
        self.registry.register_or_update_client("org-observer", "Org Observer", "masked")

        w1 = [np.array([[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]], dtype=np.float32), np.array([0.1, -0.1], dtype=np.float32)]
        w2 = [np.array([[0.0, 0.0, 2.0, 0.0], [0.0, 0.0, 0.0, 2.0]], dtype=np.float32), np.array([-0.5, 1.5], dtype=np.float32)]
        meta_v1 = self.store.save_version(w1, round_num=1, num_clients=1, total_samples=40, global_loss=0.8)
        meta_v2 = self.store.save_version(w2, round_num=2, num_clients=1, total_samples=40, global_loss=0.3)

        env_patch = {"FEDTHREAT_MODEL_DIST_TOKEN": self.test_token}
        with mock.patch.dict(os.environ, env_patch), \
             mock.patch.object(dashboard_api, "registry", self.registry), \
             mock.patch.object(dashboard_api, "model_store", self.store):

            # Auth enforcement: missing token -> 401, wrong token -> 401, unregistered client -> 403
            self.assertEqual(self.client_api.get("/api/server/model/latest").status_code, 401)
            self.assertEqual(
                self.client_api.get("/api/server/model/latest", headers={"Authorization": "Bearer wrong", "X-Client-Id": "org-observer"}).status_code,
                401,
            )
            self.assertEqual(
                self.client_api.get("/api/server/model/latest", headers={"Authorization": f"Bearer {self.test_token}", "X-Client-Id": "unknown-rogue"}).status_code,
                403,
            )

            session = _FastAPISessionAdapter(self.client_api)

            # NON-SELECTED client downloads latest (v2) successfully
            obs_dir = os.path.join(self.tmp_dir, "client_observer")
            obs_mgr = LocalModelManager(sync_dir=obs_dir)
            self.assertTrue(obs_mgr.is_outdated(meta_v2["version"], meta_v2["sha256"]))
            res_obs = obs_mgr.sync_from_server(
                server_api_url="http://testserver",
                client_id="org-observer",
                auth_token=self.test_token,
                session=session,
            )
            self.assertEqual(res_obs["status"], "updated")
            self.assertEqual(res_obs["version"], 2)
            self.assertEqual(res_obs["sha256"], meta_v2["sha256"])

            # Repeated sync skips download when already up-to-date
            self.assertFalse(obs_mgr.is_outdated(meta_v2["version"], meta_v2["sha256"]))
            res_skip = obs_mgr.sync_from_server(
                server_api_url="http://testserver",
                client_id="org-observer",
                auth_token=self.test_token,
                session=session,
            )
            self.assertEqual(res_skip["status"], "up_to_date")
            self.assertFalse(res_skip["updated"])

            # SELECTED client downloads specific older version (v1), then updates to v2
            sel_dir = os.path.join(self.tmp_dir, "client_selected")
            sel_mgr = LocalModelManager(sync_dir=sel_dir)
            res_v1 = sel_mgr.sync_from_server(
                server_api_url="http://testserver",
                client_id="org-selected",
                auth_token=self.test_token,
                target_version=1,
                session=session,
            )
            self.assertEqual(res_v1["status"], "updated")
            self.assertEqual(res_v1["version"], 1)
            self.assertTrue(sel_mgr.is_outdated(meta_v2["version"], meta_v2["sha256"]))

            # Corrupted download fails safely and preserves usable v1!
            bad_dl_session = _FastAPISessionAdapter(self.client_api, corrupt_download=True)
            res_bad = sel_mgr.sync_from_server(
                server_api_url="http://testserver",
                client_id="org-selected",
                auth_token=self.test_token,
                session=bad_dl_session,
            )
            self.assertEqual(res_bad["status"], "error")
            self.assertEqual(sel_mgr.get_local_version(), 1)
            loaded_v1, _ = sel_mgr.load_local_weights()
            self.assertTrue(np.allclose(loaded_v1[0], w1[0]))

            # Disconnected server fails safely and preserves usable v1!
            fail_session = _FastAPISessionAdapter(self.client_api, fail_download=True)
            res_fail = sel_mgr.sync_from_server(
                server_api_url="http://testserver",
                client_id="org-selected",
                auth_token=self.test_token,
                session=fail_session,
            )
            self.assertEqual(res_fail["status"], "error")
            self.assertEqual(sel_mgr.get_local_version(), 1)

            # Verify distribution audit table recorded both clients
            dists = self.registry.get_model_distributions()
            client_ids_logged = {d["client_id"] for d in dists}
            self.assertIn("org-observer", client_ids_logged)
            self.assertIn("org-selected", client_ids_logged)

            # Client loads synced v2 weights via FedThreatClient.apply_local_global_weights() and inference reflects v2
            from client.edge.client import FedThreatClient
            tiny = _TinyClientModel()
            x = torch.tensor([[0.0, 0.0, 1.0, 1.0]], dtype=torch.float32)
            before_pred = int(torch.argmax(tiny(x), dim=-1).item())

            # Construct lightweight FedThreatClient instance bypassing heavy HF backbone download
            stub = FedThreatClient.__new__(FedThreatClient)
            stub.client_id = "org-observer"
            stub.num_labels = 2
            stub.device = torch.device("cpu")
            stub.model = tiny
            stub.model_manager = obs_mgr
            stub.model_version = 0
            stub.model_sha256 = ""

            applied = stub.apply_local_global_weights()
            self.assertTrue(applied)
            self.assertEqual(stub.model_version, 2)
            self.assertEqual(stub.model_sha256, meta_v2["sha256"])

            after_logits = tiny(x)
            self.assertAlmostEqual(float(after_logits[0, 0]), 1.5, places=4)
            self.assertAlmostEqual(float(after_logits[0, 1]), 3.5, places=4)
            self.assertEqual(int(torch.argmax(after_logits, dim=-1).item()), 1)
            self.assertNotEqual(float(after_logits[0, 0]), float(after_logits[0, 1]))
            self.assertEqual(before_pred, 0)


if __name__ == "__main__":
    unittest.main()
