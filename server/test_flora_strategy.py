from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import numpy as np
import flwr as fl
from flwr.common import Code, FitRes, GetPropertiesRes, Status, ndarrays_to_parameters

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

try:
    from server.flora_strategy import FLoRAStrategy
    from server.model_store import GlobalModelStore
    from server.server_registry import ServerRegistry
except ImportError:
    from flora_strategy import FLoRAStrategy
    from model_store import GlobalModelStore
    from server_registry import ServerRegistry


class FakeClientProxy:
    def __init__(self, cid: str, props: dict | None = None, fail_props: bool = False):
        self.cid = cid
        self._props = props or {}
        self._fail_props = fail_props

    def get_properties(self, ins, timeout=None, group_id=None):
        if self._fail_props:
            raise NotImplementedError("Client does not implement get_properties")
        return GetPropertiesRes(
            status=Status(code=Code.OK, message="OK"),
            properties=self._props,
        )


class FakeClientManager:
    def __init__(self, proxies):
        self._proxies = {p.cid: p for p in proxies}

    def num_available(self):
        return len(self._proxies)

    def all(self):
        return dict(self._proxies)

    def sample(self, num_clients, min_num_clients=None):
        return list(self._proxies.values())[:num_clients]


class TestFLoRAStrategyPhase3(unittest.TestCase):
    def _cleanup_db(self):
        for suffix in ("", "-wal", "-shm"):
            path = self.test_db + suffix
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    def setUp(self):
        self.test_db = os.path.abspath(os.path.join(os.path.dirname(__file__), "data", "test_flora_phase3.db"))
        self._cleanup_db()
        self.test_ckpt_dir = tempfile.mkdtemp(prefix="fedthreat_test_flora_ckpt_")
        self.registry = ServerRegistry(db_path=self.test_db)
        self.model_store = GlobalModelStore(base_dir=self.test_ckpt_dir, registry=self.registry)

    def tearDown(self):
        self._cleanup_db()
        shutil.rmtree(self.test_ckpt_dir, ignore_errors=True)

    def _make_proxies(self):
        return [
            FakeClientProxy(
                "uuid-a",
                {
                    "client_id": "org-a-common",
                    "novelty_score": 0.25,
                    "quality_score": 0.85,
                    "local_loss": 0.35,
                    "num_samples": 60,
                    "class_counts_json": json.dumps({"0": 40, "1": 20}),
                },
            ),
            FakeClientProxy(
                "uuid-b",
                {
                    "client_id": "org-b-rare",
                    "novelty_score": 0.92,
                    "quality_score": 0.90,
                    "local_loss": 1.25,
                    "num_samples": 45,
                    "class_counts_json": json.dumps({"0": 15, "5": 30}),
                },
            ),
            FakeClientProxy(
                "uuid-c",
                {
                    "client_id": "org-c-noisy",
                    "novelty_score": 0.55,
                    "quality_score": 0.12,
                    "local_loss": 0.70,
                    "num_samples": 4,
                    "class_counts_json": json.dumps({"0": 2, "1": 2}),
                },
            ),
            FakeClientProxy(
                "uuid-d",
                {
                    "client_id": "org-d-web",
                    "novelty_score": 0.84,
                    "quality_score": 0.88,
                    "local_loss": 1.10,
                    "num_samples": 40,
                    "class_counts_json": json.dumps({"0": 15, "4": 25}),
                },
            ),
        ]

    def test_multi_round_ta_csfedavg_pp_flow_and_sqlite_logging(self):
        strategy = FLoRAStrategy(
            registry=self.registry,
            model_store=self.model_store,
            min_fit_clients=3,
            min_available_clients=3,
            selection_mode="ta_csfedavg_pp",
            clients_per_round=3,
            num_anchors=1,
        )
        proxies = self._make_proxies()
        cm = FakeClientManager(proxies)
        strategy.initialize_parameters(cm)

        init_params = ndarrays_to_parameters([np.array([1.0, 0.0, 0.0], dtype=np.float32)])

        # Round 1: cold-start selects 3 and aggregates their updates
        fit_ins_r1 = strategy.configure_fit(1, init_params, cm)
        self.assertEqual(len(fit_ins_r1), 3)

        # Simulate returns with distinct LoRA deltas
        deltas = {
            "uuid-a": np.array([1.05, 0.02, 0.0], dtype=np.float32),
            "uuid-b": np.array([1.30, 0.40, 0.05], dtype=np.float32),
            "uuid-d": np.array([1.20, 0.05, 0.35], dtype=np.float32),
            "uuid-c": np.array([-2.0, 1.5, -1.0], dtype=np.float32),
        }
        results_r1 = []
        for proxy, _ in fit_ins_r1:
            res = FitRes(
                status=Status(code=Code.OK, message="OK"),
                parameters=ndarrays_to_parameters([deltas[proxy.cid]]),
                num_examples=proxy._props["num_samples"],
                metrics={**proxy._props, "train_loss": proxy._props["local_loss"] * 0.8},
            )
            results_r1.append((proxy, res))

        agg_params_r1, metrics_r1 = strategy.aggregate_fit(1, results_r1, [])
        self.assertIsNotNone(agg_params_r1)
        self.assertEqual(metrics_r1["num_clients"], 3)
        self.assertGreater(metrics_r1["global_loss"], 0.0)

        # Round 2: TA-CSFedAvg++ picks 2 Hunters (org-b-rare, org-d-web) + 1 Anchor (org-a-common)
        fit_ins_r2 = strategy.configure_fit(2, agg_params_r1, cm)
        self.assertEqual(len(fit_ins_r2), 3)
        selected_roles = {p._props["client_id"]: ins.config["role"] for p, ins in fit_ins_r2}

        self.assertEqual(selected_roles["org-b-rare"], "hunter")
        self.assertEqual(selected_roles["org-d-web"], "hunter")
        self.assertEqual(selected_roles["org-a-common"], "anchor")
        self.assertNotIn("org-c-noisy", selected_roles)

        # Confirm SQLite recorded ALL 4 clients (3 selected + 1 skipped with reason)
        latest = self.registry.get_latest_selection_round()
        self.assertEqual(latest["round_num"], 2)
        self.assertEqual(len(latest["rows"]), 4)
        noisy_row = next(r for r in latest["rows"] if r["client_id"] == "org-c-noisy")
        self.assertEqual(noisy_row["role"], "skipped")
        self.assertIn("low quality", noisy_row["reason"].lower())

        # Verify aggregated class counts are populated for heatmap
        agg_counts = self.registry.get_aggregated_class_counts()
        self.assertEqual(agg_counts["global_totals"]["5"], 30)
        self.assertEqual(agg_counts["global_totals"]["4"], 25)

    def test_nan_update_is_dropped_safely(self):
        strategy = FLoRAStrategy(
            registry=self.registry,
            model_store=self.model_store,
            min_fit_clients=1,
            min_available_clients=1,
        )
        good_proxy = FakeClientProxy("uuid-good", {"client_id": "good-org", "num_samples": 10})
        bad_proxy = FakeClientProxy("uuid-bad", {"client_id": "bad-org", "num_samples": 10})

        good_res = FitRes(
            status=Status(code=Code.OK, message="OK"),
            parameters=ndarrays_to_parameters([np.array([0.5, 0.25], dtype=np.float32)]),
            num_examples=10,
            metrics={"client_id": "good-org", "local_loss": 0.4},
        )
        bad_res = FitRes(
            status=Status(code=Code.OK, message="OK"),
            parameters=ndarrays_to_parameters([np.array([float("nan"), 1.0], dtype=np.float32)]),
            num_examples=10,
            metrics={"client_id": "bad-org", "local_loss": 9.9},
        )

        agg_params, metrics = strategy.aggregate_fit(1, [(good_proxy, good_res), (bad_proxy, bad_res)], [])
        self.assertEqual(metrics["num_clients"], 1)
        self.assertEqual(metrics["skipped_bad"], 1)
        arr = fl.common.parameters_to_ndarrays(agg_params)[0]
        self.assertTrue(np.allclose(arr, np.array([0.5, 0.25], dtype=np.float32)))

    def test_legacy_client_without_get_properties_still_works(self):
        strategy = FLoRAStrategy(
            registry=self.registry,
            model_store=self.model_store,
            min_fit_clients=1,
            min_available_clients=1,
            clients_per_round=1,
        )
        legacy = FakeClientProxy("legacy-01", fail_props=True)
        cm = FakeClientManager([legacy])
        init_params = ndarrays_to_parameters([np.array([0.1, 0.2], dtype=np.float32)])
        fit_ins = strategy.configure_fit(1, init_params, cm)
        self.assertEqual(len(fit_ins), 1)
        self.assertEqual(fit_ins[0][0].cid, "legacy-01")

    def test_dynamic_recalculation_joins_disconnects_and_dedup(self):
        strategy = FLoRAStrategy(
            registry=self.registry,
            model_store=self.model_store,
            min_fit_clients=1,
            min_available_clients=1,
            selection_mode="ta_csfedavg_pp",
            selection_fraction=0.20,
            min_clients_per_round=3,
            num_anchors=1,
        )
        init_params = ndarrays_to_parameters([np.array([1.0, 0.0, 0.0], dtype=np.float32)])

        def make_pop(count: int, include_dup: bool = False):
            out = []
            for i in range(count):
                out.append(FakeClientProxy(
                    f"uuid-{i:03d}",
                    {
                        "client_id": f"org-{i:03d}",
                        "novelty_score": 0.85 if i % 4 == 0 else 0.35,
                        "quality_score": 0.85,
                        "local_loss": 0.9 if i % 4 == 0 else 0.4,
                        "num_samples": 40,
                        "class_counts_json": json.dumps({"0": 25, str(1 + i % 5): 15}),
                    },
                ))
            if include_dup and out:
                # Simulate reconnect leaving stale proxy for same logical client_id
                out.append(FakeClientProxy(
                    "uuid-stale-000",
                    {
                        "client_id": "org-000",
                        "novelty_score": 0.85,
                        "quality_score": 0.85,
                        "local_loss": 0.9,
                        "num_samples": 40,
                        "class_counts_json": json.dumps({"0": 25, "1": 15}),
                    },
                ))
            return out

        # Round 1: 25 clients -> 5 selected
        r1 = strategy.configure_fit(1, init_params, FakeClientManager(make_pop(25)))
        self.assertEqual(len(r1), 5)

        # Round 2: clients disconnect down to 10 (+1 duplicate proxy) -> 3 unique selected (2H + 1A)
        r2 = strategy.configure_fit(2, init_params, FakeClientManager(make_pop(10, include_dup=True)))
        self.assertEqual(len(r2), 3)
        ids_r2 = [p._props["client_id"] for p, _ in r2]
        self.assertEqual(len(set(ids_r2)), 3)
        roles_r2 = [ins.config["role"] for _, ins in r2]
        self.assertEqual(roles_r2.count("anchor"), 1)
        self.assertEqual(roles_r2.count("hunter"), 2)

        # Round 3: severe disconnect down to 2 clients -> safely returns 2 without crash/deadlock
        r3 = strategy.configure_fit(3, init_params, FakeClientManager(make_pop(2)))
        self.assertEqual(len(r3), 2)

        # Round 4: clients scale up to 35 -> 7 selected (6H + 1A)
        r4 = strategy.configure_fit(4, init_params, FakeClientManager(make_pop(35)))
        self.assertEqual(len(r4), 7)
        roles_r4 = [ins.config["role"] for _, ins in r4]
        self.assertEqual(roles_r4.count("anchor"), 1)
        self.assertEqual(roles_r4.count("hunter"), 6)


if __name__ == "__main__":
    unittest.main()
