"""
Verification suite for FedThreat Cohort-Scoped Ephemeral AES-256-GCM Encryption
and FLoRAStrategy security guarantees.

Covers:
  1. Happy path (Option B X25519 + Option A round_key) matches plaintext FedAvg bit-for-bit
  2. Downlink global parameter encryption & decryption round-trip
  3. Tamper / InvalidTag rejection (1-bit flip) without crashing
  4. Replay / AAD spoof rejection (cross-round and cross-client)
  5. Unselected client rejection (no ephemeral round key issued)
  6. Non-finite (NaN / Inf) weight rejection
  7. Ephemeral key hygiene (round_keys & selected_cohorts cleared after aggregate_fit)
  8. Multi-array ordering (>10 arrays, e.g., arr_0..arr_12) without pickle
  9. Client/server crypto_utils parity & latency benchmark on ~3.4 MB LoRA payload
 10. Server audit logging without leaking secret keys or nonces
"""

import os
import sys
import time
import unittest
from typing import Dict, List

import flwr as fl
import numpy as np
from cryptography.exceptions import InvalidTag
from flwr.common import (
    Code,
    FitRes,
    GetPropertiesIns,
    GetPropertiesRes,
    Parameters,
    Scalar,
    Status,
    ndarrays_to_parameters,
    parameters_to_ndarrays,
)

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "client"))

from server.crypto_utils import (
    build_aad,
    decode_b64,
    decrypt_ndarrays,
    derive_aes_key,
    encrypt_ndarrays,
    generate_x25519_keypair,
)
from server.flora_strategy import FLoRAStrategy
from server.server_registry import ServerRegistry
from edge import crypto_utils as client_crypto


class _FakeClientProxy(fl.server.client_proxy.ClientProxy):
    """Minimal ClientProxy mock supporting get_properties() for X25519 handshakes."""

    def __init__(self, cid: str, logical_id: str = None, provide_ecdh: bool = True):
        super().__init__(cid)
        self.logical_id = logical_id or cid
        self.provide_ecdh = provide_ecdh
        self._priv = None

    def get_properties(self, ins: GetPropertiesIns, timeout, group_id) -> GetPropertiesRes:
        props: Dict[str, Scalar] = {"client_id": self.logical_id}
        if self.provide_ecdh:
            priv, pub_b64 = generate_x25519_keypair()
            self._priv = priv
            props["ecdh_pub_b64"] = pub_b64
        return GetPropertiesRes(status=Status(code=Code.OK, message="OK"), properties=props)

    def derive_key_from_fit_config(self, cfg: Dict[str, Scalar]) -> bytes:
        server_round = int(cfg["server_round"])
        client_id = str(cfg["client_id"])
        if "server_ecdh_pub_b64" in cfg:
            assert self._priv is not None
            key = derive_aes_key(self._priv, str(cfg["server_ecdh_pub_b64"]), server_round, client_id=client_id)
            self._priv = None
            return key
        return decode_b64(str(cfg["round_key_b64"]))

    def get_parameters(self, ins, timeout, group_id):
        raise NotImplementedError

    def fit(self, ins, timeout, group_id):
        raise NotImplementedError

    def evaluate(self, ins, timeout, group_id):
        raise NotImplementedError

    def reconnect(self, ins, timeout, group_id):
        raise NotImplementedError


class _FakeClientManager(fl.server.client_manager.ClientManager):
    def __init__(self, clients: List[_FakeClientProxy]):
        self._clients = {c.cid: c for c in clients}

    def num_available(self) -> int:
        return len(self._clients)

    def register(self, client) -> bool:
        self._clients[client.cid] = client
        return True

    def unregister(self, client) -> None:
        self._clients.pop(client.cid, None)

    def all(self):
        return dict(self._clients)

    def wait_for(self, num_clients: int, timeout: float = 86400) -> bool:
        return len(self._clients) >= num_clients

    def sample(self, num_clients: int, min_num_clients=None, criterion=None):
        return list(self._clients.values())[:num_clients]


def _make_fit_res(params: Parameters, num_examples: int, metrics=None) -> FitRes:
    return FitRes(
        status=Status(code=Code.OK, message="OK"),
        parameters=params,
        num_examples=num_examples,
        metrics=metrics or {},
    )


class TestFLoRAStrategySecurity(unittest.TestCase):
    def setUp(self):
        self.test_db = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "data", "test_flora_security.db")
        )
        self.registry = ServerRegistry(db_path=self.test_db)
        self.sample_w1 = [
            np.arange(12, dtype=np.float32).reshape(3, 4),
            np.linspace(0.1, 0.5, 5, dtype=np.float32),
        ]
        self.sample_w2 = [
            np.arange(12, dtype=np.float32).reshape(3, 4) * 2.0,
            np.linspace(1.0, 2.0, 5, dtype=np.float32),
        ]

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            p = self.test_db + suffix
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def _run_plaintext_baseline(self, weights_and_samples):
        plain = FLoRAStrategy(registry=self.registry, enable_encryption=False)
        clients = [_FakeClientProxy(cid, provide_ecdh=False) for cid, _, _ in weights_and_samples]
        cm = _FakeClientManager(clients)
        plain.configure_fit(1, Parameters(tensors=[], tensor_type="numpy.ndarray"), cm)
        results = [
            (c, _make_fit_res(ndarrays_to_parameters(w), n))
            for c, (_, w, n) in zip(clients, weights_and_samples)
        ]
        agg_params, _ = plain.aggregate_fit(1, results, [])
        return parameters_to_ndarrays(agg_params)

    def test_happy_path_x25519_matches_plaintext(self):
        baseline = self._run_plaintext_baseline([
            ("c1", self.sample_w1, 30),
            ("c2", self.sample_w2, 70),
        ])

        strategy = FLoRAStrategy(
            registry=self.registry,
            min_fit_clients=2,
            min_available_clients=2,
            enable_encryption=True,
            key_exchange="x25519",
            encrypt_downlink=True,
        )
        c1 = _FakeClientProxy("proxy-1", logical_id="org-alpha")
        c2 = _FakeClientProxy("proxy-2", logical_id="org-beta")
        cm = _FakeClientManager([c1, c2])

        global_init = ndarrays_to_parameters(self.sample_w1)
        fit_ins_list = strategy.configure_fit(1, global_init, cm)
        self.assertEqual(len(fit_ins_list), 2)

        results = []
        for (proxy, fit_ins), local_w, n in zip(fit_ins_list, [self.sample_w1, self.sample_w2], [30, 70]):
            self.assertEqual(fit_ins.config["params_encrypted"], 1)
            key = proxy.derive_key_from_fit_config(fit_ins.config)
            aad = client_crypto.build_aad(1, str(fit_ins.config["client_id"]), str(fit_ins.config["model_version"]))

            # Verify downlink decryption reproduces global_init identically
            dec_downlink = client_crypto.decrypt_ndarrays(
                parameters_to_ndarrays(fit_ins.parameters), key, aad
            )
            for a, b in zip(dec_downlink, self.sample_w1):
                np.testing.assert_array_equal(a, b)

            # Encrypt uplink with client_crypto (verifies cross-module parity)
            enc_up = client_crypto.encrypt_ndarrays(local_w, key, aad)
            results.append((proxy, _make_fit_res(ndarrays_to_parameters(enc_up), n, {"encrypted": 1})))

        agg_params, metrics = strategy.aggregate_fit(1, results, [])
        self.assertIsNotNone(agg_params)
        self.assertEqual(metrics["num_clients"], 2)
        self.assertEqual(metrics["skipped_bad"], 0)
        self.assertEqual(metrics["crypto_verified"], 2)

        agg_arrays = parameters_to_ndarrays(agg_params)
        for enc_layer, plain_layer in zip(agg_arrays, baseline):
            np.testing.assert_array_equal(enc_layer, plain_layer)

        # Ephemeral key hygiene: round keys must be purged after aggregate_fit
        self.assertNotIn(1, strategy.round_keys)
        self.assertNotIn(1, strategy.selected_cohorts)

    def test_happy_path_round_key_option_a(self):
        baseline = self._run_plaintext_baseline([("c1", self.sample_w1, 100)])

        strategy = FLoRAStrategy(
            registry=self.registry,
            enable_encryption=True,
            key_exchange="round_key",
            encrypt_downlink=True,
        )
        c1 = _FakeClientProxy("c1", provide_ecdh=False)
        fit_ins_list = strategy.configure_fit(2, ndarrays_to_parameters(self.sample_w2), _FakeClientManager([c1]))
        self.assertEqual(len(fit_ins_list), 1)

        proxy, fit_ins = fit_ins_list[0]
        self.assertIn("round_key_b64", fit_ins.config)
        key = proxy.derive_key_from_fit_config(fit_ins.config)
        aad = build_aad(2, str(fit_ins.config["client_id"]), str(fit_ins.config["model_version"]))

        enc_up = encrypt_ndarrays(self.sample_w1, key, aad)
        agg_params, metrics = strategy.aggregate_fit(2, [(proxy, _make_fit_res(ndarrays_to_parameters(enc_up), 100))], [])
        self.assertEqual(metrics["crypto_verified"], 1)
        for enc_layer, plain_layer in zip(parameters_to_ndarrays(agg_params), baseline):
            np.testing.assert_array_equal(enc_layer, plain_layer)
        self.assertEqual(strategy.round_keys, {})

    def test_tamper_invalid_tag_rejected(self):
        strategy = FLoRAStrategy(registry=self.registry, enable_encryption=True, key_exchange="x25519")
        c1 = _FakeClientProxy("c1")
        fit_ins_list = strategy.configure_fit(1, Parameters(tensors=[], tensor_type="numpy.ndarray"), _FakeClientManager([c1]))
        proxy, fit_ins = fit_ins_list[0]
        key = proxy.derive_key_from_fit_config(fit_ins.config)
        aad = build_aad(1, str(fit_ins.config["client_id"]), str(fit_ins.config["model_version"]))

        enc = encrypt_ndarrays(self.sample_w1, key, aad)
        # Flip 1 bit in ciphertext body
        tampered = [enc[0].copy()]
        tampered[0][15] ^= 0x01

        agg_params, metrics = strategy.aggregate_fit(1, [(proxy, _make_fit_res(ndarrays_to_parameters(tampered), 10))], [])
        self.assertIsNone(agg_params)
        self.assertEqual(metrics["skipped_bad"], 1)
        self.assertEqual(metrics["num_clients"], 0)
        self.assertNotIn(1, strategy.round_keys)

        logs = self.registry.get_recent_logs(20)
        self.assertTrue(any(l["event_type"] == "CRYPTO_REJECTED" and "InvalidTag" in l["message"] for l in logs))

    def test_replay_wrong_round_and_wrong_client_rejected(self):
        # Cross-round replay: encrypt for round 1, submit in round 2
        strategy = FLoRAStrategy(registry=self.registry, enable_encryption=True, key_exchange="x25519")
        c1 = _FakeClientProxy("c1")
        cm = _FakeClientManager([c1])

        _, fit_ins_r1 = strategy.configure_fit(1, Parameters(tensors=[], tensor_type="numpy.ndarray"), cm)[0]
        key_r1 = c1.derive_key_from_fit_config(fit_ins_r1.config)
        aad_r1 = build_aad(1, str(fit_ins_r1.config["client_id"]), "v1")
        enc_r1 = encrypt_ndarrays(self.sample_w1, key_r1, aad_r1)
        strategy.aggregate_fit(1, [], [])  # Purges round 1 keys

        _, fit_ins_r2 = strategy.configure_fit(2, Parameters(tensors=[], tensor_type="numpy.ndarray"), cm)[0]
        key_r2 = c1.derive_key_from_fit_config(fit_ins_r2.config)
        agg_params, metrics = strategy.aggregate_fit(2, [(c1, _make_fit_res(ndarrays_to_parameters(enc_r1), 10))], [])
        self.assertIsNone(agg_params)
        self.assertEqual(metrics["skipped_bad"], 1)

        # Cross-client AAD spoof using the right key but wrong client_id in AAD
        _, fit_ins_r3 = strategy.configure_fit(3, Parameters(tensors=[], tensor_type="numpy.ndarray"), cm)[0]
        key_r3 = c1.derive_key_from_fit_config(fit_ins_r3.config)
        wrong_aad = build_aad(3, "impostor-client", "v1")
        spoofed = encrypt_ndarrays(self.sample_w1, key_r3, wrong_aad)
        with self.assertRaises(InvalidTag):
            decrypt_ndarrays(spoofed, key_r3, build_aad(3, "c1", "v1"))

        agg_params3, metrics3 = strategy.aggregate_fit(3, [(c1, _make_fit_res(ndarrays_to_parameters(spoofed), 10))], [])
        self.assertIsNone(agg_params3)
        self.assertEqual(metrics3["skipped_bad"], 1)
        self.assertNotEqual(key_r1, key_r2)

    def test_unselected_client_rejected(self):
        strategy = FLoRAStrategy(
            registry=self.registry,
            min_fit_clients=1,
            min_available_clients=1,
            fraction_fit=0.5,
            enable_encryption=True,
            key_exchange="x25519",
        )
        c1 = _FakeClientProxy("selected-1")
        c2 = _FakeClientProxy("unselected-2")
        cm = _FakeClientManager([c1, c2])

        fit_ins_list = strategy.configure_fit(1, Parameters(tensors=[], tensor_type="numpy.ndarray"), cm)
        self.assertEqual(len(fit_ins_list), 1)
        self.assertEqual(fit_ins_list[0][0].cid, "selected-1")

        # Unselected client tries to submit forged payload
        forged_params = ndarrays_to_parameters([np.zeros(32, dtype=np.uint8)])
        selected_key = c1.derive_key_from_fit_config(fit_ins_list[0][1].config)
        valid_params = ndarrays_to_parameters(
            encrypt_ndarrays(self.sample_w1, selected_key, build_aad(1, "selected-1", "v1"))
        )

        agg_params, metrics = strategy.aggregate_fit(
            1,
            [
                (c1, _make_fit_res(valid_params, 10)),
                (c2, _make_fit_res(forged_params, 999)),
            ],
            [],
        )
        self.assertIsNotNone(agg_params)
        self.assertEqual(metrics["num_clients"], 1)
        self.assertEqual(metrics["skipped_bad"], 1)
        # Ensure forged client's weight did not affect aggregation
        for agg_layer, orig_layer in zip(parameters_to_ndarrays(agg_params), self.sample_w1):
            np.testing.assert_array_equal(agg_layer, orig_layer)

    def test_nan_weights_rejected_after_decrypt(self):
        strategy = FLoRAStrategy(registry=self.registry, enable_encryption=True, key_exchange="round_key")
        c1 = _FakeClientProxy("c1", provide_ecdh=False)
        _, fit_ins = strategy.configure_fit(1, Parameters(tensors=[], tensor_type="numpy.ndarray"), _FakeClientManager([c1]))[0]
        key = c1.derive_key_from_fit_config(fit_ins.config)
        bad_w = [np.array([1.0, np.nan, 3.0], dtype=np.float32)]
        enc_bad = encrypt_ndarrays(bad_w, key, build_aad(1, "c1", "v1"))

        agg_params, metrics = strategy.aggregate_fit(1, [(c1, _make_fit_res(ndarrays_to_parameters(enc_bad), 10))], [])
        self.assertIsNone(agg_params)
        self.assertEqual(metrics["skipped_bad"], 1)

    def test_multi_array_numeric_ordering_no_pickle(self):
        # 14 arrays ensures arr_10..arr_13 don't sort before arr_2
        arrays = [np.full((2, 2), i, dtype=np.float32) for i in range(14)]
        key = os.urandom(32)
        aad = build_aad(5, "node-a", "v1")
        enc = encrypt_ndarrays(arrays, key, aad)
        dec = decrypt_ndarrays(enc, key, aad)
        self.assertEqual(len(dec), 14)
        for i, arr in enumerate(dec):
            np.testing.assert_array_equal(arr, arrays[i])

    def test_lora_3_4mb_latency_benchmark_and_log_hygiene(self):
        # ~3.4 MB float32 payload (890,118 params ~ SecureBERT r=8 LoRA adapter)
        lora_arrays = [
            np.random.default_rng(42).standard_normal(890118, dtype=np.float32)
        ]
        strategy = FLoRAStrategy(registry=self.registry, enable_encryption=True, key_exchange="x25519")
        c1 = _FakeClientProxy("bench-node")
        _, fit_ins = strategy.configure_fit(1, Parameters(tensors=[], tensor_type="numpy.ndarray"), _FakeClientManager([c1]))[0]
        key = c1.derive_key_from_fit_config(fit_ins.config)
        key_b64 = client_crypto.encode_b64(key)
        aad = build_aad(1, "bench-node", "v1")

        t0 = time.perf_counter()
        enc = encrypt_ndarrays(lora_arrays, key, aad)
        t_enc_ms = (time.perf_counter() - t0) * 1000

        t1 = time.perf_counter()
        dec = decrypt_ndarrays(enc, key, aad)
        t_dec_ms = (time.perf_counter() - t1) * 1000

        np.testing.assert_array_equal(dec[0], lora_arrays[0])
        print(
            f"\n[Benchmark] 3.4 MB LoRA payload ({lora_arrays[0].nbytes / (1024*1024):.2f} MB): "
            f"encrypt={t_enc_ms:.2f} ms, decrypt={t_dec_ms:.2f} ms"
        )

        strategy.aggregate_fit(1, [(c1, _make_fit_res(ndarrays_to_parameters(enc), 50))], [])
        # Audit logs must never leak raw/base64 keys
        all_logs = " ".join(entry["message"] for entry in self.registry.get_recent_logs(100))
        self.assertNotIn(key_b64, all_logs)
        self.assertNotIn(str(fit_ins.config["server_ecdh_pub_b64"]), all_logs)


if __name__ == "__main__":
    unittest.main()
