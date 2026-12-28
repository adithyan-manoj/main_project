import time
import logging
import numpy as np
from typing import Dict, List, Tuple, Optional, Union
import flwr as fl
from flwr.common import FitIns, FitRes, GetPropertiesIns, Parameters, Scalar
from flwr.server.client_proxy import ClientProxy
from cryptography.exceptions import InvalidTag

try:
    from server.crypto_utils import (
        ENC_ALG_NAME,
        build_aad,
        decrypt_ndarrays,
        derive_aes_key,
        encode_b64,
        encrypt_ndarrays,
        generate_round_key,
        generate_x25519_keypair,
    )
    from server.server_registry import ServerRegistry
except ImportError:
    from crypto_utils import (
        ENC_ALG_NAME,
        build_aad,
        decrypt_ndarrays,
        derive_aes_key,
        encode_b64,
        encrypt_ndarrays,
        generate_round_key,
        generate_x25519_keypair,
    )
    from server_registry import ServerRegistry

logging.basicConfig(level=logging.INFO, format="%(asctime)s [FLoRA STRATEGY] %(message)s")

VALID_KEY_EXCHANGE_MODES = ("x25519", "round_key")


class FLoRAStrategy(fl.server.strategy.Strategy):
    """
    Federated Low-Rank Adaptation (FLoRA) Server Strategy with Cohort-Scoped
    Ephemeral AES-256-GCM Payload Encryption.

    Responsibilities:
      1. Issues ephemeral per-client AES-256-GCM keys ONLY to the sampled cohort
         for each round (Option B: X25519 ECDH + HKDF-SHA256, or Option A: round_key).
      2. Optionally encrypts downlink global parameters per selected client.
      3. Rejects unselected, tampered, replayed, or non-finite client updates
         before weighted aggregation, and logs audit events without secret material.
      4. Purges all ephemeral round keys from memory at the end of aggregate_fit().
    """
    def __init__(
        self,
        registry: Optional[ServerRegistry] = None,
        min_fit_clients: int = 1,
        min_available_clients: int = 1,
        fraction_fit: float = 1.0,
        enable_encryption: bool = True,
        key_exchange: str = "x25519",
        encrypt_downlink: bool = True,
        model_version: str = "v1",
        properties_timeout: float = 10.0,
    ):
        super().__init__()
        if key_exchange not in VALID_KEY_EXCHANGE_MODES:
            raise ValueError(
                f"Unsupported key_exchange '{key_exchange}'. Choose one of {VALID_KEY_EXCHANGE_MODES}."
            )
        self.registry = registry or ServerRegistry()
        self.min_fit_clients = min_fit_clients
        self.min_available_clients = min_available_clients
        self.fraction_fit = fraction_fit
        self.enable_encryption = enable_encryption
        self.key_exchange = key_exchange
        self.encrypt_downlink = encrypt_downlink
        self.model_version = model_version
        self.properties_timeout = properties_timeout

        self.global_adapter_weights: Optional[Parameters] = None
        self.round_start_times: Dict[int, float] = {}
        # Ephemeral key store: server_round -> {logical_id: 32-byte AES key}
        self.round_keys: Dict[int, Dict[str, bytes]] = {}
        # Selected cohort map: server_round -> {proxy_cid: logical_id}
        self.selected_cohorts: Dict[int, Dict[str, str]] = {}
        self.last_skipped_bad: int = 0

    def initialize_parameters(self, client_manager: fl.server.client_manager.ClientManager) -> Optional[Parameters]:
        """Initializes global model parameters if available."""
        self.registry.log_event(
            "STRATEGY_INIT",
            f"FLoRAStrategy initialized (enc={self.enable_encryption}, kex={self.key_exchange}, "
            f"downlink_enc={self.encrypt_downlink}). Waiting for client connections.",
        )
        return None

    def _has_non_empty_parameters(self, parameters: Optional[Parameters]) -> bool:
        return parameters is not None and bool(getattr(parameters, "tensors", None))

    def _establish_client_key(
        self,
        server_round: int,
        client: ClientProxy,
    ) -> Optional[Tuple[str, bytes, Dict[str, Scalar]]]:
        """
        Establishes an ephemeral 256-bit key for a single selected client.

        Returns:
          (logical_id, aes_key_bytes, config_fields) or None if key exchange fails.
        """
        if self.key_exchange == "round_key":
            logical_id = client.cid
            key = generate_round_key()
            return logical_id, key, {
                "round_key_b64": encode_b64(key),
                "enc_alg": ENC_ALG_NAME,
            }

        # Option B: Ephemeral X25519 ECDH + HKDF-SHA256
        try:
            props_res = client.get_properties(
                ins=GetPropertiesIns(config={"server_round": server_round}),
                timeout=self.properties_timeout,
                group_id=None,
            )
            props = props_res.properties or {}
        except Exception as e:
            logging.warning(f"Round {server_round}: Failed get_properties() for {client.cid}: {e}")
            self.registry.log_event(
                "CRYPTO_REJECTED",
                f"Round {server_round}: Client {client.cid} rejected (GetPropertiesError).",
                level="WARNING",
            )
            return None

        peer_pub_b64 = props.get("ecdh_pub_b64")
        if not isinstance(peer_pub_b64, str) or not peer_pub_b64:
            logging.warning(f"Round {server_round}: Client {client.cid} omitted ecdh_pub_b64.")
            self.registry.log_event(
                "CRYPTO_REJECTED",
                f"Round {server_round}: Client {client.cid} rejected (MissingECDHPubKey).",
                level="WARNING",
            )
            return None

        logical_id = str(props.get("client_id") or client.cid)
        server_priv, server_pub_b64 = generate_x25519_keypair()
        try:
            key = derive_aes_key(
                private_key=server_priv,
                peer_pub_b64=peer_pub_b64,
                server_round=server_round,
                client_id=logical_id,
            )
        except Exception as e:
            logging.warning(f"Round {server_round}: Invalid X25519 pubkey from {logical_id}: {e}")
            self.registry.log_event(
                "CRYPTO_REJECTED",
                f"Round {server_round}: Client {logical_id} rejected (InvalidECDHPubKey).",
                level="WARNING",
            )
            return None

        return logical_id, key, {
            "server_ecdh_pub_b64": server_pub_b64,
            "enc_alg": ENC_ALG_NAME,
        }

    def configure_fit(
        self, server_round: int, parameters: Parameters, client_manager: fl.server.client_manager.ClientManager
    ) -> List[Tuple[ClientProxy, FitIns]]:
        """Samples clients for the current round and issues cohort-scoped ephemeral keys."""
        self.round_start_times[server_round] = time.time()

        available = client_manager.num_available()
        if available < self.min_available_clients:
            logging.warning(f"Round {server_round}: Insufficient clients available ({available} < {self.min_available_clients})")
            return []

        num_to_sample = max(self.min_fit_clients, int(available * self.fraction_fit))
        clients = client_manager.sample(num_clients=num_to_sample, min_num_clients=self.min_fit_clients)

        round_key_map: Dict[str, bytes] = {}
        cohort_map: Dict[str, str] = {}
        fit_instructions: List[Tuple[ClientProxy, FitIns]] = []

        has_params = self._has_non_empty_parameters(parameters)
        plain_ndarrays = fl.common.parameters_to_ndarrays(parameters) if (has_params and self.enable_encryption and self.encrypt_downlink) else None

        for c in clients:
            cfg: Dict[str, Scalar] = {
                "server_round": server_round,
                "model_version": self.model_version,
                "params_encrypted": 0,
            }
            fit_params = parameters

            if self.enable_encryption:
                established = self._establish_client_key(server_round, c)
                if established is None:
                    continue
                logical_id, key, key_cfg = established
                round_key_map[logical_id] = key
                cohort_map[c.cid] = logical_id
                cfg.update(key_cfg)
                cfg["client_id"] = logical_id

                if plain_ndarrays is not None:
                    aad = build_aad(server_round, logical_id, self.model_version)
                    enc_downlink = encrypt_ndarrays(plain_ndarrays, key, aad)
                    fit_params = fl.common.ndarrays_to_parameters(enc_downlink)
                    cfg["params_encrypted"] = 1
            else:
                logical_id = c.cid
                cohort_map[c.cid] = logical_id
                cfg["client_id"] = logical_id

            self.registry.register_or_update_client(
                client_id=logical_id,
                org_name=f"Org-{logical_id[:8]}",
                ip_address="127.0.0.1",
            )
            fit_instructions.append((c, FitIns(fit_params, cfg)))

        self.round_keys[server_round] = round_key_map
        self.selected_cohorts[server_round] = cohort_map

        self.registry.log_event(
            "ROUND_CONFIGURED",
            f"Round {server_round}: Configured fit for {len(fit_instructions)}/{len(clients)} selected clients "
            f"(enc={self.enable_encryption}, kex={self.key_exchange}).",
        )
        return fit_instructions

    def aggregate_fit(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, FitRes]],
        failures: List[Union[Tuple[ClientProxy, FitRes], BaseException]]
    ) -> Tuple[Optional[Parameters], Dict[str, Scalar]]:
        """
        Verifies cohort membership & AES-256-GCM authentication, rejects tampered/replayed
        or non-finite updates, performs weighted averaging, and purges round keys.
        """
        self.last_skipped_bad = 0
        try:
            if not results:
                self.registry.log_event("ROUND_FAILED", f"Round {server_round}: No client results received.")
                return None, {"num_clients": 0, "skipped_bad": 0}

            start_time = self.round_start_times.get(server_round, time.time())
            duration_ms = (time.time() - start_time) * 1000

            round_key_map = self.round_keys.get(server_round, {})
            cohort_map = self.selected_cohorts.get(server_round, {})

            total_samples = 0
            skipped_bad = 0
            crypto_verified = 0
            client_weights: List[Tuple[List[np.ndarray], int]] = []

            for client_proxy, fit_res in results:
                if self.enable_encryption:
                    if client_proxy.cid not in cohort_map:
                        skipped_bad += 1
                        logging.warning(
                            f"Round {server_round}: Rejected update from unselected client {client_proxy.cid}."
                        )
                        self.registry.log_event(
                            "CRYPTO_REJECTED",
                            f"Round {server_round}: Client {client_proxy.cid} rejected (UnselectedClient).",
                            level="WARNING",
                        )
                        continue

                    logical_id = cohort_map[client_proxy.cid]
                    key = round_key_map.get(logical_id)
                    if key is None:
                        skipped_bad += 1
                        logging.warning(
                            f"Round {server_round}: Missing ephemeral round key for client {logical_id}."
                        )
                        self.registry.log_event(
                            "CRYPTO_REJECTED",
                            f"Round {server_round}: Client {logical_id} rejected (UnselectedClient).",
                            level="WARNING",
                        )
                        continue

                    raw_ndarrays = fl.common.parameters_to_ndarrays(fit_res.parameters)
                    aad = build_aad(server_round, logical_id, self.model_version)
                    try:
                        ndarrays = decrypt_ndarrays(raw_ndarrays, key, aad)
                    except InvalidTag:
                        skipped_bad += 1
                        logging.warning(
                            f"Round {server_round}: AES-256-GCM InvalidTag for client {logical_id}; update rejected."
                        )
                        self.registry.log_event(
                            "CRYPTO_REJECTED",
                            f"Round {server_round}: Client {logical_id} rejected (InvalidTag).",
                            level="WARNING",
                        )
                        continue
                    except ValueError as e:
                        skipped_bad += 1
                        logging.warning(
                            f"Round {server_round}: Malformed encrypted payload from {logical_id}: {e}"
                        )
                        self.registry.log_event(
                            "CRYPTO_REJECTED",
                            f"Round {server_round}: Client {logical_id} rejected (MalformedPayload).",
                            level="WARNING",
                        )
                        continue

                    crypto_verified += 1
                    self.registry.log_event(
                        "CRYPTO_VERIFIED",
                        f"Round {server_round}: Verified {ENC_ALG_NAME} payload from {logical_id}.",
                    )
                else:
                    logical_id = cohort_map.get(client_proxy.cid, client_proxy.cid)
                    ndarrays = fl.common.parameters_to_ndarrays(fit_res.parameters)

                # NaN / Inf guard before aggregation
                if not ndarrays or any(not np.all(np.isfinite(w)) for w in ndarrays):
                    skipped_bad += 1
                    logging.warning(
                        f"Round {server_round}: Rejected non-finite/empty update from client {logical_id}."
                    )
                    self.registry.log_event(
                        "UPDATE_REJECTED",
                        f"Round {server_round}: Client {logical_id} rejected (NonFiniteWeights).",
                        level="WARNING",
                    )
                    continue

                num_samples = max(0, int(fit_res.num_examples))
                total_samples += num_samples

                norm_delta = float(sum(np.linalg.norm(w) for w in ndarrays))
                self.registry.record_contribution(
                    round_num=server_round,
                    client_id=logical_id,
                    num_samples=num_samples,
                    weight_norm_delta=norm_delta,
                )
                client_weights.append((ndarrays, num_samples))

            self.last_skipped_bad = skipped_bad

            if not client_weights:
                self.registry.log_event(
                    "ROUND_FAILED",
                    f"Round {server_round}: All {len(results)} updates were rejected (skipped_bad={skipped_bad}).",
                    level="WARNING",
                )
                return None, {
                    "num_clients": 0,
                    "total_samples": 0,
                    "skipped_bad": skipped_bad,
                    "crypto_verified": crypto_verified,
                }

            # Weighted averaging across LoRA parameter matrices
            ref_dtypes = [w.dtype for w in client_weights[0][0]]
            if total_samples > 0:
                aggregated_accum = [np.zeros_like(w, dtype=np.float64) for w in client_weights[0][0]]
                for ndarrays, samples in client_weights:
                    weight_factor = samples / total_samples
                    for i, layer in enumerate(ndarrays):
                        aggregated_accum[i] += layer.astype(np.float64) * weight_factor
                aggregated_ndarrays = [w.astype(ref_dtypes[i]) for i, w in enumerate(aggregated_accum)]
            else:
                # Equal-weight fallback if all accepted clients reported 0 samples
                inv_n = 1.0 / len(client_weights)
                aggregated_accum = [np.zeros_like(w, dtype=np.float64) for w in client_weights[0][0]]
                for ndarrays, _ in client_weights:
                    for i, layer in enumerate(ndarrays):
                        aggregated_accum[i] += layer.astype(np.float64) * inv_n
                aggregated_ndarrays = [w.astype(ref_dtypes[i]) for i, w in enumerate(aggregated_accum)]

            self.global_adapter_weights = fl.common.ndarrays_to_parameters(aggregated_ndarrays)

            self.registry.record_round_completion(
                round_num=server_round,
                num_clients=len(client_weights),
                duration_ms=duration_ms,
                global_loss=0.0,
            )

            return self.global_adapter_weights, {
                "num_clients": len(client_weights),
                "total_samples": total_samples,
                "skipped_bad": skipped_bad,
                "crypto_verified": crypto_verified,
            }
        finally:
            # Strict ephemeral key hygiene: never let round keys linger in memory
            self.round_keys.pop(server_round, None)
            self.selected_cohorts.pop(server_round, None)
            self.round_start_times.pop(server_round, None)

    def configure_evaluate(
        self, server_round: int, parameters: Parameters, client_manager: fl.server.client_manager.ClientManager
    ) -> List[Tuple[ClientProxy, fl.common.EvaluateIns]]:
        return []

    def aggregate_evaluate(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, fl.common.EvaluateRes]],
        failures: List[Union[Tuple[ClientProxy, fl.common.EvaluateRes], BaseException]]
    ) -> Tuple[Optional[float], Dict[str, Scalar]]:
        return None, {}

    def evaluate(self, server_round: int, parameters: Parameters) -> Optional[Tuple[float, Dict[str, Scalar]]]:
        return None
