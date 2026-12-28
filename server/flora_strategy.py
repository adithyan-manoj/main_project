import json
import os
import time
import logging
from typing import Dict, List, Tuple, Optional, Union, Any

import numpy as np
import flwr as fl
from flwr.common import (
    Code,
    EvaluateIns,
    EvaluateRes,
    FitIns,
    FitRes,
    GetPropertiesIns,
    Parameters,
    Scalar,
)
from flwr.server.client_proxy import ClientProxy
from cryptography.exceptions import InvalidTag

try:
    from server.config import (
        DATA_DIR,
        GLOBAL_CHECKPOINTS_DIR,
        SELECTION_MODE,
        CLIENT_SELECTION_FRACTION,
        MIN_CLIENTS_PER_ROUND,
        NUM_ANCHORS,
    )
    from server.client_selector import (
        ClientCandidate,
        ClientSelector,
        compute_cosine_and_divergence,
        compute_dynamic_clients_per_round,
    )
    from server.model_store import GlobalModelStore
    from server.server_registry import ServerRegistry
except ImportError:
    from config import (
        DATA_DIR,
        GLOBAL_CHECKPOINTS_DIR,
        SELECTION_MODE,
        CLIENT_SELECTION_FRACTION,
        MIN_CLIENTS_PER_ROUND,
        NUM_ANCHORS,
    )
    from client_selector import (
        ClientCandidate,
        ClientSelector,
        compute_cosine_and_divergence,
        compute_dynamic_clients_per_round,
    )
    from model_store import GlobalModelStore
    from server_registry import ServerRegistry

logging.basicConfig(level=logging.INFO, format="%(asctime)s [FLoRA STRATEGY] %(message)s")

VALID_KEY_EXCHANGE_MODES = ("x25519", "round_key")


def _flatten_ndarrays(ndarrays: List[np.ndarray]) -> Optional[np.ndarray]:
    """Flattens a list of LoRA parameter tensors into a single finite 1-D vector."""
    if not ndarrays:
        return None
    try:
        parts = [np.asarray(w, dtype=np.float32).ravel() for w in ndarrays]
        flat = np.concatenate(parts) if parts else None
    except Exception:
        return None
    if flat is None or flat.size == 0:
        return None
    if not np.all(np.isfinite(flat)):
        return None
    return flat


def _parse_class_counts(raw: Any) -> Dict[str, int]:
    """Safely parses class_counts_json string (or dict) into {str: int}."""
    if isinstance(raw, dict):
        return {str(k): max(0, int(v)) for k, v in raw.items()}
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                return {str(k): max(0, int(v)) for k, v in loaded.items()}
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    return {}


class FLoRAStrategy(fl.server.strategy.Strategy):
    """
    Federated Low-Rank Adaptation (FLoRA) Server Strategy with
    pluggable TA-CSFedAvg++ client selection.

    Responsibilities:
      1. Probes available clients for privacy-safe scalars (N_k, Q_k, loss,
         class counts) via Flower get_properties() — ZERO raw logs received.
      2. Delegates selection to ClientSelector (Hunters + Stability Anchor).
      3. Logs every client's score breakdown and role to SQLite ServerRegistry.
      4. Guards against NaN/Inf LoRA updates and tracks real global loss,
         LoRA cosine alignment, and L2 divergence across rounds.
    """

    def __init__(
        self,
        registry: Optional[ServerRegistry] = None,
        min_fit_clients: int = 1,
        min_available_clients: int = 1,
        fraction_fit: float = 1.0,
        selector: Optional[ClientSelector] = None,
        selection_mode: Optional[str] = None,
        clients_per_round: Optional[int] = None,
        num_anchors: Optional[int] = None,
        selection_fraction: Optional[float] = None,
        min_clients_per_round: Optional[int] = None,
        properties_timeout: float = 15.0,
        model_store: Optional[GlobalModelStore] = None,
    ):
        super().__init__()
        self.registry = registry or ServerRegistry()
        self.model_store = model_store or GlobalModelStore(
            base_dir=GLOBAL_CHECKPOINTS_DIR,
            registry=self.registry,
        )
        self.min_fit_clients = max(1, int(min_fit_clients))
        self.min_available_clients = max(1, int(min_available_clients))
        self.fraction_fit = float(fraction_fit)
        self.properties_timeout = float(properties_timeout)

        # Build or reuse ClientSelector (clients_per_round=None enables dynamic 20% scaling)
        if selector is not None:
            self.selector = selector
        else:
            self.selector = ClientSelector(
                mode=selection_mode or SELECTION_MODE,
                clients_per_round=clients_per_round,
                num_anchors=num_anchors if num_anchors is not None else NUM_ANCHORS,
                selection_fraction=(
                    selection_fraction if selection_fraction is not None else CLIENT_SELECTION_FRACTION
                ),
                min_clients_per_round=(
                    min_clients_per_round if min_clients_per_round is not None else MIN_CLIENTS_PER_ROUND
                ),
            )

        self.global_adapter_weights: Optional[Parameters] = None
        self.global_lora_vector: Optional[np.ndarray] = None
        self.global_delta_vector: Optional[np.ndarray] = None
        self.current_model_version: int = 0
        self.current_model_hash: Optional[str] = None
        self.expected_tensor_shapes: Optional[List[List[int]]] = None
        self.round_start_times: Dict[int, float] = {}
        # Ephemeral key store: server_round -> {logical_id: 32-byte AES key}
        self.round_keys: Dict[int, Dict[str, bytes]] = {}
        # Selected cohort map: server_round -> {proxy_cid: logical_id}
        self.selected_cohorts: Dict[int, Dict[str, str]] = {}
        self.last_skipped_bad: int = 0

        # In-memory per-client caches (keyed by logical client_id)
        self.cid_to_logical: Dict[str, str] = {}
        self.client_profiles: Dict[str, Dict[str, Any]] = {}
        self.client_last_vectors: Dict[str, np.ndarray] = {}
        self._selector_config_path = os.path.join(DATA_DIR, "selector_config.json")
        self._selector_config_mtime: float = 0.0

    def _reload_selector_config(self) -> None:
        """Hot-reloads selector_config.json if updated via the Server Dashboard API."""
        if not os.path.exists(self._selector_config_path):
            return
        try:
            mtime = os.path.getmtime(self._selector_config_path)
            if mtime <= self._selector_config_mtime:
                return
            with open(self._selector_config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                self.selector.update_config(
                    mode=cfg.get("selection_mode"),
                    weights=cfg.get("weights"),
                    ucb_beta=cfg.get("ucb_beta"),
                    repeat_penalty_gamma=cfg.get("repeat_penalty_gamma"),
                    num_anchors=cfg.get("num_anchors"),
                    clients_per_round=cfg.get("clients_per_round") if cfg.get("use_fixed_k") else None,
                    selection_fraction=cfg.get("selection_fraction"),
                    min_clients_per_round=cfg.get("min_clients_per_round"),
                    anchor_min_quality=cfg.get("anchor_min_quality"),
                )
                self._selector_config_mtime = mtime
                logging.info(
                    f"Hot-reloaded selector_config.json [mode={self.selector.mode}, "
                    f"fraction={self.selector.selection_fraction:.2f}, "
                    f"min_K={self.selector.min_clients_per_round}, anchors={self.selector.num_anchors}]"
                )
        except Exception as e:
            logging.warning(f"Failed to hot-reload selector_config.json: {e}")

    def initialize_parameters(self, client_manager: fl.server.client_manager.ClientManager) -> Optional[Parameters]:
        """Restores the latest valid persisted global checkpoint if available; otherwise starts fresh."""
        restored_arrays, meta = self.model_store.load_version(allow_fallback_to_previous=True)
        if restored_arrays is not None and meta is not None:
            self.global_adapter_weights = fl.common.ndarrays_to_parameters(restored_arrays)
            self.global_lora_vector = _flatten_ndarrays(restored_arrays)
            self.current_model_version = int(meta["version"])
            self.current_model_hash = str(meta["sha256"])
            self.expected_tensor_shapes = [list(a.shape) for a in restored_arrays]
            msg = (
                f"Restored global model v{self.current_model_version} "
                f"(round={meta.get('round_num')}, sha256={self.current_model_hash[:12]}...)"
            )
            logging.info(msg)
            self.registry.log_event("MODEL_RESTORED", msg)
            return self.global_adapter_weights

        self.registry.log_event(
            "STRATEGY_INIT",
            (
                f"FLoRAStrategy initialized [mode={self.selector.mode}, "
                f"fraction={self.selector.selection_fraction:.2f}, min_K={self.selector.min_clients_per_round}, "
                f"anchors={self.selector.num_anchors}]. No prior checkpoint found; waiting for Round 1."
            ),
        )
        return None

    def _probe_client_properties(self, proxy: ClientProxy, server_round: int) -> Dict[str, Any]:
        """Requests privacy-safe TA-CSFedAvg++ properties from one connected client."""
        try:
            res = proxy.get_properties(
                ins=GetPropertiesIns(config={"server_round": server_round}),
                timeout=self.properties_timeout,
            )
            if res is not None and res.status.code == Code.OK and res.properties:
                return dict(res.properties)
        except Exception as e:
            logging.debug(f"Property probe fallback for {proxy.cid}: {e}")
        return {}

    def _merge_profile(self, logical_id: str, incoming: Dict[str, Any]) -> Dict[str, Any]:
        """Merges freshly probed/reported privacy-safe fields into cached profile."""
        cached = dict(self.client_profiles.get(logical_id, {}))
        if incoming:
            for key in ("novelty_score", "quality_score", "local_loss", "num_samples", "train_loss"):
                if key in incoming:
                    cached[key] = incoming[key]
            if "class_counts_json" in incoming:
                cached["class_counts"] = _parse_class_counts(incoming["class_counts_json"])
            elif "class_counts" in incoming:
                cached["class_counts"] = _parse_class_counts(incoming["class_counts"])
        cached.setdefault("novelty_score", 0.5)
        cached.setdefault("quality_score", 0.5)
        cached.setdefault("local_loss", 0.0)
        cached.setdefault("num_samples", 0)
        cached.setdefault("class_counts", {})
        self.client_profiles[logical_id] = cached
        return cached

    def configure_fit(
        self,
        server_round: int,
        parameters: Parameters,
        client_manager: fl.server.client_manager.ClientManager,
    ) -> List[Tuple[ClientProxy, FitIns]]:
        """
        Probes all available clients for privacy-safe scalars, runs TA-CSFedAvg++
        client selection (or configured baseline mode), logs full scores to SQLite,
        and dispatches FitIns only to selected clients.
        """
        self.round_start_times[server_round] = time.time()
        self._reload_selector_config()

        available = client_manager.num_available()
        if available < self.min_available_clients and hasattr(client_manager, "wait_for"):
            logging.info(
                f"Round {server_round}: Waiting for {self.min_available_clients} clients "
                f"(currently {available} connected)..."
            )
            try:
                client_manager.wait_for(self.min_available_clients, timeout=60)
            except TypeError:
                client_manager.wait_for(self.min_available_clients)
            available = client_manager.num_available()
        if available < self.min_available_clients:
            logging.warning(
                f"Round {server_round}: Insufficient clients available "
                f"({available} < {self.min_available_clients})"
            )
            return []

        # Fetch all available client proxies so the selector can evaluate the whole pool
        try:
            all_proxies = list(client_manager.all().values())
        except Exception:
            all_proxies = client_manager.sample(
                num_clients=available,
                min_num_clients=self.min_fit_clients,
            )

        if not all_proxies:
            return []

        # Step 1: Probe privacy-safe metrics from every available client (deduplicated by logical_id)
        proxy_by_logical: Dict[str, ClientProxy] = {}
        candidates: List[ClientCandidate] = []

        for proxy in all_proxies:
            props = self._probe_client_properties(proxy, server_round)
            logical_id = str(props.get("client_id") or self.cid_to_logical.get(proxy.cid) or proxy.cid)
            if logical_id in proxy_by_logical:
                # Skip duplicate connection representing an already-queued organization
                logging.debug(f"Skipping duplicate proxy {proxy.cid} for logical client '{logical_id}'.")
                continue
            self.cid_to_logical[proxy.cid] = logical_id
            proxy_by_logical[logical_id] = proxy

            profile = self._merge_profile(logical_id, props)

            # Register client in SQLite using readable logical_id
            self.registry.register_or_update_client(
                client_id=logical_id,
                org_name=logical_id if logical_id.startswith(("Org-", "org-")) else f"Org-{logical_id[:16]}",
                ip_address="masked",
            )

            # Compute alignment & divergence using latest cached LoRA vector vs global reference
            last_vec = self.client_last_vectors.get(logical_id)
            align, div = compute_cosine_and_divergence(last_vec, self.global_delta_vector)
            if align is None and last_vec is not None and self.global_lora_vector is not None:
                align, div = compute_cosine_and_divergence(last_vec, self.global_lora_vector)

            candidates.append(
                ClientCandidate(
                    client_id=logical_id,
                    novelty_score=float(profile.get("novelty_score", 0.5)),
                    quality_score=float(profile.get("quality_score", 0.5)),
                    local_loss=float(profile.get("local_loss", 0.0)),
                    num_samples=int(profile.get("num_samples", 0)),
                    class_counts=dict(profile.get("class_counts", {})),
                    cosine_alignment=align,
                    lora_divergence=div,
                )
            )

        # Step 2: Recalculate dynamic participation count for currently available eligible clients
        target_k = self.selector.resolve_clients_per_round(len(candidates))
        if target_k < self.selector.min_clients_per_round:
            logging.warning(
                f"Round {server_round}: Only {len(candidates)} eligible client(s) available "
                f"(< min_clients_per_round={self.selector.min_clients_per_round}); safely using all {target_k}."
            )

        # Run TA-CSFedAvg++ (or configured baseline)
        stats = self.registry.get_client_selection_stats()
        hunters, anchors, score_records = self.selector.select_clients(
            round_num=server_round,
            candidates=candidates,
            k=target_k,
            stats=stats,
            global_lora_vector=self.global_delta_vector,
        )

        # Step 3: Persist full score table (including skipped clients + reasons!)
        self.registry.record_selection_scores(server_round, [s.to_dict() for s in score_records])

        selected_ids = hunters + anchors
        role_map = {s.client_id: s.role for s in score_records}
        logging.info(
            f"Round {server_round} [{self.selector.mode}]: "
            f"selected {len(selected_ids)}/{len(candidates)} "
            f"(hunters={hunters}, anchors={anchors})"
        )

        fit_params = self.global_adapter_weights if self.global_adapter_weights is not None else parameters
        fit_instructions: List[Tuple[ClientProxy, FitIns]] = []
        for logical_id in selected_ids:
            proxy = proxy_by_logical[logical_id]
            cfg: Dict[str, Scalar] = {
                "server_round": server_round,
                "role": role_map.get(logical_id, "hunter"),
                "selection_mode": self.selector.mode,
                "model_version": int(self.current_model_version),
                "model_sha256": str(self.current_model_hash or ""),
            }
            fit_instructions.append((proxy, FitIns(fit_params, cfg)))

        self.registry.log_event(
            "ROUND_CONFIGURED",
            f"Round {server_round}: Configured fit for {len(fit_instructions)}/{len(candidates)} clients [{self.selector.mode}].",
        )
        return fit_instructions

    def aggregate_fit(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, FitRes]],
        failures: List[Union[Tuple[ClientProxy, FitRes], BaseException]],
    ) -> Tuple[Optional[Parameters], Dict[str, Scalar]]:
        """
        Aggregates valid LoRA parameter matrices from reporting clients, updates
        per-client LoRA delta/alignment caches, logs real loss & contributions,
        and guards against NaN/Inf updates.
        """
        if not results:
            self.registry.log_event("ROUND_FAILED", f"Round {server_round}: No client results received.", level="WARNING")
            return None, {}

        start_time = self.round_start_times.get(server_round, time.time())
        duration_ms = (time.time() - start_time) * 1000.0

        prev_global_vec = self.global_lora_vector
        total_samples = 0
        client_weights: List[Tuple[List[np.ndarray], int]] = []
        losses_for_avg: List[Tuple[float, int]] = []
        skipped_bad = 0

        for client_proxy, fit_res in results:
            metrics = dict(fit_res.metrics or {})
            logical_id = str(
                metrics.get("client_id")
                or self.cid_to_logical.get(client_proxy.cid)
                or client_proxy.cid
            )
            self.cid_to_logical[client_proxy.cid] = logical_id

            # Ensure client exists in registry even if configure_fit was bypassed in direct tests
            self.registry.register_or_update_client(
                client_id=logical_id,
                org_name=logical_id if logical_id.startswith(("Org-", "org-")) else f"Org-{logical_id[:16]}",
                ip_address="masked",
            )

            ndarrays = fl.common.parameters_to_ndarrays(fit_res.parameters)
            flat_vec = _flatten_ndarrays(ndarrays)

            # Guard against NaN/Inf poisoned or corrupted parameter updates
            if ndarrays and flat_vec is None:
                skipped_bad += 1
                logging.warning(f"Round {server_round}: Dropping invalid (NaN/Inf) update from '{logical_id}'.")
                self.registry.log_event(
                    "UPDATE_DROPPED",
                    f"Round {server_round}: Dropped NaN/Inf LoRA update from {logical_id}.",
                    level="WARNING",
                )
                continue

            # Guard against tensor count/shape mismatches
            update_shapes = [list(np.asarray(w).shape) for w in ndarrays]
            ref_shapes = self.expected_tensor_shapes or (
                [list(np.asarray(w).shape) for w in client_weights[0][0]] if client_weights else None
            )
            if ref_shapes is not None and update_shapes != ref_shapes:
                skipped_bad += 1
                logging.warning(f"Round {server_round}: Dropping shape-mismatched update from '{logical_id}'.")
                self.registry.log_event(
                    "UPDATE_DROPPED",
                    f"Round {server_round}: Dropped shape-mismatched LoRA update from {logical_id}.",
                    level="WARNING",
                )
                continue

            num_samples = max(0, int(fit_res.num_examples))
            weight_samples = num_samples if num_samples > 0 else 1

            # Cache client update delta relative to previous global vector (or raw flat vector on Round 1)
            if flat_vec is not None:
                if prev_global_vec is not None and flat_vec.shape == prev_global_vec.shape:
                    delta_vec = flat_vec - prev_global_vec
                else:
                    delta_vec = flat_vec
                self.client_last_vectors[logical_id] = delta_vec
                norm_delta = float(np.linalg.norm(delta_vec))
            else:
                norm_delta = 0.0

            # Refresh privacy-safe profile from FitRes.metrics
            self._merge_profile(logical_id, metrics)

            # Track real loss for rounds table
            reported_loss = metrics.get("train_loss", metrics.get("local_loss"))
            if reported_loss is not None:
                try:
                    loss_val = float(reported_loss)
                    if np.isfinite(loss_val):
                        losses_for_avg.append((loss_val, weight_samples))
                except (TypeError, ValueError):
                    pass

            self.registry.record_contribution(
                round_num=server_round,
                client_id=logical_id,
                num_samples=num_samples,
                weight_norm_delta=norm_delta,
            )
            client_weights.append((ndarrays, weight_samples))
            total_samples += weight_samples

        if not client_weights:
            self.registry.log_event(
                "ROUND_FAILED",
                f"Round {server_round}: All {len(results)} client updates were invalid.",
                level="ERROR",
            )
            return self.global_adapter_weights, {"num_clients": 0, "skipped_bad": skipped_bad}

        # Weighted aggregation across valid client LoRA matrices
        aggregated_ndarrays = [np.zeros_like(w, dtype=np.float32) for w in client_weights[0][0]]
        for ndarrays, samples in client_weights:
            factor = float(samples) / float(total_samples)
            for i, layer in enumerate(ndarrays):
                aggregated_ndarrays[i] += np.asarray(layer, dtype=np.float32) * factor

        self.global_adapter_weights = fl.common.ndarrays_to_parameters(aggregated_ndarrays)
        self.expected_tensor_shapes = [list(a.shape) for a in aggregated_ndarrays]
        new_global_vec = _flatten_ndarrays(aggregated_ndarrays)
        if new_global_vec is not None:
            if prev_global_vec is not None and new_global_vec.shape == prev_global_vec.shape:
                self.global_delta_vector = new_global_vec - prev_global_vec
            else:
                self.global_delta_vector = new_global_vec
            self.global_lora_vector = new_global_vec

        if losses_for_avg:
            loss_weight_sum = sum(w for _, w in losses_for_avg)
            avg_loss = sum(l * w for l, w in losses_for_avg) / max(1, loss_weight_sum)
        else:
            avg_loss = 0.0

        # Persist and version the aggregated global checkpoint atomically
        saved_meta = self.model_store.save_version(
            ndarrays=aggregated_ndarrays,
            round_num=server_round,
            num_clients=len(client_weights),
            total_samples=total_samples,
            global_loss=round(float(avg_loss), 4),
            selection_mode=self.selector.mode,
            extra_metadata={"skipped_bad": skipped_bad},
        )
        self.current_model_version = int(saved_meta["version"])
        self.current_model_hash = str(saved_meta["sha256"])

        self.registry.record_round_completion(
            round_num=server_round,
            num_clients=len(client_weights),
            duration_ms=duration_ms,
            global_loss=round(float(avg_loss), 4),
        )

        return self.global_adapter_weights, {
            "num_clients": len(client_weights),
            "total_samples": total_samples,
            "global_loss": round(float(avg_loss), 4),
            "skipped_bad": skipped_bad,
            "selection_mode": self.selector.mode,
            "model_version": int(self.current_model_version),
            "model_sha256": str(self.current_model_hash),
        }

    def configure_evaluate(
        self, server_round: int, parameters: Parameters, client_manager: fl.server.client_manager.ClientManager
    ) -> List[Tuple[ClientProxy, EvaluateIns]]:
        """Dispatches global LoRA parameters to available clients for local evaluation."""
        if parameters is None:
            return []
        proxies = list(client_manager.all().values())
        if not proxies:
            return []
        cfg: Dict[str, Scalar] = {
            "server_round": server_round,
            "model_version": int(self.current_model_version),
        }
        return [(proxy, EvaluateIns(parameters, cfg)) for proxy in proxies]

    def aggregate_evaluate(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, EvaluateRes]],
        failures: List[Union[Tuple[ClientProxy, EvaluateRes], BaseException]],
    ) -> Tuple[Optional[float], Dict[str, Scalar]]:
        """Aggregates weighted evaluation loss across reporting clients."""
        if not results:
            return None, {}
        weighted_loss = 0.0
        total_examples = 0
        for _, eval_res in results:
            loss_val = float(eval_res.loss)
            if not np.isfinite(loss_val):
                continue
            weight = max(1, int(eval_res.num_examples))
            weighted_loss += loss_val * weight
            total_examples += weight
        if total_examples == 0:
            return None, {}
        avg_loss = round(weighted_loss / total_examples, 4)
        self.registry.log_event(
            "ROUND_EVALUATED",
            f"Round {server_round}: Global eval_loss={avg_loss:.4f} across {len(results)} client(s).",
        )
        return float(avg_loss), {
            "num_eval_clients": len(results),
            "total_eval_samples": total_examples,
            "eval_loss": float(avg_loss),
        }

    def evaluate(self, server_round: int, parameters: Parameters) -> Optional[Tuple[float, Dict[str, Scalar]]]:
        return None
