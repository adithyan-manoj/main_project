import os
import logging
from typing import Any, Dict, List, Optional, Tuple

import flwr as fl
from flwr.common import Scalar
import torch
from peft import PeftModel
from safetensors import safe_open
from transformers import AutoModelForSequenceClassification, AutoTokenizer

try:
    from client.edge.crypto_utils import decode_b64, derive_aes_key, generate_x25519_keypair
    from client.edge.model_sync import LocalModelManager
    from client.edge.threat_metrics import (
        build_privacy_safe_metrics,
        compute_correlator_quality,
        compute_entropy_novelty,
        compute_model_signals,
    )
except ImportError:
    try:
        from edge.crypto_utils import decode_b64, derive_aes_key, generate_x25519_keypair
        from edge.model_sync import LocalModelManager
        from edge.threat_metrics import (
            build_privacy_safe_metrics,
            compute_correlator_quality,
            compute_entropy_novelty,
            compute_model_signals,
        )
    except ImportError:
        from crypto_utils import decode_b64, derive_aes_key, generate_x25519_keypair
        from model_sync import LocalModelManager
        from threat_metrics import (
            build_privacy_safe_metrics,
            compute_correlator_quality,
            compute_entropy_novelty,
            compute_model_signals,
        )

logging.basicConfig(level=logging.INFO)

# Master MITRE CTI Classes trained on authentic CTI reports (Phase 3)
CLASS_NAMES = [
    "Benign / Defensive Operations",               # Class 0
    "T1498: Denial of Service & Impact",            # Class 1
    "T1110: Brute Force & Credential Access",       # Class 2
    "T1059: Command and Scripting Interpreter",     # Class 3
    "T1190: Exploit Public-Facing Application",      # Class 4
    "T1098: Account Manipulation & Priv Escalation" # Class 5
]

CLASS_LABELS_6: Dict[int, str] = {idx: name for idx, name in enumerate(CLASS_NAMES)}
CLASS_LABELS_2: Dict[int, str] = {
    0: "Benign / Defensive Operations",
    1: "Malicious Threat",
}

_SECUREBERT_MODEL_NAME = "ehsanaghaei/SecureBERT"


def _resolve_adapter_path() -> str:
    """Returns the first existing local LoRA adapter directory, or the default candidate."""
    candidates = [
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "models", "securebert_lora")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "Models", "SecureBERT")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "Models", "SecureBERT")),
    ]
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return candidates[0]


def _detect_num_labels(adapter_path: str, default: int = 6) -> int:
    """Auto-detects classifier head label count from a saved LoRA safetensors checkpoint."""
    safetensors_file = os.path.join(adapter_path, "adapter_model.safetensors")
    if os.path.exists(safetensors_file):
        with safe_open(safetensors_file, framework="pt") as f:
            for key in f.keys():
                if "out_proj.weight" in key:
                    return int(f.get_tensor(key).shape[0])
    return default


def _load_securebert_base(model_name: str, num_labels: int):
    """Loads SecureBERT base model with dynamic HF kernel fetching disabled."""
    try:
        base_model = AutoModelForSequenceClassification.from_pretrained(
            model_name,
            num_labels=num_labels,
            use_kernels=False,
        )
    except TypeError:
        base_model = AutoModelForSequenceClassification.from_pretrained(
            model_name,
            num_labels=num_labels,
        )
    if hasattr(base_model, "use_kernels"):
        base_model.use_kernels = False
    return base_model


def select_device(device: Optional[str] = None) -> str:
    """Selects an explicit compute device or falls back to cuda -> mps -> cpu."""
    if device:
        return str(device)
    if torch.cuda.is_available():
        return "cuda"
    if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
        return "mps"
    return "cpu"


class FedThreatClient(fl.client.NumPyClient):
    """
    Edge Sentinel Federated Learning Client (SecureBERT + LoRA).

    Reports privacy-safe TA-CSFedAvg++ metrics via both get_properties()
    and FitRes.metrics (zero raw logs, IPs, hostnames, or text ever sent),
    and executes real local LoRA fine-tuning inside fit().
    """

    def __init__(
        self,
        anomaly_data: list,
        client_id: Optional[str] = None,
        correlator_incidents: Optional[List[Dict[str, Any]]] = None,
        anomaly_ratio: float = 1.0,
        local_epochs: int = 1,
        batch_size: int = 4,
        learning_rate: float = 2e-4,
        max_length: int = 128,
        device: Optional[str] = None,
        target_samples: int = 50,
        global_sync_dir: Optional[str] = None,
        auto_load_latest_global: bool = True,
    ):
        self.anomaly_data = list(anomaly_data or [])
        self.client_id = client_id or os.getenv("FEDTHREAT_CLIENT_ID", "edge-node-local")
        self.correlator_incidents = list(correlator_incidents or [])
        self.anomaly_ratio = float(anomaly_ratio)
        self.local_epochs = max(1, int(local_epochs))
        self.batch_size = max(1, int(batch_size))
        self.learning_rate = float(learning_rate)
        self.max_length = max(16, int(max_length))
        self.target_samples = max(1, int(target_samples))
        self.device = select_device(device)
        self.model_manager = LocalModelManager(sync_dir=global_sync_dir)
        self.model_version: int = 0
        self.model_sha256: str = ""
        self._ephemeral_priv: Optional[Any] = None
        self._ephemeral_round: Optional[int] = None

        adapter_path = _resolve_adapter_path()
        num_labels = _detect_num_labels(adapter_path)

        self.num_labels = num_labels
        self.id2label = CLASS_LABELS_6 if num_labels == 6 else CLASS_LABELS_2

        # Load frozen SecureBERT base model matching the adapter's class count.
        # Disable transformers v5 dynamic HF kernel fetching so train()/eval() works cleanly offline on Windows.
        self.tokenizer = AutoTokenizer.from_pretrained(_SECUREBERT_MODEL_NAME)
        self.base_model = _load_securebert_base(_SECUREBERT_MODEL_NAME, num_labels)

        self.model = PeftModel.from_pretrained(
            self.base_model,
            adapter_path,
            is_trainable=True,
        )
        self.model.to(self.device)
        if auto_load_latest_global:
            self.apply_local_global_weights()
        logging.info(
            f"Loaded SecureBERT ({num_labels} classes) with LoRA Adapter from "
            f"{adapter_path} on device='{self.device}' (synced_global_v={self.model_version})"
        )

    def apply_local_global_weights(self) -> bool:
        """
        Loads locally cached verified global LoRA weights if present and shape-compatible.
        Returns True when synced global weights were applied.
        """
        arrays, meta = self.model_manager.load_local_weights()
        if arrays is None or meta is None:
            return False
        expected_shapes = [list(v.shape) for _, v in self.model.named_parameters() if v.requires_grad]
        actual_shapes = [list(a.shape) for a in arrays]
        if expected_shapes != actual_shapes:
            logging.warning(
                f"[CLIENT {self.client_id}] Cached global model v{meta.get('version')} shapes do not match "
                f"local SecureBERT ({self.num_labels}-class); keeping local adapter."
            )
            return False
        self.set_parameters(arrays)
        self.model_version = int(meta.get("version", 0))
        self.model_sha256 = str(meta.get("sha256", ""))
        logging.info(
            f"[CLIENT {self.client_id}] Loaded synced global model v{self.model_version} "
            f"(sha256={self.model_sha256[:12]}...)"
        )
        return True

    def sync_global_model(
        self,
        server_api_url: Optional[str] = None,
        auth_token: Optional[str] = None,
        target_version: Optional[int] = None,
        timeout: float = 15.0,
        session: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Pulls the latest verified global model from the server and loads it if compatible."""
        res = self.model_manager.sync_from_server(
            server_api_url=server_api_url,
            client_id=self.client_id,
            auth_token=auth_token,
            target_version=target_version,
            timeout=timeout,
            session=session,
        )
        if res.get("status") in ("updated", "up_to_date"):
            self.apply_local_global_weights()
        return res

    def _prepare_ephemeral_ecdh(self, config: Dict[str, Scalar]) -> Dict[str, Scalar]:
        """
        Generates a fresh ephemeral X25519 keypair per round and returns the
        public key plus logical client identity for cohort-scoped key derivation.
        """
        priv_key, pub_b64 = generate_x25519_keypair()
        self._ephemeral_priv = priv_key
        raw_round = config.get("server_round")
        self._ephemeral_round = int(raw_round) if raw_round is not None else None
        return {
            "client_id": self.client_id,
            "ecdh_pub_b64": pub_b64,
            "model_version": self.model_version,
        }

    def _resolve_round_key(self, config: Dict[str, Scalar]) -> Tuple[Optional[bytes], str, int, str]:
        """
        Derives (Option B: X25519 ECDH) or decodes (Option A: round_key_b64) the
        per-round AES-256-GCM key, and clears any stored ephemeral private key.
        """
        server_round = int(config.get("server_round", 0))
        client_id = str(config.get("client_id") or self.client_id)
        model_version = str(config.get("model_version") or self.model_version)

        server_pub_b64 = config.get("server_ecdh_pub_b64")
        if isinstance(server_pub_b64, str) and server_pub_b64:
            if self._ephemeral_priv is None:
                raise RuntimeError(
                    "Received server_ecdh_pub_b64 without an active client ephemeral X25519 keypair."
                )
            priv = self._ephemeral_priv
            self._ephemeral_priv = None
            self._ephemeral_round = None
            key = derive_aes_key(priv, server_pub_b64, server_round, client_id=client_id)
            return key, client_id, server_round, model_version

        round_key_b64 = config.get("round_key_b64")
        if isinstance(round_key_b64, str) and round_key_b64:
            self._ephemeral_priv = None
            self._ephemeral_round = None
            return decode_b64(round_key_b64), client_id, server_round, model_version

        return None, client_id, server_round, model_version

    def get_parameters(self, config):
        """Extract only the trainable LoRA parameters."""
        return [val.detach().cpu().numpy() for _, val in self.model.named_parameters() if val.requires_grad]

    def set_parameters(self, parameters):
        """Inject global FLoRA weights received from the central server."""
        if not parameters:
            return
        trainable_keys = [k for k, v in self.model.named_parameters() if v.requires_grad]
        if len(trainable_keys) != len(parameters):
            raise ValueError(
                f"Parameter count mismatch: expected {len(trainable_keys)}, got {len(parameters)}"
            )
        params_dict = zip(trainable_keys, parameters)
        state_dict = {
            k: torch.as_tensor(v, dtype=torch.float32, device=self.device)
            for k, v in params_dict
        }
        self.model.load_state_dict(state_dict, strict=False)

    def _compute_local_metrics(
        self,
        train_loss: Optional[float] = None,
        trained: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Computes privacy-safe TA-CSFedAvg++ metrics from local data & correlator state."""
        model_sig = compute_model_signals(
            model=self.model,
            tokenizer=self.tokenizer,
            samples=self.anomaly_data,
            device=self.device,
            max_length=self.max_length,
            batch_size=self.batch_size,
            num_labels=self.num_labels,
        )
        novelty_score = compute_entropy_novelty(
            probabilities=model_sig["probabilities"],
            anomaly_ratio=self.anomaly_ratio,
        )
        qual = compute_correlator_quality(
            incidents=self.correlator_incidents,
            num_samples=model_sig["num_samples"],
            target_samples=self.target_samples,
        )
        return build_privacy_safe_metrics(
            client_id=self.client_id,
            novelty_score=novelty_score,
            quality_score=qual["quality_score"],
            local_loss=model_sig["local_loss"],
            num_samples=model_sig["num_samples"],
            class_counts=model_sig["class_counts"],
            anomaly_ratio=self.anomaly_ratio,
            campaign_rate=qual["campaign_rate"],
            sensor_confidence=qual["sensor_confidence"],
            num_labels=self.num_labels,
            train_loss=train_loss,
            trained=trained,
        )

    def get_properties(self, config):
        """
        Reports privacy-safe TA-CSFedAvg++ client selection signals BEFORE
        uploading full LoRA weight updates. Zero raw telemetry leaves the edge.
        """
        metrics = self._compute_local_metrics(trained=0)
        logging.info(
            f"[CLIENT {self.client_id}] Reported properties: "
            f"N={metrics['novelty_score']:.3f}, Q={metrics['quality_score']:.3f}, "
            f"loss={metrics['local_loss']:.3f}, n={metrics['num_samples']}"
        )
        return metrics

    def _run_local_lora_training(self, epochs: int, batch_size: int, lr: float) -> Optional[float]:
        """Executes real local LoRA fine-tuning using AdamW (memory-safe for 4 GB VRAM)."""
        texts: List[str] = []
        labels: List[int] = []
        for item in self.anomaly_data:
            if not isinstance(item, dict):
                continue
            txt = str(item.get("text", "")).strip()
            if not txt:
                continue
            try:
                lbl = int(item.get("label", 0))
            except (TypeError, ValueError):
                lbl = 0
            lbl = max(0, min(self.num_labels - 1, lbl))
            texts.append(txt)
            labels.append(lbl)

        if not texts:
            return None

        trainable_params = [p for p in self.model.parameters() if p.requires_grad]
        optimizer = torch.optim.AdamW(trainable_params, lr=lr)
        criterion = torch.nn.CrossEntropyLoss()

        self.model.train()
        total_loss = 0.0
        total_steps = 0

        for _ in range(max(1, int(epochs))):
            for start in range(0, len(texts), batch_size):
                batch_texts = texts[start : start + batch_size]
                batch_labels = torch.tensor(
                    labels[start : start + batch_size],
                    dtype=torch.long,
                    device=self.device,
                )
                encoded = self.tokenizer(
                    batch_texts,
                    padding=True,
                    truncation=True,
                    max_length=self.max_length,
                    return_tensors="pt",
                )
                encoded = {k: v.to(self.device) for k, v in encoded.items()}

                optimizer.zero_grad()
                outputs = self.model(**encoded)
                loss = criterion(outputs.logits, batch_labels)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(trainable_params, max_norm=1.0)
                optimizer.step()

                total_loss += float(loss.detach().cpu().item())
                total_steps += 1

        self.model.eval()
        return total_loss / max(1, total_steps)

    def fit(self, parameters, config):
        """
        1. Loads incoming global LoRA parameters.
        2. Measures pre-training global-model confusion (N_k, Q_k, local_loss, class_counts).
        3. Trains ONLY the LoRA adapter locally on private edge anomaly data.
        4. Returns updated LoRA weights + privacy-safe metrics (zero raw logs).
        """
        config = config or {}
        if parameters:
            self.set_parameters(parameters)
            incoming_ver = config.get("model_version")
            incoming_sha = str(config.get("model_sha256") or "") or None
            if incoming_ver is not None:
                try:
                    ver_int = int(incoming_ver)
                    if ver_int > 0:
                        self.model_manager.save_local_weights(
                            ndarrays=list(parameters),
                            version=ver_int,
                            round_num=int(config.get("server_round", 0)),
                            expected_sha256=None,
                            source="flower_fit",
                            extra={"server_sha256": incoming_sha} if incoming_sha else None,
                        )
                        self.model_version = ver_int
                        if incoming_sha:
                            self.model_sha256 = incoming_sha
                except Exception as exc:
                    logging.warning(f"[CLIENT {self.client_id}] Failed to cache incoming global model: {exc}")

        # Measure signals on the incoming global model BEFORE local adaptation
        pre_metrics = self._compute_local_metrics(trained=0)

        epochs = int(config.get("local_epochs", self.local_epochs))
        batch_size = int(config.get("batch_size", self.batch_size))
        lr = float(config.get("learning_rate", self.learning_rate))

        logging.info(
            f"[CLIENT {self.client_id}] Training local LoRA adapter "
            f"(n={pre_metrics['num_samples']}, epochs={epochs}, bs={batch_size}, device={self.device})..."
        )
        train_loss = self._run_local_lora_training(epochs=epochs, batch_size=batch_size, lr=lr)

        out_metrics = dict(pre_metrics)
        out_metrics["trained"] = 1 if train_loss is not None else 0
        if train_loss is not None:
            out_metrics["train_loss"] = round(float(train_loss), 4)

        return self.get_parameters(config=None), int(out_metrics["num_samples"]), out_metrics

    def evaluate(self, parameters, config):
        """Evaluates incoming global LoRA parameters on local edge data (privacy-safe scalars only)."""
        if parameters:
            self.set_parameters(parameters)
        metrics = self._compute_local_metrics(trained=0)
        return float(metrics["local_loss"]), int(metrics["num_samples"]), metrics

    def dynamic_merge_and_infer(self, raw_telemetry: str) -> dict:
        """Stage 3: Zero-Latency Inference without mutating LoRA adapters across FL rounds."""
        self.model.to(self.device)
        self.model.eval()

        inputs = self.tokenizer(
            raw_telemetry,
            return_tensors="pt",
            truncation=True,
            max_length=min(512, self.max_length),
        )
        inputs = {k: v.to(self.device) for k, v in inputs.items()}

        with torch.no_grad():
            outputs = self.model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)[0]
            predicted_class = torch.argmax(probs, dim=-1).item()
            confidence = float(probs[predicted_class].item())

        threat_class = self.id2label.get(predicted_class, f"Technique Class {predicted_class}")
        return {
            "threat_class": threat_class,
            "confidence": round(confidence, 4),
            "class_index": predicted_class,
            "engine": "SecureBERT-FLoRA-Merged"
        }

_LOCAL_SECUREBERT_MODEL = None
_LOCAL_SECUREBERT_TOKENIZER = None
_LOCAL_SECUREBERT_ID2LABEL: Dict[int, str] = CLASS_LABELS_6


def get_local_securebert():
    """Returns cached, local SecureBERT + LoRA model for zero-latency local inference."""
    global _LOCAL_SECUREBERT_MODEL, _LOCAL_SECUREBERT_TOKENIZER, _LOCAL_SECUREBERT_ID2LABEL
    if _LOCAL_SECUREBERT_MODEL is None:
        adapter_path = _resolve_adapter_path()
        num_labels = _detect_num_labels(adapter_path)
        _LOCAL_SECUREBERT_ID2LABEL = CLASS_LABELS_6 if num_labels == 6 else CLASS_LABELS_2
        _LOCAL_SECUREBERT_TOKENIZER = AutoTokenizer.from_pretrained(_SECUREBERT_MODEL_NAME)
        base_model = _load_securebert_base(_SECUREBERT_MODEL_NAME, num_labels)
        device = select_device()
        _LOCAL_SECUREBERT_MODEL = PeftModel.from_pretrained(base_model, adapter_path)
        _LOCAL_SECUREBERT_MODEL.to(device)
        _LOCAL_SECUREBERT_MODEL.eval()
        logging.info(f"Initialized standalone SecureBERT + LoRA classifier from {adapter_path} on '{device}'")
    return _LOCAL_SECUREBERT_TOKENIZER, _LOCAL_SECUREBERT_MODEL


def classify_threat_narrative(narrative_text: str) -> dict:
    """
    Performs real neural sequence classification on narrative CTI text using fine-tuned SecureBERT + LoRA.
    """
    try:
        tokenizer, model = get_local_securebert()
        device = next(model.parameters()).device
        inputs = tokenizer(narrative_text, return_tensors="pt", truncation=True, max_length=256)
        inputs = {k: v.to(device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)[0]
            pred_idx = torch.argmax(probs, dim=-1).item()
            conf = float(probs[pred_idx].item())

        threat_class = _LOCAL_SECUREBERT_ID2LABEL.get(pred_idx, f"Technique Class {pred_idx}")
        return {
            "threat_class": threat_class,
            "confidence": round(conf, 4),
            "class_index": pred_idx,
            "engine": "SecureBERT-LoRA-Neural"
        }
    except Exception as e:
        logging.warning(f"[SecureBERT Inference Warning] Local neural classification error: {e}")
        raise e


def trigger_federated_round(
    anomaly_data: list,
    server_address: str = None,
    client_id: Optional[str] = None,
    correlator_incidents: Optional[List[Dict[str, Any]]] = None,
    anomaly_ratio: float = 1.0,
):
    """Connects to the Colab/Central Flower Server via the provided address or env var."""
    if server_address is None:
        server_address = os.getenv("FEDTHREAT_SERVER_ADDRESS", "127.0.0.1:8080")
    client = FedThreatClient(
        anomaly_data=anomaly_data,
        client_id=client_id,
        correlator_incidents=correlator_incidents,
        anomaly_ratio=anomaly_ratio,
    )
    logging.info(f"Connecting to FLoRA Server at {server_address}")
    fl.client.start_client(server_address=server_address, client=client.to_client())
    return client
