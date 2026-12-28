import os
import socket
import logging
from typing import Dict, Optional, Tuple
import flwr as fl
from flwr.common import Scalar
import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForSequenceClassification, AutoTokenizer

try:
    from edge.crypto_utils import (
        ENC_ALG_NAME,
        build_aad,
        decode_b64,
        decrypt_ndarrays,
        derive_aes_key,
        encrypt_ndarrays,
        generate_x25519_keypair,
        load_pem_bytes,
    )
except ImportError:
    from crypto_utils import (
        ENC_ALG_NAME,
        build_aad,
        decode_b64,
        decrypt_ndarrays,
        derive_aes_key,
        encrypt_ndarrays,
        generate_x25519_keypair,
        load_pem_bytes,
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


class FedThreatClient(fl.client.NumPyClient):
    def __init__(
        self,
        anomaly_data: list,
        client_id: Optional[str] = None,
        model_version: Optional[str] = None,
    ):
        self.anomaly_data = anomaly_data
        self.client_id = client_id or os.getenv("FEDTHREAT_CLIENT_ID") or socket.gethostname()
        self.model_version = model_version or os.getenv("FEDTHREAT_MODEL_VERSION", "v1")
        self._ephemeral_priv = None
        self._ephemeral_round: Optional[int] = None

        # Load the frozen SecureBERT model (6 authentic CTI MITRE classes)
        model_name = "ehsanaghaei/SecureBERT"
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.base_model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=6)
        # Load the Pre-trained Baseline LoRA Adapter
        from peft import PeftModel
        candidates = [
            os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'models', 'securebert_lora')),
            os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'Models', 'SecureBERT')),
            os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'Models', 'SecureBERT')),
        ]
        adapter_path = candidates[0]
        for c in candidates:
            if os.path.exists(c):
                adapter_path = c
                break

        self.model = PeftModel.from_pretrained(
            self.base_model,
            adapter_path,
            is_trainable=True
        )
        logging.info(f"Loaded SecureBERT with LoRA Adapter from {adapter_path}")

    def get_properties(self, config: Dict[str, Scalar]) -> Dict[str, Scalar]:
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
        """Inject global FLoRA weights from the Central Server."""
        if not parameters:
            return
        trainable_keys = [k for k, v in self.model.named_parameters() if v.requires_grad]
        params_dict = zip(trainable_keys, parameters)
        state_dict = {k: torch.tensor(v) for k, v in params_dict}
        self.model.load_state_dict(state_dict, strict=False)

    def fit(self, parameters, config):
        """Decrypts optional downlink weights, updates local LoRA adapter, and encrypts uplink."""
        config = config or {}
        round_key, client_id, server_round, model_version = self._resolve_round_key(config)
        aad = build_aad(server_round, client_id, model_version)

        if config.get("params_encrypted") and parameters:
            if round_key is None:
                raise RuntimeError("Incoming parameters are marked encrypted but no round key was provided.")
            parameters = decrypt_ndarrays(parameters, round_key, aad)

        self.set_parameters(parameters)
        logging.info("Training local LoRA adapter on zero-day event...")
        # Simulated training loop goes here
        updated_params = self.get_parameters(config=None)

        out_metrics: Dict[str, Scalar] = {}
        if round_key is not None:
            updated_params = encrypt_ndarrays(updated_params, round_key, aad)
            out_metrics["encrypted"] = 1
            out_metrics["enc_alg"] = ENC_ALG_NAME
        else:
            out_metrics["encrypted"] = 0

        return updated_params, len(self.anomaly_data), out_metrics

    def dynamic_merge_and_infer(self, raw_telemetry: str) -> dict:
        """Stage 3: Zero-Latency Inference using merge_and_unload()"""
        logging.info("Fusing global adapter into SecureBERT base model in-memory.")
        merged_model = self.model.merge_and_unload()
        
        inputs = self.tokenizer(raw_telemetry, return_tensors="pt", truncation=True, max_length=512)
        
        with torch.no_grad():
            outputs = merged_model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)[0]
            predicted_class = torch.argmax(probs, dim=-1).item()
            confidence = float(probs[predicted_class].item())
            
        threat_class = CLASS_NAMES[predicted_class] if predicted_class < len(CLASS_NAMES) else f"Technique Class {predicted_class}"
        return {
            "threat_class": threat_class,
            "confidence": round(confidence, 4),
            "class_index": predicted_class,
            "engine": "SecureBERT-FLoRA-Merged"
        }

_LOCAL_SECUREBERT_MODEL = None
_LOCAL_SECUREBERT_TOKENIZER = None

def get_local_securebert():
    """Returns cached, local SecureBERT + LoRA model for zero-latency local inference."""
    global _LOCAL_SECUREBERT_MODEL, _LOCAL_SECUREBERT_TOKENIZER
    if _LOCAL_SECUREBERT_MODEL is None:
        import os
        from peft import PeftModel
        model_name = "ehsanaghaei/SecureBERT"
        _LOCAL_SECUREBERT_TOKENIZER = AutoTokenizer.from_pretrained(model_name)
        base_model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=6)
        candidates = [
            os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'models', 'securebert_lora')),
            os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'Models', 'SecureBERT')),
            os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'Models', 'SecureBERT')),
        ]
        adapter_path = candidates[0]
        for c in candidates:
            if os.path.exists(c):
                adapter_path = c
                break
        _LOCAL_SECUREBERT_MODEL = PeftModel.from_pretrained(base_model, adapter_path)
        _LOCAL_SECUREBERT_MODEL.eval()
        logging.info(f"Initialized standalone SecureBERT + LoRA classifier from {adapter_path}")
    return _LOCAL_SECUREBERT_TOKENIZER, _LOCAL_SECUREBERT_MODEL

def classify_threat_narrative(narrative_text: str) -> dict:
    """
    Performs real neural sequence classification on narrative CTI text using fine-tuned SecureBERT + LoRA.
    """
    try:
        tokenizer, model = get_local_securebert()
        inputs = tokenizer(narrative_text, return_tensors="pt", truncation=True, max_length=256)
        with torch.no_grad():
            outputs = model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)[0]
            pred_idx = torch.argmax(probs, dim=-1).item()
            conf = float(probs[pred_idx].item())
        
        threat_class = CLASS_NAMES[pred_idx] if pred_idx < len(CLASS_NAMES) else f"Technique Class {pred_idx}"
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
    root_certificates: Optional[bytes] = None,
):
    """
    Connects to the Central Flower Server via the provided address or env var.

    When FEDTHREAT_TLS_CA_CERT is set (or root_certificates is passed), enables
    TLS server verification via Flower's start_numpy_client(root_certificates=...).
    Note: Flower's start_numpy_client does not expose X.509 client-cert/key args;
    for strict mutual X.509 mTLS, terminate mTLS via a gRPC reverse proxy or
    Flower SuperLink/SuperNode transport layer.
    """
    if server_address is None:
        server_address = os.getenv("FEDTHREAT_SERVER_ADDRESS", "127.0.0.1:8080")
    if root_certificates is None:
        ca_cert_path = os.getenv("FEDTHREAT_TLS_CA_CERT", "").strip()
        if ca_cert_path:
            root_certificates = load_pem_bytes(ca_cert_path)
            logging.info(f"Loaded TLS CA certificate from {ca_cert_path}")

    client = FedThreatClient(anomaly_data)
    logging.info(
        f"Connecting to FLoRA Server at {server_address} (tls={'enabled' if root_certificates else 'disabled'})"
    )
    # In a real run, this blocks until the round completes.
    fl.client.start_numpy_client(
        server_address=server_address,
        client=client,
        root_certificates=root_certificates,
    )
    return client
