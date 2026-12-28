"""
FedThreat: Privacy-Safe Edge Telemetry & Threat Metrics Extractor.

Computes the lightweight scalar signals reported to the Central Flower Server
for TA-CSFedAvg++ client selection:
  - Novelty (N_k)   : Mean normalized Shannon entropy of SecureBERT softmax probs
                      blended with Stage-1 XGBoost anomaly ratio.
  - Quality (Q_k)   : Multi-sensor campaign confirmation rate (from Stage-2
                      TemporalCorrelator) + sample sufficiency + sensor confidence.
  - Local Loss      : Cross-entropy loss of the current global model on local data.
  - Class Counts    : Integer counts per class (e.g., '{"0": 12, "5": 4}').

Privacy Guarantee:
  ZERO raw packets, IP addresses, hostnames, usernames, or incident narratives
  are ever placed in the returned metrics dictionary.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import torch


ALLOWED_METRIC_KEYS = frozenset({
    "client_id",
    "novelty_score",
    "quality_score",
    "local_loss",
    "num_samples",
    "anomaly_ratio",
    "campaign_rate",
    "sensor_confidence",
    "class_counts_json",
    "num_labels",
    "train_loss",
    "trained",
})

FORBIDDEN_KEY_SUBSTRINGS = (
    "ip",
    "host",
    "user",
    "text",
    "narrative",
    "payload",
    "packet",
    "command",
    "uri",
    "raw",
    "log",
    "email",
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _safe_float(value: Any, default: float = 0.0, lo: Optional[float] = None, hi: Optional[float] = None) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        num = default
    if not math.isfinite(num):
        num = default
    if lo is not None:
        num = max(lo, num)
    if hi is not None:
        num = min(hi, num)
    return num


def compute_entropy_novelty(
    probabilities: Sequence[Sequence[float]] | np.ndarray,
    anomaly_ratio: float = 0.0,
    entropy_weight: float = 0.7,
    eps: float = 1e-12,
) -> float:
    """
    Computes Novelty score N_k in [0, 1] from softmax probability vectors:
      H(p) = -(1 / ln C) * sum_c p_c ln(p_c + eps)
      N_k  = entropy_weight * mean(H) + (1 - entropy_weight) * anomaly_ratio
    """
    probs = np.asarray(probabilities, dtype=np.float64)
    if probs.size == 0:
        return _safe_float(anomaly_ratio, lo=0.0, hi=1.0)

    if probs.ndim == 1:
        probs = probs.reshape(1, -1)

    num_classes = probs.shape[1]
    if num_classes <= 1:
        mean_entropy = 0.0
    else:
        probs = np.clip(probs, 0.0, 1.0)
        row_sums = probs.sum(axis=1, keepdims=True)
        row_sums = np.where(row_sums > eps, row_sums, 1.0)
        probs = probs / row_sums

        entropies = -np.sum(probs * np.log(probs + eps), axis=1)
        mean_entropy = float(np.mean(entropies / math.log(num_classes)))

    a_ratio = _safe_float(anomaly_ratio, lo=0.0, hi=1.0)
    w_e = _safe_float(entropy_weight, default=0.7, lo=0.0, hi=1.0)
    return _safe_float(w_e * mean_entropy + (1.0 - w_e) * a_ratio, lo=0.0, hi=1.0)


def compute_correlator_quality(
    incident: Optional[Dict[str, Any]] = None,
    incidents: Optional[Sequence[Dict[str, Any]]] = None,
    num_samples: int = 0,
    target_samples: int = 50,
    default_sensor_confidence: float = 0.85,
) -> Dict[str, float]:
    """
    Computes Quality score Q_k in [0, 1] from Stage-2 TemporalCorrelator outputs:
      Q_k = 0.5 * campaign_rate + 0.3 * min(1, n_k / target_samples) + 0.2 * sensor_conf

    Returns a dict with 'quality_score', 'campaign_rate', and 'sensor_confidence'.
    """
    records: List[Dict[str, Any]] = []
    if incident is not None:
        records.append(incident)
    if incidents:
        records.extend(incidents)

    if records:
        campaign_hits = 0
        conf_values: List[float] = []
        for rec in records:
            is_camp = bool(rec.get("is_campaign", False))
            unique_sensors = rec.get("unique_sensors") or []
            if not is_camp and len(unique_sensors) >= 2:
                is_camp = True
            if is_camp:
                campaign_hits += 1

            # Pull sensor confidence from nested events if available
            events = rec.get("events") or []
            if events:
                for ev in events:
                    if isinstance(ev, dict) and "confidence" in ev:
                        conf_values.append(_safe_float(ev["confidence"], default=default_sensor_confidence, lo=0.0, hi=1.0))
            elif "confidence" in rec:
                conf_values.append(_safe_float(rec["confidence"], default=default_sensor_confidence, lo=0.0, hi=1.0))

        campaign_rate = campaign_hits / len(records)
        sensor_conf = float(np.mean(conf_values)) if conf_values else _safe_float(default_sensor_confidence, lo=0.0, hi=1.0)
    else:
        campaign_rate = 0.0
        sensor_conf = _safe_float(default_sensor_confidence, lo=0.0, hi=1.0)

    denom = max(1, int(target_samples))
    sample_factor = min(1.0, max(0, int(num_samples)) / denom)
    quality = _safe_float(0.5 * campaign_rate + 0.3 * sample_factor + 0.2 * sensor_conf, lo=0.0, hi=1.0)

    return {
        "quality_score": quality,
        "campaign_rate": _safe_float(campaign_rate, lo=0.0, hi=1.0),
        "sensor_confidence": _safe_float(sensor_conf, lo=0.0, hi=1.0),
    }


def compute_class_counts(
    samples: Sequence[Dict[str, Any]],
    num_labels: Optional[int] = None,
) -> Dict[str, int]:
    """Counts integer class labels in local training samples without exposing text."""
    counts: Dict[str, int] = {}
    for item in samples or []:
        if not isinstance(item, dict) or "label" not in item:
            continue
        try:
            label = int(item["label"])
        except (TypeError, ValueError):
            continue
        if num_labels is not None and (label < 0 or label >= num_labels):
            label = max(0, min(num_labels - 1, label))
        key = str(label)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: int(kv[0])))


def compute_model_signals(
    model: torch.nn.Module,
    tokenizer: Any,
    samples: Sequence[Dict[str, Any]],
    device: torch.device | str = "cpu",
    max_length: int = 128,
    batch_size: int = 4,
    num_labels: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Runs a lightweight no-grad forward pass over local samples to compute:
      - mean_entropy  (normalized Shannon entropy in [0, 1])
      - local_loss    (mean cross-entropy loss)
      - class_counts  (integer count dict)
      - num_samples   (valid sample count)
    """
    valid_texts: List[str] = []
    valid_labels: List[int] = []
    inferred_labels = num_labels or getattr(getattr(model, "config", None), "num_labels", None)

    for item in samples or []:
        if not isinstance(item, dict):
            continue
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        try:
            lbl = int(item.get("label", 0))
        except (TypeError, ValueError):
            lbl = 0
        if inferred_labels is not None:
            lbl = max(0, min(int(inferred_labels) - 1, lbl))
        valid_texts.append(text)
        valid_labels.append(lbl)

    class_counts = compute_class_counts(
        [{"label": l} for l in valid_labels],
        num_labels=int(inferred_labels) if inferred_labels is not None else None,
    )

    if not valid_texts:
        return {
            "mean_entropy": 0.0,
            "local_loss": 0.0,
            "probabilities": np.empty((0, 0), dtype=np.float64),
            "class_counts": class_counts,
            "num_samples": 0,
        }

    was_training = model.training
    model.eval()
    criterion = torch.nn.CrossEntropyLoss(reduction="sum")
    total_loss = 0.0
    total_count = 0
    all_probs: List[np.ndarray] = []

    step = max(1, int(batch_size))
    with torch.no_grad():
        for start in range(0, len(valid_texts), step):
            batch_texts = valid_texts[start : start + step]
            batch_labels = torch.tensor(valid_labels[start : start + step], dtype=torch.long, device=device)

            encoded = tokenizer(
                batch_texts,
                padding=True,
                truncation=True,
                max_length=max_length,
                return_tensors="pt",
            )
            encoded = {k: v.to(device) for k, v in encoded.items()}
            outputs = model(**encoded)
            logits = outputs.logits

            loss_sum = criterion(logits, batch_labels)
            total_loss += float(loss_sum.detach().cpu().item())
            total_count += len(batch_texts)

            probs = torch.softmax(logits, dim=-1).detach().cpu().numpy()
            all_probs.append(probs)

    if was_training:
        model.train()

    prob_matrix = np.vstack(all_probs) if all_probs else np.empty((0, 0), dtype=np.float64)
    mean_loss = total_loss / max(1, total_count)
    # Compute pure entropy (anomaly_ratio=0, entropy_weight=1.0)
    mean_entropy = compute_entropy_novelty(prob_matrix, anomaly_ratio=0.0, entropy_weight=1.0)

    return {
        "mean_entropy": round(_safe_float(mean_entropy, lo=0.0, hi=1.0), 4),
        "local_loss": round(_safe_float(mean_loss, lo=0.0), 4),
        "probabilities": prob_matrix,
        "class_counts": class_counts,
        "num_samples": total_count,
    }


def build_privacy_safe_metrics(
    client_id: str,
    novelty_score: float,
    quality_score: float,
    local_loss: float,
    num_samples: int,
    class_counts: Dict[str, int],
    anomaly_ratio: float = 0.0,
    campaign_rate: float = 0.0,
    sensor_confidence: float = 0.85,
    num_labels: int = 6,
    train_loss: Optional[float] = None,
    trained: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Constructs a flat Flower Scalar-compatible dict containing ONLY
    privacy-safe numbers, opaque client ID, and class count JSON.
    """
    clean_counts = {str(k): max(0, int(v)) for k, v in (class_counts or {}).items()}
    metrics: Dict[str, Any] = {
        "client_id": str(client_id),
        "novelty_score": round(_safe_float(novelty_score, lo=0.0, hi=1.0), 4),
        "quality_score": round(_safe_float(quality_score, lo=0.0, hi=1.0), 4),
        "local_loss": round(_safe_float(local_loss, lo=0.0), 4),
        "num_samples": max(0, int(num_samples)),
        "anomaly_ratio": round(_safe_float(anomaly_ratio, lo=0.0, hi=1.0), 4),
        "campaign_rate": round(_safe_float(campaign_rate, lo=0.0, hi=1.0), 4),
        "sensor_confidence": round(_safe_float(sensor_confidence, lo=0.0, hi=1.0), 4),
        "class_counts_json": json.dumps(clean_counts, sort_keys=True),
        "num_labels": max(1, int(num_labels)),
    }
    if train_loss is not None:
        metrics["train_loss"] = round(_safe_float(train_loss, lo=0.0), 4)
    if trained is not None:
        metrics["trained"] = 1 if trained else 0

    assert_privacy_safe(metrics)
    return metrics


def assert_privacy_safe(metrics: Dict[str, Any]) -> None:
    """
    Strict guardrail verifying no raw telemetry fields, IPs, or non-scalar
    values leak across the Flower gRPC boundary.
    """
    for key, value in metrics.items():
        if key not in ALLOWED_METRIC_KEYS:
            raise ValueError(f"Disallowed metric key '{key}' blocked by privacy guard.")
        lower_key = key.lower()
        for bad in FORBIDDEN_KEY_SUBSTRINGS:
            if bad in lower_key:
                raise ValueError(f"Potentially sensitive metric key '{key}' blocked by privacy guard.")
        if not isinstance(value, (int, float, str, bool)):
            raise TypeError(f"Metric '{key}' must be a scalar type, got {type(value).__name__}.")
        if isinstance(value, str) and _IPV4_RE.search(value):
            raise ValueError(f"Metric '{key}' appears to contain an IPv4 address; blocked by privacy guard.")
