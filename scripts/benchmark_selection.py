"""
FedThreat: 4-Way Client Selection Benchmark (Dynamic Participation, RTX 3050 Friendly)

Compares four client selection strategies using the REAL FedThreat
ClientSelector (server/client_selector.py), REAL entropy/quality helpers
(client/edge/threat_metrics.py), and REAL 6-class CTI dataset
(client/data/train_cti.csv & test_cti.csv):

  1. random         : Uniform random sampling (baseline)
  2. csfedavg       : Lowest LoRA divergence (Zhang et al., 2021 inspired)
  3. threat_only    : Pure top-K by Threat Value T_k (no anchor / fairness)
  4. ta_csfedavg_pp : Proposed TA-CSFedAvg++ (Hunters + Stability Anchor + UCB + Penalty)

Dynamic participation policy (default):
  K = min(total_available_clients, max(min_clients, ceil(fraction * total_available_clients)))

Hardware optimization for NVIDIA RTX 3050 (4 GB VRAM):
  - Loads ONE frozen SecureBERT backbone on GPU (use_kernels=False)
  - Pre-tokenizes all client splits and test set once
  - Swaps tiny LoRA parameter vectors (~3.5 MB) in-memory per round
  - Optional --amp flag uses mixed precision (FP16 autocast) with FP32 loss/softmax
  - Saves CSV, summary, timeline, and metadata after EVERY round (supports --resume)

Outputs (per run directory, default results/runs/<run_id>/ so runs never overwrite each other):
  - metadata.json
  - selection_benchmark.csv   (round-by-round metrics)
  - selection_summary.csv     (final/partial summary table)
  - selection_timeline.json   (round x client matrix + class counts for Server Dashboard)
  - selection_comparison.png  (publication-ready 2x3 comparison figure)
"""

from __future__ import annotations

import argparse
import copy
import datetime
import json
import math
import os
import random
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import torch
from peft import LoraConfig, TaskType, get_peft_model
from sklearn.metrics import accuracy_score, f1_score, recall_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
CLIENT_DIR = os.path.join(PROJECT_ROOT, "client")
if CLIENT_DIR not in sys.path:
    sys.path.insert(0, CLIENT_DIR)

from server.client_selector import (
    ClientCandidate,
    ClientSelector,
    SUPPORTED_SELECTION_MODES,
    compute_cosine_and_divergence,
    compute_dynamic_clients_per_round,
)
from client.edge.threat_metrics import (
    compute_correlator_quality,
    compute_entropy_novelty,
)

MODEL_NAME = "ehsanaghaei/SecureBERT"
NUM_CLASSES = 6
RARE_CLASSES = [4, 5]     # T1190 Public-Facing Exploit, T1098 Account Manipulation
COMMON_CLASSES = [0, 1, 2, 3]
CLASS_NAMES = {
    "0": "Benign / Defensive",
    "1": "T1498: DoS & Impact",
    "2": "T1110: Brute Force",
    "3": "T1059: Scripting",
    "4": "T1190: Web Exploit",
    "5": "T1098: Account Manip",
}


def utc_now_iso() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def pick_device(preferred: str = "auto") -> torch.device:
    pref = preferred.strip().lower()
    if pref == "cpu":
        return torch.device("cpu")
    if pref == "cuda" and torch.cuda.is_available():
        return torch.device("cuda")
    if pref == "mps" and hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
        return torch.device("mps")
    if torch.cuda.is_available():
        return torch.device("cuda")
    if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
        return torch.device("mps")
    return torch.device("cpu")


def compute_gini_coefficient(counts: List[int]) -> float:
    """Computes the Gini coefficient (0 = perfectly equal participation, 1 = maximal inequality)."""
    arr = np.asarray(counts, dtype=np.float64)
    if arr.size == 0:
        return 0.0
    total = float(arr.sum())
    if total <= 0.0:
        return 0.0
    sorted_arr = np.sort(arr)
    n = sorted_arr.size
    index = np.arange(1, n + 1, dtype=np.float64)
    gini = float((np.sum((2.0 * index - n - 1.0) * sorted_arr)) / (n * total))
    return max(0.0, min(1.0, gini))


def get_trainable_tensors(model: torch.nn.Module) -> List[torch.Tensor]:
    return [p for p in model.parameters() if p.requires_grad]


def extract_lora_state(model: torch.nn.Module) -> List[np.ndarray]:
    return [p.detach().cpu().numpy().copy() for p in model.parameters() if p.requires_grad]


def load_lora_state(model: torch.nn.Module, arrays: List[np.ndarray]) -> None:
    trainable = [p for p in model.parameters() if p.requires_grad]
    with torch.no_grad():
        for param, arr in zip(trainable, arrays):
            param.copy_(torch.as_tensor(arr, dtype=param.dtype, device=param.device))


def flatten_arrays(arrays: List[np.ndarray]) -> np.ndarray:
    return np.concatenate([a.astype(np.float32).ravel() for a in arrays])


def build_non_iid_clients(
    train_df: pd.DataFrame,
    num_clients: int = 10,
    seed: int = 42,
    samples_per_common: int = 75,
    samples_per_rare: int = 75,
    samples_noisy: int = 24,
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, int]]]:
    """
    Constructs a realistic Non-IID cybersecurity client federation:
      - Common orgs (0..num_clients-4): skewed mixes of classes 0, 1, 2, 3
      - Rare org (num_clients-3): mostly T1098 (class 5) + Benign (class 0)
      - Rare org (num_clients-2): mostly T1190 (class 4) + Benign (class 0)
      - Noisy org (num_clients-1): small sample size, 65% flipped labels, low Q_k
    """
    rng = random.Random(seed)
    by_class: Dict[int, List[Tuple[str, int]]] = {}
    for c in range(NUM_CLASSES):
        rows = train_df[train_df["label"] == c]
        pairs = [(str(r["text"]), int(r["label"])) for _, r in rows.iterrows()]
        rng.shuffle(pairs)
        by_class[c] = pairs

    cursors = {c: 0 for c in range(NUM_CLASSES)}

    def take(cls_id: int, count: int) -> List[Tuple[str, int]]:
        pool = by_class[cls_id]
        if not pool:
            return []
        picked = []
        for _ in range(count):
            idx = cursors[cls_id] % len(pool)
            picked.append(pool[idx])
            cursors[cls_id] += 1
        return picked

    num_common = max(1, num_clients - 3)
    clients: List[Dict[str, Any]] = []

    # Common enterprise clients (skewed across classes 0,1,2,3 — NO rare classes 4 or 5!)
    for i in range(num_common):
        cid = f"org-{i+1:02d}-common"
        dominant_attack = 1 + (i % 3)
        pairs: List[Tuple[str, int]] = []
        pairs.extend(take(0, int(samples_per_common * 0.40)))
        pairs.extend(take(dominant_attack, int(samples_per_common * 0.40)))
        other_attacks = [c for c in (1, 2, 3) if c != dominant_attack]
        per_other = max(1, int(samples_per_common * 0.20) // len(other_attacks))
        for oa in other_attacks:
            pairs.extend(take(oa, per_other))
        rng.shuffle(pairs)

        campaign_rate = 0.72 if i in (0, 1) else 0.55
        sensor_conf = 0.94 if i in (0, 1) else 0.88
        anomaly_ratio = 0.45
        clients.append({
            "client_id": cid,
            "kind": "common",
            "pairs": pairs,
            "campaign_rate": campaign_rate,
            "sensor_conf": sensor_conf,
            "anomaly_ratio": anomaly_ratio,
        })

    # Rare Cloud IAM Org (holds rare Class 5: T1098)
    rare_cloud_pairs = take(5, int(samples_per_rare * 0.75)) + take(0, int(samples_per_rare * 0.25))
    rng.shuffle(rare_cloud_pairs)
    clients.append({
        "client_id": "org-cloud-rare",
        "kind": "rare",
        "pairs": rare_cloud_pairs,
        "campaign_rate": 0.92,
        "sensor_conf": 0.97,
        "anomaly_ratio": 0.85,
    })

    # Rare Web Exploit Org (holds rare Class 4: T1190)
    rare_web_pairs = take(4, int(samples_per_rare * 0.75)) + take(0, int(samples_per_rare * 0.25))
    rng.shuffle(rare_web_pairs)
    clients.append({
        "client_id": "org-web-rare",
        "kind": "rare",
        "pairs": rare_web_pairs,
        "campaign_rate": 0.90,
        "sensor_conf": 0.96,
        "anomaly_ratio": 0.82,
    })

    # Noisy False-Positive Org (65% corrupted labels + single-packet alerts -> low Q_k!)
    noisy_raw = take(0, max(2, samples_noisy // 2)) + take(1, max(2, samples_noisy // 2))
    noisy_pairs: List[Tuple[str, int]] = []
    for txt, lbl in noisy_raw:
        if rng.random() < 0.65:
            wrong_choices = [c for c in range(NUM_CLASSES) if c != lbl]
            lbl = rng.choice(wrong_choices)
        noisy_pairs.append((txt, lbl))
    rng.shuffle(noisy_pairs)
    clients.append({
        "client_id": "org-noisy-fp",
        "kind": "noisy",
        "pairs": noisy_pairs,
        "campaign_rate": 0.05,
        "sensor_conf": 0.55,
        "anomaly_ratio": 0.60,
    })

    class_counts_map: Dict[str, Dict[str, int]] = {}
    for cl in clients:
        counts: Dict[str, int] = {}
        for _, lbl in cl["pairs"]:
            k = str(lbl)
            counts[k] = counts.get(k, 0) + 1
        cl["class_counts"] = dict(sorted(counts.items(), key=lambda kv: int(kv[0])))
        class_counts_map[cl["client_id"]] = cl["class_counts"]

    return clients, class_counts_map


def pretokenize_pairs(
    tokenizer: Any,
    pairs: List[Tuple[str, int]],
    max_length: int,
) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
    texts = [p[0] for p in pairs]
    labels = torch.tensor([p[1] for p in pairs], dtype=torch.long)
    enc = tokenizer(
        texts,
        padding=True,
        truncation=True,
        max_length=max_length,
        return_tensors="pt",
    )
    return enc["input_ids"], enc["attention_mask"], labels


def eval_on_tensors(
    model: torch.nn.Module,
    input_ids: torch.Tensor,
    attention_mask: torch.Tensor,
    labels: torch.Tensor,
    device: torch.device,
    batch_size: int = 32,
    use_amp: bool = False,
) -> Dict[str, Any]:
    model.eval()
    criterion = torch.nn.CrossEntropyLoss(reduction="sum")
    total_loss = 0.0
    all_preds: List[int] = []
    all_probs: List[np.ndarray] = []

    amp_enabled = bool(use_amp and device.type == "cuda")
    n = labels.size(0)
    with torch.no_grad():
        for start in range(0, n, batch_size):
            ids = input_ids[start : start + batch_size].to(device, non_blocking=True)
            mask = attention_mask[start : start + batch_size].to(device, non_blocking=True)
            lbl = labels[start : start + batch_size].to(device, non_blocking=True)

            with torch.amp.autocast("cuda", dtype=torch.float16, enabled=amp_enabled):
                logits = model(input_ids=ids, attention_mask=mask).logits
            logits_fp32 = logits.float()
            total_loss += float(criterion(logits_fp32, lbl).detach().cpu().item())
            probs = torch.softmax(logits_fp32, dim=-1).detach().cpu().numpy()
            all_probs.append(probs)
            all_preds.extend(np.argmax(probs, axis=-1).tolist())

    y_true = labels.numpy()
    y_pred = np.array(all_preds, dtype=np.int64)
    prob_matrix = np.vstack(all_probs) if all_probs else np.empty((0, NUM_CLASSES))

    per_class_recall = recall_score(
        y_true, y_pred, labels=list(range(NUM_CLASSES)), average=None, zero_division=0
    )
    return {
        "loss": total_loss / max(1, n),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "rare_recall": float(np.mean([per_class_recall[c] for c in RARE_CLASSES])),
        "common_recall": float(np.mean([per_class_recall[c] for c in COMMON_CLASSES])),
        "benign_recall": float(per_class_recall[0]),
        "probs": prob_matrix,
    }


def train_local_lora(
    model: torch.nn.Module,
    input_ids: torch.Tensor,
    attention_mask: torch.Tensor,
    labels: torch.Tensor,
    device: torch.device,
    epochs: int = 1,
    batch_size: int = 8,
    lr: float = 3e-4,
    seed: int = 42,
    use_amp: bool = False,
) -> float:
    model.train()
    trainable = get_trainable_tensors(model)
    optimizer = torch.optim.AdamW(trainable, lr=lr)
    criterion = torch.nn.CrossEntropyLoss()
    amp_enabled = bool(use_amp and device.type == "cuda")
    scaler = torch.amp.GradScaler("cuda", enabled=amp_enabled)

    n = labels.size(0)
    gen = torch.Generator().manual_seed(seed)
    total_loss = 0.0
    total_steps = 0

    for _ in range(epochs):
        perm = torch.randperm(n, generator=gen)
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            ids = input_ids[idx].to(device, non_blocking=True)
            mask = attention_mask[idx].to(device, non_blocking=True)
            lbl = labels[idx].to(device, non_blocking=True)

            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.float16, enabled=amp_enabled):
                logits = model(input_ids=ids, attention_mask=mask).logits
            loss = criterion(logits.float(), lbl)
            if amp_enabled:
                scaler.scale(loss).backward()
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(trainable, max_norm=1.0)
                scaler.step(optimizer)
                scaler.update()
            else:
                loss.backward()
                torch.nn.utils.clip_grad_norm_(trainable, max_norm=1.0)
                optimizer.step()

            total_loss += float(loss.detach().cpu().item())
            total_steps += 1

    model.eval()
    return total_loss / max(1, total_steps)


def build_summary_rows(
    all_rows: List[Dict[str, Any]],
    modes: List[str],
    target_rounds: int,
    num_clients: int,
    participation_pct: float,
    k_per_round: int,
) -> List[Dict[str, Any]]:
    if not all_rows:
        return []
    df = pd.DataFrame(all_rows)
    summary_rows: List[Dict[str, Any]] = []
    for mode in modes:
        sub = df[df["mode"] == mode].sort_values("round_num")
        if sub.empty:
            continue
        last = sub.iloc[-1]
        tail3 = sub.tail(min(3, len(sub)))
        rounds_done = int(sub["round_num"].nunique())
        status = "completed" if rounds_done >= target_rounds else "partial"
        summary_rows.append({
            "mode": mode,
            "num_clients": int(num_clients),
            "participation_pct": round(float(participation_pct), 1),
            "selected_per_round": int(k_per_round),
            "rounds_completed": rounds_done,
            "target_rounds": int(target_rounds),
            "completion_status": status,
            "final_accuracy": round(float(last["overall_accuracy"]), 4),
            "avg_last3_accuracy": round(float(tail3["overall_accuracy"].mean()), 4),
            "final_macro_f1": round(float(last["macro_f1"]), 4),
            "final_rare_recall": round(float(last["rare_class_recall"]), 4),
            "final_common_recall": round(float(last["common_class_recall"]), 4),
            "final_benign_recall": round(float(last["benign_recall"]), 4),
            "noisy_selected_rate": round(float(last["noisy_selected_rate"]), 4),
            "gini_coefficient": round(float(last["gini_coefficient"]), 4),
            "max_consecutive_streak": int(last["max_consecutive_streak"]),
            "avg_agg_ms": round(float(sub["agg_ms"].mean()), 2) if "agg_ms" in sub.columns else 0.0,
            "total_seconds": round(float(sub["round_seconds"].sum()), 1),
        })
    return summary_rows


def persist_progress(
    output_dir: str,
    metadata: Dict[str, Any],
    all_rows: List[Dict[str, Any]],
    all_timelines: Dict[str, List[Dict[str, Any]]],
    client_kinds: Dict[str, str],
    class_counts_map: Dict[str, Dict[str, int]],
    modes: List[str],
    completion_status: str,
    run_start_time: float,
) -> List[Dict[str, Any]]:
    """Persists CSV, summary, timeline, and metadata immediately after every round."""
    os.makedirs(output_dir, exist_ok=True)
    bench_csv = os.path.join(output_dir, "selection_benchmark.csv")
    summary_csv = os.path.join(output_dir, "selection_summary.csv")
    timeline_json = os.path.join(output_dir, "selection_timeline.json")
    meta_json = os.path.join(output_dir, "metadata.json")

    if all_rows:
        df = pd.DataFrame(all_rows)
        df.to_csv(bench_csv, index=False)

    summary_rows = build_summary_rows(
        all_rows=all_rows,
        modes=modes,
        target_rounds=int(metadata["rounds"]),
        num_clients=int(metadata["num_clients"]),
        participation_pct=float(metadata["participation_pct"]),
        k_per_round=int(metadata["k_per_round"]),
    )
    if summary_rows:
        pd.DataFrame(summary_rows).to_csv(summary_csv, index=False)

    rounds_by_mode: Dict[str, int] = {}
    for m in modes:
        rounds_by_mode[m] = sum(1 for row in all_rows if row.get("mode") == m)

    metadata_out = {
        **metadata,
        "completion_status": completion_status,
        "rounds_completed_by_mode": rounds_by_mode,
        "total_rounds_completed": len(all_rows),
        "total_rounds_expected": len(modes) * int(metadata["rounds"]),
        "total_runtime_seconds": round(float(time.time() - run_start_time), 1),
        "timestamp_updated": utc_now_iso(),
    }

    with open(meta_json, "w", encoding="utf-8") as f:
        json.dump(metadata_out, f, indent=2)

    with open(timeline_json, "w", encoding="utf-8") as f:
        json.dump({
            "metadata": metadata_out,
            "client_kinds": client_kinds,
            "class_counts": class_counts_map,
            "timelines": all_timelines,
            "summary": summary_rows,
        }, f, indent=2)

    return summary_rows


def run_mode(
    mode: str,
    model: torch.nn.Module,
    init_lora: List[np.ndarray],
    clients: List[Dict[str, Any]],
    client_tensors: Dict[str, Tuple[torch.Tensor, torch.Tensor, torch.Tensor]],
    test_tensors: Tuple[torch.Tensor, torch.Tensor, torch.Tensor],
    device: torch.device,
    num_rounds: int,
    selection_fraction: float,
    min_clients_per_round: int,
    fixed_k: Optional[int],
    local_epochs: int,
    batch_size: int,
    eval_batch_size: int,
    lr: float,
    seed: int,
    use_amp: bool,
    on_round_complete: Optional[Any] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Runs one full FL simulation under a single selection strategy with per-round callbacks."""
    resolved_k = (
        int(fixed_k)
        if fixed_k is not None
        else compute_dynamic_clients_per_round(len(clients), selection_fraction, min_clients_per_round)
    )
    pct = round(selection_fraction * 100.0, 1)
    print(
        f"\n--- Running mode: {mode} ({num_rounds} rounds, N={len(clients)}, "
        f"p={pct:.0f}%, K={resolved_k}, amp={use_amp}) ---",
        flush=True,
    )
    global_state = copy.deepcopy(init_lora)
    global_flat = flatten_arrays(global_state)
    global_delta: Optional[np.ndarray] = None

    selector = ClientSelector(
        mode=mode,
        clients_per_round=fixed_k,
        selection_fraction=selection_fraction,
        min_clients_per_round=min_clients_per_round,
        num_anchors=1,
        seed=seed,
    )
    stats: Dict[str, Dict[str, Any]] = {
        cl["client_id"]: {"times_selected": 0, "consecutive_streak": 0} for cl in clients
    }
    max_streaks: Dict[str, int] = {cl["client_id"]: 0 for cl in clients}
    client_last_delta: Dict[str, np.ndarray] = {}

    round_rows: List[Dict[str, Any]] = []
    timeline_rows: List[Dict[str, Any]] = []
    noisy_picks = 0
    total_picks = 0

    for r in range(1, num_rounds + 1):
        t0 = time.time()
        load_lora_state(model, global_state)

        # Build privacy-safe ClientCandidate signals on current global model
        candidates: List[ClientCandidate] = []
        for cl in clients:
            cid = cl["client_id"]
            c_ids, c_mask, c_lbl = client_tensors[cid]
            sig = eval_on_tensors(
                model, c_ids, c_mask, c_lbl, device, batch_size=eval_batch_size, use_amp=use_amp
            )
            novelty = compute_entropy_novelty(sig["probs"], anomaly_ratio=cl["anomaly_ratio"])
            # Keep exact existing quality blending formula untouched
            _ = compute_correlator_quality(
                incidents=[{
                    "is_campaign": cl["campaign_rate"] >= 0.5,
                    "unique_sensors": ["web", "auth", "cloud"] if cl["campaign_rate"] >= 0.5 else ["network"],
                    "events": [{"confidence": cl["sensor_conf"]}],
                }],
                num_samples=len(cl["pairs"]),
                target_samples=50,
            )["quality_score"]
            qual = 0.5 * cl["campaign_rate"] + 0.3 * min(1.0, len(cl["pairs"]) / 50.0) + 0.2 * cl["sensor_conf"]

            last_d = client_last_delta.get(cid)
            ref_vec = global_delta if global_delta is not None else global_flat
            align, div = compute_cosine_and_divergence(last_d, ref_vec) if last_d is not None else (None, None)

            candidates.append(
                ClientCandidate(
                    client_id=cid,
                    novelty_score=novelty,
                    quality_score=qual,
                    local_loss=sig["loss"],
                    num_samples=len(cl["pairs"]),
                    class_counts=cl["class_counts"],
                    cosine_alignment=align,
                    lora_divergence=div,
                )
            )

        hunters, anchors, score_records = selector.select_clients(
            round_num=r,
            candidates=candidates,
            k=fixed_k,
            stats=stats,
            global_lora_vector=global_delta if global_delta is not None else global_flat,
        )
        selected_ids = hunters + anchors
        chosen_set = set(selected_ids)

        # Track stats, fairness Gini, consecutive streak & noisy selection rate
        for cl in clients:
            cid = cl["client_id"]
            if cid in chosen_set:
                stats[cid]["times_selected"] += 1
                stats[cid]["consecutive_streak"] += 1
                if stats[cid]["consecutive_streak"] > max_streaks[cid]:
                    max_streaks[cid] = stats[cid]["consecutive_streak"]
                total_picks += 1
                if cl["kind"] == "noisy":
                    noisy_picks += 1
            else:
                stats[cid]["consecutive_streak"] = 0

        gini_val = compute_gini_coefficient([stats[cl["client_id"]]["times_selected"] for cl in clients])
        max_streak_val = max(max_streaks.values()) if max_streaks else 0

        # Train selected clients locally from global_state and aggregate
        trained_updates: List[Tuple[List[np.ndarray], int]] = []
        total_w = 0
        for cid in selected_ids:
            load_lora_state(model, global_state)
            c_ids, c_mask, c_lbl = client_tensors[cid]
            train_local_lora(
                model, c_ids, c_mask, c_lbl, device,
                epochs=local_epochs,
                batch_size=batch_size,
                lr=lr,
                seed=seed + r * 100 + hash(cid) % 97,
                use_amp=use_amp,
            )
            local_arrs = extract_lora_state(model)
            client_last_delta[cid] = flatten_arrays(local_arrs) - global_flat
            n_samp = int(c_lbl.size(0))
            trained_updates.append((local_arrs, n_samp))
            total_w += n_samp

        # Measure weighted aggregation wall time in milliseconds
        t_agg = time.perf_counter()
        new_global = [np.zeros_like(a, dtype=np.float32) for a in global_state]
        for local_arrs, n_samp in trained_updates:
            w = float(n_samp) / float(max(1, total_w))
            for i, arr in enumerate(local_arrs):
                new_global[i] += arr.astype(np.float32) * w
        new_flat = flatten_arrays(new_global)
        global_delta = new_flat - global_flat
        global_state = new_global
        global_flat = new_flat
        agg_ms = (time.perf_counter() - t_agg) * 1000.0

        # Evaluate aggregated global model on holdout test set
        load_lora_state(model, global_state)
        eval_res = eval_on_tensors(
            model, test_tensors[0], test_tensors[1], test_tensors[2],
            device, batch_size=eval_batch_size, use_amp=use_amp,
        )
        elapsed = time.time() - t0
        noisy_rate = noisy_picks / max(1, total_picks)

        print(
            f"  R{r:02d} | K={len(selected_ids)} (H={len(hunters)},A={len(anchors)}) | "
            f"Acc={eval_res['accuracy']*100:5.1f}% | F1={eval_res['macro_f1']*100:5.1f}% | "
            f"Rare={eval_res['rare_recall']*100:5.1f}% | Benign={eval_res['benign_recall']*100:5.1f}% | "
            f"Gini={gini_val:.3f} | Noisy={noisy_rate*100:4.1f}% | Agg={agg_ms:.1f}ms | {elapsed:.1f}s",
            flush=True,
        )

        row_dict = {
            "mode": mode,
            "round_num": r,
            "num_clients": len(clients),
            "selection_fraction": round(float(selection_fraction), 4),
            "participation_pct": pct,
            "selected_count": len(selected_ids),
            "num_hunters": len(hunters),
            "num_anchors": len(anchors),
            "overall_accuracy": round(eval_res["accuracy"], 4),
            "macro_f1": round(eval_res["macro_f1"], 4),
            "rare_class_recall": round(eval_res["rare_recall"], 4),
            "common_class_recall": round(eval_res["common_recall"], 4),
            "benign_recall": round(eval_res["benign_recall"], 4),
            "global_loss": round(eval_res["loss"], 4),
            "noisy_selected_rate": round(noisy_rate, 4),
            "gini_coefficient": round(gini_val, 4),
            "max_consecutive_streak": int(max_streak_val),
            "agg_ms": round(agg_ms, 2),
            "hunters": ",".join(hunters),
            "anchors": ",".join(anchors),
            "selected_clients": ",".join(selected_ids),
            "round_seconds": round(elapsed, 2),
            "seed": seed,
            "completion_status": "completed" if r >= num_rounds else "running",
            "timestamp": utc_now_iso(),
        }
        t_dict = {
            "mode": mode,
            "round_num": r,
            "decisions": [
                {
                    "client_id": s.client_id,
                    "role": s.role,
                    "novelty_score": s.novelty_score,
                    "rarity_score": s.rarity_score,
                    "quality_score": s.quality_score,
                    "utility_score": s.utility_score,
                    "threat_score": s.threat_score,
                    "final_score": s.final_score,
                    "lora_divergence": s.lora_divergence,
                    "reason": s.reason,
                }
                for s in score_records
            ],
        }
        round_rows.append(row_dict)
        timeline_rows.append(t_dict)
        if on_round_complete is not None:
            on_round_complete(mode, row_dict, t_dict)

    return round_rows, timeline_rows


def generate_plot(
    df: pd.DataFrame,
    out_png: str,
    title_suffix: str = "",
    modes: Optional[List[str]] = None,
) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[SKIP] matplotlib not installed. Install with 'pip install matplotlib' to export PNG.")
        return False

    style_map = {
        "random": ("Random Selection", "#64748b", "--", "o"),
        "csfedavg": ("CSFedAvg (Zhang et al., 2021)", "#f59e0b", "-.", "s"),
        "threat_only": ("Threat-Only Top-K", "#ef4444", ":", "^"),
        "ta_csfedavg_pp": ("TA-CSFedAvg++ (Proposed)", "#10b981", "-", "D"),
    }
    mode_list = modes or list(SUPPORTED_SELECTION_MODES)

    fig, axes = plt.subplots(2, 3, figsize=(16, 9.5), dpi=160)
    fig.patch.set_facecolor("#ffffff")
    fig.suptitle(
        f"FedThreat 4-Way Client Selection Benchmark{title_suffix}",
        fontsize=14, fontweight="bold", y=0.98,
    )

    curve_specs = [
        (axes[0, 0], "overall_accuracy", "Overall Test Accuracy (%)", True),
        (axes[0, 1], "macro_f1", "Macro F1-Score (%)", True),
        (axes[0, 2], "rare_class_recall", "Rare-Class Recall: T1190 & T1098 (%)", True),
        (axes[1, 0], "common_class_recall", "Common-Class Recall (Forgetting Check) (%)", True),
        (axes[1, 1], "benign_recall", "Benign Class Recall (%)", True),
    ]

    for ax, col, title, pct in curve_specs:
        for mode in mode_list:
            sub = df[df["mode"] == mode].sort_values("round_num")
            if sub.empty:
                continue
            label, color, ls, marker = style_map.get(mode, (mode, "#475569", "-", "o"))
            y = sub[col] * (100.0 if pct else 1.0)
            lw = 2.6 if mode == "ta_csfedavg_pp" else 1.8
            ax.plot(sub["round_num"], y, label=label, color=color, linestyle=ls, marker=marker, markersize=4.5, linewidth=lw)
        ax.set_title(title, fontsize=11, fontweight="bold")
        ax.set_xlabel("Federated Round")
        ax.grid(True, linestyle="--", alpha=0.35)
        ax.set_ylim(-2, 104)

    ax_bar = axes[1, 2]
    bar_labels, bar_vals, bar_colors = [], [], []
    for mode in mode_list:
        sub = df[df["mode"] == mode].sort_values("round_num")
        if sub.empty:
            continue
        label, color, _, _ = style_map.get(mode, (mode, "#475569", "-", "o"))
        bar_labels.append(label.split(" (")[0])
        bar_vals.append(float(sub["noisy_selected_rate"].iloc[-1]) * 100.0)
        bar_colors.append(color)
    bars = ax_bar.bar(bar_labels, bar_vals, color=bar_colors, edgecolor="#1e293b", linewidth=0.7)
    ax_bar.set_title("Noisy-Client Selection Rate (%) [Lower = Better]", fontsize=11, fontweight="bold")
    ax_bar.set_ylabel("% of All Client Picks")
    ax_bar.tick_params(axis="x", rotation=18, labelsize=8.5)
    ax_bar.grid(True, axis="y", linestyle="--", alpha=0.35)
    for b, v in zip(bars, bar_vals):
        ax_bar.text(b.get_x() + b.get_width() / 2.0, v + 0.6, f"{v:.1f}%", ha="center", va="bottom", fontsize=9, fontweight="bold")

    handles, labels = axes[0, 0].get_legend_handles_labels()
    if handles:
        fig.legend(handles, labels, loc="lower center", ncol=4, frameon=True, fontsize=9.5, bbox_to_anchor=(0.5, 0.01))
    fig.subplots_adjust(left=0.05, right=0.98, top=0.90, bottom=0.11, wspace=0.22, hspace=0.36)
    plt.savefig(out_png, dpi=160)
    plt.close(fig)
    print(f"[SAVED] Plot -> {out_png}", flush=True)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="FedThreat 4-Way TA-CSFedAvg++ Benchmark")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--clients", type=int, default=10)
    parser.add_argument("--fraction", type=float, default=0.20, help="Dynamic participation fraction (e.g. 0.10, 0.20, 0.30)")
    parser.add_argument("--min-clients", type=int, default=3, help="Minimum clients per round floor")
    parser.add_argument("--k", type=int, default=None, help="Optional fixed K override; omit to use dynamic formula")
    parser.add_argument("--modes", type=str, default=",".join(SUPPORTED_SELECTION_MODES))
    parser.add_argument("--samples-per-client", type=int, default=75, help="Training samples per common/rare client")
    parser.add_argument("--samples-noisy", type=int, default=24)
    parser.add_argument("--local-epochs", type=int, default=1)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--eval-batch-size", type=int, default=32)
    parser.add_argument("--max-length", type=int, default=96)
    parser.add_argument("--lr", type=float, default=4e-4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--device", type=str, default="auto")
    parser.add_argument("--amp", action="store_true", help="Enable FP16 autocast on CUDA for faster RTX 3050 runs")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--output-dir", type=str, default=None)
    parser.add_argument("--resume", action="store_true", help="Skip already-completed modes found in output-dir")
    args = parser.parse_args()

    if args.offline:
        os.environ["HF_HUB_OFFLINE"] = "1"

    modes = [m.strip().lower() for m in args.modes.split(",") if m.strip()]
    for m in modes:
        if m not in SUPPORTED_SELECTION_MODES:
            raise ValueError(f"Unsupported mode '{m}'. Allowed: {SUPPORTED_SELECTION_MODES}")

    train_csv = os.path.join(PROJECT_ROOT, "client", "data", "train_cti.csv")
    test_csv = os.path.join(PROJECT_ROOT, "client", "data", "test_cti.csv")
    if not (os.path.exists(train_csv) and os.path.exists(test_csv)):
        raise FileNotFoundError(
            "6-class CTI splits missing! Run Notebooks/03a_extract_real_cti_dataset.py "
            "and Notebooks/03c_train_val_test_split.py first."
        )

    use_dynamic = args.k is None
    resolved_k = (
        compute_dynamic_clients_per_round(args.clients, args.fraction, args.min_clients)
        if use_dynamic
        else min(args.clients, max(1, int(args.k)))
    )
    effective_fraction = args.fraction if use_dynamic else round(resolved_k / max(1, args.clients), 4)
    pct = round(effective_fraction * 100.0, 1)

    run_ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    run_id = args.run_id or f"c{args.clients}_p{int(round(pct))}_r{args.rounds}_s{args.seed}_{run_ts}"
    output_dir = args.output_dir or os.path.join(PROJECT_ROOT, "results", "runs", run_id)
    os.makedirs(output_dir, exist_ok=True)

    device = pick_device(args.device)
    use_amp = bool(args.amp and device.type == "cuda")

    print("=" * 72)
    print("  FEDTHREAT 4-WAY CLIENT SELECTION BENCHMARK")
    print("=" * 72)
    print(
        f"Run ID: {run_id} | Device: {device} | AMP: {use_amp}\n"
        f"Clients: {args.clients} | Policy: {'dynamic' if use_dynamic else 'fixed'} | "
        f"Participation: {pct:.1f}% | K/Round: {resolved_k} | Rounds: {args.rounds} | Seed: {args.seed}"
    )

    set_seed(args.seed)
    train_df = pd.read_csv(train_csv)
    test_df = pd.read_csv(test_csv)

    clients, class_counts_map = build_non_iid_clients(
        train_df,
        num_clients=args.clients,
        seed=args.seed,
        samples_per_common=args.samples_per_client,
        samples_per_rare=args.samples_per_client,
        samples_noisy=args.samples_noisy,
    )
    client_kinds = {cl["client_id"]: cl["kind"] for cl in clients}
    print(f"\nBuilt {len(clients)} Non-IID clients ({len(clients)-3} common, 2 rare, 1 noisy).", flush=True)

    print(f"Loading single shared SecureBERT (6 classes) + LoRA on '{device}'...", flush=True)
    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME, local_files_only=args.offline)
    try:
        base = AutoModelForSequenceClassification.from_pretrained(
            MODEL_NAME, num_labels=NUM_CLASSES, use_kernels=False, local_files_only=args.offline
        )
    except TypeError:
        base = AutoModelForSequenceClassification.from_pretrained(
            MODEL_NAME, num_labels=NUM_CLASSES, local_files_only=args.offline
        )
    if hasattr(base, "use_kernels"):
        base.use_kernels = False

    lora_cfg = LoraConfig(
        task_type=TaskType.SEQ_CLS,
        r=8,
        lora_alpha=16,
        lora_dropout=0.05,
        target_modules=["query", "value"],
    )
    model = get_peft_model(base, lora_cfg).to(device)
    init_lora = extract_lora_state(model)

    client_tensors = {
        cl["client_id"]: pretokenize_pairs(tokenizer, cl["pairs"], args.max_length)
        for cl in clients
    }
    test_pairs = [(str(r["text"]), int(r["label"])) for _, r in test_df.iterrows()]
    test_tensors = pretokenize_pairs(tokenizer, test_pairs, args.max_length)

    all_rows: List[Dict[str, Any]] = []
    all_timelines: Dict[str, List[Dict[str, Any]]] = {}
    completed_modes = set()

    if args.resume:
        existing_csv = os.path.join(output_dir, "selection_benchmark.csv")
        existing_tl = os.path.join(output_dir, "selection_timeline.json")
        if os.path.exists(existing_csv):
            prev_df = pd.read_csv(existing_csv)
            for m in modes:
                sub = prev_df[prev_df["mode"] == m]
                if int(sub["round_num"].nunique()) >= args.rounds:
                    completed_modes.add(m)
                    all_rows.extend(sub.to_dict(orient="records"))
            print(f"[RESUME] Skipping already-completed modes: {sorted(completed_modes)}", flush=True)
        if os.path.exists(existing_tl):
            try:
                with open(existing_tl, "r", encoding="utf-8") as f:
                    tl_data = json.load(f)
                for m in completed_modes:
                    if m in tl_data.get("timelines", {}):
                        all_timelines[m] = tl_data["timelines"][m]
            except Exception:
                pass

    run_start_time = time.time()
    metadata: Dict[str, Any] = {
        "run_id": run_id,
        "output_dir": output_dir,
        "rounds": args.rounds,
        "num_clients": args.clients,
        "use_dynamic": use_dynamic,
        "selection_fraction": round(float(effective_fraction), 4),
        "participation_pct": pct,
        "min_clients_per_round": int(args.min_clients),
        "k_per_round": int(resolved_k),
        "modes": modes,
        "seed": args.seed,
        "device": str(device),
        "amp": use_amp,
        "local_epochs": args.local_epochs,
        "batch_size": args.batch_size,
        "eval_batch_size": args.eval_batch_size,
        "max_length": args.max_length,
        "samples_per_client": args.samples_per_client,
        "samples_noisy": args.samples_noisy,
        "lr": args.lr,
        "timestamp_start": utc_now_iso(),
        "class_names": CLASS_NAMES,
        "rare_classes": RARE_CLASSES,
    }

    def on_round_complete(mode_name: str, row_dict: Dict[str, Any], t_dict: Dict[str, Any]) -> None:
        all_rows.append(row_dict)
        all_timelines.setdefault(mode_name, []).append(t_dict)
        persist_progress(
            output_dir=output_dir,
            metadata=metadata,
            all_rows=all_rows,
            all_timelines=all_timelines,
            client_kinds=client_kinds,
            class_counts_map=class_counts_map,
            modes=modes,
            completion_status="running",
            run_start_time=run_start_time,
        )

    final_status = "completed"
    try:
        for mode in modes:
            if mode in completed_modes:
                continue
            set_seed(args.seed)
            run_mode(
                mode=mode,
                model=model,
                init_lora=init_lora,
                clients=clients,
                client_tensors=client_tensors,
                test_tensors=test_tensors,
                device=device,
                num_rounds=args.rounds,
                selection_fraction=effective_fraction,
                min_clients_per_round=args.min_clients,
                fixed_k=None if use_dynamic else resolved_k,
                local_epochs=args.local_epochs,
                batch_size=args.batch_size,
                eval_batch_size=args.eval_batch_size,
                lr=args.lr,
                seed=args.seed,
                use_amp=use_amp,
                on_round_complete=on_round_complete,
            )
    except KeyboardInterrupt:
        final_status = "partial"
        print("\n[INTERRUPTED] Preserving completed rounds with status='partial'...", flush=True)

    summary_rows = persist_progress(
        output_dir=output_dir,
        metadata=metadata,
        all_rows=all_rows,
        all_timelines=all_timelines,
        client_kinds=client_kinds,
        class_counts_map=class_counts_map,
        modes=modes,
        completion_status=final_status,
        run_start_time=run_start_time,
    )

    if summary_rows:
        summary_df = pd.DataFrame(summary_rows)
        print("\n" + "=" * 72)
        print(f"  BENCHMARK SUMMARY ({final_status.upper()})")
        print("=" * 72)
        print(summary_df.to_string(index=False), flush=True)

    if all_rows:
        df = pd.DataFrame(all_rows)
        out_png = os.path.join(output_dir, "selection_comparison.png")
        generate_plot(
            df,
            out_png,
            title_suffix=f" (N={args.clients}, p={pct:.0f}%, K={resolved_k}, {args.rounds}R)",
            modes=modes,
        )

    print(f"\n[SAVED] Output dir -> {output_dir} (status={final_status})", flush=True)


if __name__ == "__main__":
    main()
