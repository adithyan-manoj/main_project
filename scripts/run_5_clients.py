"""
FedThreat Normal 5-Client Flower gRPC Launcher.

Spawns the 5 original FedThreat client organizations as independent,
lightweight Flower gRPC client processes using the REAL 52-tensor /
887,042-parameter SecureBERT-LoRA adapter structure (`framework="numpy"`,
0 MB GPU VRAM, no PyTorch import):

  1. org-a-common         (common traffic, 75 samples)
  2. org-b-rare-cloud     (rare T1098 Cloud IAM, 50 samples)
  3. org-c-noisy-fp       (noisy false-positive, 5 samples, low Q_k)
  4. org-d-rare-web       (rare T1190 Web Exploit, 45 samples)
  5. org-e-steady-anchor  (common steady anchor, 85 samples, low divergence)

Connects directly to `server/server.py` (default `127.0.0.1:8080`).
Preserves existing TA-CSFedAvg++ dynamic selection (`min_K=3`, `20%` -> K=3:
2 Hunters + 1 Stability Anchor after Round 1 cold start).

Usage:
  1. Start Flower server (uses server/data/server_history.db & server/models/global_versions/):
       $env:PYTHONPATH = "."
       $env:FEDTHREAT_NUM_ROUNDS = "3"
       $env:FEDTHREAT_MIN_AVAILABLE_CLIENTS = "5"
       $env:FEDTHREAT_MIN_FIT_CLIENTS = "3"
       .\\venv\\Scripts\\python.exe server\\server.py
  2. Start the 5 original clients:
       .\\venv\\Scripts\\python.exe scripts\\run_5_clients.py --server-address 127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Tuple

import numpy as np
from safetensors import safe_open

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_SEED_ADAPTER = os.path.join(
    PROJECT_ROOT, "server", "models", "global_lora_base", "adapter_model.safetensors"
)
SUMMARY_PREFIX = "__FIVE_CLIENT_SUMMARY__:"

# Exact original 5 FedThreat client identities, sample counts, and Non-IID class distributions
ORIGINAL_FIVE_PROFILES: List[Dict[str, Any]] = [
    {
        "client_id": "org-a-common",
        "novelty_score": 0.28,
        "quality_score": 0.78,
        "local_loss": 0.42,
        "num_samples": 75,
        "class_counts": {"0": 42, "1": 21, "2": 12},
        "delta_scale": 0.006,
        "delta_sign": 1.0,
    },
    {
        "client_id": "org-b-rare-cloud",
        "novelty_score": 0.91,
        "quality_score": 0.92,
        "local_loss": 1.28,
        "num_samples": 50,
        "class_counts": {"0": 14, "5": 36},
        "delta_scale": 0.012,
        "delta_sign": 1.0,
    },
    {
        "client_id": "org-c-noisy-fp",
        "novelty_score": 0.58,
        "quality_score": 0.14,
        "local_loss": 0.85,
        "num_samples": 5,
        "class_counts": {"0": 2, "1": 3},
        "delta_scale": 0.050,
        "delta_sign": -1.0,
    },
    {
        "client_id": "org-d-rare-web",
        "novelty_score": 0.84,
        "quality_score": 0.89,
        "local_loss": 1.12,
        "num_samples": 45,
        "class_counts": {"0": 15, "4": 30},
        "delta_scale": 0.011,
        "delta_sign": 1.0,
    },
    {
        "client_id": "org-e-steady-anchor",
        "novelty_score": 0.24,
        "quality_score": 0.88,
        "local_loss": 0.34,
        "num_samples": 85,
        "class_counts": {"0": 48, "1": 18, "2": 10, "3": 9},
        "delta_scale": 0.004,
        "delta_sign": 1.0,
    },
]


def load_real_lora_template(adapter_path: str) -> Tuple[List[np.ndarray], int]:
    if not os.path.exists(adapter_path):
        raise FileNotFoundError(f"Seed adapter not found: {adapter_path}")
    arrays: List[np.ndarray] = []
    with safe_open(adapter_path, framework="numpy") as f:
        for key in sorted(f.keys()):
            tensor = np.asarray(f.get_tensor(key), dtype=np.float32)
            if not np.all(np.isfinite(tensor)):
                raise ValueError(f"Non-finite value in seed tensor '{key}'")
            arrays.append(tensor.copy())
    return arrays, int(sum(a.size for a in arrays))


def _shared_direction(template: List[np.ndarray], seed: int) -> List[np.ndarray]:
    rng = np.random.default_rng(seed)
    out = []
    for arr in template:
        d = rng.standard_normal(size=arr.shape).astype(np.float32)
        n = float(np.linalg.norm(d))
        out.append(d / n if n > 1e-8 else d)
    return out


def run_worker(idx: int, server_address: str, adapter_path: str, seed: int) -> int:
    import flwr as fl

    profile = ORIGINAL_FIVE_PROFILES[idx]
    cid = profile["client_id"]
    template, _ = load_real_lora_template(adapter_path)
    shared_dir = _shared_direction(template, seed=seed)
    rng = np.random.default_rng(seed + (idx + 1) * 131)

    state: Dict[str, Any] = {"loss": float(profile["local_loss"]), "probed": False, "fits": []}

    class _OrgClient(fl.client.NumPyClient):
        def get_properties(self, config: Dict[str, Any]) -> Dict[str, Any]:
            state["probed"] = True
            return {
                "client_id": cid,
                "novelty_score": float(profile["novelty_score"]),
                "quality_score": float(profile["quality_score"]),
                "local_loss": round(float(state["loss"]), 4),
                "num_samples": int(profile["num_samples"]),
                "class_counts_json": json.dumps(profile["class_counts"]),
            }

        def get_parameters(self, config: Dict[str, Any]) -> List[np.ndarray]:
            return [a.copy() for a in template]

        def fit(
            self,
            parameters: List[np.ndarray],
            config: Dict[str, Any],
        ) -> Tuple[List[np.ndarray], int, Dict[str, Any]]:
            cfg = dict(config or {})
            rnd = int(cfg.get("server_round", len(state["fits"]) + 1))
            role = str(cfg.get("role", "unknown"))
            incoming = (
                [np.asarray(p, dtype=np.float32) for p in parameters]
                if parameters and len(parameters) == len(template)
                else [a.copy() for a in template]
            )
            pre_loss = float(state["loss"])
            scale = float(profile["delta_scale"])
            sign = float(profile["delta_sign"])

            updated = [
                np.asarray(
                    arr + (sign * scale * sd) + rng.normal(0.0, scale * 0.15, size=arr.shape).astype(np.float32),
                    dtype=np.float32,
                )
                for arr, sd in zip(incoming, shared_dir)
            ]
            state["loss"] = max(0.08, pre_loss * 0.86)
            state["fits"].append({"round": rnd, "role": role, "model_version_in": int(cfg.get("model_version", 0))})

            metrics = {
                "client_id": cid,
                "novelty_score": float(profile["novelty_score"]),
                "quality_score": float(profile["quality_score"]),
                "local_loss": round(pre_loss, 4),
                "train_loss": round(float(state["loss"]), 4),
                "num_samples": int(profile["num_samples"]),
                "class_counts_json": json.dumps(profile["class_counts"]),
                "trained": 1,
            }
            return updated, int(profile["num_samples"]), metrics

        def evaluate(self, parameters: List[np.ndarray], config: Dict[str, Any]):
            return float(state["loss"]), int(profile["num_samples"]), {"client_id": cid}

    status = "completed"
    err = ""
    try:
        fl.client.start_client(server_address=server_address, client=_OrgClient().to_client())
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception as exc:
        msg = str(exc)
        status = "disconnected" if any(k in msg for k in ("UNAVAILABLE", "Socket closed", "Connection refused")) else "error"
        if status == "error":
            err = msg

    print(
        SUMMARY_PREFIX + json.dumps({"client_id": cid, "status": status, "probed": state["probed"], "fits": state["fits"], "error": err}),
        flush=True,
    )
    return 0 if status in ("completed", "disconnected") else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch the 5 original FedThreat Flower gRPC clients")
    parser.add_argument("--server-address", type=str, default="127.0.0.1:8080")
    parser.add_argument("--adapter-path", type=str, default=DEFAULT_SEED_ADAPTER)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--stagger-sec", type=float, default=0.06)
    parser.add_argument("--worker-idx", type=int, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker_idx is not None:
        sys.exit(run_worker(args.worker_idx, args.server_address, args.adapter_path, args.seed))

    template, total_params = load_real_lora_template(args.adapter_path)
    print(
        f"[5-CLIENT FL] Loaded real LoRA template: tensors={len(template)}, params={total_params:,} (0 MB GPU VRAM)\n"
        f"[5-CLIENT FL] Launching 5 original clients -> {args.server_address}",
        flush=True,
    )
    procs: List[Tuple[str, subprocess.Popen]] = []
    t0 = time.time()
    script_path = os.path.abspath(__file__)
    try:
        for i, prof in enumerate(ORIGINAL_FIVE_PROFILES):
            p = subprocess.Popen(
                [
                    sys.executable, script_path,
                    "--worker-idx", str(i),
                    "--server-address", args.server_address,
                    "--adapter-path", args.adapter_path,
                    "--seed", str(args.seed),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            procs.append((prof["client_id"], p))
            if args.stagger_sec > 0:
                time.sleep(args.stagger_sec)

        summaries = []
        errors = []
        for cid, p in procs:
            out, _ = p.communicate()
            found = None
            for line in (out or "").splitlines():
                if line.startswith(SUMMARY_PREFIX):
                    found = json.loads(line[len(SUMMARY_PREFIX):])
            if found:
                summaries.append(found)
                if found.get("status") == "error":
                    errors.append(f"{cid}: {found.get('error')}")
            else:
                errors.append(f"{cid}: exited rc={p.returncode}")
    except KeyboardInterrupt:
        for _, p in procs:
            if p.poll() is None:
                p.terminate()
        sys.exit(130)

    elapsed = time.time() - t0
    by_round: Dict[int, List[Tuple[str, str, int]]] = {}
    for s in summaries:
        for f in s.get("fits", []):
            by_round.setdefault(int(f["round"]), []).append((s["client_id"], f["role"], f["model_version_in"]))

    print(f"\n[5-CLIENT FL] Completed in {elapsed:.2f}s | finished={sum(1 for s in summaries if s['status']=='completed')}/5 | probed={sum(1 for s in summaries if s['probed'])}/5")
    for rn in sorted(by_round):
        print(f"  Round {rn}: {sorted(by_round[rn])}")
    if errors:
        print("  Errors:", errors)
        sys.exit(1)


if __name__ == "__main__":
    main()
