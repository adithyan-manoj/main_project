"""
FedThreat Temporary Lightweight Flower gRPC Runner (25 Virtual Clients).

Spawns 25 independent, lightweight NumPy-based Flower gRPC client processes
(`virtual-client-01` through `virtual-client-25`) that connect to the ACTUAL
central Flower server (`server/server.py`) using `SimpleClientManager`,
`FLoRAStrategy`, and TA-CSFedAvg++ dynamic client selection.

Why subprocesses (not threads)?
  Flower 1.32.1's `start_client()` uses process-global state (e.g.
  `InMemoryObjectStore`), so running 25 real client processes guarantees clean
  isolation across multiple rounds and mirrors a real federation.

Resource usage:
  - Uses `safetensors` with `framework="numpy"` (does NOT import PyTorch,
    transformers, PEFT, or XGBoost — 0 MB GPU VRAM!).
  - Loads ONLY the real SecureBERT-LoRA checkpoint tensor shapes/weights
    (52 float32 tensors, 887,042 params, ~3.39 MB) from
    `server/models/global_lora_base/adapter_model.safetensors`.
  - Never sends raw logs, IPs, hostnames, or incident text.
  - Handles disconnects and Ctrl+C cleanly.

Example isolated run (3 PowerShell windows):
  Window 1 (Isolated Flower Server):
    $env:PYTHONPATH = "."
    $env:FEDTHREAT_SERVER_DB = "server\\data\\temp_25_clients.db"
    $env:FEDTHREAT_CHECKPOINTS_DIR = "server\\models\\temp_25_versions"
    $env:FEDTHREAT_NUM_ROUNDS = "5"
    $env:FEDTHREAT_MIN_AVAILABLE_CLIENTS = "25"
    $env:FEDTHREAT_MIN_FIT_CLIENTS = "5"
    $env:FEDTHREAT_CLIENT_SELECTION_FRACTION = "0.20"
    $env:FEDTHREAT_MIN_CLIENTS_PER_ROUND = "3"
    .\\venv\\Scripts\\python.exe server\\server.py

  Window 2 (Isolated Dashboard API on :8091):
    $env:PYTHONPATH = "."
    $env:FEDTHREAT_SERVER_DB = "server\\data\\temp_25_clients.db"
    $env:FEDTHREAT_CHECKPOINTS_DIR = "server\\models\\temp_25_versions"
    .\\venv\\Scripts\\python.exe -m uvicorn server.dashboard_api:app --host 127.0.0.1 --port 8091

  Window 3 (25 Virtual Flower gRPC Clients):
    .\\venv\\Scripts\\python.exe scripts\\run_25_virtual_clients.py --server-address 127.0.0.1:8080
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
SUMMARY_PREFIX = "__VIRTUAL_CLIENT_SUMMARY__:"


def load_real_lora_template(adapter_path: str) -> Tuple[List[np.ndarray], List[str], int]:
    """
    Loads the real SecureBERT-LoRA checkpoint tensors as float32 NumPy arrays
    using `framework="numpy"` (zero PyTorch import, 0 MB GPU VRAM).
    """
    if not os.path.exists(adapter_path):
        raise FileNotFoundError(f"Real LoRA seed adapter not found at: {adapter_path}")
    arrays: List[np.ndarray] = []
    keys: List[str] = []
    with safe_open(adapter_path, framework="numpy") as f:
        for key in sorted(f.keys()):
            tensor = np.asarray(f.get_tensor(key), dtype=np.float32)
            if not np.all(np.isfinite(tensor)):
                raise ValueError(f"Seed tensor '{key}' contains NaN/Inf values.")
            keys.append(key)
            arrays.append(tensor.copy())
    if not arrays:
        raise ValueError(f"No tensors found in {adapter_path}")
    total_params = int(sum(a.size for a in arrays))
    return arrays, keys, total_params


def build_client_profile(index: int, seed: int) -> Dict[str, Any]:
    """
    Builds a deterministic, realistic Non-IID organization profile for
    `virtual-client-01` .. `virtual-client-25`.
    """
    rng = np.random.default_rng(seed + index * 31)
    client_id = f"virtual-client-{index:02d}"

    if index in (1, 2):
        return {
            "client_id": client_id,
            "kind": "anchor",
            "novelty_score": round(0.22 + 0.03 * (index - 1), 3),
            "quality_score": round(0.91 - 0.02 * (index - 1), 3),
            "local_loss": round(0.32 + 0.04 * (index - 1), 3),
            "num_samples": int(80 + index * 5),
            "class_counts": {"0": 48, "1": 18, "2": 10, "3": 9},
            "delta_scale": 0.004,
            "delta_sign": 1.0,
        }
    if index in (3, 4):
        return {
            "client_id": client_id,
            "kind": "rare_cloud",
            "novelty_score": round(0.91 - 0.02 * (index - 3), 3),
            "quality_score": round(0.92 - 0.02 * (index - 3), 3),
            "local_loss": round(1.22 - 0.05 * (index - 3), 3),
            "num_samples": int(48 + index * 2),
            "class_counts": {"0": 14, "5": 34 + (index - 3) * 4},
            "delta_scale": 0.012,
            "delta_sign": 1.0,
        }
    if index in (5, 6):
        return {
            "client_id": client_id,
            "kind": "rare_web",
            "novelty_score": round(0.87 - 0.02 * (index - 5), 3),
            "quality_score": round(0.89 - 0.02 * (index - 5), 3),
            "local_loss": round(1.12 - 0.04 * (index - 5), 3),
            "num_samples": int(44 + index),
            "class_counts": {"0": 14, "4": 30 + (index - 5) * 4},
            "delta_scale": 0.011,
            "delta_sign": 1.0,
        }
    if index >= 24:
        return {
            "client_id": client_id,
            "kind": "noisy",
            "novelty_score": round(float(rng.uniform(0.55, 0.68)), 3),
            "quality_score": round(float(rng.uniform(0.11, 0.18)), 3),
            "local_loss": round(float(rng.uniform(0.75, 0.95)), 3),
            "num_samples": int(rng.integers(4, 8)),
            "class_counts": {"0": 2, "1": 3},
            "delta_scale": 0.050,
            "delta_sign": -1.0,
        }

    dom_cls = str(1 + (index % 3))
    other_cls = str(1 + ((index + 1) % 3))
    num_samples = int(rng.integers(45, 78))
    benign = int(num_samples * 0.48)
    dom = int(num_samples * 0.36)
    other = max(1, num_samples - benign - dom)
    return {
        "client_id": client_id,
        "kind": "common",
        "novelty_score": round(float(rng.uniform(0.28, 0.56)), 3),
        "quality_score": round(float(rng.uniform(0.62, 0.84)), 3),
        "local_loss": round(float(rng.uniform(0.42, 0.78)), 3),
        "num_samples": num_samples,
        "class_counts": {"0": benign, dom_cls: dom, other_cls: other},
        "delta_scale": round(float(rng.uniform(0.005, 0.009)), 4),
        "delta_sign": 1.0,
    }


def _build_shared_direction(template: List[np.ndarray], seed: int) -> List[np.ndarray]:
    rng = np.random.default_rng(seed)
    dirs: List[np.ndarray] = []
    for arr in template:
        d = rng.standard_normal(size=arr.shape).astype(np.float32)
        norm = float(np.linalg.norm(d))
        dirs.append(d / norm if norm > 1e-8 else d)
    return dirs


def run_worker(worker_index: int, server_address: str, adapter_path: str, seed: int) -> int:
    """Runs ONE independent Flower gRPC client process."""
    import flwr as fl

    template, _, _ = load_real_lora_template(adapter_path)
    shared_dir = _build_shared_direction(template, seed=seed)
    profile = build_client_profile(worker_index, seed=seed)
    cid = str(profile["client_id"])
    rng = np.random.default_rng(seed + worker_index * 101)

    state: Dict[str, Any] = {
        "loss": float(profile["local_loss"]),
        "probed": False,
        "fits": [],
    }

    class _VirtualClient(fl.client.NumPyClient):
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
            server_round = int(cfg.get("server_round", len(state["fits"]) + 1))
            role = str(cfg.get("role", "unknown"))

            if parameters and len(parameters) == len(template):
                incoming = [np.asarray(p, dtype=np.float32) for p in parameters]
            else:
                incoming = [a.copy() for a in template]

            pre_loss = float(state["loss"])
            scale = float(profile["delta_scale"])
            sign = float(profile["delta_sign"])

            updated: List[np.ndarray] = []
            for arr, sd in zip(incoming, shared_dir):
                noise = rng.normal(0.0, scale * 0.15, size=arr.shape).astype(np.float32)
                updated.append(np.asarray(arr + (sign * scale * sd) + noise, dtype=np.float32))

            state["loss"] = max(0.08, pre_loss * 0.88)
            state["fits"].append({"round": server_round, "role": role})

            metrics: Dict[str, Any] = {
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
        fl.client.start_client(
            server_address=server_address,
            client=_VirtualClient().to_client(),
        )
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception as exc:
        msg = str(exc)
        if any(k in msg for k in ("UNAVAILABLE", "Socket closed", "Connection refused")):
            status = "disconnected"
        else:
            status = "error"
            err = msg

    summary = {
        "client_id": cid,
        "kind": profile["kind"],
        "status": status,
        "probed": state["probed"],
        "fits": state["fits"],
        "error": err,
    }
    print(SUMMARY_PREFIX + json.dumps(summary), flush=True)
    return 0 if status in ("completed", "disconnected") else 1


def run_orchestrator(
    server_address: str,
    num_clients: int,
    adapter_path: str,
    seed: int,
    stagger_sec: float,
) -> int:
    template, _, total_params = load_real_lora_template(adapter_path)
    print(
        f"[VIRTUAL-25] Real LoRA template verified: {adapter_path}\n"
        f"             tensors={len(template)}, total_params={total_params:,}, GPU VRAM=0 MB\n"
        f"[VIRTUAL-25] Spawning {num_clients} independent Flower gRPC client processes -> {server_address}",
        flush=True,
    )

    script_path = os.path.abspath(__file__)
    procs: List[Tuple[str, subprocess.Popen]] = []
    t0 = time.time()
    try:
        for i in range(1, num_clients + 1):
            cid = f"virtual-client-{i:02d}"
            cmd = [
                sys.executable,
                script_path,
                "--worker-index", str(i),
                "--server-address", server_address,
                "--adapter-path", adapter_path,
                "--seed", str(seed),
            ]
            p = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            procs.append((cid, p))
            if stagger_sec > 0:
                time.sleep(stagger_sec)

        summaries: List[Dict[str, Any]] = []
        raw_errors: List[str] = []
        for cid, p in procs:
            out, _ = p.communicate()
            parsed = None
            for line in (out or "").splitlines():
                if line.startswith(SUMMARY_PREFIX):
                    try:
                        parsed = json.loads(line[len(SUMMARY_PREFIX):])
                    except json.JSONDecodeError:
                        pass
            if parsed is not None:
                summaries.append(parsed)
                if parsed.get("status") == "error":
                    raw_errors.append(f"{cid}: {parsed.get('error')}")
            else:
                raw_errors.append(f"{cid}: exited rc={p.returncode} without summary")
    except KeyboardInterrupt:
        print("\n[VIRTUAL-25] Ctrl+C received; terminating all virtual client processes cleanly...", flush=True)
        for _, p in procs:
            if p.poll() is None:
                p.terminate()
        for _, p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        return 130

    elapsed = time.time() - t0
    ok_count = sum(1 for s in summaries if s.get("status") == "completed")
    probed_count = sum(1 for s in summaries if s.get("probed"))
    fits_by_round: Dict[int, List[Tuple[str, str]]] = {}
    total_fits = 0
    for s in summaries:
        for f in s.get("fits", []):
            total_fits += 1
            fits_by_round.setdefault(int(f["round"]), []).append((s["client_id"], f["role"]))

    print("\n" + "=" * 74)
    print("  25 VIRTUAL FLOWER gRPC CLIENT RUN SUMMARY")
    print("=" * 74)
    print(f"Elapsed:                  {elapsed:.2f}s")
    print(f"Clients cleanly finished: {ok_count}/{num_clients}")
    print(f"Distinct clients probed:  {probed_count}/{num_clients}")
    print(f"Total fit() executions:   {total_fits}")
    for rn in sorted(fits_by_round.keys()):
        picks = sorted(fits_by_round[rn])
        hunters = [c for c, r in picks if r == "hunter"]
        anchors = [c for c, r in picks if r == "anchor"]
        cold = [c for c, r in picks if r == "cold_start"]
        print(
            f"  Round {rn}: selected={len(picks)} "
            f"(hunters={len(hunters)}, anchors={len(anchors)}, cold_start={len(cold)})"
        )
        print(f"    -> {picks}")
    if raw_errors:
        print(f"Client errors ({len(raw_errors)}):")
        for e in raw_errors[:10]:
            print(f"  {e}")
    print("=" * 74, flush=True)

    return 0 if (ok_count == num_clients and not raw_errors) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 25 lightweight virtual Flower gRPC clients")
    parser.add_argument("--server-address", type=str, default="127.0.0.1:8080")
    parser.add_argument("--num-clients", type=int, default=25)
    parser.add_argument("--adapter-path", type=str, default=DEFAULT_SEED_ADAPTER)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--stagger-sec", type=float, default=0.06)
    parser.add_argument("--worker-index", type=int, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker_index is not None:
        sys.exit(run_worker(args.worker_index, args.server_address, args.adapter_path, args.seed))

    sys.exit(
        run_orchestrator(
            server_address=args.server_address,
            num_clients=args.num_clients,
            adapter_path=args.adapter_path,
            seed=args.seed,
            stagger_sec=args.stagger_sec,
        )
    )


if __name__ == "__main__":
    main()
