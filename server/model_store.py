"""
FedThreat Global Model Persistence & Versioning Store.

Provides atomic checkpointing, monotonic versioning, SHA-256 integrity
verification, corruption-safe restoration, and token generation for
authenticated global LoRA distribution.

Storage layout (default: server/models/global_versions/):
  latest.json
  v0001_round001/
    global_lora.npz
    metadata.json
  v0002_round002/
    global_lora.npz
    metadata.json

Does NOT overwrite server/models/global_lora_base/ (preserved as seed).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

try:
    from server.config import GLOBAL_CHECKPOINTS_DIR, MODEL_DIST_TOKEN, MODEL_DIST_TOKEN_FILE
except ImportError:
    from config import GLOBAL_CHECKPOINTS_DIR, MODEL_DIST_TOKEN, MODEL_DIST_TOKEN_FILE

logger = logging.getLogger(__name__)

_VERSION_DIR_RE = re.compile(r"^v(\d+)_round(\d+)$")


def compute_file_sha256(path: str) -> str:
    """Computes lowercase hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def _atomic_save_npz(path: str, ndarrays: List[np.ndarray]) -> None:
    """Atomically saves a list of numpy arrays to a compressed-free lossless .npz file."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.npz"
    named = {f"arr_{i}": np.asarray(arr) for i, arr in enumerate(ndarrays)}
    with open(tmp_path, "wb") as f:
        np.savez(f, **named)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def _load_npz_arrays(path: str) -> List[np.ndarray]:
    """Loads ordered arr_0..arr_N arrays safely without pickle."""
    with np.load(path, allow_pickle=False) as npz:
        keys = sorted(npz.files, key=lambda k: int(k.split("_")[1]) if k.startswith("arr_") and k.split("_")[1].isdigit() else 0)
        arrays = [np.array(npz[k], copy=True) for k in keys]
    if not arrays:
        raise ValueError("Checkpoint contains no parameter tensors.")
    for arr in arrays:
        if not np.all(np.isfinite(arr)):
            raise ValueError("Checkpoint contains NaN or Inf values.")
    return arrays


def get_or_create_dist_token(
    env_token: Optional[str] = None,
    token_file: Optional[str] = None,
) -> str:
    """
    Returns the shared model-distribution bearer token.
    Priority:
      1. Explicit `env_token` or `FEDTHREAT_MODEL_DIST_TOKEN` env var.
      2. Existing token file (`server/data/model_dist_token.txt`).
      3. Generates and persists a cryptographically random 32-byte URL-safe token.
    """
    token = (env_token if env_token is not None else os.getenv("FEDTHREAT_MODEL_DIST_TOKEN", MODEL_DIST_TOKEN)).strip()
    if token:
        return token

    path = token_file or os.getenv("FEDTHREAT_MODEL_DIST_TOKEN_FILE", MODEL_DIST_TOKEN_FILE)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if existing:
                return existing
        except OSError:
            pass

    generated = secrets.token_urlsafe(32)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(generated)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)
    return generated


class GlobalModelStore:
    """
    Thread-safe persistent store for aggregated global FLoRA LoRA weights.
    """

    def __init__(self, base_dir: str = GLOBAL_CHECKPOINTS_DIR, registry: Any = None):
        self.base_dir = os.path.abspath(base_dir)
        self.registry = registry
        self._lock = threading.RLock()
        self.latest_pointer_path = os.path.join(self.base_dir, "latest.json")
        os.makedirs(self.base_dir, exist_ok=True)

    def _version_dir_name(self, version: int, round_num: int) -> str:
        return f"v{int(version):04d}_round{int(round_num):03d}"

    def _scan_version_dirs(self) -> List[Tuple[int, int, str]]:
        """Returns [(version, round_num, full_path), ...] sorted descending by version."""
        found: List[Tuple[int, int, str]] = []
        if not os.path.isdir(self.base_dir):
            return found
        for name in os.listdir(self.base_dir):
            match = _VERSION_DIR_RE.match(name)
            if not match:
                continue
            full = os.path.join(self.base_dir, name)
            if os.path.isdir(full):
                found.append((int(match.group(1)), int(match.group(2)), full))
        found.sort(key=lambda item: item[0], reverse=True)
        return found

    def _next_version_number(self) -> int:
        max_ver = 0
        for ver, _, _ in self._scan_version_dirs():
            if ver > max_ver:
                max_ver = ver
        if self.registry is not None and hasattr(self.registry, "get_latest_model_version"):
            try:
                latest_db = self.registry.get_latest_model_version()
                if latest_db and int(latest_db.get("version", 0)) > max_ver:
                    max_ver = int(latest_db["version"])
            except Exception:
                pass
        return max_ver + 1

    def save_version(
        self,
        ndarrays: List[np.ndarray],
        round_num: int,
        num_clients: int,
        total_samples: int = 0,
        global_loss: float = 0.0,
        selection_mode: str = "ta_csfedavg_pp",
        extra_metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Validates, atomically saves, hashes, versions, and registers an aggregated
        global LoRA checkpoint. Raises ValueError if parameters are empty/non-finite
        so failed aggregations never create a valid version.
        """
        if not ndarrays:
            raise ValueError("Cannot save empty global model parameters.")
        clean_arrays: List[np.ndarray] = []
        for idx, arr in enumerate(ndarrays):
            np_arr = np.asarray(arr, dtype=np.float32)
            if np_arr.size == 0:
                raise ValueError(f"Tensor {idx} is empty.")
            if not np.all(np.isfinite(np_arr)):
                raise ValueError(f"Tensor {idx} contains NaN or Inf values.")
            clean_arrays.append(np_arr)

        with self._lock:
            version = self._next_version_number()
            dir_name = self._version_dir_name(version, round_num)
            ver_dir = os.path.join(self.base_dir, dir_name)
            artifact_path = os.path.join(ver_dir, "global_lora.npz")
            meta_path = os.path.join(ver_dir, "metadata.json")

            _atomic_save_npz(artifact_path, clean_arrays)
            sha256 = compute_file_sha256(artifact_path)
            payload_bytes = int(os.path.getsize(artifact_path))
            shapes = [list(a.shape) for a in clean_arrays]
            total_params = int(sum(a.size for a in clean_arrays))
            ts = datetime.now(timezone.utc).isoformat()

            metadata: Dict[str, Any] = {
                "version": int(version),
                "round_num": int(round_num),
                "timestamp": ts,
                "num_clients": int(num_clients),
                "total_samples": int(total_samples),
                "global_loss": round(float(global_loss), 6),
                "selection_mode": str(selection_mode),
                "sha256": sha256,
                "num_tensors": len(clean_arrays),
                "tensor_shapes": shapes,
                "total_params": total_params,
                "payload_bytes": payload_bytes,
                "checkpoint_dir": ver_dir,
                "artifact_file": "global_lora.npz",
                "status": "valid",
            }
            if extra_metadata:
                metadata["extra"] = dict(extra_metadata)

            _atomic_write_json(meta_path, metadata)
            _atomic_write_json(self.latest_pointer_path, metadata)

            if self.registry is not None and hasattr(self.registry, "record_model_version"):
                try:
                    self.registry.record_model_version(metadata)
                except Exception as exc:
                    logger.warning(f"Failed to record model v{version} in registry: {exc}")

            return metadata

    def _read_dir_metadata(self, ver_dir: str) -> Optional[Dict[str, Any]]:
        meta_path = os.path.join(ver_dir, "metadata.json")
        if not os.path.exists(meta_path):
            return None
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def get_latest_metadata(self) -> Optional[Dict[str, Any]]:
        """Returns latest model metadata from latest.json (falls back to scanning dirs if corrupt)."""
        with self._lock:
            if os.path.exists(self.latest_pointer_path):
                try:
                    with open(self.latest_pointer_path, "r", encoding="utf-8") as f:
                        meta = json.load(f)
                    if isinstance(meta, dict) and "version" in meta and "sha256" in meta:
                        return meta
                except Exception as exc:
                    logger.warning(f"Corrupt latest.json detected ({exc}); scanning version dirs.")

            for _, _, ver_dir in self._scan_version_dirs():
                meta = self._read_dir_metadata(ver_dir)
                if meta and "version" in meta and "sha256" in meta:
                    return meta
            return None

    def get_version_metadata(self, version: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            for ver, _, ver_dir in self._scan_version_dirs():
                if ver == int(version):
                    return self._read_dir_metadata(ver_dir)
            return None

    def list_versions(self) -> List[Dict[str, Any]]:
        with self._lock:
            out: List[Dict[str, Any]] = []
            for _, _, ver_dir in self._scan_version_dirs():
                meta = self._read_dir_metadata(ver_dir)
                if meta:
                    out.append(meta)
            return out

    def get_artifact_path(self, version: Optional[int] = None) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        with self._lock:
            meta = self.get_latest_metadata() if version is None else self.get_version_metadata(version)
            if not meta:
                return None, None
            ver_dir = meta.get("checkpoint_dir")
            if not ver_dir or not os.path.isdir(ver_dir):
                # Re-resolve from base_dir in case repo moved
                ver_dir = os.path.join(
                    self.base_dir,
                    self._version_dir_name(int(meta["version"]), int(meta.get("round_num", 0))),
                )
            artifact = os.path.join(ver_dir, meta.get("artifact_file", "global_lora.npz"))
            if not os.path.exists(artifact):
                return None, meta
            return artifact, meta

    def verify_checkpoint(self, version: Optional[int] = None) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        """Verifies existence, SHA-256 digest, readable .npz, and finite tensors."""
        artifact, meta = self.get_artifact_path(version=version)
        if not meta:
            return False, None, "no_metadata"
        if not artifact or not os.path.exists(artifact):
            return False, meta, "missing_artifact"

        expected_sha = str(meta.get("sha256", "")).strip().lower()
        if not expected_sha:
            return False, meta, "missing_sha256"

        try:
            actual_sha = compute_file_sha256(artifact)
            if actual_sha != expected_sha:
                return False, meta, f"sha256_mismatch (expected={expected_sha[:12]}..., got={actual_sha[:12]}...)"
            arrays = _load_npz_arrays(artifact)
            expected_shapes = meta.get("tensor_shapes")
            if expected_shapes and [list(a.shape) for a in arrays] != expected_shapes:
                return False, meta, "tensor_shape_mismatch"
            return True, meta, "ok"
        except Exception as exc:
            return False, meta, f"corrupt_checkpoint: {exc}"

    def load_version(
        self,
        version: Optional[int] = None,
        allow_fallback_to_previous: bool = True,
    ) -> Tuple[Optional[List[np.ndarray]], Optional[Dict[str, Any]]]:
        """
        Loads verified global LoRA arrays.
        If requesting latest (version=None) and it is incomplete/corrupted, safely
        falls back to the newest valid earlier checkpoint when allow_fallback_to_previous=True.
        """
        with self._lock:
            if version is not None:
                ok, meta, reason = self.verify_checkpoint(version=version)
                if not ok or not meta:
                    logger.warning(f"Checkpoint v{version} failed verification: {reason}")
                    return None, None
                artifact, _ = self.get_artifact_path(version=version)
                return _load_npz_arrays(artifact), meta

            # Try latest.json first
            ok, meta, reason = self.verify_checkpoint(version=None)
            if ok and meta:
                artifact, _ = self.get_artifact_path(version=None)
                return _load_npz_arrays(artifact), meta

            if meta:
                logger.warning(f"Latest checkpoint v{meta.get('version')} invalid ({reason}).")

            if not allow_fallback_to_previous:
                return None, None

            for ver, _, _ in self._scan_version_dirs():
                ok_v, meta_v, reason_v = self.verify_checkpoint(version=ver)
                if ok_v and meta_v:
                    artifact_v, _ = self.get_artifact_path(version=ver)
                    logger.info(f"Restored newest valid fallback checkpoint v{ver}.")
                    return _load_npz_arrays(artifact_v), meta_v
                logger.warning(f"Skipping invalid checkpoint v{ver}: {reason_v}")

            return None, None
