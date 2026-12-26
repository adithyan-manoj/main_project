"""
FedThreat Client-Side Global Model Sync & Local Persistence.

Allows ANY registered eligible client (selected OR non-selected for training)
to:
  1. Query the server's latest global model version & SHA-256 hash.
  2. Detect whether its local cached global model is outdated.
  3. Skip downloading when the local version and hash already match.
  4. Download into a temp file, verify SHA-256 + tensor integrity (finite, no pickle),
     and atomically replace the local usable model ONLY after verification succeeds.
  5. Preserve the existing local usable model untouched on any network/auth/corruption failure.
  6. Never transmit raw incident reports or local training data.

Default local directory: client/models/global_synced/
(Does NOT overwrite client/models/securebert_lora/.)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import numpy as np
import requests

logger = logging.getLogger(__name__)

DEFAULT_GLOBAL_SYNC_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "models", "global_synced")
)
DEFAULT_SERVER_API_URL = os.getenv("FEDTHREAT_SERVER_API_URL", "http://127.0.0.1:8090")


def compute_file_sha256(path: str) -> str:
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
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.npz"
    named = {f"arr_{i}": np.asarray(arr) for i, arr in enumerate(ndarrays)}
    with open(tmp_path, "wb") as f:
        np.savez(f, **named)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def _load_and_validate_npz(path: str) -> List[np.ndarray]:
    with np.load(path, allow_pickle=False) as npz:
        keys = sorted(
            npz.files,
            key=lambda k: int(k.split("_")[1]) if k.startswith("arr_") and k.split("_")[1].isdigit() else 0,
        )
        arrays = [np.array(npz[k], copy=True) for k in keys]
    if not arrays:
        raise ValueError("Model file contains no tensors.")
    for arr in arrays:
        if arr.size == 0:
            raise ValueError("Model file contains an empty tensor.")
        if not np.all(np.isfinite(arr)):
            raise ValueError("Model file contains NaN or Inf values.")
    return arrays


def resolve_client_dist_token(explicit_token: Optional[str] = None) -> str:
    """
    Resolves the distribution bearer token from:
      1. explicit_token argument
      2. FEDTHREAT_MODEL_DIST_TOKEN env var
      3. FEDTHREAT_MODEL_DIST_TOKEN_FILE env var (optional explicit path)
    """
    if explicit_token and explicit_token.strip():
        return explicit_token.strip()
    env_tok = os.getenv("FEDTHREAT_MODEL_DIST_TOKEN", "").strip()
    if env_tok:
        return env_tok
    tok_file = os.getenv("FEDTHREAT_MODEL_DIST_TOKEN_FILE", "").strip()
    if tok_file and os.path.exists(tok_file):
        try:
            with open(tok_file, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""
    return ""


class LocalModelManager:
    """Manages a client's locally persisted, integrity-verified global LoRA checkpoint."""

    def __init__(self, sync_dir: Optional[str] = None):
        self.sync_dir = os.path.abspath(sync_dir or os.getenv("FEDTHREAT_GLOBAL_SYNC_DIR", DEFAULT_GLOBAL_SYNC_DIR))
        self.model_path = os.path.join(self.sync_dir, "latest_global.npz")
        self.meta_path = os.path.join(self.sync_dir, "local_metadata.json")

    def get_local_metadata(self) -> Optional[Dict[str, Any]]:
        if not os.path.exists(self.meta_path):
            return None
        try:
            with open(self.meta_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def get_local_version(self) -> int:
        meta = self.get_local_metadata()
        if not meta:
            return 0
        try:
            return int(meta.get("version", 0))
        except (TypeError, ValueError):
            return 0

    def is_outdated(self, remote_version: int, remote_sha256: Optional[str] = None) -> bool:
        """Returns True if local cache is missing, older version, or mismatched SHA-256."""
        local = self.get_local_metadata()
        if not local or not os.path.exists(self.model_path):
            return True
        local_ver = int(local.get("version", 0))
        if int(remote_version) > local_ver:
            return True
        if int(remote_version) == local_ver and remote_sha256:
            return str(local.get("sha256", "")).strip().lower() != str(remote_sha256).strip().lower()
        return False

    def save_local_weights(
        self,
        ndarrays: List[np.ndarray],
        version: int,
        round_num: int = 0,
        expected_sha256: Optional[str] = None,
        source: str = "flower_fit",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Atomically persists incoming global LoRA ndarrays locally (validating finite values)."""
        if not ndarrays:
            raise ValueError("Cannot persist empty global weights.")
        clean = []
        for idx, arr in enumerate(ndarrays):
            a = np.asarray(arr, dtype=np.float32)
            if a.size == 0 or not np.all(np.isfinite(a)):
                raise ValueError(f"Incoming global tensor {idx} is empty or non-finite.")
            clean.append(a)

        os.makedirs(self.sync_dir, exist_ok=True)
        tmp_npz = f"{self.model_path}.tmp.{os.getpid()}.npz"
        named = {f"arr_{i}": a for i, a in enumerate(clean)}
        try:
            with open(tmp_npz, "wb") as f:
                np.savez(f, **named)
                f.flush()
                os.fsync(f.fileno())
            actual_sha = compute_file_sha256(tmp_npz)
            if expected_sha256 and actual_sha != str(expected_sha256).strip().lower():
                raise ValueError(
                    f"SHA-256 mismatch saving local weights (expected={expected_sha256[:12]}..., got={actual_sha[:12]}...)"
                )
            os.replace(tmp_npz, self.model_path)
        finally:
            if os.path.exists(tmp_npz):
                try:
                    os.remove(tmp_npz)
                except OSError:
                    pass

        meta: Dict[str, Any] = {
            "version": int(version),
            "round_num": int(round_num),
            "sha256": actual_sha,
            "num_tensors": len(clean),
            "tensor_shapes": [list(a.shape) for a in clean],
            "total_params": int(sum(a.size for a in clean)),
            "payload_bytes": int(os.path.getsize(self.model_path)),
            "source": str(source),
            "synced_at": datetime.now(timezone.utc).isoformat(),
        }
        if extra:
            meta["extra"] = dict(extra)
        _atomic_write_json(self.meta_path, meta)
        return meta

    def load_local_weights(self) -> Tuple[Optional[List[np.ndarray]], Optional[Dict[str, Any]]]:
        """Loads and verifies locally cached global LoRA weights. Returns (None, None) if missing/corrupt."""
        meta = self.get_local_metadata()
        if not meta or not os.path.exists(self.model_path):
            return None, None
        expected_sha = str(meta.get("sha256", "")).strip().lower()
        try:
            if expected_sha:
                actual_sha = compute_file_sha256(self.model_path)
                if actual_sha != expected_sha:
                    logger.warning(
                        f"Local cached global model failed SHA-256 check "
                        f"(expected={expected_sha[:12]}..., got={actual_sha[:12]}...)."
                    )
                    return None, None
            arrays = _load_and_validate_npz(self.model_path)
            expected_shapes = meta.get("tensor_shapes")
            if expected_shapes and [list(a.shape) for a in arrays] != expected_shapes:
                logger.warning("Local cached global model tensor shapes do not match metadata.")
                return None, None
            return arrays, meta
        except Exception as exc:
            logger.warning(f"Failed to load local cached global model: {exc}")
            return None, None

    def sync_from_server(
        self,
        server_api_url: Optional[str] = None,
        client_id: Optional[str] = None,
        auth_token: Optional[str] = None,
        target_version: Optional[int] = None,
        timeout: float = 15.0,
        session: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Checks server for the latest (or specified) global model version, downloads ONLY
        if outdated/missing, verifies SHA-256 & finite tensors, and atomically persists.
        Never overwrites an existing usable local model on any failure.
        """
        base_url = (server_api_url or os.getenv("FEDTHREAT_SERVER_API_URL", DEFAULT_SERVER_API_URL)).rstrip("/")
        cid = (client_id or os.getenv("FEDTHREAT_CLIENT_ID", "edge-node-local")).strip()
        token = resolve_client_dist_token(auth_token)
        if not token:
            return {
                "status": "error",
                "updated": False,
                "local_version": self.get_local_version(),
                "reason": "missing_auth_token (set FEDTHREAT_MODEL_DIST_TOKEN)",
            }

        headers = {
            "Authorization": f"Bearer {token}",
            "X-Client-Id": cid,
        }
        http = session if session is not None else requests

        try:
            if target_version is None:
                meta_resp = http.get(f"{base_url}/api/server/model/latest", headers=headers, timeout=timeout)
                if meta_resp.status_code != 200:
                    return {
                        "status": "error",
                        "updated": False,
                        "http_status": meta_resp.status_code,
                        "local_version": self.get_local_version(),
                        "reason": f"metadata_request_failed ({meta_resp.status_code})",
                    }
                remote_meta = meta_resp.json()
                download_url = f"{base_url}/api/server/model/latest/download"
            else:
                ver_resp = http.get(f"{base_url}/api/server/model/versions", headers=headers, timeout=timeout)
                if ver_resp.status_code != 200:
                    return {
                        "status": "error",
                        "updated": False,
                        "http_status": ver_resp.status_code,
                        "local_version": self.get_local_version(),
                        "reason": f"versions_request_failed ({ver_resp.status_code})",
                    }
                all_vers = ver_resp.json().get("versions", [])
                remote_meta = next((v for v in all_vers if int(v.get("version", -1)) == int(target_version)), None)
                if remote_meta is None:
                    return {
                        "status": "error",
                        "updated": False,
                        "http_status": 404,
                        "local_version": self.get_local_version(),
                        "reason": f"version_not_found (v{target_version})",
                    }
                download_url = f"{base_url}/api/server/model/versions/{int(target_version)}/download"

            remote_ver = int(remote_meta["version"])
            remote_sha = str(remote_meta.get("sha256", "")).strip().lower()
            remote_round = int(remote_meta.get("round_num", 0))

            # Avoid repeatedly downloading an unchanged valid model
            if target_version is None and not self.is_outdated(remote_ver, remote_sha):
                return {
                    "status": "up_to_date",
                    "updated": False,
                    "version": remote_ver,
                    "local_version": self.get_local_version(),
                    "sha256": remote_sha,
                    "round_num": remote_round,
                }

            # If local already matches explicitly requested target_version & hash
            local_meta = self.get_local_metadata()
            if (
                local_meta
                and os.path.exists(self.model_path)
                and int(local_meta.get("version", -1)) == remote_ver
                and str(local_meta.get("sha256", "")).strip().lower() == remote_sha
            ):
                return {
                    "status": "up_to_date",
                    "updated": False,
                    "version": remote_ver,
                    "local_version": remote_ver,
                    "sha256": remote_sha,
                    "round_num": remote_round,
                }

            dl_resp = http.get(download_url, headers=headers, timeout=timeout)
            if dl_resp.status_code != 200:
                return {
                    "status": "error",
                    "updated": False,
                    "http_status": dl_resp.status_code,
                    "local_version": self.get_local_version(),
                    "reason": f"download_failed ({dl_resp.status_code})",
                }

            header_sha = str(dl_resp.headers.get("X-Model-SHA256", "")).strip().lower()
            expected_sha = remote_sha or header_sha
            if header_sha and remote_sha and header_sha != remote_sha:
                return {
                    "status": "error",
                    "updated": False,
                    "local_version": self.get_local_version(),
                    "reason": "header_metadata_sha256_mismatch",
                }

            # Stage download in temp file so existing usable model is never corrupted
            os.makedirs(self.sync_dir, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix="sync_", suffix=".npz.tmp", dir=self.sync_dir)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(dl_resp.content)
                    f.flush()
                    os.fsync(f.fileno())

                actual_sha = compute_file_sha256(tmp_npz := tmp_path)
                if expected_sha and actual_sha != expected_sha:
                    return {
                        "status": "error",
                        "updated": False,
                        "local_version": self.get_local_version(),
                        "reason": f"sha256_mismatch (expected={expected_sha[:12]}..., got={actual_sha[:12]}...)",
                    }

                arrays = _load_and_validate_npz(tmp_npz)
                expected_shapes = remote_meta.get("tensor_shapes")
                if expected_shapes and [list(a.shape) for a in arrays] != expected_shapes:
                    return {
                        "status": "error",
                        "updated": False,
                        "local_version": self.get_local_version(),
                        "reason": "tensor_shape_mismatch",
                    }

                # Verified! Atomically swap into usable model path
                os.replace(tmp_npz, self.model_path)
                tmp_path = ""
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

            saved_meta = {
                "version": remote_ver,
                "round_num": remote_round,
                "sha256": actual_sha,
                "num_tensors": len(arrays),
                "tensor_shapes": [list(a.shape) for a in arrays],
                "total_params": int(sum(a.size for a in arrays)),
                "payload_bytes": int(os.path.getsize(self.model_path)),
                "source": "http_pull",
                "server_api_url": base_url,
                "synced_at": datetime.now(timezone.utc).isoformat(),
            }
            _atomic_write_json(self.meta_path, saved_meta)
            return {
                "status": "updated",
                "updated": True,
                "version": remote_ver,
                "local_version": remote_ver,
                "round_num": remote_round,
                "sha256": actual_sha,
                "metadata": saved_meta,
            }

        except Exception as exc:
            logger.warning(f"[MODEL SYNC] Sync failed safely (keeping existing local model): {exc}")
            return {
                "status": "error",
                "updated": False,
                "local_version": self.get_local_version(),
                "reason": str(exc),
            }
