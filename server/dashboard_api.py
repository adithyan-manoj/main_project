"""
FedThreat Central Server Dashboard API (Port 8090)

Separate read-mostly FastAPI service powering the NEW Server Coordinator
Dashboard (server/dashboard/ on port 5174). Completely decoupled from the
Client Edge API (:8000) and Client Dashboard (:5173).

Reads:
  - server/data/server_history.db (clients, rounds, contributions, selection history, logs)
  - results/selection_benchmark.csv / selection_summary.csv / selection_timeline.json
  - server/data/selector_config.json (optional live config overrides)
"""

from __future__ import annotations

import csv
import hmac
import json
import os
import socket
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

try:
    from server.config import (
        ANCHOR_MIN_QUALITY,
        CLIENTS_PER_ROUND,
        DB_PATH,
        DATA_DIR,
        GLOBAL_CHECKPOINTS_DIR,
        MITRE_CLASS_NAMES,
        NUM_ANCHORS,
        NUM_ROUNDS,
        REPEAT_PENALTY_GAMMA,
        SELECTION_MODE,
        SERVER_HOST,
        SERVER_PORT,
        TA_WEIGHTS,
        UCB_BETA,
    )
    from server.client_selector import SUPPORTED_SELECTION_MODES
    from server.model_store import GlobalModelStore, get_or_create_dist_token
    from server.server_registry import ServerRegistry
except ImportError:
    from config import (
        ANCHOR_MIN_QUALITY,
        CLIENTS_PER_ROUND,
        DB_PATH,
        DATA_DIR,
        GLOBAL_CHECKPOINTS_DIR,
        MITRE_CLASS_NAMES,
        NUM_ANCHORS,
        NUM_ROUNDS,
        REPEAT_PENALTY_GAMMA,
        SELECTION_MODE,
        SERVER_HOST,
        SERVER_PORT,
        TA_WEIGHTS,
        UCB_BETA,
    )
    from client_selector import SUPPORTED_SELECTION_MODES
    from model_store import GlobalModelStore, get_or_create_dist_token
    from server_registry import ServerRegistry

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results")
RUNS_DIR = os.path.join(RESULTS_DIR, "runs")
SELECTOR_CONFIG_PATH = os.path.join(DATA_DIR, "selector_config.json")

app = FastAPI(title="FedThreat Central Server Dashboard API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

registry = ServerRegistry(db_path=DB_PATH)
model_store = GlobalModelStore(base_dir=GLOBAL_CHECKPOINTS_DIR, registry=registry)


def _extract_bearer_token(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("X-FedThreat-Token", "").strip()


def _require_model_client_auth(request: Request) -> str:
    """
    Authenticates model distribution requests:
      1. Requires valid shared bearer token (FEDTHREAT_MODEL_DIST_TOKEN or token file).
      2. Requires X-Client-Id belonging to an eligible (non-revoked) registered client.
    Allows ANY registered client (selected or non-selected) to download the global model.
    """
    provided = _extract_bearer_token(request)
    expected = get_or_create_dist_token()
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing model distribution token.")

    client_id = request.headers.get("X-Client-Id", "").strip()
    if not client_id:
        raise HTTPException(status_code=403, detail="Missing X-Client-Id header.")
    if not registry.is_client_registered(client_id):
        raise HTTPException(
            status_code=403,
            detail=f"Client '{client_id}' is not registered or is revoked.",
        )
    return client_id


def _check_flower_online() -> bool:
    probe_host = "127.0.0.1" if SERVER_HOST in ("0.0.0.0", "") else SERVER_HOST
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.25)
        ok = sock.connect_ex((probe_host, int(SERVER_PORT))) == 0
        sock.close()
        return ok
    except Exception:
        return False


def _load_selector_config() -> Dict[str, Any]:
    defaults = {
        "selection_mode": SELECTION_MODE,
        "clients_per_round": CLIENTS_PER_ROUND,
        "num_anchors": NUM_ANCHORS,
        "weights": dict(TA_WEIGHTS),
        "ucb_beta": UCB_BETA,
        "repeat_penalty_gamma": REPEAT_PENALTY_GAMMA,
        "anchor_min_quality": ANCHOR_MIN_QUALITY,
        "supported_modes": list(SUPPORTED_SELECTION_MODES),
    }
    if os.path.exists(SELECTOR_CONFIG_PATH):
        try:
            with open(SELECTOR_CONFIG_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                defaults.update(saved)
        except Exception:
            pass
    return defaults


class SelectorConfigUpdate(BaseModel):
    selection_mode: Optional[str] = None
    clients_per_round: Optional[int] = Field(default=None, ge=1, le=100)
    num_anchors: Optional[int] = Field(default=None, ge=0, le=10)
    weights: Optional[Dict[str, float]] = None
    ucb_beta: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    repeat_penalty_gamma: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    anchor_min_quality: Optional[float] = Field(default=None, ge=0.0, le=1.0)


@app.get("/api/server/overview")
def get_overview() -> Dict[str, Any]:
    clients = registry.get_all_clients()
    rounds = registry.get_round_history()
    latest_sel = registry.get_latest_selection_round()
    cfg = _load_selector_config()

    rows = latest_sel.get("rows", [])
    hunters = [r["client_id"] for r in rows if r.get("role") == "hunter"]
    anchors = [r["client_id"] for r in rows if r.get("role") == "anchor"]
    cold_start = [r["client_id"] for r in rows if r.get("role") == "cold_start"]
    skipped = [r["client_id"] for r in rows if r.get("role") == "skipped"]

    avg_agg_ms = (
        round(sum(float(r.get("aggregation_duration_ms", 0.0)) for r in rounds) / len(rounds), 2)
        if rounds
        else 0.0
    )
    latest_loss = round(float(rounds[-1].get("global_loss", 0.0)), 4) if rounds else 0.0

    # Estimate LoRA adapter size if present
    lora_path = os.path.join(os.path.dirname(__file__), "models", "global_lora_base", "adapter_model.safetensors")
    payload_mb = round(os.path.getsize(lora_path) / (1024 * 1024), 2) if os.path.exists(lora_path) else None

    # Real global model version & sync summary from Phase 1 store/registry
    latest_model_meta = model_store.get_latest_metadata()
    latest_global_ver = int(latest_model_meta["version"]) if latest_model_meta else None
    all_dists = registry.get_model_distributions(limit=500)
    downloaded_by_client: Dict[str, int] = {}
    for d in all_dists:
        if str(d.get("status", "")).lower() == "downloaded":
            cid_d = str(d.get("client_id", ""))
            ver_d = int(d.get("version", 0))
            if ver_d > downloaded_by_client.get(cid_d, 0):
                downloaded_by_client[cid_d] = ver_d
    pending_syncs = (
        sum(1 for c in clients if downloaded_by_client.get(c["client_id"], 0) < latest_global_ver)
        if latest_global_ver is not None
        else 0
    )

    # Real aggregation success/failure counts from rounds & server_logs
    recent_logs_all = registry.get_recent_logs(limit=200)
    failed_aggs = sum(1 for l in recent_logs_all if str(l.get("event_type", "")).upper() == "ROUND_FAILED")
    successful_aggs = sum(1 for r in rounds if str(r.get("status", "")).lower() == "completed")

    return {
        "flower_online": _check_flower_online(),
        "flower_address": f"127.0.0.1:{SERVER_PORT}",
        "selection_mode": cfg["selection_mode"],
        "target_rounds": NUM_ROUNDS,
        "completed_rounds": len(rounds),
        "latest_selection_round": latest_sel.get("round_num"),
        "total_clients": len(clients),
        "connected_clients": None,
        "connection_tracking": "last_seen_only",
        "stale_threshold_seconds": int(os.getenv("FEDTHREAT_CLIENT_STALE_SECONDS", "300")),
        "selected_hunters": hunters,
        "selected_anchors": anchors,
        "selected_cold_start": cold_start,
        "skipped_clients": skipped,
        "avg_aggregation_ms": avg_agg_ms,
        "latest_global_loss": latest_loss,
        "successful_aggregations": successful_aggs,
        "failed_aggregations": failed_aggs,
        "latest_global_version": latest_global_ver,
        "latest_global_sha256": latest_model_meta.get("sha256") if latest_model_meta else None,
        "latest_global_timestamp": latest_model_meta.get("timestamp") if latest_model_meta else None,
        "latest_global_round": latest_model_meta.get("round_num") if latest_model_meta else None,
        "latest_global_params": latest_model_meta.get("total_params") if latest_model_meta else None,
        "latest_global_tensors": latest_model_meta.get("num_tensors") if latest_model_meta else None,
        "pending_model_syncs": pending_syncs,
        "recent_activity": recent_logs_all[:8],
        "payload_size_mb": payload_mb,
        "dp_enabled": False,
        "tls_enabled": False,
        "secure_aggregation_enabled": False,
        "zero_raw_data_verified": False,
        "privacy_summary": "Only LoRA parameter updates, scalar scores, and class counts are accepted. DP, TLS, and Secure Aggregation are not enabled.",
        "db_path": DB_PATH,
        "has_benchmark": len(_discover_all_runs()) > 0,
    }


def _classify_client_freshness(last_active: Optional[str], stale_seconds: int = 300) -> str:
    """Computes honest client recency status from SQLite last_active timestamp."""
    if not last_active:
        return "unknown"
    try:
        from datetime import datetime as _dt, timezone as _tz
        raw = str(last_active).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        parsed = _dt.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_tz.utc)
        age = (_dt.now(_tz.utc) - parsed).total_seconds()
        if age < 0:
            age = 0.0
        return "recently_seen" if age <= stale_seconds else "stale"
    except Exception:
        return "unknown"


@app.get("/api/server/clients")
def get_clients() -> Dict[str, Any]:
    stale_seconds = max(1, int(os.getenv("FEDTHREAT_CLIENT_STALE_SECONDS", "300")))
    clients = registry.get_all_clients()
    stats = registry.get_client_selection_stats()
    latest = registry.get_latest_selection_round().get("rows", [])
    latest_by_id = {r["client_id"]: r for r in latest}
    contrib_summary = registry.get_contributions_summary().get("by_client", {})

    latest_model_meta = model_store.get_latest_metadata()
    latest_global_ver = int(latest_model_meta["version"]) if latest_model_meta else None
    all_dists = registry.get_model_distributions(limit=500)
    last_dl_by_client: Dict[str, Dict[str, Any]] = {}
    for d in all_dists:
        cid_d = str(d.get("client_id", ""))
        if str(d.get("status", "")).lower() == "downloaded":
            cur = last_dl_by_client.get(cid_d)
            if cur is None or int(d.get("version", 0)) > int(cur.get("version", 0)):
                last_dl_by_client[cid_d] = d

    enriched = []
    for c in clients:
        cid = c["client_id"]
        st = stats.get(cid, {})
        lr = latest_by_id.get(cid, {})
        cb = contrib_summary.get(cid, {})
        dl = last_dl_by_client.get(cid)
        dl_ver = int(dl["version"]) if dl else None
        if latest_global_ver is None:
            sync_status = "no_global_model"
        elif dl_ver is None:
            sync_status = "not_downloaded"
        elif dl_ver >= latest_global_ver:
            sync_status = "synced"
        else:
            sync_status = "outdated"

        freshness = _classify_client_freshness(c.get("last_active"), stale_seconds=stale_seconds)
        enriched.append({
            **c,
            "connection_status": freshness,
            "is_stale": freshness != "recently_seen",
            "last_heartbeat": None,
            "times_selected": st.get("times_selected", 0),
            "consecutive_streak": st.get("consecutive_streak", 0),
            "last_selected_round": st.get("last_selected_round"),
            "last_participation_round": cb.get("last_round"),
            "total_samples_contributed": cb.get("total_samples", 0),
            "last_role": lr.get("role", st.get("last_role", "standby")),
            "latest_final_score": lr.get("final_score"),
            "latest_reason": lr.get("reason", ""),
            "local_model_version": None,
            "last_downloaded_version": dl_ver,
            "last_downloaded_at": dl.get("timestamp") if dl else None,
            "latest_global_version": latest_global_ver,
            "sync_status": sync_status,
        })
    return {
        "clients": enriched,
        "latest_global_version": latest_global_ver,
        "stale_threshold_seconds": stale_seconds,
        "recently_seen_count": sum(1 for c in enriched if c["connection_status"] == "recently_seen"),
        "stale_count": sum(1 for c in enriched if c["connection_status"] == "stale"),
        "connection_tracking": "last_seen_only",
    }


@app.get("/api/server/selection/latest")
def get_latest_selection() -> Dict[str, Any]:
    return registry.get_latest_selection_round()


@app.get("/api/server/selection/history")
def get_selection_history(
    round_num: Optional[int] = Query(default=None),
    limit: int = Query(default=300, ge=1, le=2000),
) -> Dict[str, Any]:
    rows = registry.get_selection_history(round_num=round_num, limit=limit)
    rounds_present = sorted({int(r["round_num"]) for r in rows})
    return {
        "rows": rows,
        "rounds": rounds_present,
        "total": len(rows),
    }


@app.get("/api/server/class_distribution")
def get_class_distribution() -> Dict[str, Any]:
    agg = registry.get_aggregated_class_counts()
    return {
        "class_names": MITRE_CLASS_NAMES,
        "per_client": agg["per_client"],
        "global_totals": agg["global_totals"],
    }


@app.get("/api/server/rounds")
def get_rounds() -> Dict[str, Any]:
    return {"rounds": registry.get_round_history()}


@app.get("/api/server/logs")
def get_logs(
    limit: int = Query(default=80, ge=1, le=500),
    event_type: Optional[str] = Query(default=None),
) -> Dict[str, Any]:
    logs = registry.get_recent_logs(limit=limit)
    if event_type and event_type.upper() != "ALL":
        target = event_type.upper()
        logs = [l for l in logs if str(l.get("event_type", "")).upper() == target]
    event_types = sorted({str(l.get("event_type", "INFO")) for l in registry.get_recent_logs(limit=200)})
    return {"logs": logs, "event_types": event_types}


@app.get("/api/server/config")
def get_config() -> Dict[str, Any]:
    return _load_selector_config()


@app.post("/api/server/config")
def update_config(payload: SelectorConfigUpdate) -> Dict[str, Any]:
    cfg = _load_selector_config()
    if payload.selection_mode is not None:
        mode = payload.selection_mode.strip().lower()
        if mode not in SUPPORTED_SELECTION_MODES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid selection_mode '{mode}'. Allowed: {SUPPORTED_SELECTION_MODES}",
            )
        cfg["selection_mode"] = mode

    if payload.clients_per_round is not None:
        cfg["clients_per_round"] = int(payload.clients_per_round)
    if payload.num_anchors is not None:
        cfg["num_anchors"] = int(payload.num_anchors)
    if payload.ucb_beta is not None:
        cfg["ucb_beta"] = round(float(payload.ucb_beta), 4)
    if payload.repeat_penalty_gamma is not None:
        cfg["repeat_penalty_gamma"] = round(float(payload.repeat_penalty_gamma), 4)
    if payload.anchor_min_quality is not None:
        cfg["anchor_min_quality"] = round(float(payload.anchor_min_quality), 4)

    if payload.weights is not None:
        keys = ("novelty", "rarity", "quality", "utility")
        raw = {k: max(0.0, float(payload.weights.get(k, cfg["weights"].get(k, 0.25)))) for k in keys}
        total = sum(raw.values())
        if total <= 1e-9:
            raise HTTPException(status_code=400, detail="Weights must sum to a positive value.")
        cfg["weights"] = {k: round(v / total, 4) for k, v in raw.items()}

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(SELECTOR_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)

    registry.log_event(
        "CONFIG_UPDATED",
        f"Server dashboard updated selector config: mode={cfg['selection_mode']}, K={cfg['clients_per_round']}",
    )
    return {"status": "saved", "config": cfg}


def _compute_gini_from_counts(counts: List[int]) -> float:
    if not counts:
        return 0.0
    total = float(sum(counts))
    if total <= 0.0:
        return 0.0
    s = sorted(float(c) for c in counts)
    n = len(s)
    num = sum((2.0 * (i + 1) - n - 1.0) * v for i, v in enumerate(s))
    return round(max(0.0, min(1.0, num / (n * total))), 4)


def _derive_fairness_from_rows(
    rows: List[Dict[str, Any]],
    mode: str,
    known_clients: List[str],
) -> Dict[str, Any]:
    sub = sorted([r for r in rows if r.get("mode") == mode], key=lambda r: int(r.get("round_num", 0)))
    if not sub:
        return {"gini_coefficient": None, "max_consecutive_streak": None}
    if "gini_coefficient" in sub[-1] and sub[-1]["gini_coefficient"] is not None:
        return {
            "gini_coefficient": float(sub[-1]["gini_coefficient"]),
            "max_consecutive_streak": int(sub[-1].get("max_consecutive_streak", 0)),
        }
    all_ids = set(known_clients)
    for r in sub:
        for cid in str(r.get("selected_clients", "")).split(","):
            if cid.strip():
                all_ids.add(cid.strip())
    counts = {cid: 0 for cid in all_ids}
    cur_streak = {cid: 0 for cid in all_ids}
    max_streak = {cid: 0 for cid in all_ids}
    for r in sub:
        picked = {cid.strip() for cid in str(r.get("selected_clients", "")).split(",") if cid.strip()}
        for cid in all_ids:
            if cid in picked:
                counts[cid] += 1
                cur_streak[cid] += 1
                if cur_streak[cid] > max_streak[cid]:
                    max_streak[cid] = cur_streak[cid]
            else:
                cur_streak[cid] = 0
    return {
        "gini_coefficient": _compute_gini_from_counts(list(counts.values())),
        "max_consecutive_streak": max(max_streak.values()) if max_streak else 0,
    }


def _compute_best_by_metric(summary: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    specs = [
        ("final_accuracy", "max"),
        ("final_macro_f1", "max"),
        ("final_rare_recall", "max"),
        ("final_common_recall", "max"),
        ("final_benign_recall", "max"),
        ("noisy_selected_rate", "min"),
        ("gini_coefficient", "min"),
        ("max_consecutive_streak", "min"),
        ("avg_agg_ms", "min"),
    ]
    best: Dict[str, Dict[str, Any]] = {}
    for metric, direction in specs:
        candidates = []
        for s in summary:
            val = s.get(metric)
            if val is None or val == "":
                continue
            try:
                candidates.append((str(s["mode"]), float(val)))
            except (TypeError, ValueError):
                continue
        if not candidates:
            continue
        winner_mode, winner_val = (
            max(candidates, key=lambda x: x[1])
            if direction == "max"
            else min(candidates, key=lambda x: x[1])
        )
        best[metric] = {
            "mode": winner_mode,
            "value": winner_val,
            "direction": direction,
        }
    return best


def _load_run_bundle(run_id: str, run_dir: str, is_legacy: bool = False) -> Optional[Dict[str, Any]]:
    bench_csv = os.path.join(run_dir, "selection_benchmark.csv")
    summary_csv = os.path.join(run_dir, "selection_summary.csv")
    timeline_json = os.path.join(run_dir, "selection_timeline.json")
    meta_json = os.path.join(run_dir, "metadata.json")
    plot_png = os.path.join(run_dir, "selection_comparison.png")

    if not (os.path.exists(bench_csv) or os.path.exists(meta_json)):
        return None

    rows: List[Dict[str, Any]] = []
    if os.path.exists(bench_csv):
        with open(bench_csv, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                parsed: Dict[str, Any] = dict(row)
                for num_col in (
                    "round_num",
                    "num_clients",
                    "selection_fraction",
                    "participation_pct",
                    "selected_count",
                    "num_hunters",
                    "num_anchors",
                    "overall_accuracy",
                    "macro_f1",
                    "rare_class_recall",
                    "common_class_recall",
                    "benign_recall",
                    "global_loss",
                    "noisy_selected_rate",
                    "gini_coefficient",
                    "max_consecutive_streak",
                    "agg_ms",
                    "round_seconds",
                    "seed",
                ):
                    if num_col in parsed and parsed[num_col] != "":
                        try:
                            if num_col in ("round_num", "num_clients", "selected_count", "num_hunters", "num_anchors", "max_consecutive_streak", "seed"):
                                parsed[num_col] = int(float(parsed[num_col]))
                            else:
                                parsed[num_col] = float(parsed[num_col])
                        except (TypeError, ValueError):
                            pass
                rows.append(parsed)

    timeline = None
    if os.path.exists(timeline_json):
        try:
            with open(timeline_json, "r", encoding="utf-8") as f:
                timeline = json.load(f)
        except Exception:
            timeline = None

    metadata: Dict[str, Any] = {}
    if os.path.exists(meta_json):
        try:
            with open(meta_json, "r", encoding="utf-8") as f:
                metadata = json.load(f)
        except Exception:
            metadata = {}
    elif isinstance(timeline, dict) and isinstance(timeline.get("metadata"), dict):
        metadata = dict(timeline["metadata"])

    known_clients = list((timeline or {}).get("client_kinds", {}).keys())
    target_rounds = int(metadata.get("rounds") or (max((int(r.get("round_num", 0)) for r in rows), default=0)))
    num_clients = int(metadata.get("num_clients") or (int(rows[0]["num_clients"]) if rows and "num_clients" in rows[0] else len(known_clients)))
    k_per_round = int(metadata.get("k_per_round") or (int(rows[0]["selected_count"]) if rows and "selected_count" in rows[0] else 0))
    if "participation_pct" in metadata:
        participation_pct = round(float(metadata["participation_pct"]), 1)
    elif rows and "participation_pct" in rows[0]:
        participation_pct = round(float(rows[0]["participation_pct"]), 1)
    elif num_clients > 0 and k_per_round > 0:
        participation_pct = round((k_per_round / num_clients) * 100.0, 1)
    else:
        participation_pct = 0.0

    modes_present = list(dict.fromkeys([str(r.get("mode")) for r in rows if r.get("mode")]))
    expected_modes = metadata.get("modes") or list(SUPPORTED_SELECTION_MODES)
    rounds_completed_by_mode = {
        m: len({int(r.get("round_num", 0)) for r in rows if r.get("mode") == m})
        for m in expected_modes
    }
    total_completed = sum(rounds_completed_by_mode.values())
    total_expected = len(expected_modes) * max(1, target_rounds) if target_rounds else total_completed

    completion_status = metadata.get("completion_status")
    if not completion_status:
        if rows and total_expected > 0 and total_completed >= total_expected:
            completion_status = "completed"
        elif rows:
            completion_status = "partial"
        else:
            completion_status = "unavailable"

    summary: List[Dict[str, Any]] = []
    if os.path.exists(summary_csv):
        with open(summary_csv, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                s_row: Dict[str, Any] = dict(row)
                for k, v in s_row.items():
                    if k not in ("mode", "completion_status") and v != "":
                        try:
                            s_row[k] = int(float(v)) if k in ("num_clients", "selected_per_round", "rounds_completed", "target_rounds", "max_consecutive_streak") else float(v)
                        except (TypeError, ValueError):
                            pass
                fair = _derive_fairness_from_rows(rows, str(s_row.get("mode", "")), known_clients)
                if s_row.get("gini_coefficient") in (None, ""):
                    s_row["gini_coefficient"] = fair["gini_coefficient"]
                if s_row.get("max_consecutive_streak") in (None, ""):
                    s_row["max_consecutive_streak"] = fair["max_consecutive_streak"]
                if "avg_agg_ms" not in s_row:
                    s_row["avg_agg_ms"] = None
                s_row.setdefault("num_clients", num_clients)
                s_row.setdefault("participation_pct", participation_pct)
                s_row.setdefault("selected_per_round", k_per_round)
                s_row.setdefault("rounds_completed", rounds_completed_by_mode.get(str(s_row.get("mode", "")), 0))
                s_row.setdefault("target_rounds", target_rounds)
                s_row.setdefault("completion_status", "completed" if int(s_row["rounds_completed"]) >= max(1, target_rounds) else "partial")
                summary.append(s_row)
    elif rows:
        for mode in modes_present:
            sub = sorted([r for r in rows if r.get("mode") == mode], key=lambda r: int(r.get("round_num", 0)))
            last = sub[-1]
            tail = sub[-min(3, len(sub)):]
            fair = _derive_fairness_from_rows(rows, mode, known_clients)
            agg_vals = [float(x["agg_ms"]) for x in sub if x.get("agg_ms") is not None]
            summary.append({
                "mode": mode,
                "num_clients": num_clients,
                "participation_pct": participation_pct,
                "selected_per_round": k_per_round,
                "rounds_completed": len(sub),
                "target_rounds": target_rounds,
                "completion_status": "completed" if len(sub) >= max(1, target_rounds) else "partial",
                "final_accuracy": float(last.get("overall_accuracy", 0.0)),
                "avg_last3_accuracy": round(sum(float(x.get("overall_accuracy", 0.0)) for x in tail) / len(tail), 4),
                "final_macro_f1": float(last.get("macro_f1", 0.0)),
                "final_rare_recall": float(last.get("rare_class_recall", 0.0)),
                "final_common_recall": float(last.get("common_class_recall", 0.0)),
                "final_benign_recall": float(last.get("benign_recall", 0.0)),
                "noisy_selected_rate": float(last.get("noisy_selected_rate", 0.0)),
                "gini_coefficient": fair["gini_coefficient"],
                "max_consecutive_streak": fair["max_consecutive_streak"],
                "avg_agg_ms": round(sum(agg_vals) / len(agg_vals), 2) if agg_vals else None,
                "total_seconds": round(sum(float(x.get("round_seconds", 0.0)) for x in sub), 1),
            })

    mtime = os.path.getmtime(bench_csv) if os.path.exists(bench_csv) else os.path.getmtime(meta_json)
    timestamp = metadata.get("timestamp_updated") or metadata.get("timestamp_start")
    if not timestamp:
        import datetime as _dt
        timestamp = _dt.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")

    meta_out = {
        **metadata,
        "run_id": run_id,
        "is_legacy": is_legacy,
        "num_clients": num_clients,
        "participation_pct": participation_pct,
        "k_per_round": k_per_round,
        "rounds": target_rounds,
        "rounds_completed_by_mode": rounds_completed_by_mode,
        "total_rounds_completed": total_completed,
        "total_rounds_expected": total_expected,
        "completion_status": completion_status,
        "timestamp": timestamp,
        "mtime": mtime,
        "has_plot": os.path.exists(plot_png),
        "modes": expected_modes,
    }
    return {
        "has_data": len(rows) > 0,
        "run_id": run_id,
        "metadata": meta_out,
        "rows": rows,
        "summary": summary,
        "best_by_metric": _compute_best_by_metric(summary),
        "timeline": timeline,
    }


def _discover_all_runs() -> List[Dict[str, Any]]:
    discovered: List[Dict[str, Any]] = []
    if os.path.isdir(RUNS_DIR):
        for name in sorted(os.listdir(RUNS_DIR)):
            full = os.path.join(RUNS_DIR, name)
            if not os.path.isdir(full):
                continue
            bundle = _load_run_bundle(name, full, is_legacy=False)
            if bundle is None:
                continue
            discovered.append({
                "run_id": name,
                "is_legacy": False,
                **bundle["metadata"],
                "summary": bundle["summary"],
                "best_by_metric": bundle["best_by_metric"],
                "has_data": bundle["has_data"],
            })

    legacy_bundle = _load_run_bundle("legacy_c6_k3_r5", RESULTS_DIR, is_legacy=True)
    if legacy_bundle is not None:
        discovered.append({
            "run_id": "legacy_c6_k3_r5",
            "is_legacy": True,
            **legacy_bundle["metadata"],
            "summary": legacy_bundle["summary"],
            "best_by_metric": legacy_bundle["best_by_metric"],
            "has_data": legacy_bundle["has_data"],
        })

    discovered.sort(key=lambda x: float(x.get("mtime", 0.0)), reverse=True)
    return discovered


def _resolve_run_bundle(run_id: str) -> Optional[Dict[str, Any]]:
    if run_id == "legacy_c6_k3_r5":
        return _load_run_bundle(run_id, RESULTS_DIR, is_legacy=True)
    safe_name = os.path.basename(run_id)
    if safe_name != run_id:
        return None
    full = os.path.join(RUNS_DIR, safe_name)
    if not os.path.isdir(full):
        return None
    return _load_run_bundle(safe_name, full, is_legacy=False)


@app.get("/api/server/benchmarks")
def list_benchmarks() -> Dict[str, Any]:
    runs = _discover_all_runs()
    return {
        "runs": runs,
        "count": len(runs),
    }


@app.get("/api/server/benchmarks/compare")
def compare_benchmarks(
    run_ids: Optional[str] = Query(default=None, description="Comma-separated run IDs to compare"),
) -> Dict[str, Any]:
    all_runs = _discover_all_runs()
    if run_ids:
        wanted = [r.strip() for r in run_ids.split(",") if r.strip()]
    else:
        wanted = [r["run_id"] for r in all_runs]

    selected: List[Dict[str, Any]] = []
    missing: List[str] = []
    for rid in wanted:
        match = next((r for r in all_runs if r["run_id"] == rid), None)
        if match is None:
            missing.append(rid)
        else:
            selected.append(match)

    # Dynamic population scaling series (one entry per run sorted by num_clients, participation_pct)
    scaling_series: List[Dict[str, Any]] = []
    for r in sorted(selected, key=lambda x: (int(x.get("num_clients", 0)), float(x.get("participation_pct", 0.0)))):
        point: Dict[str, Any] = {
            "run_id": r["run_id"],
            "label": f"N={r.get('num_clients', 0)} ({int(round(float(r.get('participation_pct', 0.0))))}%)",
            "num_clients": int(r.get("num_clients", 0)),
            "participation_pct": float(r.get("participation_pct", 0.0)),
            "k_per_round": int(r.get("k_per_round", 0)),
            "completion_status": r.get("completion_status", "unknown"),
        }
        for s in r.get("summary", []):
            m = s.get("mode")
            if m:
                point[f"{m}_acc"] = round(float(s.get("final_accuracy", 0.0)) * 100.0, 2)
                point[f"{m}_f1"] = round(float(s.get("final_macro_f1", 0.0)) * 100.0, 2)
                point[f"{m}_rare"] = round(float(s.get("final_rare_recall", 0.0)) * 100.0, 2)
                point[f"{m}_benign"] = round(float(s.get("final_benign_recall", 0.0)) * 100.0, 2)
                point[f"{m}_noisy"] = round(float(s.get("noisy_selected_rate", 0.0)) * 100.0, 2)
                if s.get("gini_coefficient") is not None:
                    point[f"{m}_gini"] = float(s["gini_coefficient"])
                if s.get("avg_agg_ms") is not None:
                    point[f"{m}_agg_ms"] = float(s["avg_agg_ms"])
        scaling_series.append(point)

    return {
        "runs": selected,
        "missing_ids": missing,
        "scaling_series": scaling_series,
    }


@app.get("/api/server/benchmarks/{run_id}")
def get_benchmark_by_id(run_id: str) -> Dict[str, Any]:
    bundle = _resolve_run_bundle(run_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail=f"Benchmark run '{run_id}' not found.")
    return bundle


@app.get("/api/server/benchmark")
def get_benchmark(run_id: Optional[str] = Query(default=None)) -> Dict[str, Any]:
    runs = _discover_all_runs()
    if run_id:
        bundle = _resolve_run_bundle(run_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail=f"Benchmark run '{run_id}' not found.")
        return {**bundle, "runs": runs}

    if not runs:
        return {
            "has_data": False,
            "message": "No benchmark results yet. Run scripts/benchmark_selection.py to generate real benchmark runs.",
            "rows": [],
            "summary": [],
            "best_by_metric": {},
            "timeline": None,
            "metadata": None,
            "runs": [],
        }

    # Prefer newest completed run; otherwise newest available run
    preferred = next((r for r in runs if r.get("completion_status") == "completed"), runs[0])
    bundle = _resolve_run_bundle(preferred["run_id"])
    if bundle is None:
        return {"has_data": False, "rows": [], "summary": [], "best_by_metric": {}, "timeline": None, "runs": runs}
    return {**bundle, "runs": runs}


@app.get("/api/server/privacy_sample")
def get_privacy_sample() -> Dict[str, Any]:
    """Returns a real schema snapshot of scalar fields persisted in SQLite (no wire-packet claims)."""
    latest = registry.get_latest_selection_round().get("rows", [])
    latest_meta = model_store.get_latest_metadata()
    tensor_count = int(latest_meta["num_tensors"]) if latest_meta and "num_tensors" in latest_meta else None
    if latest:
        r = latest[0]
        sample = {
            "client_id": r["client_id"],
            "novelty_score": r["novelty_score"],
            "quality_score": r["quality_score"],
            "local_loss": r["local_loss"],
            "num_samples": r["num_samples"],
            "class_counts": r.get("class_counts", {}),
            "lora_tensors_in_checkpoint": tensor_count,
            "dp_enabled": False,
            "tls_enabled": False,
            "secure_aggregation_enabled": False,
        }
    else:
        sample = {
            "client_id": None,
            "novelty_score": None,
            "quality_score": None,
            "local_loss": None,
            "num_samples": None,
            "class_counts": {},
            "lora_tensors_in_checkpoint": tensor_count,
            "dp_enabled": False,
            "tls_enabled": False,
            "secure_aggregation_enabled": False,
        }
    return {
        "sample_payload": sample,
        "source": "sqlite_scalar_schema" if latest else "empty_schema",
        "note": "Reflects fields stored by ServerRegistry; raw packets/incidents/CTI text have no server DB columns.",
    }


# ----------------------------------------------------------------------
# Authenticated Global Model Distribution Endpoints (Phase 1)
# Accessible to ANY registered eligible client (selected or non-selected)
# ----------------------------------------------------------------------
@app.get("/api/server/model/latest")
def get_latest_model_metadata(request: Request) -> Dict[str, Any]:
    _require_model_client_auth(request)
    ok, meta, reason = model_store.verify_checkpoint(version=None)
    if not meta:
        raise HTTPException(status_code=404, detail="No persisted global model version available yet.")
    if not ok:
        # Attempt safe fallback to newest valid prior version
        arrays, fallback_meta = model_store.load_version(version=None, allow_fallback_to_previous=True)
        if arrays is None or fallback_meta is None:
            raise HTTPException(status_code=500, detail=f"Global checkpoint unavailable or corrupted: {reason}")
        meta = fallback_meta
    return {
        "version": int(meta["version"]),
        "round_num": int(meta.get("round_num", 0)),
        "timestamp": meta.get("timestamp"),
        "sha256": meta.get("sha256"),
        "num_tensors": int(meta.get("num_tensors", 0)),
        "tensor_shapes": meta.get("tensor_shapes", []),
        "total_params": int(meta.get("total_params", 0)),
        "payload_bytes": int(meta.get("payload_bytes", 0)),
        "selection_mode": meta.get("selection_mode"),
        "global_loss": float(meta.get("global_loss", 0.0)),
        "num_clients": int(meta.get("num_clients", 0)),
        "total_samples": int(meta.get("total_samples", 0)),
        "status": meta.get("status", "valid"),
    }


@app.get("/api/server/model/versions")
def list_model_versions(request: Request) -> Dict[str, Any]:
    _require_model_client_auth(request)
    versions = model_store.list_versions()
    public_versions = [
        {
            "version": int(m["version"]),
            "round_num": int(m.get("round_num", 0)),
            "timestamp": m.get("timestamp"),
            "sha256": m.get("sha256"),
            "num_tensors": int(m.get("num_tensors", 0)),
            "total_params": int(m.get("total_params", 0)),
            "payload_bytes": int(m.get("payload_bytes", 0)),
            "selection_mode": m.get("selection_mode"),
            "global_loss": float(m.get("global_loss", 0.0)),
            "num_clients": int(m.get("num_clients", 0)),
            "total_samples": int(m.get("total_samples", 0)),
            "status": m.get("status", "valid"),
        }
        for m in versions
    ]
    return {"versions": public_versions, "count": len(public_versions)}


def _serve_verified_model_download(client_id: str, version: Optional[int]) -> FileResponse:
    ok, meta, reason = model_store.verify_checkpoint(version=version)
    if not meta:
        target_label = "latest" if version is None else f"v{version}"
        raise HTTPException(status_code=404, detail=f"Global model version '{target_label}' not found.")
    if not ok:
        if version is None:
            _, fallback_meta = model_store.load_version(version=None, allow_fallback_to_previous=True)
            if fallback_meta is None:
                raise HTTPException(status_code=500, detail=f"Global checkpoint invalid: {reason}")
            meta = fallback_meta
        else:
            raise HTTPException(status_code=500, detail=f"Global model v{version} failed integrity check: {reason}")

    artifact_path, _ = model_store.get_artifact_path(version=int(meta["version"]))
    if not artifact_path or not os.path.exists(artifact_path):
        raise HTTPException(status_code=404, detail="Model artifact file missing on server.")

    registry.record_model_distribution(
        version=int(meta["version"]),
        client_id=client_id,
        status="downloaded",
        details=f"round={meta.get('round_num')}, sha256={str(meta.get('sha256', ''))[:12]}",
    )

    headers = {
        "X-Model-Version": str(meta["version"]),
        "X-Model-Round": str(meta.get("round_num", 0)),
        "X-Model-SHA256": str(meta.get("sha256", "")),
        "X-Model-Timestamp": str(meta.get("timestamp", "")),
    }
    return FileResponse(
        path=artifact_path,
        media_type="application/octet-stream",
        filename=f"global_lora_v{int(meta['version']):04d}.npz",
        headers=headers,
    )


@app.get("/api/server/model/latest/download")
def download_latest_model(request: Request):
    client_id = _require_model_client_auth(request)
    return _serve_verified_model_download(client_id=client_id, version=None)


@app.get("/api/server/model/versions/{version}/download")
def download_specific_model_version(version: int, request: Request):
    client_id = _require_model_client_auth(request)
    if version < 1:
        raise HTTPException(status_code=400, detail="Version must be >= 1.")
    return _serve_verified_model_download(client_id=client_id, version=version)


# ----------------------------------------------------------------------
# Phase 2 Read-Only Monitoring Endpoints (Zero Raw Data / Zero Weights)
# ----------------------------------------------------------------------
def _inspect_seed_lora(path: str) -> Dict[str, Any]:
    sf = os.path.join(path, "adapter_model.safetensors")
    cfg_path = os.path.join(path, "adapter_config.json")
    info: Dict[str, Any] = {
        "exists": os.path.exists(sf),
        "path": path,
        "payload_bytes": os.path.getsize(sf) if os.path.exists(sf) else None,
        "num_tensors": None,
        "num_classes": None,
        "r": None,
        "lora_alpha": None,
        "target_modules": None,
        "peft_version": None,
    }
    if os.path.exists(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            info["r"] = cfg.get("r")
            info["lora_alpha"] = cfg.get("lora_alpha")
            info["target_modules"] = cfg.get("target_modules")
            info["peft_version"] = cfg.get("peft_version")
        except Exception:
            pass
    if os.path.exists(sf):
        try:
            from safetensors import safe_open
            with safe_open(sf, framework="pt") as f:
                keys = list(f.keys())
                info["num_tensors"] = len(keys)
                for key in keys:
                    if "out_proj.weight" in key:
                        info["num_classes"] = int(f.get_tensor(key).shape[0])
                        break
        except Exception:
            pass
    return info


@app.get("/api/server/models/summary")
def get_models_summary() -> Dict[str, Any]:
    """Read-only global model versioning & distribution overview for the Server Dashboard."""
    latest_meta = model_store.get_latest_metadata()
    latest_ver = int(latest_meta["version"]) if latest_meta else None
    versions = model_store.list_versions()
    distributions = registry.get_model_distributions(limit=200)
    clients = registry.get_all_clients()

    dl_counts_by_ver: Dict[int, int] = {}
    download_failures = 0
    best_dl_by_client: Dict[str, int] = {}
    for d in distributions:
        ver_d = int(d.get("version", 0))
        st_d = str(d.get("status", "")).lower()
        cid_d = str(d.get("client_id", ""))
        if st_d == "downloaded":
            dl_counts_by_ver[ver_d] = dl_counts_by_ver.get(ver_d, 0) + 1
            if ver_d > best_dl_by_client.get(cid_d, 0):
                best_dl_by_client[cid_d] = ver_d
        else:
            download_failures += 1

    enriched_versions = [
        {
            "version": int(m["version"]),
            "round_num": int(m.get("round_num", 0)),
            "timestamp": m.get("timestamp"),
            "sha256": m.get("sha256"),
            "num_tensors": int(m.get("num_tensors", 0)),
            "tensor_shapes": m.get("tensor_shapes", []),
            "total_params": int(m.get("total_params", 0)),
            "payload_bytes": int(m.get("payload_bytes", 0)),
            "selection_mode": m.get("selection_mode"),
            "global_loss": float(m.get("global_loss", 0.0)),
            "num_clients": int(m.get("num_clients", 0)),
            "total_samples": int(m.get("total_samples", 0)),
            "status": m.get("status", "valid"),
            "download_count": dl_counts_by_ver.get(int(m["version"]), 0),
        }
        for m in versions
    ]

    clients_synced = 0
    clients_outdated = 0
    clients_never_downloaded = 0
    client_sync_rows = []
    for c in clients:
        cid = c["client_id"]
        best_v = best_dl_by_client.get(cid)
        if latest_ver is None:
            sync_st = "no_global_model"
        elif best_v is None:
            sync_st = "not_downloaded"
            clients_never_downloaded += 1
        elif best_v >= latest_ver:
            sync_st = "synced"
            clients_synced += 1
        else:
            sync_st = "outdated"
            clients_outdated += 1
        client_sync_rows.append({
            "client_id": cid,
            "last_downloaded_version": best_v,
            "latest_global_version": latest_ver,
            "sync_status": sync_st,
        })

    seed_dir = os.path.join(os.path.dirname(__file__), "models", "global_lora_base")
    return {
        "latest_version": latest_ver,
        "latest_model": enriched_versions[0] if enriched_versions else None,
        "versions": enriched_versions,
        "total_versions": len(enriched_versions),
        "clients_synced": clients_synced,
        "clients_outdated": clients_outdated,
        "clients_never_downloaded": clients_never_downloaded,
        "download_failures": download_failures,
        "client_sync": client_sync_rows,
        "recent_distributions": distributions[:30],
        "seed_checkpoint": _inspect_seed_lora(seed_dir),
    }


@app.get("/api/server/training/summary")
def get_training_summary() -> Dict[str, Any]:
    """Read-only federated training round summary from SQLite."""
    rounds = registry.get_round_history()
    sel_rows = registry.get_selection_history(limit=1000)
    contrib = registry.get_contributions_summary().get("by_round", {})
    model_vers = {int(v["round_num"]): int(v["version"]) for v in registry.get_model_versions(limit=200)}
    logs = registry.get_recent_logs(limit=500)

    sel_by_round: Dict[int, List[Dict[str, Any]]] = {}
    for sr in sel_rows:
        sel_by_round.setdefault(int(sr["round_num"]), []).append(sr)

    rejected_by_round: Dict[int, int] = {}
    failed_aggs = 0
    for lg in logs:
        et = str(lg.get("event_type", "")).upper()
        msg = str(lg.get("message", ""))
        if et == "ROUND_FAILED":
            failed_aggs += 1
        if et == "UPDATE_DROPPED" and msg.startswith("Round "):
            try:
                rn = int(msg.split(" ", 2)[1].rstrip(":"))
                rejected_by_round[rn] = rejected_by_round.get(rn, 0) + 1
            except (IndexError, ValueError):
                pass

    round_details = []
    total_accepted = 0
    total_rejected = sum(rejected_by_round.values())
    for r in rounds:
        rn = int(r["round_num"])
        s_list = sel_by_round.get(rn, [])
        hunters = [x["client_id"] for x in s_list if x.get("role") == "hunter"]
        anchors = [x["client_id"] for x in s_list if x.get("role") == "anchor"]
        cold_start = [x["client_id"] for x in s_list if x.get("role") == "cold_start"]
        skipped = [x["client_id"] for x in s_list if x.get("role") == "skipped"]
        c_info = contrib.get(rn, {})
        accepted = int(c_info.get("accepted_count", r.get("num_clients_participated", 0)))
        rejected = rejected_by_round.get(rn, 0)
        total_accepted += accepted
        round_details.append({
            "round_num": rn,
            "timestamp": r.get("timestamp"),
            "status": r.get("status", "completed"),
            "aggregation_duration_ms": round(float(r.get("aggregation_duration_ms", 0.0)), 2),
            "global_loss": round(float(r.get("global_loss", 0.0)), 4),
            "num_clients_participated": int(r.get("num_clients_participated", 0)),
            "hunters": hunters,
            "anchors": anchors,
            "cold_start": cold_start,
            "skipped": skipped,
            "updates_submitted": accepted + rejected,
            "updates_accepted": accepted,
            "updates_rejected": rejected,
            "total_samples": int(c_info.get("total_samples", 0)),
            "model_version": model_vers.get(rn),
        })

    return {
        "rounds": round_details,
        "total_rounds": len(round_details),
        "successful_aggregations": sum(1 for r in round_details if r["status"] == "completed"),
        "failed_aggregations": failed_aggs,
        "total_updates_accepted": total_accepted,
        "total_updates_rejected": total_rejected,
        "client_training_status": "not_tracked_live",
    }


@app.get("/api/server/threat_models")
def get_threat_models_status() -> Dict[str, Any]:
    """
    Read-only metadata overview of server-side model artifacts vs client-side components.
    Never exposes raw CTI samples, incident reports, logs, or RAG document text.
    """
    seed_dir = os.path.join(os.path.dirname(__file__), "models", "global_lora_base")
    latest_meta = model_store.get_latest_metadata()

    # Local disk presence checks for client-side artifacts (no raw text/docs returned)
    xgb_dir = os.path.join(PROJECT_ROOT, "client", "models", "xgboost")
    sensor_specs = [
        ("network", "Network Flow XGBoost", "CIC-IDS2018", "xgboost_baseline.json"),
        ("auth", "Authentication & IAM XGBoost", "BGL / Syslog", "xgboost_auth.json"),
        ("endpoint", "Endpoint / Host XGBoost", "Sysmon / DARPA", "xgboost_endpoint.json"),
        ("web", "Web & API XGBoost", "CSIC 2010", "xgboost_web.json"),
        ("cloud", "Cloud Audit XGBoost", "AWS CloudTrail", "xgboost_cloud.json"),
    ]
    xgboost_sensors = [
        {
            "id": sid,
            "name": name,
            "dataset": ds,
            "scope": "client_side",
            "local_artifact_present": os.path.exists(os.path.join(xgb_dir, fname)),
            "artifact_file": fname,
            "federated": False,
            "server_telemetry": "Not reported",
        }
        for sid, name, ds, fname in sensor_specs
    ]

    # Check MITRE ChromaDB metadata counts read-only (zero document text read)
    chroma_candidates = [
        os.path.join(PROJECT_ROOT, "client", "data", "MITRE_ATTACK", "chroma_db", "chroma.sqlite3"),
        os.path.join(PROJECT_ROOT, "Data", "MITRE_ATTACK", "chroma_db", "chroma.sqlite3"),
    ]
    chroma_path = next((p for p in chroma_candidates if os.path.exists(p)), None)
    mitre_chunks = None
    if chroma_path:
        try:
            import sqlite3 as _sqlite3
            conn = _sqlite3.connect(f"file:{chroma_path}?mode=ro", uri=True)
            row = conn.execute("""
                SELECT COUNT(e.id)
                FROM collections c
                JOIN segments s ON c.id = s.collection
                JOIN embeddings e ON s.id = e.segment_id
                WHERE c.name = 'mitre_enterprise'
            """).fetchone()
            mitre_chunks = int(row[0]) if row else None
            conn.close()
        except Exception:
            mitre_chunks = None

    # Check CTI dataset split row counts (aggregate counts only — zero sample text!)
    cti_splits = {}
    for split_name, fname in [("train", "train_cti.csv"), ("val", "val_cti.csv"), ("test", "test_cti.csv")]:
        fp = os.path.join(PROJECT_ROOT, "client", "data", fname)
        if os.path.exists(fp):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    row_cnt = max(0, sum(1 for _ in f) - 1)
                cti_splits[split_name] = {"exists": True, "row_count": row_cnt}
            except Exception:
                cti_splits[split_name] = {"exists": True, "row_count": None}
        else:
            cti_splits[split_name] = {"exists": False, "row_count": None}

    return {
        "server_side": {
            "securebert_seed_lora": _inspect_seed_lora(seed_dir),
            "global_persisted_model": latest_meta,
            "mitre_class_names": MITRE_CLASS_NAMES,
        },
        "client_side": {
            "securebert_local_lora": _inspect_seed_lora(os.path.join(PROJECT_ROOT, "client", "models", "securebert_lora")),
            "xgboost_sensors": xgboost_sensors,
            "cti_splits": cti_splits,
            "mitre_knowledge_base": {
                "present_on_local_disk": chroma_path is not None,
                "mitre_enterprise_chunks": mitre_chunks,
                "embedding_model": "all-MiniLM-L6-v2",
                "scope": "client_side",
                "server_telemetry": "Not reported",
            },
            "rag_ollama": {
                "scope": "client_side",
                "status": "Not reported",
                "note": "Ollama runs locally on each edge client; the central server does not monitor client RAG availability.",
            },
        },
    }


@app.get("/api/server/system/health")
def get_system_health() -> Dict[str, Any]:
    """Real process health, CPU/RAM/disk/GPU check, and error summaries."""
    import sqlite3 as _sqlite3

    db_ok = False
    db_bytes = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else None
    try:
        conn = _sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=2.0)
        conn.execute("SELECT 1").fetchone()
        conn.close()
        db_ok = True
    except Exception:
        db_ok = False

    cpu_pct = None
    mem_info: Dict[str, Any] = {"percent": None, "used_gb": None, "total_gb": None}
    disk_pct = None
    try:
        import psutil
        cpu_pct = round(float(psutil.cpu_percent(interval=0.05)), 1)
        vm = psutil.virtual_memory()
        mem_info = {
            "percent": round(float(vm.percent), 1),
            "used_gb": round(float(vm.used) / (1024 ** 3), 2),
            "total_gb": round(float(vm.total) / (1024 ** 3), 2),
        }
        disk_pct = round(float(psutil.disk_usage(os.path.dirname(__file__)).percent), 1)
    except Exception:
        pass

    gpu_info: Dict[str, Any] = {"available": False, "device": None, "vram_total_mb": None}
    try:
        import torch
        if torch.cuda.is_available():
            props = torch.cuda.get_device_properties(0)
            gpu_info = {
                "available": True,
                "device": str(torch.cuda.get_device_name(0)),
                "vram_total_mb": round(float(props.total_memory) / (1024 ** 2), 1),
            }
    except Exception:
        gpu_info = {"available": False, "device": None, "vram_total_mb": None}

    all_logs = registry.get_recent_logs(limit=200)
    recent_errors = [
        l for l in all_logs
        if str(l.get("log_level", "")).upper() in ("ERROR", "WARNING")
        or str(l.get("event_type", "")).upper() in ("ROUND_FAILED", "UPDATE_DROPPED", "SERVER_ERROR")
    ][:25]

    distributions = registry.get_model_distributions(limit=200)
    sync_errors = [d for d in distributions if str(d.get("status", "")).lower() != "downloaded"][:25]

    return {
        "api_status": "healthy",
        "grpc_online": _check_flower_online(),
        "grpc_address": f"127.0.0.1:{SERVER_PORT}",
        "db_accessible": db_ok,
        "db_size_bytes": db_bytes,
        "cpu_percent": cpu_pct,
        "memory": mem_info,
        "disk_percent": disk_pct,
        "gpu": gpu_info,
        "heartbeat_failures": None,
        "heartbeat_tracking": "not_tracked_live",
        "recent_errors": recent_errors,
        "sync_errors": sync_errors,
    }
