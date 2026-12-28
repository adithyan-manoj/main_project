import os
import json
import sqlite3
import logging
import threading
from datetime import datetime
from typing import Dict, Any, List, Optional
from contextlib import contextmanager

try:
    from server.config import DB_PATH, DATA_DIR
except ImportError:
    from config import DB_PATH, DATA_DIR

logging.basicConfig(level=logging.INFO, format="%(asctime)s [SERVER REGISTRY] %(message)s")


class ServerRegistry:
    """
    Central Server Database & State Tracker for FedThreat.
    Thread-safe SQLite store using re-entrant locking.
    """
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def _get_connection(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        """Initializes database schema with WAL mode for fast concurrent operations."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("PRAGMA journal_mode=WAL;")

                # 1. Clients Table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS clients (
                        client_id TEXT PRIMARY KEY,
                        org_name TEXT NOT NULL,
                        ip_address TEXT,
                        first_seen TEXT NOT NULL,
                        last_active TEXT NOT NULL,
                        total_rounds_participated INTEGER DEFAULT 0,
                        status TEXT DEFAULT 'active'
                    );
                """)

                # 2. Federated Rounds Table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS rounds (
                        round_num INTEGER PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        num_clients_participated INTEGER DEFAULT 0,
                        aggregation_duration_ms REAL DEFAULT 0.0,
                        global_loss REAL DEFAULT 0.0,
                        status TEXT DEFAULT 'pending'
                    );
                """)

                # 3. Client Contributions Table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS contributions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        round_num INTEGER NOT NULL,
                        client_id TEXT NOT NULL,
                        num_samples INTEGER DEFAULT 0,
                        weight_norm_delta REAL DEFAULT 0.0,
                        timestamp TEXT NOT NULL,
                        FOREIGN KEY (client_id) REFERENCES clients(client_id)
                    );
                """)

                # 4. Server Audit Logs Table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS server_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        log_level TEXT DEFAULT 'INFO',
                        event_type TEXT NOT NULL,
                        message TEXT NOT NULL
                    );
                """)

                # 5. TA-CSFedAvg++ Client Selection History Table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS client_selection_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        round_num INTEGER NOT NULL,
                        client_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        novelty_score REAL DEFAULT 0.0,
                        rarity_score REAL DEFAULT 0.0,
                        quality_score REAL DEFAULT 0.0,
                        utility_score REAL DEFAULT 0.0,
                        threat_score REAL DEFAULT 0.0,
                        exploration_bonus REAL DEFAULT 0.0,
                        repeat_penalty REAL DEFAULT 0.0,
                        final_score REAL DEFAULT 0.0,
                        local_loss REAL DEFAULT 0.0,
                        cosine_alignment REAL DEFAULT 0.0,
                        lora_divergence REAL DEFAULT 0.0,
                        num_samples INTEGER DEFAULT 0,
                        class_counts_json TEXT DEFAULT '{}',
                        selection_mode TEXT DEFAULT 'ta_csfedavg_pp',
                        reason TEXT DEFAULT '',
                        timestamp TEXT NOT NULL
                    );
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_selection_round
                    ON client_selection_history(round_num);
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_selection_client
                    ON client_selection_history(client_id);
                """)

                # 6. Global Model Versions Table (Phase 1 persistence & versioning)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS model_versions (
                        version INTEGER PRIMARY KEY,
                        round_num INTEGER NOT NULL,
                        timestamp TEXT NOT NULL,
                        num_clients INTEGER DEFAULT 0,
                        total_samples INTEGER DEFAULT 0,
                        global_loss REAL DEFAULT 0.0,
                        selection_mode TEXT DEFAULT 'ta_csfedavg_pp',
                        sha256 TEXT NOT NULL,
                        num_tensors INTEGER DEFAULT 0,
                        total_params INTEGER DEFAULT 0,
                        payload_bytes INTEGER DEFAULT 0,
                        checkpoint_dir TEXT DEFAULT '',
                        status TEXT DEFAULT 'valid',
                        metadata_json TEXT DEFAULT '{}'
                    );
                """)

                # 7. Global Model Distribution Log Table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS model_distributions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        version INTEGER NOT NULL,
                        client_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        status TEXT DEFAULT 'downloaded',
                        details TEXT DEFAULT ''
                    );
                """)
                conn.commit()
                logging.info(f"✅ Server Registry initialized at {self.db_path}")

    def register_or_update_client(self, client_id: str, org_name: str = "Unknown Org", ip_address: str = "127.0.0.1") -> Dict[str, Any]:
        """Registers a newly discovered client or updates last active timestamp."""
        now = datetime.utcnow().isoformat()
        is_new = False
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT client_id FROM clients WHERE client_id = ?", (client_id,))
                row = cursor.fetchone()

                if row is None:
                    is_new = True
                    cursor.execute("""
                        INSERT INTO clients (client_id, org_name, ip_address, first_seen, last_active, total_rounds_participated, status)
                        VALUES (?, ?, ?, ?, ?, 0, 'active')
                    """, (client_id, org_name, ip_address, now, now))
                else:
                    cursor.execute("""
                        UPDATE clients SET last_active = ?, status = 'active', ip_address = ?
                        WHERE client_id = ?
                    """, (now, ip_address, client_id))
                conn.commit()

        # Log event after releasing the client table lock
        if is_new:
            self.log_event("CLIENT_REGISTERED", f"New client '{org_name}' ({client_id}) connected from {ip_address}")
        return {"client_id": client_id, "status": "active", "updated_at": now}

    def record_contribution(self, round_num: int, client_id: str, num_samples: int, weight_norm_delta: float = 0.0):
        """Records telemetry sample count and parameter update magnitude from a client."""
        now = datetime.utcnow().isoformat()
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO contributions (round_num, client_id, num_samples, weight_norm_delta, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                """, (round_num, client_id, num_samples, weight_norm_delta, now))

                cursor.execute("""
                    UPDATE clients
                    SET total_rounds_participated = total_rounds_participated + 1,
                        last_active = ?
                    WHERE client_id = ?
                """, (now, client_id))
                conn.commit()

        self.log_event("CONTRIBUTION_RECORDED", f"Client {client_id} contributed {num_samples} samples in Round {round_num}")

    def record_round_completion(self, round_num: int, num_clients: int, duration_ms: float, global_loss: float = 0.0):
        """Records completed federated aggregation round."""
        now = datetime.utcnow().isoformat()
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT OR REPLACE INTO rounds (round_num, timestamp, num_clients_participated, aggregation_duration_ms, global_loss, status)
                    VALUES (?, ?, ?, ?, ?, 'completed')
                """, (round_num, now, num_clients, duration_ms, global_loss))
                conn.commit()

        self.log_event("ROUND_COMPLETED", f"Round {round_num} completed with {num_clients} clients in {duration_ms:.2f}ms (Loss: {global_loss:.4f})")

    def log_event(self, event_type: str, message: str, level: str = "INFO"):
        """Appends a timestamped audit log to the database."""
        now = datetime.utcnow().isoformat()
        with self._lock:
            try:
                with self._get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute("""
                        INSERT INTO server_logs (timestamp, log_level, event_type, message)
                        VALUES (?, ?, ?, ?)
                    """, (now, level, event_type, message))
                    conn.commit()
            except Exception as e:
                logging.error(f"Failed to record server log event: {e}")

    def get_all_clients(self) -> List[Dict[str, Any]]:
        """Returns all registered clients."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM clients ORDER BY last_active DESC")
                return [dict(row) for row in cursor.fetchall()]

    def get_round_history(self) -> List[Dict[str, Any]]:
        """Returns chronological list of all federated rounds."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM rounds ORDER BY round_num ASC")
                return [dict(row) for row in cursor.fetchall()]

    def get_recent_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns most recent server activity logs."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM server_logs ORDER BY id DESC LIMIT ?", (limit,))
                return [dict(row) for row in cursor.fetchall()]

    # ------------------------------------------------------------------
    # TA-CSFedAvg++ Selection History & Analytics Persistence
    # ------------------------------------------------------------------
    def record_selection_scores(self, round_num: int, score_rows: List[Dict[str, Any]]) -> None:
        """Persists per-client selection scores and roles for a federated round."""
        if not score_rows:
            return

        now = datetime.utcnow().isoformat()
        selected_summary = []

        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                for row in score_rows:
                    class_counts = row.get("class_counts")
                    if isinstance(class_counts, dict):
                        class_counts_json = json.dumps(class_counts)
                    else:
                        class_counts_json = str(row.get("class_counts_json", "{}"))

                    role = str(row.get("role", "skipped"))
                    client_id = str(row["client_id"])
                    if role != "skipped":
                        selected_summary.append(f"{client_id}({role})")

                    cursor.execute("""
                        INSERT INTO client_selection_history (
                            round_num, client_id, role,
                            novelty_score, rarity_score, quality_score, utility_score,
                            threat_score, exploration_bonus, repeat_penalty, final_score,
                            local_loss, cosine_alignment, lora_divergence,
                            num_samples, class_counts_json, selection_mode, reason, timestamp
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        int(round_num),
                        client_id,
                        role,
                        float(row.get("novelty_score", 0.0)),
                        float(row.get("rarity_score", 0.0)),
                        float(row.get("quality_score", 0.0)),
                        float(row.get("utility_score", 0.0)),
                        float(row.get("threat_score", 0.0)),
                        float(row.get("exploration_bonus", 0.0)),
                        float(row.get("repeat_penalty", 0.0)),
                        float(row.get("final_score", 0.0)),
                        float(row.get("local_loss", 0.0)),
                        float(row.get("cosine_alignment", 0.0)),
                        float(row.get("lora_divergence", 0.0)),
                        int(row.get("num_samples", 0)),
                        class_counts_json,
                        str(row.get("selection_mode", "ta_csfedavg_pp")),
                        str(row.get("reason", "")),
                        now,
                    ))
                conn.commit()

        mode = score_rows[0].get("selection_mode", "ta_csfedavg_pp")
        summary_text = ", ".join(selected_summary) if selected_summary else "none"
        self.log_event(
            "SELECTION_DECISION",
            f"Round {round_num} [{mode}]: selected {len(selected_summary)}/{len(score_rows)} -> {summary_text}",
        )

    def _hydrate_selection_row(self, row: sqlite3.Row) -> Dict[str, Any]:
        item = dict(row)
        try:
            item["class_counts"] = json.loads(item.get("class_counts_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            item["class_counts"] = {}
        return item

    def get_selection_history(self, round_num: Optional[int] = None, limit: int = 200) -> List[Dict[str, Any]]:
        """Returns persisted selection decisions, optionally filtered to one round."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                if round_num is not None:
                    cursor.execute("""
                        SELECT * FROM client_selection_history
                        WHERE round_num = ?
                        ORDER BY final_score DESC, id ASC
                        LIMIT ?
                    """, (int(round_num), int(limit)))
                else:
                    cursor.execute("""
                        SELECT * FROM client_selection_history
                        ORDER BY round_num DESC, final_score DESC, id ASC
                        LIMIT ?
                    """, (int(limit),))
                return [self._hydrate_selection_row(r) for r in cursor.fetchall()]

    def get_latest_selection_round(self) -> Dict[str, Any]:
        """Returns the latest recorded selection round number and all client score rows."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                latest = cursor.execute(
                    "SELECT MAX(round_num) AS max_round FROM client_selection_history"
                ).fetchone()
                max_round = latest["max_round"] if latest else None
                if max_round is None:
                    return {"round_num": None, "rows": []}

                rows = cursor.execute("""
                    SELECT * FROM client_selection_history
                    WHERE round_num = ?
                    ORDER BY CASE role WHEN 'skipped' THEN 1 ELSE 0 END ASC,
                             final_score DESC, id ASC
                """, (int(max_round),)).fetchall()
                return {
                    "round_num": int(max_round),
                    "rows": [self._hydrate_selection_row(r) for r in rows],
                }

    def get_client_selection_stats(self) -> Dict[str, Dict[str, Any]]:
        """
        Computes persistent selection statistics per client across recorded rounds:
          - times_selected: total rounds where role != 'skipped'
          - consecutive_streak: consecutive most-recent rounds where client was selected
          - last_selected_round: most recent round number where client was selected (or None)
          - last_role: most recent recorded role
        """
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                rows = cursor.execute("""
                    SELECT round_num, client_id, role
                    FROM client_selection_history
                    ORDER BY round_num ASC, id ASC
                """).fetchall()

        per_client: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            per_client.setdefault(r["client_id"], []).append({
                "round_num": int(r["round_num"]),
                "role": str(r["role"]),
            })

        stats: Dict[str, Dict[str, Any]] = {}
        for cid, history in per_client.items():
            # Deduplicate per round keeping last decision for that client in that round
            by_round: Dict[int, str] = {}
            for entry in history:
                by_round[entry["round_num"]] = entry["role"]

            ordered_rounds = sorted(by_round.keys())
            times_selected = sum(1 for rn in ordered_rounds if by_round[rn] != "skipped")
            selected_rounds = [rn for rn in ordered_rounds if by_round[rn] != "skipped"]
            last_selected_round = selected_rounds[-1] if selected_rounds else None
            last_role = by_round[ordered_rounds[-1]] if ordered_rounds else "unknown"

            # Streak counts consecutive rounds ending at the client's most recent recorded round
            streak = 0
            for rn in reversed(ordered_rounds):
                if by_round[rn] != "skipped":
                    streak += 1
                else:
                    break

            stats[cid] = {
                "times_selected": times_selected,
                "consecutive_streak": streak,
                "last_selected_round": last_selected_round,
                "last_role": last_role,
                "rounds_seen": len(ordered_rounds),
            }
        return stats

    def get_aggregated_class_counts(self) -> Dict[str, Any]:
        """Returns latest privacy-safe class count vector per client and the global sum."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                rows = cursor.execute("""
                    SELECT client_id, round_num, class_counts_json
                    FROM client_selection_history
                    ORDER BY round_num ASC, id ASC
                """).fetchall()

        per_client: Dict[str, Dict[str, int]] = {}
        for r in rows:
            try:
                raw_counts = json.loads(r["class_counts_json"] or "{}")
            except (TypeError, json.JSONDecodeError):
                raw_counts = {}
            clean_counts = {str(k): max(0, int(v)) for k, v in raw_counts.items()}
            per_client[r["client_id"]] = clean_counts

        global_totals: Dict[str, int] = {}
        for counts in per_client.values():
            for cls_key, val in counts.items():
                global_totals[cls_key] = global_totals.get(cls_key, 0) + val

        return {
            "per_client": per_client,
            "global_totals": global_totals,
        }

    # ------------------------------------------------------------------
    # Global Model Versioning & Distribution Persistence (Phase 1)
    # ------------------------------------------------------------------
    def is_client_registered(self, client_id: str) -> bool:
        """Returns True if client_id exists in clients table and is not revoked."""
        if not client_id or not str(client_id).strip():
            return False
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT status FROM clients WHERE client_id = ?",
                    (str(client_id).strip(),),
                ).fetchone()
                if row is None:
                    return False
                return str(row["status"]).lower() != "revoked"

    def record_model_version(self, meta: Dict[str, Any]) -> None:
        """Records a verified global model version after successful aggregation."""
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("""
                    INSERT OR REPLACE INTO model_versions (
                        version, round_num, timestamp, num_clients, total_samples,
                        global_loss, selection_mode, sha256, num_tensors, total_params,
                        payload_bytes, checkpoint_dir, status, metadata_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    int(meta["version"]),
                    int(meta.get("round_num", 0)),
                    str(meta.get("timestamp", datetime.utcnow().isoformat())),
                    int(meta.get("num_clients", 0)),
                    int(meta.get("total_samples", 0)),
                    float(meta.get("global_loss", 0.0)),
                    str(meta.get("selection_mode", "ta_csfedavg_pp")),
                    str(meta["sha256"]),
                    int(meta.get("num_tensors", 0)),
                    int(meta.get("total_params", 0)),
                    int(meta.get("payload_bytes", 0)),
                    str(meta.get("checkpoint_dir", "")),
                    str(meta.get("status", "valid")),
                    json.dumps(meta),
                ))
                conn.commit()
        self.log_event(
            "MODEL_VERSION_SAVED",
            f"Saved global model v{meta['version']} (round={meta.get('round_num')}, sha256={str(meta['sha256'])[:12]}...)",
        )

    def get_model_versions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute(
                    "SELECT * FROM model_versions ORDER BY version DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
                return [dict(r) for r in rows]

    def get_latest_model_version(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT * FROM model_versions WHERE status = 'valid' ORDER BY version DESC LIMIT 1"
                ).fetchone()
                return dict(row) if row else None

    def record_model_distribution(
        self,
        version: int,
        client_id: str,
        status: str = "downloaded",
        details: str = "",
    ) -> None:
        now = datetime.utcnow().isoformat()
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("""
                    INSERT INTO model_distributions (version, client_id, timestamp, status, details)
                    VALUES (?, ?, ?, ?, ?)
                """, (int(version), str(client_id), now, str(status), str(details)))
                conn.commit()
        self.log_event(
            "MODEL_DISTRIBUTED",
            f"Global model v{version} -> client '{client_id}' ({status})",
        )

    def get_model_distributions(
        self,
        version: Optional[int] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            with self._get_connection() as conn:
                if version is not None:
                    rows = conn.execute(
                        "SELECT * FROM model_distributions WHERE version = ? ORDER BY id DESC LIMIT ?",
                        (int(version), int(limit)),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM model_distributions ORDER BY id DESC LIMIT ?",
                        (int(limit),),
                    ).fetchall()
                return [dict(r) for r in rows]

    def get_contributions_summary(self) -> Dict[str, Any]:
        """Returns aggregate contribution metrics grouped by round and by client."""
        with self._lock:
            with self._get_connection() as conn:
                by_round_rows = conn.execute("""
                    SELECT round_num,
                           COUNT(*) AS accepted_count,
                           COALESCE(SUM(num_samples), 0) AS total_samples,
                           COUNT(DISTINCT client_id) AS unique_clients
                    FROM contributions
                    GROUP BY round_num
                    ORDER BY round_num ASC
                """).fetchall()
                by_client_rows = conn.execute("""
                    SELECT client_id,
                           MAX(round_num) AS last_round,
                           COUNT(*) AS updates_count,
                           COALESCE(SUM(num_samples), 0) AS total_samples
                    FROM contributions
                    GROUP BY client_id
                """).fetchall()
        return {
            "by_round": {int(r["round_num"]): dict(r) for r in by_round_rows},
            "by_client": {str(r["client_id"]): dict(r) for r in by_client_rows},
        }
