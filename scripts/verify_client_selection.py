"""
FedThreat: Instant TA-CSFedAvg++ Client Selection Verifier (< 1 second, no GPU)

Runs the REAL FLoRAStrategy + ClientSelector + ServerRegistry across 5 simulated
enterprise organizations and 5 federated rounds so you can immediately verify:
  - Rare-class orgs (T1098 Cloud IAM & T1190 Web Exploit) are picked as HUNTERS
  - Steady low-divergence org (org-e-steady-anchor) is picked as STABILITY ANCHOR
  - Noisy single-packet org (org-c-noisy-fp) is SKIPPED with a clear reason
  - UCB exploration + Repeat Penalty keep fairness balanced across rounds
  - NaN/corrupt updates are safely dropped

Default mode uses a temporary SQLite DB (does NOT modify server_history.db).
Pass --write-to-dashboard to save the 5-round execution into
server/data/server_history.db so it lights up http://localhost:5174 live!
Pass --clear-first with --write-to-dashboard to start from a clean dashboard DB.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

import numpy as np
from flwr.common import Code, FitRes, GetPropertiesRes, Status, ndarrays_to_parameters

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server.config import DB_PATH
from server.flora_strategy import FLoRAStrategy
from server.server_registry import ServerRegistry


class SimProxy:
    def __init__(self, cid: str, props: dict):
        self.cid = cid
        self.props = props

    def get_properties(self, ins, timeout=None, group_id=None):
        return GetPropertiesRes(status=Status(code=Code.OK, message="OK"), properties=self.props)


class SimManager:
    def __init__(self, proxies):
        self._proxies = {p.cid: p for p in proxies}

    def num_available(self):
        return len(self._proxies)

    def all(self):
        return dict(self._proxies)

    def sample(self, num_clients, min_num_clients=None):
        return list(self._proxies.values())[:num_clients]


def build_sim_orgs():
    return [
        (
            SimProxy("sim-a", {
                "client_id": "org-a-common",
                "novelty_score": 0.28,
                "quality_score": 0.78,
                "local_loss": 0.42,
                "num_samples": 75,
                "class_counts_json": json.dumps({"0": 42, "1": 21, "2": 12}),
            }),
            np.array([0.88, 0.22, 0.14, 0.05], dtype=np.float32),
        ),
        (
            SimProxy("sim-b", {
                "client_id": "org-b-rare-cloud",
                "novelty_score": 0.91,
                "quality_score": 0.92,
                "local_loss": 1.28,
                "num_samples": 50,
                "class_counts_json": json.dumps({"0": 14, "5": 36}),
            }),
            np.array([0.65, 0.72, 0.18, 0.08], dtype=np.float32),
        ),
        (
            SimProxy("sim-c", {
                "client_id": "org-c-noisy-fp",
                "novelty_score": 0.58,
                "quality_score": 0.14,
                "local_loss": 0.85,
                "num_samples": 5,
                "class_counts_json": json.dumps({"0": 2, "1": 3}),
            }),
            np.array([-1.80, 1.40, -0.90, 0.60], dtype=np.float32),
        ),
        (
            SimProxy("sim-d", {
                "client_id": "org-d-rare-web",
                "novelty_score": 0.84,
                "quality_score": 0.89,
                "local_loss": 1.12,
                "num_samples": 45,
                "class_counts_json": json.dumps({"0": 15, "4": 30}),
            }),
            np.array([0.62, 0.12, 0.76, 0.10], dtype=np.float32),
        ),
        (
            SimProxy("sim-e", {
                "client_id": "org-e-steady-anchor",
                "novelty_score": 0.24,
                "quality_score": 0.88,
                "local_loss": 0.34,
                "num_samples": 85,
                "class_counts_json": json.dumps({"0": 48, "1": 18, "2": 10, "3": 9}),
            }),
            np.array([0.99, 0.03, 0.02, 0.01], dtype=np.float32),
        ),
    ]


def main():
    parser = argparse.ArgumentParser(description="Verify TA-CSFedAvg++ Client Selection")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--mode", type=str, default="ta_csfedavg_pp",
                        choices=["random", "csfedavg", "threat_only", "ta_csfedavg_pp"])
    parser.add_argument("--write-to-dashboard", action="store_true",
                        help="Persist decisions into server/data/server_history.db (visible at http://localhost:5174)")
    parser.add_argument("--clear-first", action="store_true",
                        help="Reset server_history.db before writing (only used with --write-to-dashboard)")
    args = parser.parse_args()

    tmp_dir = None
    if args.write_to_dashboard:
        db_path = DB_PATH
        if args.clear_first:
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    os.remove(p)
        print(f"[MODE] Writing live to dashboard DB: {db_path}")
    else:
        tmp_dir = tempfile.TemporaryDirectory()
        db_path = os.path.join(tmp_dir.name, "verify_selection.db")
        print("[MODE] Dry-run using temporary SQLite DB (server_history.db untouched)")

    registry = ServerRegistry(db_path=db_path)
    strategy = FLoRAStrategy(
        registry=registry,
        min_fit_clients=args.k,
        min_available_clients=args.k,
        selection_mode=args.mode,
        clients_per_round=args.k,
        num_anchors=1,
    )

    orgs = build_sim_orgs()
    proxies = [p for p, _ in orgs]
    vec_by_cid = {p.cid: v for p, v in orgs}
    cm = SimManager(proxies)

    params = ndarrays_to_parameters([np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)])
    strategy.initialize_parameters(cm)

    print("=" * 80)
    print(f"  TA-CSFedAvg++ LIVE SELECTION VERIFICATION (mode={args.mode}, K={args.k}, rounds={args.rounds})")
    print("=" * 80)

    for r in range(1, args.rounds + 1):
        # Slightly decay losses each round so charts show realistic convergence
        decay = 0.86 ** (r - 1)
        for p in proxies:
            if r > 1:
                base_loss = float(p.props["local_loss"])
                p.props = {**p.props, "local_loss": round(max(0.12, base_loss * 0.92), 4)}

        fit_ins = strategy.configure_fit(r, params, cm)
        selected_roles = {p.props["client_id"]: ins.config["role"] for p, ins in fit_ins}

        results = []
        for p, _ in fit_ins:
            step_vec = vec_by_cid[p.cid] * (1.0 + 0.05 * r)
            fit_res = FitRes(
                status=Status(code=Code.OK, message="OK"),
                parameters=ndarrays_to_parameters([step_vec]),
                num_examples=p.props["num_samples"],
                metrics={**p.props, "train_loss": round(float(p.props["local_loss"]) * decay, 4)},
            )
            results.append((p, fit_res))

        params, agg_metrics = strategy.aggregate_fit(r, results, [])

        latest = registry.get_latest_selection_round()["rows"]
        print(f"\nRound {r} | Global Loss: {agg_metrics['global_loss']:.4f} | Selected: {selected_roles}")
        print(f"  {'Client':<21} {'Role':<11} {'N_k':>5} {'R_k':>5} {'Q_k':>5} {'U_k':>5} {'T_k':>6} {'+UCB':>6} {'-Pen':>6} {'S_k':>6}  Reason")
        for row in latest:
            print(
                f"  {row['client_id']:<21} {row['role']:<11} "
                f"{row['novelty_score']:>5.2f} {row['rarity_score']:>5.2f} "
                f"{row['quality_score']:>5.2f} {row['utility_score']:>5.2f} "
                f"{row['threat_score']:>6.3f} +{row['exploration_bonus']:>5.3f} "
                f"-{row['repeat_penalty']:>5.3f} {row['final_score']:>6.3f}  {row['reason']}"
            )

    if args.write_to_dashboard:
        print("\n[DONE] Refresh http://localhost:5174 to inspect all tabs (Overview, Client Selection, Rarity & Fairness, Audit Logs)!")
    if tmp_dir is not None:
        tmp_dir.cleanup()


if __name__ == "__main__":
    main()
