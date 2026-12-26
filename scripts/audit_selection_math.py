"""
FedThreat: Independent Math & Decision Auditor for TA-CSFedAvg++

Reads server/data/server_history.db (read-only) and independently checks:
  1. T_k == wN*N_k + wR*R_k + wQ*Q_k + wU*U_k  (within rounding tolerance)
  2. S_k == T_k + UCB_Bonus - Repeat_Penalty   (within rounding tolerance)
  3. UCB_Bonus == beta * sqrt(ln(round + 1) / (times_selected_before + 1))
  4. Repeat_Penalty == gamma * consecutive_streak_before
  5. Hunters are the top-(K - num_anchors) by S_k
  6. Anchor is chosen from remaining qualified clients (Q_k >= anchor_min_quality)
     with lowest LoRA divergence (when history exists)
  7. Privacy check: zero IPv4 / raw text leaked into class_counts_json
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server.config import (
    ANCHOR_MIN_QUALITY,
    DATA_DIR,
    DB_PATH,
    REPEAT_PENALTY_GAMMA,
    TA_WEIGHTS,
    UCB_BETA,
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def load_active_config() -> dict:
    cfg = {
        "weights": dict(TA_WEIGHTS),
        "ucb_beta": UCB_BETA,
        "repeat_penalty_gamma": REPEAT_PENALTY_GAMMA,
        "anchor_min_quality": ANCHOR_MIN_QUALITY,
    }
    override = os.path.join(DATA_DIR, "selector_config.json")
    if os.path.exists(override):
        with open(override, "r", encoding="utf-8") as f:
            sc = json.load(f)
        if "weights" in sc:
            raw = {k: max(0.0, float(sc["weights"].get(k, 0.0))) for k in ("novelty", "rarity", "quality", "utility")}
            tot = sum(raw.values()) or 1.0
            cfg["weights"] = {k: v / tot for k, v in raw.items()}
        for k in ("ucb_beta", "repeat_penalty_gamma", "anchor_min_quality"):
            if k in sc:
                cfg[k] = float(sc[k])
    return cfg


def main() -> int:
    if not os.path.exists(DB_PATH):
        print(f"[FAIL] Database not found: {DB_PATH}")
        return 1

    cfg = load_active_config()
    w = cfg["weights"]
    print("=" * 80)
    print("  TA-CSFedAvg++ INDEPENDENT MATH & SELECTION AUDIT")
    print("=" * 80)
    print(f"DB Path : {DB_PATH}")
    print(
        f"Weights : wN={w['novelty']:.3f}, wR={w['rarity']:.3f}, wQ={w['quality']:.3f}, "
        f"wU={w['utility']:.3f} | beta={cfg['ucb_beta']}, gamma={cfg['repeat_penalty_gamma']}, "
        f"Q_min={cfg['anchor_min_quality']}"
    )

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM client_selection_history ORDER BY round_num ASC, id ASC"
        ).fetchall()
    ]
    conn.close()

    if not rows:
        print("[FAIL] No rows in client_selection_history.")
        return 1

    rounds = sorted({int(r["round_num"]) for r in rows})
    times_selected: dict[str, int] = {}
    streak: dict[str, int] = {}
    failures = 0
    privacy_leaks = 0

    for rn in rounds:
        rrows = [r for r in rows if int(r["round_num"]) == rn]
        print(f"\nRound {rn} ({len(rrows)} clients evaluated):")
        mode = rrows[0].get("selection_mode", "ta_csfedavg_pp")

        for r in rrows:
            cid = r["client_id"]
            if IPV4_RE.search(str(r.get("class_counts_json", ""))) or IPV4_RE.search(str(cid)):
                privacy_leaks += 1

            calc_T = (
                w["novelty"] * r["novelty_score"]
                + w["rarity"] * r["rarity_score"]
                + w["quality"] * r["quality_score"]
                + w["utility"] * r["utility_score"]
            )
            t_ok = abs(calc_T - r["threat_score"]) <= 0.005

            if mode == "ta_csfedavg_pp":
                ts = times_selected.get(cid, 0)
                st = streak.get(cid, 0)
                calc_ucb = cfg["ucb_beta"] * math.sqrt(math.log(rn + 1.0) / (ts + 1.0))
                calc_pen = cfg["repeat_penalty_gamma"] * st
                calc_S = calc_T + calc_ucb - calc_pen
                ucb_ok = abs(calc_ucb - r["exploration_bonus"]) <= 0.005
                pen_ok = abs(calc_pen - r["repeat_penalty"]) <= 0.005
                s_ok = abs(calc_S - r["final_score"]) <= 0.008
                row_ok = t_ok and ucb_ok and pen_ok and s_ok
            else:
                calc_S = r["final_score"]
                row_ok = t_ok

            if not row_ok:
                failures += 1
            tag = "PASS" if row_ok else "FAIL"
            print(
                f"  [{tag}] {cid:<20s} {r['role']:<10s} "
                f"T={r['threat_score']:.3f}(calc {calc_T:.3f}) "
                f"S={r['final_score']:.3f}(calc {calc_S:.3f}) "
                f"+UCB={r['exploration_bonus']:.3f} -Pen={r['repeat_penalty']:.3f} "
                f"div={r['lora_divergence']:.4f}"
            )

        # Verify selection rule for TA-CSFedAvg++ rounds after cold start
        if mode == "ta_csfedavg_pp" and any(r["role"] in ("hunter", "anchor") for r in rrows):
            hunters = [r for r in rrows if r["role"] == "hunter"]
            anchors = [r for r in rrows if r["role"] == "anchor"]
            skipped = [r for r in rrows if r["role"] == "skipped"]

            if hunters and skipped:
                min_h = min(h["final_score"] for h in hunters)
                max_sk = max(s["final_score"] for s in skipped)
                if min_h + 1e-6 < max_sk:
                    failures += 1
                    print(f"  [FAIL] Hunter ranking mismatch: min(hunter S_k)={min_h:.3f} < max(skipped S_k)={max_sk:.3f}")
                else:
                    print(f"  [PASS] Hunter rule: min(hunter S_k)={min_h:.3f} >= max(skipped S_k)={max_sk:.3f}")

            if anchors:
                anc = anchors[0]
                if anc["quality_score"] >= cfg["anchor_min_quality"]:
                    print(f"  [PASS] Anchor rule: {anc['client_id']} Q_k={anc['quality_score']:.2f} >= {cfg['anchor_min_quality']:.2f}, div={anc['lora_divergence']:.4f}")
                else:
                    print(f"  [WARN] Anchor fallback used: {anc['client_id']} Q_k={anc['quality_score']:.2f}")

                # Check no skipped qualified client had lower nonzero divergence
                better = [
                    s for s in skipped
                    if s["quality_score"] >= cfg["anchor_min_quality"]
                    and 0 < s["lora_divergence"] < anc["lora_divergence"] - 1e-6
                ]
                if better:
                    failures += 1
                    print(f"  [FAIL] Anchor divergence mismatch: {[b['client_id'] for b in better]} had lower divergence!")

        # Advance history exactly like ServerRegistry
        for r in rrows:
            cid = r["client_id"]
            if r["role"] != "skipped":
                times_selected[cid] = times_selected.get(cid, 0) + 1
                streak[cid] = streak.get(cid, 0) + 1
            else:
                streak[cid] = 0

    print("\n" + "=" * 80)
    print(f"  PRIVACY CHECK : {'PASS (0 IPv4/raw leaks)' if privacy_leaks == 0 else f'FAIL ({privacy_leaks} leaks)'}")
    print(f"  MATH AUDIT    : {'PASS (0 mismatches)' if failures == 0 else f'FAIL ({failures} mismatches)'}")
    print("=" * 80)
    return 0 if (failures == 0 and privacy_leaks == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
