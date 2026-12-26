"""
FedThreat: TA-CSFedAvg++ (Threat-Aware CSFedAvg++) Client Selection Engine.

Supports four pluggable strategies for clean ablation & benchmarking:
  - "random"         : Uniform seeded random sampling (baseline)
  - "csfedavg"       : Zhang et al. (2021) inspired lowest-divergence selection
  - "threat_only"    : Pure top-K by Threat Value Score T_k (no anchor / fairness)
  - "ta_csfedavg_pp" : Full Option 3 — (K - num_anchors) Threat Hunters using
                       S_k = T_k + UCB_Bonus - Repeat_Penalty, plus num_anchors
                       high-quality, lowest-divergence Stability Anchor(s).

Zero raw telemetry enters this module: only privacy-safe scalars (0..1),
per-class integer counts, and optional flattened LoRA weight vectors.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

try:
    from server.config import (
        SELECTION_MODE,
        CLIENT_SELECTION_FRACTION,
        MIN_CLIENTS_PER_ROUND,
        CLIENTS_PER_ROUND,
        NUM_ANCHORS,
        TA_WEIGHTS,
        UCB_BETA,
        REPEAT_PENALTY_GAMMA,
        ANCHOR_MIN_QUALITY,
        TARGET_SAMPLE_COUNT,
        SELECTION_SEED,
    )
except ImportError:
    from config import (
        SELECTION_MODE,
        CLIENT_SELECTION_FRACTION,
        MIN_CLIENTS_PER_ROUND,
        CLIENTS_PER_ROUND,
        NUM_ANCHORS,
        TA_WEIGHTS,
        UCB_BETA,
        REPEAT_PENALTY_GAMMA,
        ANCHOR_MIN_QUALITY,
        TARGET_SAMPLE_COUNT,
        SELECTION_SEED,
    )


SUPPORTED_SELECTION_MODES = ("random", "csfedavg", "threat_only", "ta_csfedavg_pp")


def compute_dynamic_clients_per_round(
    total_available_clients: int,
    selection_fraction: float = CLIENT_SELECTION_FRACTION,
    min_clients: int = MIN_CLIENTS_PER_ROUND,
) -> int:
    """
    Computes dynamic participation count per FL round:
      K = min(total_available_clients, max(min_clients, ceil(selection_fraction * total_available_clients)))

    Safely returns 0 if no clients are available, and never exceeds total_available_clients.
    """
    total = max(0, int(total_available_clients))
    if total == 0:
        return 0
    frac = _safe_float(selection_fraction, default=CLIENT_SELECTION_FRACTION, lo=0.0, hi=1.0)
    floor_k = max(1, int(min_clients))
    scaled = math.ceil(frac * total) if frac > 0.0 else floor_k
    return min(total, max(floor_k, scaled))


def _safe_float(value: Any, default: float = 0.0, lo: Optional[float] = None, hi: Optional[float] = None) -> float:
    """Converts value to a finite float with optional clamping."""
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


# ---------------------------------------------------------------------------
# Pure Signal Computation Helpers (privacy-safe, easily unit-testable)
# ---------------------------------------------------------------------------
def compute_entropy_novelty(
    probabilities: Sequence[Sequence[float]] | np.ndarray,
    anomaly_ratio: float = 0.0,
    entropy_weight: float = 0.7,
    eps: float = 1e-12,
) -> float:
    """
    Computes Novelty score N_k in [0, 1] from softmax probability vectors
    (mean normalized Shannon entropy) blended with Stage-1 anomaly ratio.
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
        max_entropy = math.log(num_classes)
        mean_entropy = float(np.mean(entropies / max_entropy))

    a_ratio = _safe_float(anomaly_ratio, lo=0.0, hi=1.0)
    w_e = _safe_float(entropy_weight, default=0.7, lo=0.0, hi=1.0)
    return _safe_float(w_e * mean_entropy + (1.0 - w_e) * a_ratio, lo=0.0, hi=1.0)


def compute_quality_score(
    campaign_rate: float,
    num_samples: int,
    sensor_confidence: float,
    target_samples: int = TARGET_SAMPLE_COUNT,
) -> float:
    """
    Computes Quality score Q_k in [0, 1] from Stage-2 TemporalCorrelator output:
      Q_k = 0.5 * campaign_rate + 0.3 * min(1, n_k / n_target) + 0.2 * sensor_conf
    """
    c_rate = _safe_float(campaign_rate, lo=0.0, hi=1.0)
    s_conf = _safe_float(sensor_confidence, lo=0.0, hi=1.0)
    denom = max(1, int(target_samples))
    sample_factor = min(1.0, max(0, int(num_samples)) / denom)
    return _safe_float(0.5 * c_rate + 0.3 * sample_factor + 0.2 * s_conf, lo=0.0, hi=1.0)


def compute_cosine_and_divergence(
    client_vector: Optional[Sequence[float] | np.ndarray],
    global_vector: Optional[Sequence[float] | np.ndarray],
    eps: float = 1e-12,
) -> Tuple[Optional[float], Optional[float]]:
    """
    Compares a client's flattened LoRA update delta against the global LoRA delta.

    Returns:
      (cosine_alignment_0_1, l2_divergence)
      where cosine_alignment_0_1 = (cos_sim + 1) / 2 in [0, 1],
      or (None, None) if either vector is unavailable or shapes mismatch.
    """
    if client_vector is None or global_vector is None:
        return None, None

    c_vec = np.asarray(client_vector, dtype=np.float64).ravel()
    g_vec = np.asarray(global_vector, dtype=np.float64).ravel()
    if c_vec.size == 0 or g_vec.size == 0 or c_vec.shape != g_vec.shape:
        return None, None
    if not (np.all(np.isfinite(c_vec)) and np.all(np.isfinite(g_vec))):
        return None, None

    l2_div = float(np.linalg.norm(c_vec - g_vec))
    c_norm = float(np.linalg.norm(c_vec))
    g_norm = float(np.linalg.norm(g_vec))
    if c_norm <= eps or g_norm <= eps:
        return 0.5, l2_div

    cos_sim = float(np.dot(c_vec, g_vec) / (c_norm * g_norm))
    cos_sim = max(-1.0, min(1.0, cos_sim))
    alignment_0_1 = (cos_sim + 1.0) / 2.0
    return alignment_0_1, l2_div


# ---------------------------------------------------------------------------
# Candidate & Score Data Structures
# ---------------------------------------------------------------------------
@dataclass
class ClientCandidate:
    """Privacy-safe client state reported to the central server for selection."""
    client_id: str
    novelty_score: float = 0.0
    quality_score: float = 0.0
    local_loss: float = 0.0
    num_samples: int = 0
    class_counts: Dict[str, int] = field(default_factory=dict)
    cosine_alignment: Optional[float] = None  # Precomputed in [0, 1], optional
    lora_divergence: Optional[float] = None   # Precomputed L2 norm >= 0, optional
    lora_delta: Optional[np.ndarray] = None   # Optional flattened LoRA update vector


@dataclass
class ClientScore:
    """Complete selection breakdown for one client in one federated round."""
    round_num: int
    client_id: str
    role: str
    novelty_score: float
    rarity_score: float
    quality_score: float
    utility_score: float
    threat_score: float
    exploration_bonus: float
    repeat_penalty: float
    final_score: float
    local_loss: float
    cosine_alignment: float
    lora_divergence: float
    num_samples: int
    class_counts: Dict[str, int]
    selection_mode: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_rarity_scores(candidates: Sequence[ClientCandidate]) -> Dict[str, float]:
    """
    Computes Rarity score R_k in [0, 1] using inverse square-root global
    class frequencies across all reporting clients' privacy-safe class counts:
      G_c = sum_j n_{j,c}
      r_c = (1 / sqrt(G_c + 1)) normalized so max_c r_c = 1
      R_k = sum_c (n_{k,c} * r_c) / max(1, sum_c n_{k,c})
    """
    global_counts: Dict[str, int] = {}
    cleaned_per_client: Dict[str, Dict[str, int]] = {}

    for c in candidates:
        clean: Dict[str, int] = {}
        for k, v in (c.class_counts or {}).items():
            cnt = max(0, int(v))
            if cnt > 0:
                key = str(k)
                clean[key] = cnt
                global_counts[key] = global_counts.get(key, 0) + cnt
        cleaned_per_client[c.client_id] = clean

    if not global_counts:
        return {c.client_id: 0.0 for c in candidates}

    raw_rarity = {cls_k: 1.0 / math.sqrt(cnt + 1.0) for cls_k, cnt in global_counts.items()}
    max_r = max(raw_rarity.values()) or 1.0
    norm_rarity = {cls_k: val / max_r for cls_k, val in raw_rarity.items()}

    scores: Dict[str, float] = {}
    for c in candidates:
        clean = cleaned_per_client[c.client_id]
        total = sum(clean.values())
        if total <= 0:
            scores[c.client_id] = 0.0
        else:
            weighted_sum = sum(cnt * norm_rarity.get(cls_k, 0.0) for cls_k, cnt in clean.items())
            scores[c.client_id] = _safe_float(weighted_sum / total, lo=0.0, hi=1.0)
    return scores


def compute_utility_scores(
    candidates: Sequence[ClientCandidate],
    global_lora_vector: Optional[np.ndarray] = None,
) -> Tuple[Dict[str, float], Dict[str, float], Dict[str, float], Dict[str, bool]]:
    """
    Computes Utility score U_k in [0, 1], plus resolved cosine alignment and
    L2 LoRA divergence per client.

    Returns:
      (utility_map, alignment_map, divergence_map, has_divergence_map)
    """
    losses = [_safe_float(c.local_loss, default=0.0, lo=0.0) for c in candidates]
    min_loss = min(losses) if losses else 0.0
    max_loss = max(losses) if losses else 0.0
    loss_span = max_loss - min_loss

    utility_map: Dict[str, float] = {}
    alignment_map: Dict[str, float] = {}
    divergence_map: Dict[str, float] = {}
    has_divergence_map: Dict[str, bool] = {}

    for c, loss in zip(candidates, losses):
        norm_loss = 0.5 if loss_span <= 1e-12 else (loss - min_loss) / loss_span

        align: Optional[float] = None
        div: Optional[float] = None

        if c.cosine_alignment is not None:
            align = _safe_float(c.cosine_alignment, lo=0.0, hi=1.0)
        if c.lora_divergence is not None:
            div = _safe_float(c.lora_divergence, lo=0.0)

        if (align is None or div is None) and c.lora_delta is not None and global_lora_vector is not None:
            calc_align, calc_div = compute_cosine_and_divergence(c.lora_delta, global_lora_vector)
            if align is None:
                align = calc_align
            if div is None:
                div = calc_div

        if align is not None:
            utility_map[c.client_id] = _safe_float(0.5 * norm_loss + 0.5 * align, lo=0.0, hi=1.0)
            alignment_map[c.client_id] = align
        else:
            # Cold-start fallback when no global LoRA reference exists yet
            utility_map[c.client_id] = _safe_float(norm_loss, lo=0.0, hi=1.0)
            alignment_map[c.client_id] = 0.5

        if div is not None:
            divergence_map[c.client_id] = div
            has_divergence_map[c.client_id] = True
        else:
            divergence_map[c.client_id] = 0.0
            has_divergence_map[c.client_id] = False

    return utility_map, alignment_map, divergence_map, has_divergence_map


# ---------------------------------------------------------------------------
# Main ClientSelector Engine
# ---------------------------------------------------------------------------
class ClientSelector:
    """
    Stateless-friendly selector (persistent stats are passed in from
    ServerRegistry.get_client_selection_stats()).
    """

    def __init__(
        self,
        mode: str = SELECTION_MODE,
        clients_per_round: Optional[int] = None,
        num_anchors: int = NUM_ANCHORS,
        weights: Optional[Dict[str, float]] = None,
        ucb_beta: float = UCB_BETA,
        repeat_penalty_gamma: float = REPEAT_PENALTY_GAMMA,
        anchor_min_quality: float = ANCHOR_MIN_QUALITY,
        seed: int = SELECTION_SEED,
        selection_fraction: float = CLIENT_SELECTION_FRACTION,
        min_clients_per_round: int = MIN_CLIENTS_PER_ROUND,
    ):
        self.mode = self._validate_mode(mode)
        self.selection_fraction = _safe_float(
            selection_fraction, default=CLIENT_SELECTION_FRACTION, lo=0.0, hi=1.0
        )
        self.min_clients_per_round = max(1, int(min_clients_per_round))
        # Optional explicit fixed K override (None => dynamic 20% scaling)
        self._fixed_clients_per_round: Optional[int] = (
            max(1, int(clients_per_round)) if clients_per_round is not None else None
        )
        self.clients_per_round = (
            self._fixed_clients_per_round
            if self._fixed_clients_per_round is not None
            else self.min_clients_per_round
        )
        self.num_anchors = max(0, int(num_anchors))
        self.weights = self._normalize_weights(weights or TA_WEIGHTS)
        self.ucb_beta = max(0.0, _safe_float(ucb_beta, default=UCB_BETA))
        self.repeat_penalty_gamma = max(0.0, _safe_float(repeat_penalty_gamma, default=REPEAT_PENALTY_GAMMA))
        self.anchor_min_quality = _safe_float(anchor_min_quality, default=ANCHOR_MIN_QUALITY, lo=0.0, hi=1.0)
        self.seed = int(seed)

    def resolve_clients_per_round(self, total_available_clients: int, explicit_k: Optional[int] = None) -> int:
        """Returns the effective K for a pool of total_available_clients."""
        total = max(0, int(total_available_clients))
        if total == 0:
            return 0
        if explicit_k is not None:
            return min(total, max(1, int(explicit_k)))
        if self._fixed_clients_per_round is not None:
            return min(total, max(1, self._fixed_clients_per_round))
        return compute_dynamic_clients_per_round(
            total_available_clients=total,
            selection_fraction=self.selection_fraction,
            min_clients=self.min_clients_per_round,
        )

    @staticmethod
    def _validate_mode(mode: str) -> str:
        clean = str(mode or "ta_csfedavg_pp").strip().lower()
        if clean not in SUPPORTED_SELECTION_MODES:
            raise ValueError(
                f"Unsupported selection mode '{mode}'. Expected one of {SUPPORTED_SELECTION_MODES}."
            )
        return clean

    @staticmethod
    def _normalize_weights(weights: Dict[str, float]) -> Dict[str, float]:
        keys = ("novelty", "rarity", "quality", "utility")
        raw = {k: max(0.0, _safe_float(weights.get(k, 0.0), default=0.0)) for k in keys}
        total = sum(raw.values())
        if total <= 1e-12:
            return {"novelty": 0.25, "rarity": 0.30, "quality": 0.25, "utility": 0.20}
        return {k: v / total for k, v in raw.items()}

    def update_config(
        self,
        mode: Optional[str] = None,
        weights: Optional[Dict[str, float]] = None,
        ucb_beta: Optional[float] = None,
        repeat_penalty_gamma: Optional[float] = None,
        num_anchors: Optional[int] = None,
        clients_per_round: Optional[int] = None,
        anchor_min_quality: Optional[float] = None,
        selection_fraction: Optional[float] = None,
        min_clients_per_round: Optional[int] = None,
    ) -> None:
        """Updates selector settings dynamically (used by Server Dashboard API)."""
        if mode is not None:
            self.mode = self._validate_mode(mode)
        if weights is not None:
            self.weights = self._normalize_weights(weights)
        if ucb_beta is not None:
            self.ucb_beta = max(0.0, _safe_float(ucb_beta, default=self.ucb_beta))
        if repeat_penalty_gamma is not None:
            self.repeat_penalty_gamma = max(0.0, _safe_float(repeat_penalty_gamma, default=self.repeat_penalty_gamma))
        if num_anchors is not None:
            self.num_anchors = max(0, int(num_anchors))
        if selection_fraction is not None:
            self.selection_fraction = _safe_float(
                selection_fraction, default=self.selection_fraction, lo=0.0, hi=1.0
            )
        if min_clients_per_round is not None:
            self.min_clients_per_round = max(1, int(min_clients_per_round))
        if clients_per_round is not None:
            self._fixed_clients_per_round = max(1, int(clients_per_round))
            self.clients_per_round = self._fixed_clients_per_round
        elif selection_fraction is not None or min_clients_per_round is not None:
            self._fixed_clients_per_round = None
            self.clients_per_round = self.min_clients_per_round
        if anchor_min_quality is not None:
            self.anchor_min_quality = _safe_float(anchor_min_quality, default=self.anchor_min_quality, lo=0.0, hi=1.0)

    def select_clients(
        self,
        round_num: int,
        candidates: Sequence[ClientCandidate],
        k: Optional[int] = None,
        stats: Optional[Dict[str, Dict[str, Any]]] = None,
        global_lora_vector: Optional[np.ndarray] = None,
    ) -> Tuple[List[str], List[str], List[ClientScore]]:
        """
        Scores all candidate clients and returns:
          (hunter_ids, anchor_ids, all_score_records)

        Note: For non-anchor modes ("random", "csfedavg", "threat_only") or
        cold-start rounds, selected clients are returned in hunter_ids and
        anchor_ids is empty so callers can always take hunter_ids + anchor_ids.
        """
        if not candidates:
            return [], [], []

        # Deduplicate candidates by client_id to prevent duplicate selection
        seen_ids = set()
        unique_candidates: List[ClientCandidate] = []
        for c in candidates:
            if c.client_id not in seen_ids:
                seen_ids.add(c.client_id)
                unique_candidates.append(c)
        candidates = unique_candidates

        round_num = max(1, int(round_num))
        target_k = self.resolve_clients_per_round(len(candidates), explicit_k=k)
        stats = stats or {}

        # Step 1: Compute all 4 normalized signals + threat/UCB/penalty scores
        rarity_map = compute_rarity_scores(candidates)
        utility_map, align_map, div_map, has_div_map = compute_utility_scores(
            candidates, global_lora_vector=global_lora_vector
        )

        score_map: Dict[str, ClientScore] = {}
        w = self.weights

        for c in candidates:
            cid = c.client_id
            novelty = _safe_float(c.novelty_score, lo=0.0, hi=1.0)
            rarity = rarity_map.get(cid, 0.0)
            quality = _safe_float(c.quality_score, lo=0.0, hi=1.0)
            utility = utility_map.get(cid, 0.0)
            threat = _safe_float(
                w["novelty"] * novelty
                + w["rarity"] * rarity
                + w["quality"] * quality
                + w["utility"] * utility,
                lo=0.0,
                hi=1.0,
            )

            c_stats = stats.get(cid, {})
            times_selected = max(0, int(c_stats.get("times_selected", 0)))
            streak = max(0, int(c_stats.get("consecutive_streak", 0)))

            # UCB exploration bonus + consecutive-round repeat penalty
            ucb_bonus = self.ucb_beta * math.sqrt(math.log(round_num + 1.0) / (times_selected + 1.0))
            repeat_penalty = self.repeat_penalty_gamma * streak
            final_score = threat + ucb_bonus - repeat_penalty

            score_map[cid] = ClientScore(
                round_num=round_num,
                client_id=cid,
                role="skipped",
                novelty_score=round(novelty, 4),
                rarity_score=round(rarity, 4),
                quality_score=round(quality, 4),
                utility_score=round(utility, 4),
                threat_score=round(threat, 4),
                exploration_bonus=round(ucb_bonus, 4),
                repeat_penalty=round(repeat_penalty, 4),
                final_score=round(final_score, 4),
                local_loss=round(_safe_float(c.local_loss, lo=0.0), 4),
                cosine_alignment=round(align_map.get(cid, 0.5), 4),
                lora_divergence=round(div_map.get(cid, 0.0), 6),
                num_samples=max(0, int(c.num_samples)),
                class_counts={str(ck): max(0, int(cv)) for ck, cv in (c.class_counts or {}).items()},
                selection_mode=self.mode,
                reason="",
            )

        selected_primary: List[str] = []
        selected_anchors: List[str] = []

        # Step 2: Apply the configured selection mode
        if self.mode == "random":
            rng = random.Random(self.seed + round_num)
            ids = [c.client_id for c in candidates]
            selected_primary = rng.sample(ids, k=target_k)
            for cid in selected_primary:
                score_map[cid].role = "random"
                score_map[cid].reason = f"Randomly sampled (seed={self.seed + round_num})"
            for cid in ids:
                if cid not in selected_primary:
                    score_map[cid].reason = "Not sampled in random round"

        elif self.mode == "csfedavg":
            # Zhang et al. (2021) inspired: lowest weight divergence from global model
            ranked = sorted(
                [c.client_id for c in candidates],
                key=lambda cid: (
                    0 if has_div_map[cid] else 1,
                    score_map[cid].lora_divergence,
                    -score_map[cid].quality_score,
                    cid,
                ),
            )
            selected_primary = ranked[:target_k]
            for cid in selected_primary:
                score_map[cid].role = "csfedavg"
                if has_div_map[cid]:
                    score_map[cid].reason = f"Low LoRA divergence ({score_map[cid].lora_divergence:.4f}) — IID-like stability"
                else:
                    score_map[cid].reason = "CSFedAvg cold-start (no divergence history yet)"
            for cid in ranked[target_k:]:
                score_map[cid].reason = f"Higher LoRA divergence ({score_map[cid].lora_divergence:.4f}) than selected peers"

        elif self.mode == "threat_only":
            # Pure Threat-Score Top-K (no anchor, no UCB, no repeat penalty)
            ranked = sorted(
                [c.client_id for c in candidates],
                key=lambda cid: (-score_map[cid].threat_score, -score_map[cid].quality_score, cid),
            )
            selected_primary = ranked[:target_k]
            for cid in selected_primary:
                score_map[cid].role = "hunter"
                score_map[cid].final_score = score_map[cid].threat_score
                score_map[cid].exploration_bonus = 0.0
                score_map[cid].repeat_penalty = 0.0
                score_map[cid].reason = f"Top-K threat score T_k={score_map[cid].threat_score:.3f} (no anchor/fairness)"
            for cid in ranked[target_k:]:
                score_map[cid].final_score = score_map[cid].threat_score
                score_map[cid].exploration_bonus = 0.0
                score_map[cid].repeat_penalty = 0.0
                score_map[cid].reason = f"Lower T_k ({score_map[cid].threat_score:.3f}) than top-{target_k}"

        else:
            # TA-CSFedAvg++ (Option 3)
            has_any_history = any(
                int(stats.get(c.client_id, {}).get("times_selected", 0)) > 0
                for c in candidates
            )
            is_cold_start = (round_num <= 1) and (not has_any_history)

            if is_cold_start:
                # Deterministic spread ordered by quality/samples to gather initial profiles
                ranked = sorted(
                    [c.client_id for c in candidates],
                    key=lambda cid: (-score_map[cid].quality_score, -score_map[cid].num_samples, cid),
                )
                selected_primary = ranked[:target_k]
                for cid in selected_primary:
                    score_map[cid].role = "cold_start"
                    score_map[cid].reason = "Round 1 cold-start: gathering initial threat & LoRA profiles"
                for cid in ranked[target_k:]:
                    score_map[cid].reason = "Deferred to next round (cold-start budget reached)"
            else:
                # Reserve anchor slots only when K is large enough to still pick >= 1 hunter
                effective_anchors = min(self.num_anchors, max(0, target_k - 1))
                num_hunters = target_k - effective_anchors

                # Slots 1..num_hunters: THREAT HUNTERS (highest S_k)
                ranked_by_final = sorted(
                    [c.client_id for c in candidates],
                    key=lambda cid: (-score_map[cid].final_score, -score_map[cid].threat_score, cid),
                )
                selected_primary = ranked_by_final[:num_hunters]
                for cid in selected_primary:
                    sc = score_map[cid]
                    sc.role = "hunter"
                    sc.reason = (
                        f"Threat Hunter: S_k={sc.final_score:.3f} "
                        f"(N={sc.novelty_score:.2f}, R={sc.rarity_score:.2f}, "
                        f"Q={sc.quality_score:.2f}, U={sc.utility_score:.2f})"
                    )

                # Last slot(s): STABILITY ANCHOR (good Q_k + lowest LoRA divergence)
                remaining = [cid for cid in ranked_by_final if cid not in selected_primary]
                if effective_anchors > 0 and remaining:
                    qualified = [cid for cid in remaining if score_map[cid].quality_score >= self.anchor_min_quality]
                    anchor_pool = qualified if qualified else remaining

                    anchor_ranked = sorted(
                        anchor_pool,
                        key=lambda cid: (
                            0 if has_div_map[cid] else 1,
                            score_map[cid].lora_divergence,
                            -score_map[cid].quality_score,
                            cid,
                        ),
                    )
                    selected_anchors = anchor_ranked[:effective_anchors]
                    for cid in selected_anchors:
                        sc = score_map[cid]
                        sc.role = "anchor"
                        if qualified and has_div_map[cid]:
                            sc.reason = (
                                f"Stability Anchor: low LoRA divergence ({sc.lora_divergence:.4f}) "
                                f"with Q_k={sc.quality_score:.2f} >= {self.anchor_min_quality:.2f}"
                            )
                        elif qualified:
                            sc.reason = f"Stability Anchor: highest quality Q_k={sc.quality_score:.2f} (awaiting divergence)"
                        else:
                            sc.reason = f"Stability Anchor fallback: no remaining client met Q_min={self.anchor_min_quality:.2f}"

                # Annotate skipped clients clearly for the Server Dashboard "Why-Not" panel
                chosen_set = set(selected_primary) | set(selected_anchors)
                min_hunter_score = min((score_map[cid].final_score for cid in selected_primary), default=0.0)
                for cid in remaining:
                    if cid in chosen_set:
                        continue
                    sc = score_map[cid]
                    reasons = []
                    if sc.quality_score < self.anchor_min_quality:
                        reasons.append(f"low quality Q_k={sc.quality_score:.2f} < {self.anchor_min_quality:.2f}")
                    if sc.repeat_penalty > 0:
                        reasons.append(f"repeat penalty -{sc.repeat_penalty:.2f}")
                    if sc.final_score < min_hunter_score:
                        reasons.append(f"S_k={sc.final_score:.3f} below hunter cutoff ({min_hunter_score:.3f})")
                    if selected_anchors and has_div_map[cid]:
                        max_anchor_div = max(score_map[a].lora_divergence for a in selected_anchors)
                        if sc.lora_divergence > max_anchor_div:
                            reasons.append(f"higher divergence ({sc.lora_divergence:.4f} > {max_anchor_div:.4f})")
                    sc.reason = "Skipped: " + ("; ".join(reasons) if reasons else "round budget reached")

        ordered_scores = sorted(
            score_map.values(),
            key=lambda s: (0 if s.role != "skipped" else 1, -s.final_score, s.client_id),
        )
        return selected_primary, selected_anchors, ordered_scores
