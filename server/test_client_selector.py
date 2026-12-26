import os
import sys
import unittest
import numpy as np

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

try:
    from server.client_selector import (
        ClientCandidate,
        ClientSelector,
        compute_dynamic_clients_per_round,
        compute_entropy_novelty,
        compute_quality_score,
        compute_rarity_scores,
        compute_cosine_and_divergence,
    )
    from server.server_registry import ServerRegistry
except ImportError:
    from client_selector import (
        ClientCandidate,
        ClientSelector,
        compute_dynamic_clients_per_round,
        compute_entropy_novelty,
        compute_quality_score,
        compute_rarity_scores,
        compute_cosine_and_divergence,
    )
    from server_registry import ServerRegistry


class TestTA_CSFedAvgPlusPlus(unittest.TestCase):
    def _build_demo_candidates(self):
        global_vec = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
        return global_vec, [
            # Org A: Common traffic, moderate quality, steady/aligned LoRA (ideal ANCHOR)
            ClientCandidate(
                client_id="org-a-common",
                novelty_score=0.25,
                quality_score=0.85,
                local_loss=0.35,
                num_samples=80,
                class_counts={"0": 50, "1": 30},
                lora_delta=np.array([0.98, 0.05, 0.0, 0.0], dtype=np.float32),
            ),
            # Org B: Rare T1098 Cloud IAM campaign, high novelty & quality (ideal HUNTER)
            ClientCandidate(
                client_id="org-b-rare",
                novelty_score=0.90,
                quality_score=0.92,
                local_loss=1.20,
                num_samples=45,
                class_counts={"0": 15, "5": 30},
                lora_delta=np.array([0.70, 0.70, 0.10, 0.0], dtype=np.float32),
            ),
            # Org C: Noisy false-positive client, low quality, destructive opposite update
            ClientCandidate(
                client_id="org-c-noisy",
                novelty_score=0.60,
                quality_score=0.12,
                local_loss=0.80,
                num_samples=5,
                class_counts={"0": 2, "1": 3},
                lora_delta=np.array([-2.0, 1.5, -1.0, 0.5], dtype=np.float32),
            ),
            # Org D: Rare T1190 Web exploit campaign, high novelty & quality (ideal HUNTER)
            ClientCandidate(
                client_id="org-d-web",
                novelty_score=0.82,
                quality_score=0.88,
                local_loss=1.05,
                num_samples=40,
                class_counts={"0": 15, "4": 25},
                lora_delta=np.array([0.65, 0.0, 0.75, 0.10], dtype=np.float32),
            ),
            # Org E: Common traffic, low novelty, slightly higher divergence than Org A
            ClientCandidate(
                client_id="org-e-common2",
                novelty_score=0.20,
                quality_score=0.75,
                local_loss=0.30,
                num_samples=70,
                class_counts={"0": 45, "1": 25},
                lora_delta=np.array([0.85, 0.30, 0.20, 0.0], dtype=np.float32),
            ),
        ]

    # 1. Signal helper unit tests
    def test_novelty_entropy_prefers_uncertainty(self):
        uncertain = compute_entropy_novelty([[0.17, 0.17, 0.17, 0.17, 0.16, 0.16]], anomaly_ratio=0.5)
        confident = compute_entropy_novelty([[0.99, 0.002, 0.002, 0.002, 0.002, 0.002]], anomaly_ratio=0.5)
        self.assertGreater(uncertain, confident)
        self.assertTrue(0.0 <= confident <= uncertain <= 1.0)

    def test_rarity_prefers_rare_mitre_class(self):
        _, candidates = self._build_demo_candidates()
        rarity = compute_rarity_scores(candidates)
        self.assertGreater(rarity["org-b-rare"], rarity["org-a-common"])
        self.assertGreater(rarity["org-d-web"], rarity["org-e-common2"])
        self.assertTrue(all(0.0 <= v <= 1.0 for v in rarity.values()))

    def test_quality_prefers_multi_sensor_campaign(self):
        campaign_q = compute_quality_score(campaign_rate=0.9, num_samples=60, sensor_confidence=0.95)
        noisy_q = compute_quality_score(campaign_rate=0.0, num_samples=3, sensor_confidence=0.55)
        self.assertGreater(campaign_q, noisy_q)
        self.assertTrue(0.0 <= noisy_q <= campaign_q <= 1.0)

    def test_cosine_alignment_penalizes_opposite_update(self):
        global_vec = np.array([1.0, 0.0, 0.0], dtype=np.float32)
        aligned_sim, aligned_div = compute_cosine_and_divergence([0.99, 0.01, 0.0], global_vec)
        opp_sim, opp_div = compute_cosine_and_divergence([-1.0, 0.0, 0.0], global_vec)
        self.assertGreater(aligned_sim, opp_sim)
        self.assertLess(aligned_div, opp_div)
        self.assertAlmostEqual(opp_sim, 0.0, places=5)

    def test_zero_norm_and_mismatch_handled_safely(self):
        align, div = compute_cosine_and_divergence([0.0, 0.0], [1.0, 0.0])
        self.assertEqual(align, 0.5)
        self.assertAlmostEqual(div, 1.0, places=5)
        align2, div2 = compute_cosine_and_divergence([1.0], [1.0, 2.0])
        self.assertIsNone(align2)
        self.assertIsNone(div2)

    # 2. Selection logic tests
    def test_round1_cold_start(self):
        global_vec, candidates = self._build_demo_candidates()
        selector = ClientSelector(mode="ta_csfedavg_pp", clients_per_round=3, num_anchors=1)
        prim, anchors, scores = selector.select_clients(1, candidates, stats={}, global_lora_vector=global_vec)
        self.assertEqual(len(prim), 3)
        self.assertEqual(len(anchors), 0)
        roles = {s.client_id: s.role for s in scores}
        for cid in prim:
            self.assertEqual(roles[cid], "cold_start")

    def test_ta_csfedavg_pp_picks_hunters_plus_anchor_and_skips_noisy(self):
        global_vec, candidates = self._build_demo_candidates()
        selector = ClientSelector(mode="ta_csfedavg_pp", clients_per_round=3, num_anchors=1)
        stats = {c.client_id: {"times_selected": 1, "consecutive_streak": 0} for c in candidates}

        hunters, anchors, scores = selector.select_clients(
            round_num=3, candidates=candidates, stats=stats, global_lora_vector=global_vec
        )
        self.assertEqual(len(hunters), 2)
        self.assertEqual(len(anchors), 1)
        self.assertIn("org-b-rare", hunters)
        self.assertIn("org-d-web", hunters)
        self.assertEqual(anchors[0], "org-a-common")

        score_by_id = {s.client_id: s for s in scores}
        self.assertEqual(score_by_id["org-c-noisy"].role, "skipped")
        self.assertIn("low quality", score_by_id["org-c-noisy"].reason.lower())

    def test_ucb_exploration_and_repeat_penalty(self):
        global_vec, candidates = self._build_demo_candidates()
        selector = ClientSelector(
            mode="ta_csfedavg_pp",
            clients_per_round=3,
            num_anchors=1,
            ucb_beta=0.25,
            repeat_penalty_gamma=0.15,
        )
        stats = {
            "org-a-common": {"times_selected": 1, "consecutive_streak": 0},
            "org-b-rare": {"times_selected": 8, "consecutive_streak": 4},   # Over-picked!
            "org-c-noisy": {"times_selected": 1, "consecutive_streak": 0},
            "org-d-web": {"times_selected": 1, "consecutive_streak": 0},
            "org-e-common2": {"times_selected": 0, "consecutive_streak": 0}, # Never picked!
        }
        _, _, scores = selector.select_clients(
            round_num=10, candidates=candidates, stats=stats, global_lora_vector=global_vec
        )
        by_id = {s.client_id: s for s in scores}
        self.assertGreater(by_id["org-e-common2"].exploration_bonus, by_id["org-b-rare"].exploration_bonus)
        self.assertGreater(by_id["org-b-rare"].repeat_penalty, 0.0)
        self.assertEqual(by_id["org-e-common2"].repeat_penalty, 0.0)

    def test_all_four_modes_and_edge_cases(self):
        global_vec, candidates = self._build_demo_candidates()
        stats = {c.client_id: {"times_selected": 1, "consecutive_streak": 0} for c in candidates}

        for mode in ("random", "csfedavg", "threat_only", "ta_csfedavg_pp"):
            sel = ClientSelector(mode=mode, clients_per_round=3, num_anchors=1)
            prim, anchors, scores = sel.select_clients(2, candidates, stats=stats, global_lora_vector=global_vec)
            self.assertEqual(len(prim) + len(anchors), 3)
            self.assertEqual(len(scores), len(candidates))

        # CSFedAvg should pick lowest-divergence client first (org-a-common)
        cs = ClientSelector(mode="csfedavg", clients_per_round=2)
        cs_prim, _, _ = cs.select_clients(2, candidates, stats=stats, global_lora_vector=global_vec)
        self.assertEqual(cs_prim[0], "org-a-common")

        # Empty list & k == 1 edge cases
        sel = ClientSelector(mode="ta_csfedavg_pp", clients_per_round=1, num_anchors=1)
        self.assertEqual(sel.select_clients(2, [], stats=stats), ([], [], []))
        p1, a1, _ = sel.select_clients(2, candidates, k=1, stats=stats, global_lora_vector=global_vec)
        self.assertEqual(len(p1), 1)
        self.assertEqual(len(a1), 0)

        # NaN safety
        bad = [ClientCandidate(client_id="bad", novelty_score=float("nan"), quality_score=float("inf"), local_loss=float("nan"))]
        p_bad, _, s_bad = sel.select_clients(2, bad, stats={})
        self.assertEqual(p_bad, ["bad"])
        self.assertTrue(np.isfinite(s_bad[0].final_score))


class TestSelectionRegistryIntegration(unittest.TestCase):
    def _cleanup_db(self):
        for suffix in ("", "-wal", "-shm"):
            path = self.test_db + suffix
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    def setUp(self):
        self.test_db = os.path.abspath(os.path.join(os.path.dirname(__file__), "data", "test_selector_registry.db"))
        self._cleanup_db()
        self.registry = ServerRegistry(db_path=self.test_db)

    def tearDown(self):
        self._cleanup_db()

    def test_selection_persistence_stats_and_class_counts(self):
        global_vec = np.array([1.0, 0.0, 0.0], dtype=np.float32)
        cands = [
            ClientCandidate("c1", novelty_score=0.9, quality_score=0.9, local_loss=1.1, num_samples=40,
                            class_counts={"0": 10, "5": 30}, lora_delta=np.array([0.7, 0.7, 0.0])),
            ClientCandidate("c2", novelty_score=0.2, quality_score=0.8, local_loss=0.3, num_samples=60,
                            class_counts={"0": 40, "1": 20}, lora_delta=np.array([0.99, 0.05, 0.0])),
            ClientCandidate("c3", novelty_score=0.5, quality_score=0.1, local_loss=0.6, num_samples=4,
                            class_counts={"0": 2, "1": 2}, lora_delta=np.array([-1.0, 1.0, 0.0])),
        ]
        sel = ClientSelector(mode="ta_csfedavg_pp", clients_per_round=2, num_anchors=1)

        # Round 1
        _, _, scores_r1 = sel.select_clients(1, cands, stats=self.registry.get_client_selection_stats(), global_lora_vector=global_vec)
        self.registry.record_selection_scores(1, [s.to_dict() for s in scores_r1])

        # Round 2
        stats_r1 = self.registry.get_client_selection_stats()
        self.assertEqual(stats_r1["c1"]["times_selected"], 1)
        self.assertEqual(stats_r1["c1"]["consecutive_streak"], 1)
        self.assertEqual(stats_r1["c3"]["times_selected"], 0)

        h2, a2, scores_r2 = sel.select_clients(2, cands, stats=stats_r1, global_lora_vector=global_vec)
        self.registry.record_selection_scores(2, [s.to_dict() for s in scores_r2])

        self.assertEqual(h2, ["c1"])
        self.assertEqual(a2, ["c2"])

        latest = self.registry.get_latest_selection_round()
        self.assertEqual(latest["round_num"], 2)
        self.assertEqual(len(latest["rows"]), 3)

        stats_r2 = self.registry.get_client_selection_stats()
        self.assertEqual(stats_r2["c1"]["times_selected"], 2)
        self.assertEqual(stats_r2["c1"]["consecutive_streak"], 2)
        self.assertEqual(stats_r2["c3"]["last_role"], "skipped")

        agg = self.registry.get_aggregated_class_counts()
        self.assertEqual(agg["global_totals"]["5"], 30)
        self.assertEqual(agg["global_totals"]["0"], 52)


class TestDynamicClientSelection(unittest.TestCase):
    def _make_population(self, n: int):
        global_vec = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
        cands = []
        for i in range(n):
            if i == 0:
                # Clear steady anchor (high quality, minimal divergence)
                cands.append(ClientCandidate(
                    client_id=f"org-{i:03d}-anchor",
                    novelty_score=0.20,
                    quality_score=0.90,
                    local_loss=0.30,
                    num_samples=80,
                    class_counts={"0": 50, "1": 30},
                    lora_delta=np.array([0.99, 0.02, 0.0, 0.0], dtype=np.float32),
                ))
            elif i == n - 1 and n >= 4:
                # Low-quality noisy client (must fail anchor Q_min=0.30)
                cands.append(ClientCandidate(
                    client_id=f"org-{i:03d}-noisy",
                    novelty_score=0.60,
                    quality_score=0.10,
                    local_loss=0.80,
                    num_samples=4,
                    class_counts={"0": 2, "1": 2},
                    lora_delta=np.array([-1.5, 1.0, -0.8, 0.2], dtype=np.float32),
                ))
            else:
                # Varied threat hunters
                is_rare = i <= 2
                cands.append(ClientCandidate(
                    client_id=f"org-{i:03d}",
                    novelty_score=0.92 - (i * 0.004) if is_rare else 0.45 + ((i % 7) * 0.05),
                    quality_score=0.88 - ((i % 5) * 0.03),
                    local_loss=1.20 if is_rare else 0.55 + ((i % 4) * 0.1),
                    num_samples=50,
                    class_counts={"0": 20, "5": 30} if i == 1 else ({"0": 20, "4": 30} if i == 2 else {"0": 30, str(1 + i % 3): 20}),
                    lora_delta=np.array([0.75, 0.45, 0.15 + (i % 3) * 0.1, 0.05], dtype=np.float32),
                ))
        return global_vec, cands

    def test_dynamic_formula_expected_counts(self):
        expected = {
            0: 0,
            1: 1,
            2: 2,
            3: 3,
            5: 3,
            10: 3,
            15: 3,
            20: 4,
            25: 5,
            30: 6,
            35: 7,
            50: 10,
            75: 15,
            100: 20,
        }
        for total, exp_k in expected.items():
            self.assertEqual(
                compute_dynamic_clients_per_round(total, selection_fraction=0.20, min_clients=3),
                exp_k,
                f"Failed for total={total}",
            )

    def test_dynamic_hunter_anchor_distribution_and_no_duplicates(self):
        cases = [(3, 3, 2, 1), (5, 3, 2, 1), (10, 3, 2, 1), (25, 5, 4, 1), (35, 7, 6, 1), (50, 10, 9, 1), (100, 20, 19, 1)]
        for total, exp_k, exp_h, exp_a in cases:
            global_vec, cands = self._make_population(total)
            stats = {c.client_id: {"times_selected": 1, "consecutive_streak": 0} for c in cands}
            sel = ClientSelector(mode="ta_csfedavg_pp", selection_fraction=0.20, min_clients_per_round=3, num_anchors=1)
            hunters, anchors, scores = sel.select_clients(3, cands, stats=stats, global_lora_vector=global_vec)
            selected = hunters + anchors
            self.assertEqual(len(selected), exp_k, f"total={total}")
            self.assertEqual(len(hunters), exp_h, f"total={total}")
            self.assertEqual(len(anchors), exp_a, f"total={total}")
            self.assertEqual(len(set(selected)), exp_k, f"duplicates for total={total}")
            # Anchor must meet quality threshold & pick the steady org
            self.assertEqual(anchors[0], "org-000-anchor")
            by_id = {s.client_id: s for s in scores}
            self.assertGreaterEqual(by_id[anchors[0]].quality_score, sel.anchor_min_quality)
            if total >= 4:
                self.assertNotIn(f"org-{total - 1:03d}-noisy", anchors)

    def test_duplicate_candidates_and_insufficient_pool(self):
        global_vec, cands = self._make_population(5)
        duped = cands + [cands[0], cands[1]]
        sel = ClientSelector(mode="ta_csfedavg_pp", selection_fraction=0.20, min_clients_per_round=3, num_anchors=1)
        stats = {c.client_id: {"times_selected": 1, "consecutive_streak": 0} for c in cands}
        h, a, s = sel.select_clients(2, duped, stats=stats, global_lora_vector=global_vec)
        self.assertEqual(len(h) + len(a), 3)
        self.assertEqual(len(set(h + a)), 3)
        self.assertEqual(len(s), 5)

        # Insufficient eligible clients (< min_clients_per_round)
        small_h, small_a, _ = sel.select_clients(2, cands[:2], stats=stats, global_lora_vector=global_vec)
        self.assertEqual(len(small_h) + len(small_a), 2)
        self.assertEqual(len(small_a), 1)
        self.assertEqual(len(small_h), 1)

        one_h, one_a, _ = sel.select_clients(2, cands[:1], stats=stats, global_lora_vector=global_vec)
        self.assertEqual(len(one_h) + len(one_a), 1)

    def test_all_four_modes_dynamic_scaling(self):
        global_vec, cands = self._make_population(25)
        stats = {c.client_id: {"times_selected": 1, "consecutive_streak": 0} for c in cands}
        for mode in ("random", "csfedavg", "threat_only", "ta_csfedavg_pp"):
            sel = ClientSelector(mode=mode, selection_fraction=0.20, min_clients_per_round=3, num_anchors=1, seed=7)
            h, a, _ = sel.select_clients(2, cands, stats=stats, global_lora_vector=global_vec)
            self.assertEqual(len(h) + len(a), 5, f"mode={mode}")
            self.assertEqual(len(set(h + a)), 5, f"duplicates in mode={mode}")
            if mode == "ta_csfedavg_pp":
                self.assertEqual(len(a), 1)
                self.assertEqual(len(h), 4)
            else:
                self.assertEqual(len(a), 0)

    def test_custom_fraction_changes_k(self):
        for frac, exp_k in [(0.10, 3), (0.20, 5), (0.30, 8)]:
            self.assertEqual(compute_dynamic_clients_per_round(25, selection_fraction=frac, min_clients=3), exp_k)


if __name__ == "__main__":
    unittest.main()
