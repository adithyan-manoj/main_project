import json
import os
import sys
import unittest
import numpy as np

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

try:
    from edge.threat_metrics import (
        assert_privacy_safe,
        build_privacy_safe_metrics,
        compute_class_counts,
        compute_correlator_quality,
        compute_entropy_novelty,
    )
except ImportError:
    from threat_metrics import (
        assert_privacy_safe,
        build_privacy_safe_metrics,
        compute_class_counts,
        compute_correlator_quality,
        compute_entropy_novelty,
    )


class TestThreatMetrics(unittest.TestCase):
    def test_entropy_novelty_bounds_and_ordering(self):
        high_unc = compute_entropy_novelty([[0.17, 0.17, 0.17, 0.17, 0.16, 0.16]], anomaly_ratio=0.5)
        low_unc = compute_entropy_novelty([[0.99, 0.002, 0.002, 0.002, 0.002, 0.002]], anomaly_ratio=0.5)
        self.assertGreater(high_unc, low_unc)
        self.assertTrue(0.0 <= low_unc <= high_unc <= 1.0)
        self.assertAlmostEqual(compute_entropy_novelty([], anomaly_ratio=0.4), 0.4, places=5)

    def test_correlator_quality_rewards_campaigns(self):
        campaign = [
            {
                "is_campaign": True,
                "unique_sensors": ["web", "auth", "cloud"],
                "events": [{"confidence": 0.99}, {"confidence": 0.96}],
            }
        ]
        noisy = [
            {
                "is_campaign": False,
                "unique_sensors": ["network"],
                "events": [{"confidence": 0.55}],
            }
        ]
        q_camp = compute_correlator_quality(incidents=campaign, num_samples=50)
        q_noisy = compute_correlator_quality(incidents=noisy, num_samples=3)
        self.assertGreater(q_camp["quality_score"], q_noisy["quality_score"])
        self.assertEqual(q_camp["campaign_rate"], 1.0)
        self.assertEqual(q_noisy["campaign_rate"], 0.0)

    def test_class_counts_clamps_and_omits_text(self):
        samples = [
            {"text": "secret packet from 10.0.0.5", "label": 0},
            {"text": "brute force admin", "label": 2},
            {"text": "another brute force", "label": 2},
            {"text": "out of range label", "label": 9},
        ]
        counts = compute_class_counts(samples, num_labels=6)
        self.assertEqual(counts, {"0": 1, "2": 2, "5": 1})

    def test_privacy_guard_allows_safe_and_blocks_leaks(self):
        safe = build_privacy_safe_metrics(
            client_id="edge-node-01",
            novelty_score=0.73,
            quality_score=0.88,
            local_loss=0.92,
            num_samples=25,
            class_counts={"0": 10, "5": 15},
            anomaly_ratio=0.6,
            campaign_rate=0.8,
            sensor_confidence=0.95,
            num_labels=6,
        )
        assert_privacy_safe(safe)
        self.assertEqual(json.loads(safe["class_counts_json"]), {"0": 10, "5": 15})

        with self.assertRaises(ValueError):
            assert_privacy_safe({**safe, "source_ip": "192.168.1.5"})
        with self.assertRaises(ValueError):
            assert_privacy_safe({**safe, "narrative": "SQLi attack"})
        with self.assertRaises(ValueError):
            assert_privacy_safe({**safe, "client_id": "node-192.168.1.50"})


class TestFedThreatClientPhase2(unittest.TestCase):
    def test_client_properties_fit_and_infer_offline(self):
        os.environ["HF_HUB_OFFLINE"] = "1"
        try:
            from edge.client import FedThreatClient
        except ImportError:
            from client import FedThreatClient

        samples = [
            {"text": "Massive SYN flood targeting port 443 causing outage", "label": 1},
            {"text": "Normal HTTPS browsing session to internal wiki", "label": 0},
        ]
        incidents = [
            {
                "is_campaign": True,
                "unique_sensors": ["web", "network"],
                "events": [{"confidence": 0.98}, {"confidence": 0.95}],
            }
        ]
        c = FedThreatClient(
            anomaly_data=samples,
            client_id="edge-test-01",
            correlator_incidents=incidents,
            anomaly_ratio=0.5,
            local_epochs=1,
            batch_size=2,
        )

        # 1. get_properties() returns strictly privacy-safe scalars
        props = c.get_properties({})
        assert_privacy_safe(props)
        self.assertEqual(props["num_samples"], 2)
        self.assertTrue(0.0 <= props["novelty_score"] <= 1.0)
        self.assertTrue(0.0 <= props["quality_score"] <= 1.0)
        self.assertGreaterEqual(props["local_loss"], 0.0)

        # 2. fit() actually updates LoRA weights and keeps metrics privacy-safe
        before = c.get_parameters(None)
        after, num_examples, fit_metrics = c.fit(before, {"local_epochs": 1, "batch_size": 2})
        self.assertEqual(num_examples, 2)
        self.assertEqual(len(before), len(after))
        assert_privacy_safe(fit_metrics)
        self.assertEqual(fit_metrics["trained"], 1)
        self.assertTrue(np.isfinite(fit_metrics["train_loss"]))

        delta_norm = sum(float(np.linalg.norm(a - b)) for a, b in zip(after, before))
        self.assertGreater(delta_norm, 0.0, "LoRA parameters should change after local training")

        # 3. Real softmax inference after merge_and_unload()
        res = c.dynamic_merge_and_infer("Flood of packets degrading availability on port 443")
        self.assertIn("threat_class", res)
        self.assertTrue(0.0 < res["confidence"] <= 1.0)


if __name__ == "__main__":
    unittest.main()
