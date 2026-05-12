import unittest

from comparison.metrics import (
    build_quality_flags,
    compute_event_level_metrics,
    compute_ip_metrics,
    is_operational_finding,
)


def _manifest():
    return {
        "dataset_id": "unit",
        "attack_instances": [
            {
                "attack_id": "a1",
                "entity_id": "1.1.1.1",
                "category": "rce",
                "label": "RCE",
                "first_timestamp": "2019-01-01T00:00:00+00:00",
            }
        ],
        "event_index": [
            {
                "line_idx": 1,
                "ip": "1.1.1.1",
                "timestamp": "2019-01-01T00:00:00+00:00",
                "attack_id": "a1",
                "category": "rce",
                "is_attack_owner": True,
                "is_attack_event": True,
                "event_role": "malicious",
            },
            {
                "line_idx": 2,
                "ip": "2.2.2.2",
                "timestamp": "2019-01-01T00:00:10+00:00",
                "attack_id": None,
                "category": None,
                "is_attack_owner": False,
                "is_attack_event": False,
                "event_role": "benign",
            },
        ],
    }


class MetricsCleanlinessTests(unittest.TestCase):
    def test_non_ip_entities_do_not_count_in_entity_metrics(self):
        result = compute_ip_metrics(
            _manifest(),
            detected_ips={"1.1.1.1", "2.2.2.2", "SYSTEM"},
            blocked_ips={"1.1.1.1", "SYSTEM"},
            monitored_ips={"2.2.2.2"},
        )

        self.assertEqual(result["metrics"]["TP"], 1)
        self.assertEqual(result["metrics"]["FP"], 1)
        self.assertEqual(result["metrics"]["FN"], 0)

    def test_app_bug_is_operational_not_intrusion(self):
        self.assertTrue(
            is_operational_finding(
                "3.3.3.3",
                "[APP_BUG] Frontend template leak: /image/{{basketItem.id}}",
            )
        )

    def test_event_level_uses_malicious_event_labels(self):
        result = compute_event_level_metrics(
            _manifest(),
            detected_ips={"1.1.1.1"},
            blocked_ips={"1.1.1.1"},
            monitored_ips=set(),
        )

        self.assertEqual(result["TP"], 1)
        self.assertEqual(result["FP"], 0)
        self.assertEqual(result["FN"], 0)
        self.assertEqual(result["TN"], 1)

    def test_timestamp_mismatch_quality_flag(self):
        flags = build_quality_flags(
            _manifest(),
            action_entities={"1.1.1.1", "SYSTEM"},
            detection_records=[
                {"entity_id": "1.1.1.1", "decision_ts": "2026-01-01T00:00:00+00:00"}
            ],
            block_records=[],
            api_instrumentation={"server_errors": 1},
            mode="simulation",
            engine="IDS",
            suppression_enabled=True,
            online_response_supported=True,
        )

        self.assertTrue(flags["timestamp_mismatch"])
        self.assertTrue(flags["degraded_api_run"])
        self.assertEqual(flags["non_ip_action_entity_count"], 1)
        self.assertEqual(flags["scientific_validity"], "diagnostic")


if __name__ == "__main__":
    unittest.main()
