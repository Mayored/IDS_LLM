import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from comparison.replay import SuppressionPolicy, replay_stream


def _event(line_idx, ip, ts):
    return {
        "line_idx": line_idx,
        "ip": ip,
        "timestamp": ts.isoformat(),
        "attack_id": None,
        "category": None,
        "is_attack_owner": False,
        "is_attack_event": False,
        "event_role": "benign",
    }


class ReplaySuppressionTests(unittest.TestCase):
    def test_suppression_expires_by_logical_dataset_time(self):
        policy = SuppressionPolicy(
            enabled=True,
            default_block_duration_sec=600,
            name="logical_time_block_filter",
        )
        start = datetime(2019, 1, 1, tzinfo=timezone.utc)

        policy.block(
            "1.1.1.1",
            decision_ts=start,
            duration_sec=600,
            source="unit",
            reason="test",
        )

        self.assertTrue(policy.is_suppressed("1.1.1.1", start + timedelta(seconds=599)))
        self.assertFalse(policy.is_suppressed("1.1.1.1", start + timedelta(seconds=600)))

    def test_count_windows_are_built_from_delivered_events_after_block(self):
        start = datetime(2019, 1, 1, tzinfo=timezone.utc)
        lines = [
            "1.1.1.1 first",
            "2.2.2.2 benign",
            "1.1.1.1 suppressed",
            "3.3.3.3 delivered",
            "1.1.1.1 after-expiry",
        ]
        event_index = [
            _event(1, "1.1.1.1", start),
            _event(2, "2.2.2.2", start + timedelta(seconds=10)),
            _event(3, "1.1.1.1", start + timedelta(seconds=20)),
            _event(4, "3.3.3.3", start + timedelta(seconds=30)),
            _event(5, "1.1.1.1", start + timedelta(seconds=700)),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            dataset_path = os.path.join(tmp, "access.log")
            with open(dataset_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))

            policy = SuppressionPolicy(
                enabled=True,
                default_block_duration_sec=600,
                name="logical_time_block_filter",
            )
            stream = replay_stream(
                {"dataset_path": dataset_path, "event_index": event_index},
                window_mode="count",
                window_value=2,
                suppression_policy=policy,
            )

            first = next(stream)
            self.assertEqual([event.ip for event in first.events], ["1.1.1.1", "2.2.2.2"])
            policy.block(
                "1.1.1.1",
                decision_ts=first.decision_ts,
                duration_sec=600,
                source="unit",
                reason="test",
            )
            second = next(stream)

        self.assertEqual([event.line for event in second.events], ["3.3.3.3 delivered", "1.1.1.1 after-expiry"])
        self.assertEqual(policy.suppressed_events_count, 1)
        self.assertEqual(policy.suppressed_by_entity, {"1.1.1.1": 1})


if __name__ == "__main__":
    unittest.main()
