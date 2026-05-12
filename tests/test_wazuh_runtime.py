import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from wazuh.runtime import _inject_events, _wazuh_run_metadata


class _FakeStdin:
    def __init__(self):
        self.lines = []
        self.flush_count = 0

    def write(self, value):
        self.lines.append(value)

    def flush(self):
        self.flush_count += 1


class _FakeWriter:
    def __init__(self):
        self.stdin = _FakeStdin()

    def poll(self):
        return None


def _events():
    start = datetime(2019, 1, 1, tzinfo=timezone.utc)
    return [
        SimpleNamespace(line="1.1.1.1 first", timestamp=start),
        SimpleNamespace(line="1.1.1.1 second", timestamp=start + timedelta(seconds=60)),
    ]


class WazuhRuntimeTimingTests(unittest.TestCase):
    def test_inject_events_skips_sleep_when_replay_delays_are_disabled(self):
        writer = _FakeWriter()

        with patch("wazuh.runtime.time.sleep") as sleep:
            previous_ts, stats = _inject_events(
                writer=writer,
                events=_events(),
                previous_ts=None,
                time_compression_factor=30.0,
                replay_delays_enabled=False,
            )

        sleep.assert_not_called()
        self.assertIsNotNone(previous_ts)
        self.assertEqual(writer.stdin.lines, ["1.1.1.1 first\n", "1.1.1.1 second\n"])
        self.assertEqual(stats["event_count"], 2)
        self.assertEqual(stats["scheduled_replay_sleep_sec"], 0)

    def test_inject_events_records_compressed_sleep_when_enabled(self):
        writer = _FakeWriter()

        with patch("wazuh.runtime.time.sleep") as sleep:
            _, stats = _inject_events(
                writer=writer,
                events=_events(),
                previous_ts=None,
                time_compression_factor=30.0,
                replay_delays_enabled=True,
            )

        sleep.assert_called_once_with(2.0)
        self.assertEqual(stats["scheduled_replay_sleep_sec"], 2.0)

    def test_inject_events_rejects_invalid_factor_only_when_delays_enabled(self):
        writer = _FakeWriter()

        _inject_events(
            writer=writer,
            events=_events(),
            previous_ts=None,
            time_compression_factor=0,
            replay_delays_enabled=False,
        )
        with self.assertRaises(ValueError):
            _inject_events(
                writer=_FakeWriter(),
                events=_events(),
                previous_ts=None,
                time_compression_factor=0,
                replay_delays_enabled=True,
            )

    def test_wazuh_metadata_records_offline_batch_timing_policy(self):
        metadata = _wazuh_run_metadata(
            mode="benchmark",
            window_mode="count",
            window_value=500,
            block_duration_sec=600,
            time_compression_factor=30.0,
            replay_delays_enabled=False,
            post_window_wait_sec=0.0,
            final_drain_wait_sec=10.0,
            final_drain_timeout_sec=90.0,
            final_drain_poll_sec=2.0,
            final_drain_stable_polls=3,
            block_level_threshold=7,
        )

        self.assertEqual(metadata["replay_timing_mode"], "offline-batch")
        self.assertFalse(metadata["replay_delays_enabled"])
        self.assertEqual(metadata["post_window_wait_sec"], 0.0)
        self.assertEqual(metadata["final_drain_wait_sec"], 10.0)
        self.assertEqual(metadata["final_drain_timeout_sec"], 90.0)
        self.assertIn("config_fingerprint", metadata)


if __name__ == "__main__":
    unittest.main()
