import unittest
from types import SimpleNamespace
from unittest.mock import patch

from comparison.cli import cmd_run_ids, cmd_run_wazuh


def _report():
    return {
        "delivered_events": 1,
        "suppressed_events_count": 0,
        "metrics": {"f1_score": 1.0},
        "valid_run": True,
        "web_alert_count": 1,
    }


class CliSuppressionDefaultTests(unittest.TestCase):
    def test_ids_benchmark_enables_suppression(self):
        args = SimpleNamespace(
            mode="benchmark",
            manifest="manifest.json",
            log_file="access.log",
            truth_file="truth.json",
            window_mode=None,
            window_value=None,
            output="out.json",
            block_duration_sec=600,
        )

        with patch("ids.runtime.run_ids_replay", return_value=_report()) as run:
            cmd_run_ids(args)

        self.assertTrue(run.call_args.kwargs["enable_suppression"])

    def test_wazuh_benchmark_enables_suppression(self):
        args = SimpleNamespace(
            mode="benchmark",
            manifest="manifest.json",
            log_file="access.log",
            truth_file="truth.json",
            window_mode=None,
            window_value=None,
            output="out.json",
            block_duration_sec=600,
            time_compression_factor=30.0,
            block_level_threshold=7,
            container_name="container",
            monitored_log="ignored.log",
            replay_delays=None,
            post_window_wait_sec=None,
            final_drain_wait_sec=None,
            final_drain_timeout_sec=None,
            final_drain_poll_sec=2.0,
            final_drain_stable_polls=3,
            no_progress=True,
        )

        with patch("wazuh.runtime.run_wazuh_replay", return_value=_report()) as run:
            cmd_run_wazuh(args)

        self.assertTrue(run.call_args.kwargs["enable_suppression"])


if __name__ == "__main__":
    unittest.main()
