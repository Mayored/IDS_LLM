import json
import os
import tempfile
import unittest
from unittest.mock import patch

from wazuh.runtime import _load_new_alert_block_events


class WazuhAlertBlockEventTests(unittest.TestCase):
    def test_load_new_alert_block_events_uses_web_alert_threshold(self):
        alert = {
            "timestamp": "2026-01-01T00:00:00.000+0000",
            "location": "/tmp/wazuh_monitored.log",
            "rule": {"id": "31103", "level": 7},
            "full_log": (
                '9.9.9.9 - - [22/Jan/2019:04:00:00 +0330] '
                '"GET /index.php?id=1%20union%20select HTTP/1.1" 404 123 "-" "sqlmap" "-"'
            ),
        }
        low_level_alert = {
            **alert,
            "rule": {"id": "31100", "level": 3},
            "full_log": alert["full_log"].replace("9.9.9.9", "8.8.8.8"),
        }

        with tempfile.TemporaryDirectory() as tmp:
            scratch = os.path.join(tmp, "alerts.json")
            with open(scratch, "w", encoding="utf-8") as f:
                f.write(json.dumps(low_level_alert) + "\n")
                f.write(json.dumps(alert) + "\n")

            with patch("wazuh.runtime._copy_container_file", return_value=True):
                events, processed = _load_new_alert_block_events(
                    container_name="unused",
                    scratch_path=scratch,
                    processed_count=0,
                    block_level_threshold=7,
                )

        self.assertEqual(processed, 2)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["entity_id"], "9.9.9.9")
        self.assertEqual(events[0]["block_start_ts"], "2019-01-22T04:00:00+03:30")
        self.assertEqual(events[0]["command"], "alert_level_threshold")


if __name__ == "__main__":
    unittest.main()
