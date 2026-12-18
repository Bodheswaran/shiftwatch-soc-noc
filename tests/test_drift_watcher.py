"""Unit tests for Module 2 (drift_watcher.py)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import drift_watcher as dw


class TestDriftWatcher(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = self._tmp.name
        self.baseline_path = os.path.join(self.base_dir, "baseline.json")
        self.maintenance_path = os.path.join(self.base_dir, "maintenance.json")
        self.hashes_path = os.path.join(self.base_dir, ".hashes.json")

        self._write_json(
            self.baseline_path,
            {
                "default_ports": [135, 139, 445],
                "hosts": {"192.168.56.101": [135, 139, 445]},
                "high_risk_ports": [23, 445, 3389, 8080],
            },
        )
        self._write_json(
            self.maintenance_path,
            {
                "windows": [
                    {
                        "change_id": "CHG-100",
                        "host": "192.168.56.101",
                        "ports": [8080],
                        "start_utc": "2026-12-17T12:00:00Z",
                        "end_utc": "2026-12-17T14:00:00Z",
                        "reason": "Scheduled web admin maintenance",
                    }
                ]
            },
        )
        dw.init_config_hashes(
            self.baseline_path, self.maintenance_path, self.hashes_path
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _write_json(path: str, payload: dict) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)

    def test_clean_baseline_and_verified_hashes(self) -> None:
        res = dw.analyze_port_drift(
            target="192.168.56.101",
            open_ports=[135, 139, 445],
            check_time_utc="2026-12-17T10:00:00Z",
            baseline_path=self.baseline_path,
            maintenance_path=self.maintenance_path,
            hashes_path=self.hashes_path,
        )
        self.assertEqual(res["integrity"]["status"], "ok")
        self.assertFalse(res["integrity"]["high_priority_signal"])
        self.assertEqual(res["drift_status"], "clean")
        self.assertEqual(res["unapproved_drift"], [])
        self.assertEqual(res["planned_changes"], [])

    def test_unapproved_high_risk_port_outside_maintenance(self) -> None:
        res = dw.analyze_port_drift(
            target="192.168.56.101",
            open_ports=[135, 139, 445, 3389, 8080],
            check_time_utc="2026-12-17T10:00:00Z",  # Outside 12:00-14:00 UTC window
            baseline_path=self.baseline_path,
            maintenance_path=self.maintenance_path,
            hashes_path=self.hashes_path,
        )
        self.assertEqual(res["drift_status"], "unapproved_drift")
        drift_ports = [d["port"] for d in res["unapproved_drift"]]
        self.assertEqual(drift_ports, [3389, 8080])
        self.assertTrue(all(d["high_risk"] for d in res["unapproved_drift"]))

    def test_new_port_inside_active_utc_maintenance_window(self) -> None:
        res = dw.analyze_port_drift(
            target="192.168.56.101",
            open_ports=[135, 139, 445, 8080],
            check_time_utc="2026-12-17T13:00:00Z",  # Inside 12:00-14:00 UTC window
            baseline_path=self.baseline_path,
            maintenance_path=self.maintenance_path,
            hashes_path=self.hashes_path,
        )
        self.assertEqual(res["drift_status"], "planned_change")
        self.assertEqual(len(res["planned_changes"]), 1)
        self.assertEqual(res["planned_changes"][0]["port"], 8080)
        self.assertEqual(res["planned_changes"][0]["change_id"], "CHG-100")
        self.assertEqual(res["unapproved_drift"], [])

    def test_maintenance_window_only_excuses_approved_ports(self) -> None:
        res = dw.analyze_port_drift(
            target="192.168.56.101",
            open_ports=[135, 139, 445, 8080, 23],
            check_time_utc="2026-12-17T13:00:00Z",
            baseline_path=self.baseline_path,
            maintenance_path=self.maintenance_path,
            hashes_path=self.hashes_path,
        )
        self.assertEqual(res["drift_status"], "mixed_drift")
        self.assertEqual([p["port"] for p in res["planned_changes"]], [8080])
        self.assertEqual([d["port"] for d in res["unapproved_drift"]], [23])
        self.assertTrue(res["unapproved_drift"][0]["high_risk"])

    def test_config_tamper_detection_triggers_high_priority_signal(self) -> None:
        # Attacker silently adds port 3389 to baseline.json without updating .hashes.json.
        self._write_json(
            self.baseline_path,
            {
                "default_ports": [135, 139, 445],
                "hosts": {"192.168.56.101": [135, 139, 445, 3389]},
                "high_risk_ports": [23, 445, 3389, 8080],
            },
        )
        res = dw.analyze_port_drift(
            target="192.168.56.101",
            open_ports=[135, 139, 445, 3389],
            check_time_utc="2026-12-17T10:00:00Z",
            baseline_path=self.baseline_path,
            maintenance_path=self.maintenance_path,
            hashes_path=self.hashes_path,
        )
        self.assertEqual(res["integrity"]["status"], "tamper_detected")
        self.assertTrue(res["integrity"]["high_priority_signal"])
        self.assertIn("baseline.json", res["integrity"]["mismatched_files"])

    def test_missing_hashes_manifest_triggers_high_priority_signal(self) -> None:
        os.remove(self.hashes_path)
        res = dw.analyze_port_drift(
            target="10.0.0.99",
            open_ports=[135, 139, 445],
            check_time_utc="2026-12-17T10:00:00Z",
            baseline_path=self.baseline_path,
            maintenance_path=self.maintenance_path,
            hashes_path=self.hashes_path,
        )
        self.assertEqual(res["integrity"]["status"], "missing_manifest")
        self.assertTrue(res["integrity"]["high_priority_signal"])
        self.assertEqual(res["baseline_source"], "default_ports")

    def test_monitored_ports_includes_shared_default_probe_ports(self) -> None:
        baseline_data = dw.load_json_config(self.baseline_path)
        maintenance_data = dw.load_json_config(self.maintenance_path)
        monitored = dw.get_monitored_ports("192.168.56.101", baseline_data, maintenance_data)
        self.assertEqual(monitored, [22, 23, 135, 139, 445, 3389, 8080])


if __name__ == "__main__":
    unittest.main()
