"""End-to-end and report-builder unit tests for Modules 4 & 5 (report_builder.py & shiftwatch.py)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import drift_watcher as dw
import noc_soc_checks as nsc
import report_builder as rb
import shiftwatch


class TestReportBuilderAndCliE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.reports_dir = os.path.join(self._tmp.name, "reports")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_compliance_mappings_and_sha256_integrity(self) -> None:
        correlations = [
            {
                "target": "192.168.56.101",
                "window_start_utc": "2026-12-17T12:00:00Z",
                "window_end_utc": "2026-12-17T12:02:00Z",
                "observed_evidence": [
                    "[2026-12-17T12:02:00Z] SOC threshold reached (windows_4625 / fast_brute_force): 4 failures",
                    "[2026-12-17T12:01:00Z] Unapproved HIGH-RISK port drift observed: TCP 3389",
                    "[2026-12-17T12:01:00Z] Planned port change observed: TCP 8080 (change_id=CHG-100)",
                ],
                "possible_explanation": "security signal",
                "why_it_fits": ["Failed logons and unapproved port drift occurred."],
                "what_is_unknown": ["Whether source IP is an authorized tester."],
                "next_l1_action": "Verify source IP and local listening processes.",
                "signal_tags": [
                    "failed_logon_threshold",
                    "unapproved_port_drift",
                    "planned_change",
                ],
            }
        ]

        buf = io.StringIO()
        with redirect_stdout(buf):
            paths = rb.build_and_write_reports(
                correlations=correlations,
                target="192.168.56.101",
                mode="all",
                no_color=True,
                reports_dir=self.reports_dir,
                run_timestamp_utc="2026-12-17T12:03:00Z",
            )

        terminal = buf.getvalue()
        self.assertIn("Observed Evidence:", terminal)
        self.assertIn("Possible Explanation: security signal", terminal)
        self.assertIn("Why It Fits:", terminal)
        self.assertIn("What Is Unknown:", terminal)
        self.assertIn("Next L1 Action:", terminal)

        with open(paths["handover_path"], "r", encoding="utf-8") as handle:
            handover_md = handle.read()
        self.assertIn("Possible Explanation:", handover_md)
        self.assertIn("Unknowns / Coverage Gaps:", handover_md)
        self.assertIn("Next L1 Action:", handover_md)

        with open(paths["evidence_path"], "r", encoding="utf-8") as handle:
            evidence_data = json.load(handle)
        by_type = {rec["signal_type"]: rec["frameworks"] for rec in evidence_data["evidence_records"]}

        self.assertEqual(by_type["failed_logon_threshold"]["mitre_attack"], ["T1110"])
        self.assertEqual(by_type["failed_logon_threshold"]["iso_27001_2022"], ["A.8.16"])
        self.assertEqual(by_type["failed_logon_threshold"]["soc2"], ["CC7.2"])

        self.assertEqual(by_type["unapproved_port_drift"]["mitre_attack"], ["T1046"])
        self.assertEqual(by_type["unapproved_port_drift"]["iso_27001_2022"], ["A.8.9", "A.8.32"])
        self.assertEqual(by_type["unapproved_port_drift"]["soc2"], ["CC7.1", "CC8.1"])

        self.assertEqual(by_type["planned_change"]["iso_27001_2022"], ["A.8.32"])
        self.assertEqual(by_type["planned_change"]["soc2"], ["CC8.1"])

        with open(paths["hash_path"], "r", encoding="utf-8") as handle:
            recorded_hash = handle.read().strip().split()[0]
        self.assertEqual(recorded_hash, dw.compute_sha256(paths["evidence_path"]))

    def test_cli_requires_target_for_noc_and_all_but_allows_soc_default(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = shiftwatch.main(["--mode", "all"])
        self.assertEqual(rc, 2)
        self.assertIn("--target", buf.getvalue())

    @patch("shiftwatch.run_soc_checks")
    def test_cli_soc_mode_defaults_to_127_0_0_1_and_writes_reports(
        self, mock_soc: unittest.mock.MagicMock
    ) -> None:
        mock_soc.return_value = {
            "check_type": "soc",
            "target": "127.0.0.1",
            "source": "windows_4625",
            "timestamp_utc": "2026-12-17T12:10:00Z",
            "collection_status": "failed",
            "error_reason": "Access is denied.",
            "failure_count": None,
            "events": [],
            "alerts": [],
        }

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = shiftwatch.main(
                ["--mode", "soc", "--no-color", "--reports-dir", self.reports_dir]
            )

        self.assertEqual(rc, 0)
        mock_soc.assert_called_once_with(target="127.0.0.1")
        self.assertIn("Possible Explanation: insufficient evidence", buf.getvalue())
        self.assertTrue(os.path.exists(os.path.join(self.reports_dir, "shift_handover.md")))
        self.assertTrue(os.path.exists(os.path.join(self.reports_dir, "compliance_evidence.json.sha256")))

    @patch("shiftwatch.run_soc_checks")
    @patch("shiftwatch.run_drift_check")
    def test_cli_all_mode_correlates_unapproved_drift_and_brute_force(
        self,
        mock_drift: unittest.mock.MagicMock,
        mock_soc: unittest.mock.MagicMock,
    ) -> None:
        mock_drift.return_value = (
            {
                "check_type": "noc",
                "target": "192.168.56.101",
                "timestamp_utc": "2026-12-17T12:15:00Z",
                "dns": {"dns_status": "ok"},
                "ping": {"ping_status": "reachable"},
                "ports": [{"port": 3389, "state": nsc.PORT_OPEN}],
                "open_ports": [135, 139, 445, 3389],
                "host_responding": True,
            },
            {
                "check_type": "drift",
                "target": "192.168.56.101",
                "timestamp_utc": "2026-12-17T12:15:01Z",
                "integrity": {"status": "ok", "high_priority_signal": False, "details": ["ok"]},
                "config_status": "ok",
                "baseline_ports": [135, 139, 445],
                "planned_changes": [],
                "unapproved_drift": [{"port": 3389, "high_risk": True, "risk_note": "RDP"}],
                "drift_status": "unapproved_drift",
            },
        )
        mock_soc.return_value = {
            "check_type": "soc",
            "target": "192.168.56.101",
            "source": "windows_4625",
            "timestamp_utc": "2026-12-17T12:16:00Z",
            "collection_status": "ok",
            "error_reason": None,
            "failure_count": 3,
            "events": [],
            "alerts": [
                {
                    "rule_name": "fast_brute_force",
                    "count": 3,
                    "window_start_utc": "2026-12-17T12:15:00Z",
                    "window_end_utc": "2026-12-17T12:15:50Z",
                    "source_ips": ["192.168.56.50"],
                    "target_usernames": ["Administrator"],
                    "sub_statuses": ["0xc000006a"],
                }
            ],
        }

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = shiftwatch.main(
                [
                    "--mode",
                    "all",
                    "--target",
                    "192.168.56.101",
                    "--window",
                    "10",
                    "--no-color",
                    "--reports-dir",
                    self.reports_dir,
                ]
            )

        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Possible Explanation: security signal", out)
        self.assertIn("TCP 3389", out)
        self.assertIn("fast_brute_force", out)

    def test_classify_bg_status_epistemic_badges(self) -> None:
        self.assertEqual(shiftwatch.classify_bg_status([]), "HEALTHY TELEMETRY")
        self.assertEqual(
            shiftwatch.classify_bg_status([{"possible_explanation": "insufficient evidence"}]),
            "INSUFFICIENT EVIDENCE",
        )
        self.assertEqual(
            shiftwatch.classify_bg_status([{"possible_explanation": "planned change"}]),
            "PLANNED CHANGE",
        )
        self.assertEqual(
            shiftwatch.classify_bg_status([{"possible_explanation": "availability issue"}]),
            "AVAILABILITY ISSUE",
        )
        self.assertEqual(
            shiftwatch.classify_bg_status([{"possible_explanation": "security signal"}]),
            "SECURITY SIGNAL",
        )
        self.assertEqual(
            shiftwatch.classify_bg_status(
                [
                    {"possible_explanation": "planned change"},
                    {"possible_explanation": "mixed signals"},
                ]
            ),
            "MIXED SIGNALS",
        )

    @patch("shiftwatch.run_soc_checks")
    @patch("shiftwatch.run_drift_check")
    def test_background_monitor_thread_starts_updates_and_stops_cleanly(
        self,
        mock_drift: unittest.mock.MagicMock,
        mock_soc: unittest.mock.MagicMock,
    ) -> None:
        # Healthy NOC/drift + failed SOC must surface INSUFFICIENT EVIDENCE, never HEALTHY.
        mock_drift.return_value = (
            {
                "check_type": "noc",
                "target": "127.0.0.1",
                "timestamp_utc": "2026-12-17T13:00:00Z",
                "dns": {"dns_status": "ok"},
                "ping": {"ping_status": "reachable"},
                "ports": [{"port": 445, "state": nsc.PORT_OPEN}],
                "open_ports": [135, 139, 445],
                "host_responding": True,
            },
            {
                "check_type": "drift",
                "target": "127.0.0.1",
                "timestamp_utc": "2026-12-17T13:00:00Z",
                "integrity": {"status": "ok", "high_priority_signal": False, "details": ["ok"]},
                "config_status": "ok",
                "baseline_ports": [135, 139, 445],
                "planned_changes": [],
                "unapproved_drift": [],
                "drift_status": "clean",
            },
        )
        mock_soc.return_value = {
            "check_type": "soc",
            "target": "127.0.0.1",
            "source": "windows_4625",
            "timestamp_utc": "2026-12-17T13:00:01Z",
            "collection_status": "failed",
            "error_reason": "Access is denied.",
            "failure_count": None,
            "events": [],
            "alerts": [],
        }

        monitor = shiftwatch.BackgroundMonitor(
            target="127.0.0.1",
            window_minutes=10,
            interval_seconds=60,
            reports_dir=self.reports_dir,
        )
        monitor.start()
        try:
            deadline = time.time() + 2.0
            while monitor.snapshot()["bg_runs"] < 1 and time.time() < deadline:
                time.sleep(0.02)

            snap = monitor.snapshot()
            self.assertGreaterEqual(snap["bg_runs"], 1)
            self.assertEqual(snap["last_bg_status"], "INSUFFICIENT EVIDENCE")
            self.assertGreaterEqual(snap["unread_alerts"], 1)

            monitor.update_settings(target="192.168.56.101", window_minutes=15, interval_seconds=45)
            updated = monitor.snapshot()
            self.assertEqual(updated["target"], "192.168.56.101")
            self.assertEqual(updated["window_minutes"], 15)
            self.assertEqual(updated["interval_seconds"], 45)

            self.assertTrue(monitor.toggle_pause())
            self.assertFalse(monitor.toggle_pause())

            history, unread = monitor.consume_unread_feed()
            self.assertGreaterEqual(len(history), 1)
            self.assertGreaterEqual(len(unread), 1)
            self.assertEqual(monitor.snapshot()["unread_alerts"], 0)
        finally:
            monitor.stop(timeout=2.0)

        self.assertFalse(monitor.is_running())

    @patch("shiftwatch.run_interactive_console", return_value=0)
    def test_default_cli_with_no_mode_launches_interactive_console(
        self, mock_console: unittest.mock.MagicMock
    ) -> None:
        rc = shiftwatch.main([])
        self.assertEqual(rc, 0)
        mock_console.assert_called_once()

    @patch("shiftwatch.run_soc_checks")
    @patch("shiftwatch.run_drift_check")
    @patch("shiftwatch.run_noc_checks")
    def test_interactive_menu_dispatches_options_and_exits_cleanly(
        self,
        mock_noc: unittest.mock.MagicMock,
        mock_drift: unittest.mock.MagicMock,
        mock_soc: unittest.mock.MagicMock,
    ) -> None:
        mock_noc.return_value = {
            "check_type": "noc",
            "target": "127.0.0.1",
            "resolved_target": "127.0.0.1",
            "timestamp_utc": "2026-12-17T13:05:00Z",
            "dns": {"dns_status": "ok", "resolved_ips": ["127.0.0.1"], "error": None},
            "ping": {"ping_status": "reachable", "detail": "Reply received"},
            "ports": [{"port": 445, "state": nsc.PORT_OPEN}],
            "open_ports": [135, 139, 445],
            "host_responding": True,
        }
        mock_drift.return_value = (
            mock_noc.return_value,
            {
                "check_type": "drift",
                "target": "127.0.0.1",
                "timestamp_utc": "2026-12-17T13:05:00Z",
                "integrity": {"status": "ok", "high_priority_signal": False, "details": ["SHA-256 ok"]},
                "config_status": "ok",
                "baseline_ports": [135, 139, 445],
                "observed_open_ports": [135, 139, 445],
                "planned_changes": [],
                "unapproved_drift": [],
                "drift_status": "clean",
            },
        )
        mock_soc.return_value = {
            "check_type": "soc",
            "target": "127.0.0.1",
            "source": "windows_4625",
            "timestamp_utc": "2026-12-17T13:05:01Z",
            "collection_status": "ok",
            "error_reason": None,
            "failure_count": 0,
            "events": [],
            "alerts": [],
        }

        inputs = iter(["1", "2", "3", "4", "7", "8", "10.0.0.5", "15", "20", "9", "6", "0"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = shiftwatch.run_interactive_console(
                target="127.0.0.1",
                no_color=True,
                reports_dir=self.reports_dir,
                input_fn=lambda _prompt="": next(inputs),
                pause_fn=lambda _prompt="": "",
                start_monitor=False,
            )

        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("SHIFTWATCH SOC/NOC - INTERACTIVE L1 CONSOLE", out)
        self.assertIn("NOC Reachability & Port States", out)
        self.assertIn("SOC Auth Log Check", out)
        self.assertIn("Port Drift & Maintenance Check", out)
        self.assertIn("ShiftWatch L1 Triage Summary", out)
        self.assertIn("VERIFIED OK", out)
        self.assertIn("target=10.0.0.5, window=15m, interval=20s", out)
        self.assertIn("PAUSED", out)
        self.assertIn("Background monitor stopped cleanly", out)

    @patch("shiftwatch.run_soc_checks")
    @patch("shiftwatch.run_drift_check")
    def test_background_monitor_deduplicates_identical_verdicts_within_cooldown(
        self,
        mock_drift: unittest.mock.MagicMock,
        mock_soc: unittest.mock.MagicMock,
    ) -> None:
        mock_drift.return_value = (
            {
                "check_type": "noc",
                "target": "127.0.0.1",
                "timestamp_utc": "2026-12-18T14:00:00Z",
                "dns": {"dns_status": "ok"},
                "ping": {"ping_status": "reachable"},
                "ports": [{"port": 445, "state": nsc.PORT_OPEN}],
                "open_ports": [135, 139, 445],
                "host_responding": True,
            },
            {
                "check_type": "drift",
                "target": "127.0.0.1",
                "timestamp_utc": "2026-12-18T14:00:00Z",
                "integrity": {"status": "ok", "high_priority_signal": False, "details": ["ok"]},
                "config_status": "ok",
                "baseline_ports": [135, 139, 445],
                "planned_changes": [],
                "unapproved_drift": [],
                "drift_status": "clean",
            },
        )
        mock_soc.return_value = {
            "check_type": "soc",
            "target": "127.0.0.1",
            "source": "windows_4625",
            "timestamp_utc": "2026-12-18T14:00:00Z",
            "collection_status": "failed",
            "error_reason": "Access is denied.",
            "failure_count": None,
            "events": [],
            "alerts": [],
        }

        monitor = shiftwatch.BackgroundMonitor(
            target="127.0.0.1",
            window_minutes=10,
            interval_seconds=30,
            cooldown_minutes=15,
            reports_dir=self.reports_dir,
        )

        # Cycle 1 at 14:00:00Z -> recorded, unread_alerts = 1.
        r1 = monitor.run_once(run_ts_override="2026-12-18T14:00:00Z")
        self.assertTrue(r1["recorded_to_handover"])
        self.assertEqual(monitor.snapshot()["unread_alerts"], 1)

        # Cycle 2 at 14:00:30Z (identical verdict within 15m cooldown) -> deduped!
        r2 = monitor.run_once(run_ts_override="2026-12-18T14:00:30Z")
        self.assertFalse(r2["recorded_to_handover"])
        self.assertEqual(monitor.snapshot()["unread_alerts"], 1)

        # Cycle 3 at 14:16:00Z (after 15m cooldown expires) -> recorded again!
        r3 = monitor.run_once(run_ts_override="2026-12-18T14:16:00Z")
        self.assertTrue(r3["recorded_to_handover"])
        self.assertEqual(monitor.snapshot()["unread_alerts"], 2)

        with open(os.path.join(self.reports_dir, "compliance_evidence.json"), "r", encoding="utf-8") as handle:
            evidence = json.load(handle)
        self.assertEqual(evidence["total_records"], 2)

        # Cycle 4 at 14:16:30Z with a CHANGED verdict (unapproved port drift) -> recorded immediately!
        mock_drift.return_value[1]["unapproved_drift"] = [
            {"port": 8080, "high_risk": True, "risk_note": "HTTP-Alt"}
        ]
        mock_drift.return_value[1]["drift_status"] = "unapproved_drift"
        r4 = monitor.run_once(run_ts_override="2026-12-18T14:16:30Z")
        self.assertTrue(r4["recorded_to_handover"])
        self.assertEqual(r4["status"], "SECURITY SIGNAL")
        self.assertEqual(monitor.snapshot()["unread_alerts"], 3)


if __name__ == "__main__":
    unittest.main()
