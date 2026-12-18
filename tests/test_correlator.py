"""Unit tests for Module 3 (correlator.py), including all 5 required synthetic scenarios."""

from __future__ import annotations

import unittest

import correlator
import noc_soc_checks as nsc


def _make_noc(
    target: str = "192.168.56.101",
    ts: str = "2026-12-17T12:00:00Z",
    responding: bool = True,
    open_ports: list[int] | None = None,
) -> dict:
    ports_open = open_ports if open_ports is not None else ([135, 139, 445] if responding else [])
    return {
        "check_type": "noc",
        "target": target,
        "timestamp_utc": ts,
        "dns": {"dns_status": "ok", "resolved_ips": [target], "error": None},
        "ping": {
            "ping_status": "reachable" if responding else "unreachable",
            "returncode": 0 if responding else 1,
        },
        "ports": [
            {
                "port": p,
                "state": nsc.PORT_OPEN if p in ports_open else nsc.PORT_FILTERED,
            }
            for p in (ports_open or [135, 445])
        ],
        "open_ports": ports_open,
        "host_responding": responding,
    }


def _make_drift(
    target: str = "192.168.56.101",
    ts: str = "2026-12-17T12:01:00Z",
    planned_changes: list[dict] | None = None,
    unapproved_drift: list[dict] | None = None,
    tamper: bool = False,
) -> dict:
    planned = planned_changes or []
    unapproved = unapproved_drift or []
    status = "clean"
    if planned and unapproved:
        status = "mixed_drift"
    elif unapproved:
        status = "unapproved_drift"
    elif planned:
        status = "planned_change"

    return {
        "check_type": "drift",
        "target": target,
        "timestamp_utc": ts,
        "integrity": {
            "status": "tamper_detected" if tamper else "ok",
            "high_priority_signal": tamper,
            "details": ["SHA-256 mismatch"] if tamper else ["OK"],
        },
        "config_status": "ok",
        "baseline_ports": [135, 139, 445],
        "planned_changes": planned,
        "unapproved_drift": unapproved,
        "drift_status": status,
    }


def _make_soc_alert(
    target: str = "192.168.56.101",
    ts: str = "2026-12-17T12:02:00Z",
) -> dict:
    return {
        "check_type": "soc",
        "target": target,
        "source": "windows_4625",
        "timestamp_utc": ts,
        "collection_status": "ok",
        "error_reason": None,
        "failure_count": 4,
        "alerts": [
            {
                "rule_name": "fast_brute_force",
                "count": 4,
                "window_start_utc": "2026-12-17T12:00:30Z",
                "window_end_utc": "2026-12-17T12:01:45Z",
                "source_ips": ["192.168.56.50"],
                "target_usernames": ["Administrator"],
                "sub_statuses": ["0xc000006a"],
            }
        ],
    }


def _make_soc_ok_empty(
    target: str = "192.168.56.101",
    ts: str = "2026-12-17T12:02:00Z",
) -> dict:
    return {
        "check_type": "soc",
        "target": target,
        "source": "windows_4625",
        "timestamp_utc": ts,
        "collection_status": "ok",
        "error_reason": None,
        "failure_count": 0,
        "alerts": [],
    }


def _make_soc_failed(
    target: str = "192.168.56.101",
    ts: str = "2026-12-17T12:02:00Z",
) -> dict:
    return {
        "check_type": "soc",
        "target": target,
        "source": "windows_4625",
        "timestamp_utc": ts,
        "collection_status": "failed",
        "error_reason": "wevtutil failed (exit 5): Access is denied.",
        "failure_count": None,
        "alerts": [],
    }


class TestCorrelatorSyntheticScenarios(unittest.TestCase):
    def test_scenario_1_host_unresponsive_no_security_events(self) -> None:
        records = correlator.correlate_events(
            [_make_noc(responding=False)],
            window_minutes=10,
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["possible_explanation"], "availability issue")
        unknown_text = " ".join(rec["what_is_unknown"]).lower()
        self.assertIn("unknown", unknown_text)
        self.assertIn("next_l1_action", rec)

    def test_scenario_2_new_port_during_approved_maintenance(self) -> None:
        drift = _make_drift(
            planned_changes=[
                {
                    "port": 8080,
                    "change_id": "CHG-2026-001",
                    "window_start_utc": "2026-12-17T11:30:00Z",
                    "window_end_utc": "2026-12-17T12:30:00Z",
                    "high_risk": True,
                }
            ]
        )
        records = correlator.correlate_events(
            [_make_noc(responding=True, open_ports=[135, 139, 445, 8080]), drift, _make_soc_ok_empty()],
            window_minutes=10,
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["possible_explanation"], "planned change")

    def test_scenario_3_failed_logon_threshold_with_healthy_network(self) -> None:
        records = correlator.correlate_events(
            [_make_noc(responding=True), _make_drift(), _make_soc_alert()],
            window_minutes=10,
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["possible_explanation"], "security signal")
        combined_text = " ".join(rec["why_it_fits"] + rec["observed_evidence"]).lower()
        self.assertNotIn("confirmed attack", combined_text)

    def test_scenario_4_network_failure_and_failed_logon_together(self) -> None:
        records = correlator.correlate_events(
            [_make_noc(responding=False), _make_soc_alert()],
            window_minutes=10,
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["possible_explanation"], "mixed signals")
        evidence_text = " ".join(rec["observed_evidence"])
        self.assertIn("unreachable", evidence_text)
        self.assertIn("SOC threshold reached", evidence_text)
        why_text = " ".join(rec["why_it_fits"]).lower()
        self.assertIn("does not prove", why_text)

    def test_scenario_5_log_collection_fails_even_with_normal_network(self) -> None:
        records = correlator.correlate_events(
            [_make_noc(responding=True), _make_drift(), _make_soc_failed()],
            window_minutes=10,
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["possible_explanation"], "insufficient evidence")
        unknown_text = " ".join(rec["what_is_unknown"]).lower()
        self.assertIn("access is denied", unknown_text)
        self.assertNotIn("all clear", " ".join(rec["why_it_fits"]).lower())

    def test_utc_window_separates_distant_events_and_clean_run_produces_no_incident(self) -> None:
        # Healthy run -> 0 incident records.
        clean = correlator.correlate_events(
            [_make_noc(responding=True), _make_drift(), _make_soc_ok_empty()],
            window_minutes=10,
        )
        self.assertEqual(clean, [])

        # Outage at 12:00 and brute force at 12:45 -> 45m apart (> 10m window),
        # so they must NOT be fused into `mixed signals`.
        separate = correlator.correlate_events(
            [
                _make_noc(ts="2026-12-17T12:00:00Z", responding=False),
                _make_soc_alert(ts="2026-12-17T12:45:00Z"),
            ],
            window_minutes=10,
        )
        self.assertEqual(len(separate), 2)
        self.assertEqual(separate[0]["possible_explanation"], "availability issue")
        self.assertEqual(separate[1]["possible_explanation"], "security signal")

    def test_remote_target_uncollected_soc_preserves_verdicts_and_surfaces_gap(self) -> None:
        remote_soc = {
            "check_type": "soc",
            "target": "192.168.56.101",
            "source": "remote_unavailable",
            "timestamp_utc": "2026-12-17T12:02:00Z",
            "collection_status": "not_collected_remote",
            "error_reason": "Remote target OS authentication logs are not collected by this probe.",
            "failure_count": None,
            "events": [],
            "alerts": [],
        }

        # Healthy remote host -> no incident triggered (not falsely `insufficient evidence`).
        self.assertEqual(
            correlator.correlate_events(
                [_make_noc(responding=True), _make_drift(), remote_soc],
                window_minutes=10,
            ),
            [],
        )

        # Unreachable remote host -> `availability issue` with remote log gap noted.
        down_recs = correlator.correlate_events(
            [_make_noc(responding=False), remote_soc],
            window_minutes=10,
        )
        self.assertEqual(len(down_recs), 1)
        self.assertEqual(down_recs[0]["possible_explanation"], "availability issue")
        self.assertIn(
            "Remote target OS authentication logs are not collected by this probe.",
            down_recs[0]["what_is_unknown"],
        )

        # Planned maintenance on remote host -> `planned change` (not tainted by local logs).
        maint_drift = _make_drift(
            planned_changes=[
                {
                    "port": 8080,
                    "change_id": "CHG-2026-001",
                    "window_start_utc": "2026-12-17T11:30:00Z",
                    "window_end_utc": "2026-12-17T12:30:00Z",
                    "high_risk": True,
                }
            ]
        )
        maint_recs = correlator.correlate_events(
            [_make_noc(responding=True, open_ports=[135, 139, 445, 8080]), maint_drift, remote_soc],
            window_minutes=10,
        )
        self.assertEqual(len(maint_recs), 1)
        self.assertEqual(maint_recs[0]["possible_explanation"], "planned change")


if __name__ == "__main__":
    unittest.main()
