"""Unit tests for Module 1 (noc_soc_checks.py)."""

from __future__ import annotations

import errno
import json
import socket
import subprocess
import unittest
from unittest.mock import MagicMock, patch

import noc_soc_checks as nsc


SAMPLE_4625_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-12-17T12:00:00.1234567Z" />
  </System>
  <EventData>
    <Data Name="TargetUserName">ghost_admin</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="SubStatus">0xC0000064</Data>
    <Data Name="IpAddress">192.168.56.101</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-12-17T17:31:00+05:30" />
  </System>
  <EventData>
    <Data Name="TargetUserName">analyst</Data>
    <Data Name="LogonType">10</Data>
    <Data Name="SubStatus">0xC000006A</Data>
    <Data Name="IpAddress">192.168.56.101</Data>
  </EventData>
</Event>
"""


class TestUtcNormalization(unittest.TestCase):
    def test_normalizes_offsets_and_seven_digit_fractions(self) -> None:
        self.assertEqual(
            nsc.to_utc_iso("2026-12-17T12:00:00.1234567Z"),
            "2026-12-17T12:00:00Z",
        )
        self.assertEqual(
            nsc.to_utc_iso("2026-12-17T17:30:00+05:30"),
            "2026-12-17T12:00:00Z",
        )


class TestNocChecks(unittest.TestCase):
    @patch("noc_soc_checks.socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known"))
    def test_dns_failure_separates_from_ping_and_ports(self, _mock_gai: MagicMock) -> None:
        result = nsc.run_noc_checks("missing-lab-host.local", ports=[445])
        self.assertEqual(result["dns"]["dns_status"], "failed")
        self.assertEqual(result["ping"]["ping_status"], "skipped_dns_failed")
        self.assertEqual(result["ports"], [])
        self.assertFalse(result["host_responding"])

    @patch("noc_soc_checks.socket.socket")
    def test_tcp_port_states(self, mock_socket_cls: MagicMock) -> None:
        sock = mock_socket_cls.return_value

        sock.connect.return_value = None
        self.assertEqual(nsc.check_tcp_port("127.0.0.1", 445)["state"], nsc.PORT_OPEN)

        sock.connect.side_effect = ConnectionRefusedError("refused")
        self.assertEqual(nsc.check_tcp_port("127.0.0.1", 23)["state"], nsc.PORT_CLOSED)

        sock.connect.side_effect = OSError(errno.ECONNREFUSED, "refused")
        self.assertEqual(nsc.check_tcp_port("127.0.0.1", 23)["state"], nsc.PORT_CLOSED)

        sock.connect.side_effect = socket.timeout("timed out")
        self.assertEqual(nsc.check_tcp_port("127.0.0.1", 3389)["state"], nsc.PORT_FILTERED)

    @patch("noc_soc_checks.subprocess.run")
    def test_ping_timeout_reports_unreachable(self, mock_run: MagicMock) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="ping", timeout=3)
        res = nsc.check_ping("192.168.56.99")
        self.assertEqual(res["ping_status"], "unreachable")


class TestSocCollectorsAndThresholds(unittest.TestCase):
    def test_parse_windows_4625_xml_extracts_fields_and_substatus(self) -> None:
        events = nsc.parse_windows_4625_xml(SAMPLE_4625_XML)
        self.assertEqual(len(events), 2)

        self.assertEqual(events[0]["timestamp_utc"], "2026-12-17T12:00:00Z")
        self.assertEqual(events[0]["target_username"], "ghost_admin")
        self.assertEqual(events[0]["source_ip"], "192.168.56.101")
        self.assertEqual(events[0]["logon_type"], "3")
        self.assertEqual(events[0]["sub_status"], "0xc0000064")
        self.assertIn("Unknown username", events[0]["sub_status_meaning"])

        self.assertEqual(events[1]["timestamp_utc"], "2026-12-17T12:01:00Z")
        self.assertEqual(events[1]["sub_status"], "0xc000006a")
        self.assertIn("Wrong password", events[1]["sub_status_meaning"])

    def test_parse_linux_ssh_journal(self) -> None:
        lines = "\n".join(
            [
                json.dumps(
                    {
                        "__REALTIME_TIMESTAMP": "1765972800000000",
                        "MESSAGE": "Failed password for invalid user admin from 10.0.2.15 port 51234 ssh2",
                    }
                ),
                json.dumps(
                    {
                        "__REALTIME_TIMESTAMP": "1765972830000000",
                        "MESSAGE": "Accepted publickey for kali from 10.0.2.15 port 51235 ssh2",
                    }
                ),
            ]
        )
        events = nsc.parse_linux_ssh_journal(lines)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["target_username"], "admin")
        self.assertEqual(events[0]["source_ip"], "10.0.2.15")
        self.assertTrue(events[0]["timestamp_utc"].endswith("Z"))

    def test_fast_and_low_and_slow_brute_force_rules(self) -> None:
        # 3 failures within 90 seconds -> fast_brute_force only.
        fast_events = [
            {"timestamp_utc": "2026-12-17T12:00:00Z", "source_ip": "10.0.0.5", "target_username": "a", "sub_status": "0xc000006a"},
            {"timestamp_utc": "2026-12-17T12:00:40Z", "source_ip": "10.0.0.5", "target_username": "a", "sub_status": "0xc000006a"},
            {"timestamp_utc": "2026-12-17T12:01:30Z", "source_ip": "10.0.0.5", "target_username": "a", "sub_status": "0xc000006a"},
        ]
        fast_alerts = nsc.evaluate_brute_force_rules(fast_events)
        self.assertEqual([a["rule_name"] for a in fast_alerts], ["fast_brute_force"])

        # 10 failures spaced 5 minutes apart (45m total) -> low_and_slow_brute_force only.
        slow_events = [
            {
                "timestamp_utc": f"2026-12-17T12:{minute:02d}:00Z",
                "source_ip": "10.0.0.8",
                "target_username": "admin",
                "sub_status": "0xc000006a",
            }
            for minute in range(0, 50, 5)
        ]
        slow_alerts = nsc.evaluate_brute_force_rules(slow_events)
        self.assertEqual([a["rule_name"] for a in slow_alerts], ["low_and_slow_brute_force"])

    @patch("noc_soc_checks.subprocess.run")
    def test_windows_permission_denied_reports_failed_not_zero_alerts(
        self, mock_run: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=["wevtutil.exe"],
            returncode=5,
            stdout="",
            stderr="Access is denied.",
        )
        res = nsc.run_soc_checks(target="127.0.0.1", os_override="Windows")
        self.assertEqual(res["collection_status"], "failed")
        self.assertIsNone(res["failure_count"])
        self.assertEqual(res["alerts"], [])
        self.assertIn("Access is denied", res["error_reason"])

    @patch("noc_soc_checks.subprocess.run")
    def test_linux_journalctl_permission_hint_reports_failed(
        self, mock_run: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=["journalctl"],
            returncode=0,
            stdout="",
            stderr="Hint: You are currently not seeing messages from other users and the system.",
        )
        res = nsc.run_soc_checks(target="127.0.0.1", os_override="Linux")
        self.assertEqual(res["collection_status"], "failed")
        self.assertIn("not seeing messages", res["error_reason"])

    @patch("noc_soc_checks.subprocess.run")
    def test_windows_empty_output_reports_ok_with_zero_failures(
        self, mock_run: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=["wevtutil.exe"],
            returncode=0,
            stdout="",
            stderr="",
        )
        res = nsc.run_soc_checks(target="127.0.0.1", os_override="Windows")
        self.assertEqual(res["collection_status"], "ok")
        self.assertEqual(res["failure_count"], 0)
        self.assertEqual(res["alerts"], [])

    @patch("noc_soc_checks.subprocess.run")
    def test_remote_target_skips_local_auth_log_collection(
        self, mock_run: MagicMock
    ) -> None:
        res = nsc.run_soc_checks(target="192.168.56.101", os_override="Linux")
        mock_run.assert_not_called()
        self.assertEqual(res["collection_status"], "not_collected_remote")
        self.assertEqual(res["alerts"], [])
        self.assertIsNone(res["failure_count"])
        self.assertIn("Remote target OS authentication logs", res["error_reason"])

    @patch("noc_soc_checks.subprocess.run")
    def test_linux_ssh_lookback_drops_days_old_failures_and_passes_since(
        self, mock_run: MagicMock
    ) -> None:
        # 1765972800 = 2025-12-17T12:00:00Z; test against now_utc 2 days later
        old_usec = "1765972800000000"
        # 2025-12-19T12:00:00Z = 1766145600; 12:05Z = 1766145900
        recent_usec = "1766145700000000"
        mock_run.return_value = subprocess.CompletedProcess(
            args=["journalctl"],
            returncode=0,
            stdout="\n".join(
                [
                    json.dumps(
                        {
                            "__REALTIME_TIMESTAMP": old_usec,
                            "MESSAGE": "Failed password for invalid user admin from 10.0.2.15 port 1111 ssh2",
                        }
                    ),
                    json.dumps(
                        {
                            "__REALTIME_TIMESTAMP": old_usec,
                            "MESSAGE": "Failed password for invalid user admin from 10.0.2.15 port 1112 ssh2",
                        }
                    ),
                    json.dumps(
                        {
                            "__REALTIME_TIMESTAMP": old_usec,
                            "MESSAGE": "Failed password for invalid user admin from 10.0.2.15 port 1113 ssh2",
                        }
                    ),
                    json.dumps(
                        {
                            "__REALTIME_TIMESTAMP": recent_usec,
                            "MESSAGE": "Failed password for kali from 10.0.2.15 port 2222 ssh2",
                        }
                    ),
                ]
            ),
            stderr="",
        )
        res = nsc.run_soc_checks(
            target="127.0.0.1",
            os_override="Linux",
            window_minutes=10,
            now_utc="2025-12-19T12:05:00Z",
        )
        cmd_called = mock_run.call_args[0][0]
        self.assertIn("--since", cmd_called)
        self.assertEqual(res["collection_status"], "ok")
        self.assertEqual(res["lookback_minutes"], 60)
        self.assertEqual(res["failure_count"], 1)
        self.assertEqual(res["alerts"], [])

    @patch("noc_soc_checks.subprocess.run")
    def test_windows_4625_lookback_drops_old_events(
        self, mock_run: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=["wevtutil.exe"],
            returncode=0,
            stdout=SAMPLE_4625_XML,
            stderr="",
        )
        # SAMPLE_4625_XML events are on 2026-12-17T12:00-12:01Z; 2 days later they must be excluded.
        res = nsc.run_soc_checks(
            target="127.0.0.1",
            os_override="Windows",
            now_utc="2026-12-19T12:05:00Z",
        )
        self.assertEqual(res["collection_status"], "ok")
        self.assertEqual(res["failure_count"], 0)
        self.assertEqual(res["alerts"], [])

    def test_shared_default_probe_ports(self) -> None:
        self.assertEqual(nsc.DEFAULT_PROBE_PORTS, [22, 23, 135, 139, 445, 3389, 8080])


if __name__ == "__main__":
    unittest.main()
