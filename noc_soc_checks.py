"""Module 1: Raw Network (NOC) and Authentication Log (SOC) Collectors.

Uses Python 3 standard library only. All timestamps are normalized to UTC
ISO 8601 (YYYY-MM-DDTHH:MM:SSZ) so checks run from Kali Linux and logs
collected on Windows 11 correlate reliably across time zones.
"""

from __future__ import annotations

import argparse
import errno
import json
import re
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any

# Shared default probe port list used consistently across NOC checks, Drift checks,
# interactive Option [1], Option [4], and background monitoring.
DEFAULT_PROBE_PORTS = [22, 23, 135, 139, 445, 3389, 8080]

# TCP port state constants used across NOC checks, drift detection, and correlation.
PORT_OPEN = "OPEN"
PORT_CLOSED = "CLOSED / Connection Refused (TCP RST)"
PORT_FILTERED = "FILTERED / Timed Out"

# Dual brute-force thresholds:
# - Fast bursts catch noisy automated tools (Hydra/Medusa) quickly.
# - Low-and-slow catches stealthy password spraying spread over an hour.
FAST_THRESHOLD_COUNT = 3
FAST_THRESHOLD_MINUTES = 2
SLOW_THRESHOLD_COUNT = 10
SLOW_THRESHOLD_MINUTES = 60

# Windows Event ID 4625 SubStatus codes help L1 analysts distinguish
# username enumeration (unknown user) from password guessing (wrong password).
WINDOWS_SUBSTATUS_MEANINGS = {
    "0xc0000064": "Unknown username (account does not exist)",
    "0xc000006a": "Wrong password for an existing username",
    "0xc000006d": "Bad username or authentication information",
    "0xc0000072": "Account is disabled",
    "0xc0000234": "Account is locked out",
}

# WinSock + POSIX error codes for deterministic TCP port state classification.
_CONN_REFUSED_CODES = {errno.ECONNREFUSED, 111, 10061}
_TIMEOUT_OR_UNREACH_CODES = {
    errno.ETIMEDOUT,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.EWOULDBLOCK,
    110,
    113,
    10035,
    10060,
    10065,
    10051,
}

# Windows Event XML uses this standard schema namespace on every <Event> element.
_WIN_EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"

# Common OpenSSH failure message patterns from `journalctl -u ssh`.
_SSH_PATTERNS = [
    re.compile(
        r"Failed (?:password|none) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>\S+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"authentication failure;.*rhost=(?P<ip>\S+)(?:.*user=(?P<user>\S+))?",
        re.IGNORECASE,
    ),
]


def utc_now_iso() -> str:
    """Return the current UTC time formatted as ISO 8601 with a trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_utc_iso(raw_timestamp: str) -> str:
    """Normalize an ISO 8601 timestamp string to UTC (YYYY-MM-DDTHH:MM:SSZ).

    Handles Windows 7-digit fractional seconds and trailing 'Z' cleanly across
    all Python 3.8+ versions so Kali and Windows logs share one timeline.
    """
    ts = raw_timestamp.strip()
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"

    # Windows Event logs often emit 7 fractional digits (100-nanosecond ticks),
    # which older Python `fromisoformat()` versions reject; truncate to 6 digits.
    ts = re.sub(r"(\.\d{6})\d+", r"\1", ts)

    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(utc_iso: str) -> datetime:
    """Parse a UTC ISO 8601 string into a timezone-aware UTC datetime."""
    normalized = to_utc_iso(utc_iso)
    return datetime.strptime(normalized, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )


def _is_ip_literal(target: str) -> bool:
    """Return True if target is already a valid IPv4 or IPv6 address."""
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, target)
            return True
        except OSError:
            continue
    return False


def is_local_target(target: str) -> bool:
    """Return True only if `target` refers to this local machine.

    Why: ShiftWatch collects OS auth logs locally via wevtutil/journalctl.
    When probing a remote IP (e.g., Kali probing Windows 11), local auth logs
    belong to the probe machine—not the remote target—and must not taint
    remote correlation verdicts.
    """
    cleaned = target.strip().lower()
    if cleaned in ("127.0.0.1", "::1", "localhost"):
        return True
    if cleaned.startswith("127."):
        return True

    local_names = set()
    for name in (socket.gethostname(), socket.getfqdn()):
        if name:
            local_names.add(name.strip().lower())
    if cleaned in local_names:
        return True

    local_ips: set[str] = {"127.0.0.1", "::1"}
    for name in local_names:
        try:
            for item in socket.getaddrinfo(name, None):
                if item[4]:
                    local_ips.add(item[4][0].lower())
        except OSError:
            continue

    if cleaned in local_ips:
        return True

    try:
        resolved = {item[4][0].lower() for item in socket.getaddrinfo(cleaned, None) if item[4]}
        if resolved and resolved.issubset(local_ips):
            return True
    except OSError:
        pass

    return False


def check_dns(target: str) -> dict[str, Any]:
    """Resolve target via DNS so link outages are separated from DNS failures."""
    checked_at = utc_now_iso()
    if _is_ip_literal(target):
        return {
            "target": target,
            "is_ip_literal": True,
            "dns_status": "ok",
            "resolved_ips": [target],
            "error": None,
            "timestamp_utc": checked_at,
        }

    try:
        addr_info = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in addr_info if item[4]})
        return {
            "target": target,
            "is_ip_literal": False,
            "dns_status": "ok",
            "resolved_ips": ips,
            "error": None,
            "timestamp_utc": checked_at,
        }
    except socket.gaierror as exc:
        return {
            "target": target,
            "is_ip_literal": False,
            "dns_status": "failed",
            "resolved_ips": [],
            "error": str(exc),
            "timestamp_utc": checked_at,
        }


def check_ping(target: str, timeout_ms: int = 1000) -> dict[str, Any]:
    """Run a single ICMP ping to test basic host/network reachability."""
    checked_at = utc_now_iso()
    if sys.platform.startswith("win"):
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), target]
    else:
        timeout_sec = max(1, int(round(timeout_ms / 1000.0)))
        cmd = ["ping", "-c", "1", "-W", str(timeout_sec), target]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(3, int(timeout_ms / 1000) + 2),
        )
        reachable = proc.returncode == 0
        detail = (proc.stdout or proc.stderr or "").strip().splitlines()
        summary = detail[-1] if detail else ("Reply received" if reachable else "No reply")
        return {
            "target": target,
            "ping_status": "reachable" if reachable else "unreachable",
            "returncode": proc.returncode,
            "detail": summary,
            "timestamp_utc": checked_at,
        }
    except FileNotFoundError as exc:
        return {
            "target": target,
            "ping_status": "error",
            "returncode": None,
            "detail": f"ping binary not found: {exc}",
            "timestamp_utc": checked_at,
        }
    except subprocess.TimeoutExpired:
        return {
            "target": target,
            "ping_status": "unreachable",
            "returncode": None,
            "detail": "ping command timed out",
            "timestamp_utc": checked_at,
        }


def check_tcp_port(target: str, port: int, timeout_sec: float = 1.5) -> dict[str, Any]:
    """Classify a TCP port as OPEN, CLOSED (TCP RST), or FILTERED (Timed Out).

    Why: Knowing whether a port actively refused (RST) vs silently timed out
    tells an L1 NOC analyst whether the host stack is alive behind no drop rule
    or whether a firewall/down host is dropping packets.
    """
    checked_at = utc_now_iso()
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)

    try:
        sock.connect((target, port))
        state = PORT_OPEN
    except ConnectionRefusedError:
        state = PORT_CLOSED
    except (socket.timeout, TimeoutError):
        state = PORT_FILTERED
    except socket.gaierror as exc:
        state = f"DNS_FAILED ({exc})"
    except OSError as exc:
        code = getattr(exc, "winerror", None) or exc.errno
        if code in _CONN_REFUSED_CODES:
            state = PORT_CLOSED
        elif code in _TIMEOUT_OR_UNREACH_CODES:
            state = PORT_FILTERED
        else:
            state = f"ERROR ({exc})"
    finally:
        sock.close()

    return {
        "target": target,
        "port": port,
        "state": state,
        "timestamp_utc": checked_at,
    }


def run_noc_checks(
    target: str,
    ports: list[int] | None = None,
    timeout_sec: float = 1.5,
) -> dict[str, Any]:
    """Run DNS, ping, and TCP port state probes against a target host."""
    checked_at = utc_now_iso()
    port_list = list(ports) if ports is not None else list(DEFAULT_PROBE_PORTS)

    dns_result = check_dns(target)
    if dns_result["dns_status"] == "failed":
        # Stop before probing ports when DNS itself failed so the analyst
        # sees DNS resolution failure rather than misleading port timeouts.
        return {
            "check_type": "noc",
            "target": target,
            "timestamp_utc": checked_at,
            "dns": dns_result,
            "ping": {
                "target": target,
                "ping_status": "skipped_dns_failed",
                "returncode": None,
                "detail": "Skipped because DNS resolution failed",
                "timestamp_utc": checked_at,
            },
            "ports": [],
            "open_ports": [],
            "host_responding": False,
        }

    probe_target = dns_result["resolved_ips"][0] if dns_result["resolved_ips"] else target
    ping_result = check_ping(probe_target)
    port_results = [check_tcp_port(probe_target, port, timeout_sec) for port in port_list]
    open_ports = [p["port"] for p in port_results if p["state"] == PORT_OPEN]

    # A host is considered responding if ping succeeded OR any TCP port replied
    # (even CLOSED/RST proves the target OS network stack is alive when ICMP is blocked).
    any_tcp_reply = any(
        p["state"] in (PORT_OPEN, PORT_CLOSED) for p in port_results
    )
    host_responding = ping_result["ping_status"] == "reachable" or any_tcp_reply

    return {
        "check_type": "noc",
        "target": target,
        "resolved_target": probe_target,
        "timestamp_utc": checked_at,
        "dns": dns_result,
        "ping": ping_result,
        "ports": port_results,
        "open_ports": open_ports,
        "host_responding": host_responding,
    }


def _describe_substatus(raw_code: str | None) -> tuple[str, str]:
    """Normalize a Windows SubStatus hex code and return (code, plain-English meaning)."""
    if not raw_code:
        return ("unknown", "No SubStatus code recorded")
    normalized = raw_code.strip().lower()
    meaning = WINDOWS_SUBSTATUS_MEANINGS.get(
        normalized, f"Other Windows logon failure ({raw_code.strip()})"
    )
    return (normalized, meaning)


def parse_windows_4625_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse raw `wevtutil qe Security /f:xml` output for Event ID 4625 records.

    Why: `wevtutil` outputs concatenated <Event> elements without a single root
    tag and attaches an XML namespace. Wrapping in <Events>...</Events> lets
    stdlib ElementTree parse it safely without external XML libraries.
    """
    cleaned = xml_text.strip()
    if not cleaned:
        return []

    # Strip any standalone XML declarations before wrapping in <Events>.
    cleaned = re.sub(r"<\?xml[^>]*\?>", "", cleaned).strip()
    if not cleaned:
        return []

    wrapped = f"<Events>{cleaned}</Events>"
    root = ET.fromstring(wrapped)
    ns = f"{{{_WIN_EVENT_NS}}}"

    events: list[dict[str, Any]] = []
    for event_elem in root.findall(f"{ns}Event"):
        # Support either namespaced or un-namespaced elements defensively.
        system = event_elem.find(f"{ns}System")
        event_data = event_elem.find(f"{ns}EventData")
        if system is None:
            system = event_elem.find("System")
            event_data = event_elem.find("EventData")
            tag_ns = ""
        else:
            tag_ns = ns

        if system is None:
            continue

        time_elem = system.find(f"{tag_ns}TimeCreated")
        raw_time = time_elem.attrib.get("SystemTime", "") if time_elem is not None else ""
        if not raw_time:
            continue

        fields: dict[str, str] = {}
        if event_data is not None:
            for data_elem in event_data.findall(f"{tag_ns}Data"):
                name = data_elem.attrib.get("Name")
                if name:
                    fields[name] = (data_elem.text or "").strip()

        sub_code, sub_meaning = _describe_substatus(fields.get("SubStatus"))
        raw_ip = fields.get("IpAddress", "").strip()
        source_ip = None if raw_ip in ("", "-") else raw_ip
        raw_user = fields.get("TargetUserName", "").strip()
        target_user = "unknown" if raw_user in ("", "-") else raw_user

        events.append(
            {
                "source": "windows_4625",
                "event_id": 4625,
                "timestamp_utc": to_utc_iso(raw_time),
                "target_username": target_user,
                "source_ip": source_ip,
                "logon_type": fields.get("LogonType", "unknown") or "unknown",
                "sub_status": sub_code,
                "sub_status_meaning": sub_meaning,
            }
        )

    events.sort(key=lambda item: item["timestamp_utc"])
    return events


def _resolve_now_utc(now_utc: datetime | str | None = None) -> datetime:
    """Resolve an optional reference UTC datetime or ISO string."""
    if now_utc is None:
        return datetime.now(timezone.utc)
    if isinstance(now_utc, str):
        return parse_utc_iso(now_utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def filter_events_by_lookback(
    events: list[dict[str, Any]],
    lookback_minutes: int,
    now_utc: datetime | str | None = None,
) -> list[dict[str, Any]]:
    """Keep only events within the recent `lookback_minutes` window relative to `now_utc`.

    Why: Days-old authentication failures from earlier tests or shifts must not
    keep re-triggering fresh brute-force alerts on every new ShiftWatch run.
    """
    ref_now = _resolve_now_utc(now_utc)
    cutoff = ref_now - timedelta(minutes=max(1, lookback_minutes))
    recent = [
        ev
        for ev in events
        if cutoff <= parse_utc_iso(ev["timestamp_utc"]) <= ref_now + timedelta(seconds=60)
    ]
    recent.sort(key=lambda item: item["timestamp_utc"])
    return recent


def collect_windows_4625(
    max_events: int = 200,
    timeout_sec: int = 15,
    lookback_minutes: int = 60,
    now_utc: datetime | str | None = None,
) -> dict[str, Any]:
    """Query Windows Security Event Log for recent Event ID 4625 failed logons."""
    ref_now = _resolve_now_utc(now_utc)
    collected_at = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    lookback = max(1, lookback_minutes)

    if now_utc is None:
        lookback_ms = lookback * 60 * 1000
        xpath = f"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    else:
        xpath = "*[System[(EventID=4625)]]"

    cmd = [
        "wevtutil.exe",
        "qe",
        "Security",
        f"/q:{xpath}",
        "/f:xml",
        f"/c:{max_events}",
        "/rd:true",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except FileNotFoundError as exc:
        return {
            "collection_status": "failed",
            "source": "windows_4625",
            "timestamp_utc": collected_at,
            "error_reason": f"wevtutil.exe not found: {exc}",
            "events": [],
        }
    except subprocess.TimeoutExpired:
        return {
            "collection_status": "failed",
            "source": "windows_4625",
            "timestamp_utc": collected_at,
            "error_reason": f"wevtutil.exe timed out after {timeout_sec}s",
            "events": [],
        }

    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or "Unknown wevtutil error").strip()
        return {
            "collection_status": "failed",
            "source": "windows_4625",
            "timestamp_utc": collected_at,
            "error_reason": f"wevtutil failed (exit {proc.returncode}): {err_msg}",
            "events": [],
        }

    try:
        events = parse_windows_4625_xml(proc.stdout)
    except ET.ParseError as exc:
        return {
            "collection_status": "failed",
            "source": "windows_4625",
            "timestamp_utc": collected_at,
            "error_reason": f"Failed to parse Windows Event XML: {exc}",
            "events": [],
        }

    events = filter_events_by_lookback(events, lookback_minutes=lookback, now_utc=ref_now)
    return {
        "collection_status": "ok",
        "source": "windows_4625",
        "timestamp_utc": collected_at,
        "lookback_minutes": lookback,
        "error_reason": None,
        "events": events,
    }


def parse_linux_ssh_journal(raw_json_lines: str) -> list[dict[str, Any]]:
    """Parse `journalctl -u ssh -o json` lines for failed SSH login attempts."""
    events: list[dict[str, Any]] = []
    for line in raw_json_lines.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        entry = json.loads(stripped)
        message = str(entry.get("MESSAGE", ""))
        raw_usec = entry.get("__REALTIME_TIMESTAMP")
        if not message or raw_usec is None:
            continue

        matched = None
        for pattern in _SSH_PATTERNS:
            matched = pattern.search(message)
            if matched:
                break
        if not matched:
            continue

        dt = datetime.fromtimestamp(int(raw_usec) / 1_000_000.0, tz=timezone.utc)
        groups = matched.groupdict()
        events.append(
            {
                "source": "linux_ssh",
                "event_id": "ssh_auth_failure",
                "timestamp_utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "target_username": groups.get("user") or "unknown",
                "source_ip": groups.get("ip"),
                "logon_type": "ssh",
                "sub_status": "ssh_failed",
                "sub_status_meaning": message.strip(),
            }
        )

    events.sort(key=lambda item: item["timestamp_utc"])
    return events


def collect_linux_ssh(
    max_lines: int = 500,
    timeout_sec: int = 15,
    lookback_minutes: int = 60,
    now_utc: datetime | str | None = None,
) -> dict[str, Any]:
    """Query systemd journal (`journalctl -u ssh --since ...`) for recent failed SSH logons."""
    ref_now = _resolve_now_utc(now_utc)
    collected_at = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    lookback = max(1, lookback_minutes)
    since_dt = ref_now - timedelta(minutes=lookback)
    since_arg = since_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    cmd = [
        "journalctl",
        "-u",
        "ssh",
        "--no-pager",
        "-o",
        "json",
        "--since",
        since_arg,
        "-n",
        str(max_lines),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except FileNotFoundError as exc:
        return {
            "collection_status": "failed",
            "source": "linux_ssh",
            "timestamp_utc": collected_at,
            "error_reason": f"journalctl not found: {exc}",
            "events": [],
        }
    except subprocess.TimeoutExpired:
        return {
            "collection_status": "failed",
            "source": "linux_ssh",
            "timestamp_utc": collected_at,
            "error_reason": f"journalctl timed out after {timeout_sec}s",
            "events": [],
        }

    stderr_lower = (proc.stderr or "").lower()
    # journalctl sometimes exits 0 while printing a permission hint on stderr
    # and hiding system logs; treat that as failed collection, not "0 alerts".
    if proc.returncode != 0 or "not seeing messages" in stderr_lower or "permission denied" in stderr_lower:
        err_msg = (proc.stderr or proc.stdout or "Unknown journalctl error").strip()
        return {
            "collection_status": "failed",
            "source": "linux_ssh",
            "timestamp_utc": collected_at,
            "error_reason": f"journalctl failed (exit {proc.returncode}): {err_msg}",
            "events": [],
        }

    try:
        events = parse_linux_ssh_journal(proc.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        return {
            "collection_status": "failed",
            "source": "linux_ssh",
            "timestamp_utc": collected_at,
            "error_reason": f"Failed to parse journalctl JSON output: {exc}",
            "events": [],
        }

    events = filter_events_by_lookback(events, lookback_minutes=lookback, now_utc=ref_now)
    return {
        "collection_status": "ok",
        "source": "linux_ssh",
        "timestamp_utc": collected_at,
        "lookback_minutes": lookback,
        "error_reason": None,
        "events": events,
    }


def _find_sliding_window_breach(
    sorted_events: list[dict[str, Any]],
    threshold_count: int,
    window_minutes: int,
) -> dict[str, Any] | None:
    """Return breach metadata if >= threshold_count events fall inside window_minutes."""
    if len(sorted_events) < threshold_count:
        return None

    times = [parse_utc_iso(ev["timestamp_utc"]) for ev in sorted_events]
    window_delta = timedelta(minutes=window_minutes)
    left = 0

    for right in range(len(times)):
        while times[right] - times[left] > window_delta:
            left += 1
        count = right - left + 1
        if count >= threshold_count:
            window_events = sorted_events[left : right + 1]
            return {
                "count": count,
                "window_start_utc": window_events[0]["timestamp_utc"],
                "window_end_utc": window_events[-1]["timestamp_utc"],
                "source_ips": sorted(
                    {e["source_ip"] for e in window_events if e.get("source_ip")}
                ),
                "target_usernames": sorted(
                    {e["target_username"] for e in window_events if e.get("target_username")}
                ),
                "sub_statuses": sorted(
                    {e["sub_status"] for e in window_events if e.get("sub_status")}
                ),
            }
    return None


def evaluate_brute_force_rules(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply both fast (>=3 in 2m) and low-and-slow (>=10 in 60m) detection rules.

    Why: Attackers throttle login attempts to evade fast thresholds; running
    both rules in parallel catches noisy bursts and patient password spraying.
    """
    if not events:
        return []

    ordered = sorted(events, key=lambda item: item["timestamp_utc"])
    alerts: list[dict[str, Any]] = []

    fast_hit = _find_sliding_window_breach(
        ordered, FAST_THRESHOLD_COUNT, FAST_THRESHOLD_MINUTES
    )
    if fast_hit:
        alerts.append(
            {
                "rule_name": "fast_brute_force",
                "description": (
                    f">= {FAST_THRESHOLD_COUNT} failed logons within "
                    f"{FAST_THRESHOLD_MINUTES} minutes"
                ),
                "threshold_count": FAST_THRESHOLD_COUNT,
                "window_minutes": FAST_THRESHOLD_MINUTES,
                **fast_hit,
            }
        )

    slow_hit = _find_sliding_window_breach(
        ordered, SLOW_THRESHOLD_COUNT, SLOW_THRESHOLD_MINUTES
    )
    if slow_hit:
        alerts.append(
            {
                "rule_name": "low_and_slow_brute_force",
                "description": (
                    f">= {SLOW_THRESHOLD_COUNT} failed logons within "
                    f"{SLOW_THRESHOLD_MINUTES} minutes"
                ),
                "threshold_count": SLOW_THRESHOLD_COUNT,
                "window_minutes": SLOW_THRESHOLD_MINUTES,
                **slow_hit,
            }
        )

    return alerts


def run_soc_checks(
    target: str = "127.0.0.1",
    os_override: str | None = None,
    max_events: int = 200,
    window_minutes: int = 10,
    lookback_minutes: int | None = None,
    now_utc: datetime | str | None = None,
) -> dict[str, Any]:
    """Collect local auth logs (for local targets) and evaluate brute-force thresholds.

    Explicitly separates:
    - `not_collected_remote`: remote target whose OS logs cannot be read locally.
    - `collection_status: "failed"`: local log query failed (permissions/tool/timeout).
    - `collection_status: "ok"`: local log query succeeded with 0 or more failures.
    """
    ref_now = _resolve_now_utc(now_utc)
    checked_at = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")

    if not is_local_target(target):
        return {
            "check_type": "soc",
            "target": target,
            "source": "remote_unavailable",
            "timestamp_utc": checked_at,
            "collection_status": "not_collected_remote",
            "error_reason": (
                "Remote target OS authentication logs are not collected by this probe."
            ),
            "failure_count": None,
            "events": [],
            "alerts": [],
        }

    effective_lookback = (
        max(1, lookback_minutes)
        if lookback_minutes is not None
        else max(60, window_minutes)
    )
    is_windows = (
        os_override.lower() == "windows"
        if os_override
        else sys.platform.startswith("win")
    )
    if is_windows:
        raw = collect_windows_4625(
            max_events=max_events,
            lookback_minutes=effective_lookback,
            now_utc=ref_now,
        )
    else:
        raw = collect_linux_ssh(
            max_lines=max_events,
            lookback_minutes=effective_lookback,
            now_utc=ref_now,
        )

    if raw["collection_status"] != "ok":
        return {
            "check_type": "soc",
            "target": target,
            "source": raw["source"],
            "timestamp_utc": raw["timestamp_utc"],
            "collection_status": "failed",
            "error_reason": raw["error_reason"],
            "failure_count": None,
            "events": [],
            "alerts": [],
        }

    events = raw["events"]
    alerts = evaluate_brute_force_rules(events)
    return {
        "check_type": "soc",
        "target": target,
        "source": raw["source"],
        "timestamp_utc": raw["timestamp_utc"],
        "lookback_minutes": effective_lookback,
        "collection_status": "ok",
        "error_reason": None,
        "failure_count": len(events),
        "events": events,
        "alerts": alerts,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ShiftWatch Module 1: Raw NOC & SOC checks"
    )
    parser.add_argument(
        "--mode",
        choices=("noc", "soc", "all"),
        default="all",
        help="Which checks to run (default: all)",
    )
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Target IP or hostname (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--ports",
        default="22,135,139,445,3389",
        help="Comma-separated TCP ports for NOC checks",
    )
    return parser


def main() -> int:
    """Allow standalone Phase 1 testing of raw collectors from the terminal."""
    args = _build_arg_parser().parse_args()
    ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
    output: dict[str, Any] = {"timestamp_utc": utc_now_iso(), "target": args.target}

    if args.mode in ("noc", "all"):
        output["noc"] = run_noc_checks(args.target, ports=ports)
    if args.mode in ("soc", "all"):
        output["soc"] = run_soc_checks(args.target)

    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
