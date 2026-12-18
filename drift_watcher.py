"""Module 2: Port Drift Watchdog, Maintenance Window Filter, and Config Tamper Guard.

Uses Python 3 standard library only. Compares observed open TCP ports against
`baseline.json` and `maintenance.json` (in UTC), and verifies SHA-256 hashes of
both config files at startup against `.hashes.json` so silent config tampering
cannot hide unauthorized open ports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from typing import Any

from noc_soc_checks import (
    DEFAULT_PROBE_PORTS,
    parse_utc_iso,
    run_noc_checks,
    utc_now_iso,
)

# High-risk ports commonly targeted for lateral movement, cleartext creds,
# remote access exposure, or rogue web admin interfaces.
DEFAULT_HIGH_RISK_PORTS = {
    23: "Telnet (cleartext administrative protocol)",
    445: "SMB (ransomware / lateral movement target)",
    3389: "RDP (remote desktop brute-force target)",
    8080: "HTTP-Alt (common rogue web proxy or admin console)",
}

DEFAULT_BASELINE_PATH = "baseline.json"
DEFAULT_MAINTENANCE_PATH = "maintenance.json"
DEFAULT_HASHES_PATH = ".hashes.json"


def compute_sha256(file_path: str) -> str:
    """Return the lowercase SHA-256 hex digest of a file's raw bytes."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def init_config_hashes(
    baseline_path: str = DEFAULT_BASELINE_PATH,
    maintenance_path: str = DEFAULT_MAINTENANCE_PATH,
    hashes_path: str = DEFAULT_HASHES_PATH,
) -> dict[str, Any]:
    """Generate `.hashes.json` recording trusted SHA-256 digests for config files.

    Why: Security baselines only work if an attacker or unauthorized admin
    cannot silently edit `baseline.json` or `maintenance.json` to whitelist a backdoor.
    """
    files_map: dict[str, str] = {}
    for label, path in (
        ("baseline.json", baseline_path),
        ("maintenance.json", maintenance_path),
    ):
        if not os.path.exists(path):
            raise FileNotFoundError(f"Cannot hash missing config file: {path}")
        files_map[label] = compute_sha256(path)

    manifest = {
        "algorithm": "sha256",
        "generated_utc": utc_now_iso(),
        "files": files_map,
    }
    with open(hashes_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")
    return manifest


def verify_config_hashes(
    baseline_path: str = DEFAULT_BASELINE_PATH,
    maintenance_path: str = DEFAULT_MAINTENANCE_PATH,
    hashes_path: str = DEFAULT_HASHES_PATH,
) -> dict[str, Any]:
    """Verify `baseline.json` and `maintenance.json` SHA-256 digests at startup.

    Emits a high-priority integrity signal whenever `.hashes.json` is missing,
    unreadable, or does not match the live config files on disk.
    """
    checked_at = utc_now_iso()
    if not os.path.exists(hashes_path):
        return {
            "status": "missing_manifest",
            "high_priority_signal": True,
            "timestamp_utc": checked_at,
            "details": [
                f"Integrity manifest '{hashes_path}' is missing. Run --init-hashes after reviewing configs."
            ],
            "mismatched_files": [],
        }

    try:
        with open(hashes_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        expected_files = manifest.get("files", {})
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "error",
            "high_priority_signal": True,
            "timestamp_utc": checked_at,
            "details": [f"Failed to read integrity manifest '{hashes_path}': {exc}"],
            "mismatched_files": [],
        }

    details: list[str] = []
    mismatched: list[str] = []
    for label, path in (
        ("baseline.json", baseline_path),
        ("maintenance.json", maintenance_path),
    ):
        expected = expected_files.get(label)
        if not expected:
            mismatched.append(label)
            details.append(f"'{label}' is missing from {hashes_path}.")
            continue
        if not os.path.exists(path):
            mismatched.append(label)
            details.append(f"Config file '{path}' is missing from disk.")
            continue
        actual = compute_sha256(path)
        if actual != expected:
            mismatched.append(label)
            details.append(
                f"CONFIG TAMPER DETECTED for {label}: expected {expected[:12]}..., got {actual[:12]}..."
            )

    if mismatched:
        return {
            "status": "tamper_detected",
            "high_priority_signal": True,
            "timestamp_utc": checked_at,
            "details": details,
            "mismatched_files": mismatched,
        }

    return {
        "status": "ok",
        "high_priority_signal": False,
        "timestamp_utc": checked_at,
        "details": ["SHA-256 hashes verified for baseline.json and maintenance.json."],
        "mismatched_files": [],
    }


def load_json_config(path: str) -> dict[str, Any]:
    """Load a JSON configuration file with clear context on errors."""
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def get_baseline_ports(target: str, baseline_data: dict[str, Any]) -> tuple[list[int], str]:
    """Return approved baseline ports for target, falling back to `default_ports`."""
    hosts = baseline_data.get("hosts", {})
    if target in hosts:
        return sorted({int(p) for p in hosts[target]}), "host_specific"
    default_ports = baseline_data.get("default_ports", [135, 139, 445])
    return sorted({int(p) for p in default_ports}), "default_ports"


def get_monitored_ports(
    target: str,
    baseline_data: dict[str, Any],
    maintenance_data: dict[str, Any],
) -> list[int]:
    """Collect the full port list to probe: shared defaults + baseline + high-risk + maintenance."""
    ports, _ = get_baseline_ports(target, baseline_data)
    port_set = set(DEFAULT_PROBE_PORTS) | set(ports)
    for p in baseline_data.get("high_risk_ports", list(DEFAULT_HIGH_RISK_PORTS.keys())):
        port_set.add(int(p))
    for window in maintenance_data.get("windows", []):
        if window.get("host") in (target, "*"):
            for p in window.get("ports", []):
                port_set.add(int(p))
    return sorted(port_set)


def find_active_maintenance_windows(
    target: str,
    check_time_utc: str,
    maintenance_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return approved maintenance windows active for `target` at `check_time_utc`.

    Why: Comparing both probe time and change windows in UTC avoids false drift
    alerts across time zones (e.g., Kali in UTC vs. Windows in IST).
    """
    check_dt = parse_utc_iso(check_time_utc)
    active: list[dict[str, Any]] = []

    for window in maintenance_data.get("windows", []):
        host_match = window.get("host") in (target, "*")
        if not host_match:
            continue
        start_raw = window.get("start_utc")
        end_raw = window.get("end_utc")
        if not start_raw or not end_raw:
            continue
        start_dt = parse_utc_iso(start_raw)
        end_dt = parse_utc_iso(end_raw)
        if start_dt <= check_dt <= end_dt:
            active.append(window)
    return active


def analyze_port_drift(
    target: str,
    open_ports: list[int],
    check_time_utc: str | None = None,
    baseline_path: str = DEFAULT_BASELINE_PATH,
    maintenance_path: str = DEFAULT_MAINTENANCE_PATH,
    hashes_path: str = DEFAULT_HASHES_PATH,
) -> dict[str, Any]:
    """Evaluate observed open ports against baseline, UTC maintenance windows, and SHA-256 hashes."""
    checked_at = check_time_utc or utc_now_iso()
    integrity = verify_config_hashes(baseline_path, maintenance_path, hashes_path)

    try:
        baseline_data = load_json_config(baseline_path)
        maintenance_data = load_json_config(maintenance_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return {
            "check_type": "drift",
            "target": target,
            "timestamp_utc": checked_at,
            "integrity": integrity,
            "config_status": "failed",
            "error_reason": str(exc),
            "baseline_ports": [],
            "observed_open_ports": sorted({int(p) for p in open_ports}),
            "missing_baseline_ports": [],
            "new_open_ports": [],
            "planned_changes": [],
            "unapproved_drift": [],
            "active_maintenance_windows": [],
            "drift_status": "error",
        }

    baseline_ports, baseline_source = get_baseline_ports(target, baseline_data)
    high_risk_set = {
        int(p)
        for p in baseline_data.get(
            "high_risk_ports", list(DEFAULT_HIGH_RISK_PORTS.keys())
        )
    }

    observed = sorted({int(p) for p in open_ports})
    baseline_set = set(baseline_ports)
    observed_set = set(observed)

    new_open = sorted(observed_set - baseline_set)
    missing_baseline = sorted(baseline_set - observed_set)
    active_windows = find_active_maintenance_windows(
        target, checked_at, maintenance_data
    )

    # Map each port explicitly approved by an active maintenance window.
    approved_window_by_port: dict[int, dict[str, Any]] = {}
    for win in active_windows:
        for port in win.get("ports", []):
            approved_window_by_port[int(port)] = win

    planned_changes: list[dict[str, Any]] = []
    unapproved_drift: list[dict[str, Any]] = []

    for port in new_open:
        is_high_risk = port in high_risk_set
        risk_note = DEFAULT_HIGH_RISK_PORTS.get(
            port, "High-risk port flagged in baseline.json" if is_high_risk else "Non-baseline open port"
        )
        win = approved_window_by_port.get(port)
        if win is not None:
            planned_changes.append(
                {
                    "port": port,
                    "change_id": win.get("change_id", "unknown"),
                    "reason": win.get("reason", "Approved maintenance window"),
                    "window_start_utc": win.get("start_utc"),
                    "window_end_utc": win.get("end_utc"),
                    "high_risk": is_high_risk,
                }
            )
        else:
            unapproved_drift.append(
                {
                    "port": port,
                    "high_risk": is_high_risk,
                    "risk_note": risk_note,
                }
            )

    if unapproved_drift and planned_changes:
        drift_status = "mixed_drift"
    elif unapproved_drift:
        drift_status = "unapproved_drift"
    elif planned_changes:
        drift_status = "planned_change"
    else:
        drift_status = "clean"

    return {
        "check_type": "drift",
        "target": target,
        "timestamp_utc": checked_at,
        "integrity": integrity,
        "config_status": "ok",
        "error_reason": None,
        "baseline_source": baseline_source,
        "baseline_ports": baseline_ports,
        "observed_open_ports": observed,
        "missing_baseline_ports": missing_baseline,
        "new_open_ports": new_open,
        "planned_changes": planned_changes,
        "unapproved_drift": unapproved_drift,
        "active_maintenance_windows": active_windows,
        "drift_status": drift_status,
    }


def run_drift_check(
    target: str,
    baseline_path: str = DEFAULT_BASELINE_PATH,
    maintenance_path: str = DEFAULT_MAINTENANCE_PATH,
    hashes_path: str = DEFAULT_HASHES_PATH,
    ports_override: list[int] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run live TCP port probes for monitored ports and analyze port drift."""
    baseline_data = load_json_config(baseline_path)
    maintenance_data = load_json_config(maintenance_path)
    ports = (
        ports_override
        if ports_override is not None
        else get_monitored_ports(target, baseline_data, maintenance_data)
    )
    noc_result = run_noc_checks(target, ports=ports)
    drift_result = analyze_port_drift(
        target=target,
        open_ports=noc_result["open_ports"],
        check_time_utc=noc_result["timestamp_utc"],
        baseline_path=baseline_path,
        maintenance_path=maintenance_path,
        hashes_path=hashes_path,
    )
    return noc_result, drift_result


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ShiftWatch Module 2: Port Drift Watchdog & Config Integrity"
    )
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Target IP or hostname to inspect (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--init-hashes",
        action="store_true",
        help="Initialize or update .hashes.json for baseline.json and maintenance.json",
    )
    parser.add_argument(
        "--ports",
        default=None,
        help="Optional comma-separated ports to probe (defaults to baseline + high-risk + maintenance)",
    )
    return parser


def main() -> int:
    """Allow standalone Phase 2 testing from the terminal."""
    args = _build_arg_parser().parse_args()
    if args.init_hashes:
        manifest = init_config_hashes()
        print(json.dumps({"action": "init_hashes", "manifest": manifest}, indent=2))
        return 0

    ports_override = (
        [int(p.strip()) for p in args.ports.split(",") if p.strip()]
        if args.ports
        else None
    )
    noc_result, drift_result = run_drift_check(
        target=args.target, ports_override=ports_override
    )
    print(json.dumps({"noc": noc_result, "drift": drift_result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
