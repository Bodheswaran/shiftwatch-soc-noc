"""Module 4: L1 Triage Summary, 8-Hour Shift Handover, and Compliance Evidence Exporter.

Uses Python 3 standard library only. Formats terminal output safely for both
Linux shells and Windows cmd.exe, updates `reports/shift_handover.md`, and
exports `reports/compliance_evidence.json` with a companion `.sha256` file.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
from typing import Any

from drift_watcher import compute_sha256
from noc_soc_checks import utc_now_iso

# Exact control mappings required for audit/compliance readiness.
COMPLIANCE_MAPPINGS: dict[str, dict[str, list[str]]] = {
    "failed_logon_threshold": {
        "mitre_attack": ["T1110"],
        "iso_27001_2022": ["A.8.16"],
        "soc2": ["CC7.2"],
    },
    "unapproved_port_drift": {
        "mitre_attack": ["T1046"],
        "iso_27001_2022": ["A.8.9", "A.8.32"],
        "soc2": ["CC7.1", "CC8.1"],
    },
    "planned_change": {
        "mitre_attack": [],
        "iso_27001_2022": ["A.8.32"],
        "soc2": ["CC8.1"],
    },
}

_ANSI_CODES = {
    "bold": "\033[1m",
    "red": "\033[91m",
    "yellow": "\033[93m",
    "bright_yellow": "\033[93;1m",
    "green": "\033[92m",
    "cyan": "\033[96m",
    "magenta": "\033[95m",
    "reset": "\033[0m",
}

STATUS_BADGE_STYLES = {
    "HEALTHY TELEMETRY": "green",
    "PLANNED CHANGE": "cyan",
    "AVAILABILITY ISSUE": "yellow",
    "SECURITY SIGNAL": "red",
    "MIXED SIGNALS": "magenta",
    "INSUFFICIENT EVIDENCE": "bright_yellow",
    "PENDING": "cyan",
}


def enable_windows_ansi() -> bool:
    """Safely enable ANSI Virtual Terminal Processing on Windows cmd.exe."""
    if not sys.platform.startswith("win"):
        return True
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vtp = 0x0004
        if not (mode.value & enable_vtp):
            if not kernel32.SetConsoleMode(handle, mode.value | enable_vtp):
                return False
        return True
    except (AttributeError, OSError):
        return False


def should_use_color(no_color: bool = False) -> bool:
    """Return True when color output is enabled and stdout is an interactive TTY."""
    if no_color or not sys.stdout.isatty():
        return False
    return enable_windows_ansi()


def colorize(text: str, style: str, use_color: bool) -> str:
    """Wrap text in ANSI color codes only when color output is enabled."""
    if not use_color or style not in _ANSI_CODES:
        return text
    return f"{_ANSI_CODES[style]}{text}{_ANSI_CODES['reset']}"


def _colorize(text: str, style: str, use_color: bool) -> str:
    """Backward-compatible alias for colorize."""
    return colorize(text, style, use_color)


def status_badge_style(status_label: str) -> str:
    """Return the ANSI style name for a background monitor status badge."""
    return STATUS_BADGE_STYLES.get(status_label.upper(), "cyan")


def _explanation_color(explanation: str) -> str:
    if explanation in ("security signal", "mixed signals"):
        return "red"
    if explanation in ("availability issue", "insufficient evidence"):
        return "yellow"
    return "green"


def format_triage_summary(
    correlations: list[dict[str, Any]],
    target: str,
    mode: str,
    run_timestamp_utc: str,
    no_color: bool = False,
) -> str:
    """Render an ASCII-safe L1 Triage Summary for Linux and Windows cmd.exe."""
    use_color = should_use_color(no_color)
    lines: list[str] = []
    header = f"=== ShiftWatch L1 Triage Summary ({run_timestamp_utc}) ==="
    lines.append(_colorize(header, "bold", use_color))
    lines.append(f"Target: {target} | Mode: {mode}")

    if not correlations:
        lines.append(
            _colorize(
                "[+] No anomalies, port drift, or collection failures detected in this check.",
                "green",
                use_color,
            )
        )
        return "\n".join(lines)

    for idx, rec in enumerate(correlations, start=1):
        exp = rec["possible_explanation"]
        badge = _colorize(f"[{exp.upper()}]", _explanation_color(exp), use_color)
        lines.append("")
        lines.append(
            f"--- Incident Group #{idx}: {rec['target']} "
            f"({rec['window_start_utc']} .. {rec['window_end_utc']}) {badge} ---"
        )
        lines.append("Observed Evidence:")
        for item in rec["observed_evidence"]:
            lines.append(f"  - {item}")

        lines.append(f"Possible Explanation: {exp}")

        lines.append("Why It Fits:")
        for reason in rec["why_it_fits"]:
            lines.append(f"  - {reason}")

        lines.append("What Is Unknown:")
        if rec["what_is_unknown"]:
            for gap in rec["what_is_unknown"]:
                lines.append(f"  - {gap}")
        else:
            lines.append("  - None noted.")

        lines.append(f"Next L1 Action: {rec['next_l1_action']}")

    return "\n".join(lines)


def update_shift_handover(
    correlations: list[dict[str, Any]],
    target: str,
    mode: str,
    run_timestamp_utc: str,
    reports_dir: str = "reports",
) -> str:
    """Append this check's findings to `reports/shift_handover.md` for the incoming shift."""
    os.makedirs(reports_dir, exist_ok=True)
    handover_path = os.path.join(reports_dir, "shift_handover.md")

    if not os.path.exists(handover_path):
        with open(handover_path, "w", encoding="utf-8") as handle:
            handle.write(
                "# ShiftWatch 8-Hour Shift Handover Digest\n\n"
                "All timestamps are normalized to **UTC (ISO 8601)**.\n"
            )

    block: list[str] = [
        f"\n## Shift Check — {run_timestamp_utc} (Target: `{target}`, Mode: `{mode}`)\n"
    ]

    if not correlations:
        block.append(
            "- **Status:** All executed checks completed cleanly with no drift, alerts, or collection failures.\n"
        )
    else:
        for idx, rec in enumerate(correlations, start=1):
            block.append(
                f"### Group #{idx}: `{rec['target']}` (`{rec['window_start_utc']}` .. `{rec['window_end_utc']}`)\n"
            )
            block.append(f"- **Possible Explanation:** `{rec['possible_explanation']}`\n")
            block.append("- **Observed Evidence:**\n")
            for item in rec["observed_evidence"]:
                block.append(f"  - {item}\n")
            block.append("- **Why It Fits:**\n")
            for reason in rec["why_it_fits"]:
                block.append(f"  - {reason}\n")
            block.append("- **Unknowns / Coverage Gaps:**\n")
            if rec["what_is_unknown"]:
                for gap in rec["what_is_unknown"]:
                    block.append(f"  - {gap}\n")
            else:
                block.append("  - None noted.\n")
            block.append(f"- **Next L1 Action:** {rec['next_l1_action']}\n\n")

    with open(handover_path, "a", encoding="utf-8") as handle:
        handle.writelines(block)

    return handover_path


def _build_evidence_entries(
    correlations: list[dict[str, Any]],
    run_timestamp_utc: str,
) -> list[dict[str, Any]]:
    """Map correlation signals into audit-ready compliance evidence records."""
    entries: list[dict[str, Any]] = []

    for rec in correlations:
        tags = rec.get("signal_tags", [])
        mapped_signals = [tag for tag in tags if tag in COMPLIANCE_MAPPINGS]

        if mapped_signals:
            for sig_type in mapped_signals:
                entries.append(
                    {
                        "recorded_utc": run_timestamp_utc,
                        "target": rec["target"],
                        "window_start_utc": rec["window_start_utc"],
                        "window_end_utc": rec["window_end_utc"],
                        "signal_type": sig_type,
                        "possible_explanation": rec["possible_explanation"],
                        "frameworks": COMPLIANCE_MAPPINGS[sig_type],
                        "observed_evidence": rec["observed_evidence"],
                        "what_is_unknown": rec["what_is_unknown"],
                        "next_l1_action": rec["next_l1_action"],
                    }
                )
        else:
            # Also record availability issues, config tamper, or collection failures
            # so auditors see coverage gaps rather than silent omissions.
            entries.append(
                {
                    "recorded_utc": run_timestamp_utc,
                    "target": rec["target"],
                    "window_start_utc": rec["window_start_utc"],
                    "window_end_utc": rec["window_end_utc"],
                    "signal_type": rec["possible_explanation"].replace(" ", "_"),
                    "possible_explanation": rec["possible_explanation"],
                    "frameworks": {
                        "mitre_attack": [],
                        "iso_27001_2022": [],
                        "soc2": [],
                    },
                    "observed_evidence": rec["observed_evidence"],
                    "what_is_unknown": rec["what_is_unknown"],
                    "next_l1_action": rec["next_l1_action"],
                }
            )

    return entries


def export_compliance_evidence(
    correlations: list[dict[str, Any]],
    run_timestamp_utc: str,
    reports_dir: str = "reports",
) -> tuple[str, str]:
    """Write `reports/compliance_evidence.json` and its companion `.sha256` integrity hash.

    Why: Compliance auditors (ISO 27001 / SOC 2) require proof that evidence logs
    have not been altered after collection.
    """
    os.makedirs(reports_dir, exist_ok=True)
    evidence_path = os.path.join(reports_dir, "compliance_evidence.json")
    hash_path = f"{evidence_path}.sha256"

    existing_records: list[dict[str, Any]] = []
    if os.path.exists(evidence_path):
        try:
            with open(evidence_path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
                existing_records = payload.get("evidence_records", [])
        except (OSError, json.JSONDecodeError):
            existing_records = []

    new_records = _build_evidence_entries(correlations, run_timestamp_utc)
    document = {
        "schema_version": "1.0",
        "last_updated_utc": run_timestamp_utc,
        "total_records": len(existing_records) + len(new_records),
        "evidence_records": existing_records + new_records,
    }

    with open(evidence_path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")

    digest = compute_sha256(evidence_path)
    with open(hash_path, "w", encoding="utf-8") as handle:
        handle.write(f"{digest}  {os.path.basename(evidence_path)}\n")

    return evidence_path, hash_path


def build_and_write_reports(
    correlations: list[dict[str, Any]],
    target: str,
    mode: str,
    no_color: bool = False,
    reports_dir: str = "reports",
    run_timestamp_utc: str | None = None,
) -> dict[str, str]:
    """Print L1 triage summary and write shift handover + compliance evidence files."""
    ts = run_timestamp_utc or utc_now_iso()
    summary = format_triage_summary(
        correlations=correlations,
        target=target,
        mode=mode,
        run_timestamp_utc=ts,
        no_color=no_color,
    )
    handover_path = update_shift_handover(
        correlations=correlations,
        target=target,
        mode=mode,
        run_timestamp_utc=ts,
        reports_dir=reports_dir,
    )
    evidence_path, hash_path = export_compliance_evidence(
        correlations=correlations,
        run_timestamp_utc=ts,
        reports_dir=reports_dir,
    )
    print(summary)
    print("")
    print(f"[+] Shift handover updated: {handover_path}")
    print(f"[+] Compliance evidence written: {evidence_path}")
    print(f"[+] Compliance SHA-256 written: {hash_path}")

    return {
        "summary_text": summary,
        "handover_path": handover_path,
        "evidence_path": evidence_path,
        "hash_path": hash_path,
    }


def format_noc_table(noc_result: dict[str, Any], use_color: bool = False) -> str:
    """Format NOC DNS, Ping, and TCP port states as a crisp ASCII table."""
    dns = noc_result.get("dns", {})
    ping = noc_result.get("ping", {})
    lines = [
        colorize(
            f"=== NOC Reachability & Port States ({noc_result.get('timestamp_utc')}) ===",
            "bold",
            use_color,
        ),
        f"Target      : {noc_result.get('target')} (resolved: {noc_result.get('resolved_target', '-')})",
        f"DNS Status  : {dns.get('dns_status')} | IPs: {dns.get('resolved_ips', [])}"
        + (f" | Error: {dns.get('error')}" if dns.get("error") else ""),
        f"Ping Status : {ping.get('ping_status')} ({ping.get('detail', '')})",
        f"Responding  : {'YES' if noc_result.get('host_responding') else 'NO'}",
        "",
        f"{'PORT':<8} {'STATE'}",
        f"{'-' * 7:<8} {'-' * 40}",
    ]
    ports = noc_result.get("ports", [])
    if not ports:
        lines.append("(no ports probed)")
    else:
        for entry in ports:
            state = entry.get("state", "unknown")
            style = "green" if state == "OPEN" else "yellow"
            lines.append(f"{str(entry.get('port')):<8} {colorize(state, style, use_color)}")
    return "\n".join(lines)


def format_soc_summary(soc_result: dict[str, Any], use_color: bool = False) -> str:
    """Format SOC authentication log check results without hiding collector failures."""
    lines = [
        colorize(
            f"=== SOC Auth Log Check ({soc_result.get('timestamp_utc')}) ===",
            "bold",
            use_color,
        ),
        f"Target : {soc_result.get('target')} | Source: {soc_result.get('source')}",
    ]
    status = soc_result.get("collection_status")
    if status == "not_collected_remote":
        lines.append(
            colorize(
                f"Collection Status : REMOTE TARGET -> {soc_result.get('error_reason')}",
                "cyan",
                use_color,
            )
        )
        lines.append(
            "Tip               : Run ShiftWatch --mode soc on the target host, or set Target to 127.0.0.1 in Settings [8]."
        )
        return "\n".join(lines)
    if status != "ok":
        lines.append(
            colorize(
                f"Collection Status : FAILED -> {soc_result.get('error_reason')}",
                "bright_yellow",
                use_color,
            )
        )
        lines.append(
            "Epistemic Note    : Failed log collection MUST be treated as 'insufficient evidence', NOT 0 alerts."
        )
        return "\n".join(lines)

    lines.append(
        colorize("Collection Status : OK", "green", use_color)
        + f" | Failed Logons Found: {soc_result.get('failure_count', 0)}"
    )
    alerts = soc_result.get("alerts", [])
    if alerts:
        lines.append(colorize(f"Triggered Rules ({len(alerts)}):", "red", use_color))
        for alert in alerts:
            lines.append(
                f"  - {alert['rule_name']}: {alert['count']} failures "
                f"({alert['window_start_utc']} .. {alert['window_end_utc']}) "
                f"users={alert.get('target_usernames', [])} src_ips={alert.get('source_ips', [])}"
            )
    else:
        lines.append("Triggered Rules   : None")

    events = soc_result.get("events", [])
    if events:
        lines.append("")
        lines.append("Recent Failed Logons (up to 5):")
        for ev in events[-5:]:
            lines.append(
                f"  - [{ev['timestamp_utc']}] user={ev['target_username']} "
                f"src_ip={ev.get('source_ip') or 'unknown'} logon_type={ev.get('logon_type')} "
                f"sub_status={ev.get('sub_status')} ({ev.get('sub_status_meaning')})"
            )
    return "\n".join(lines)


def format_drift_summary(drift_result: dict[str, Any], use_color: bool = False) -> str:
    """Format port-drift, maintenance matching, and SHA-256 integrity status."""
    integrity = drift_result.get("integrity", {})
    int_status = integrity.get("status", "unknown")
    int_style = "green" if int_status == "ok" else "red"

    lines = [
        colorize(
            f"=== Port Drift & Maintenance Check ({drift_result.get('timestamp_utc')}) ===",
            "bold",
            use_color,
        ),
        f"Target         : {drift_result.get('target')}",
        "Config SHA-256 : " + colorize(int_status.upper(), int_style, use_color),
    ]
    for detail in integrity.get("details", []):
        lines.append(f"  - {detail}")

    lines.append(f"Baseline Ports : {drift_result.get('baseline_ports', [])}")
    lines.append(f"Observed Open  : {drift_result.get('observed_open_ports', [])}")
    lines.append(f"Drift Status   : {drift_result.get('drift_status')}")

    planned = drift_result.get("planned_changes", [])
    if planned:
        lines.append(colorize("Planned Changes (inside UTC maintenance):", "cyan", use_color))
        for item in planned:
            lines.append(
                f"  - TCP {item['port']} | change_id={item.get('change_id')} "
                f"| {item.get('window_start_utc')} .. {item.get('window_end_utc')}"
            )

    unapproved = drift_result.get("unapproved_drift", [])
    if unapproved:
        lines.append(colorize("Unapproved Port Drift:", "red", use_color))
        for item in unapproved:
            tag = "[HIGH-RISK] " if item.get("high_risk") else ""
            lines.append(f"  - {tag}TCP {item['port']}: {item.get('risk_note')}")

    return "\n".join(lines)
