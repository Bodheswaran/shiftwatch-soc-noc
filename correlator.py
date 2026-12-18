"""Module 3: Deterministic, Explainable Incident Correlation Engine.

Uses Python 3 standard library only (no AI, ML, or external threat lookups).
Groups NOC, port-drift, and SOC signals for the same host within a
configurable UTC time window and applies transparent epistemic rules:
  1. Keep observed facts strictly separate from interpretations.
  2. Never label an event as a "confirmed attack" or "confirmed outage".
  3. Never let healthy network checks hide failed log collection.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from noc_soc_checks import parse_utc_iso, utc_now_iso

# Strictly allowed values for `possible_explanation`.
ALLOWED_EXPLANATIONS = (
    "availability issue",
    "planned change",
    "security signal",
    "mixed signals",
    "insufficient evidence",
)


def _group_signals_by_host_and_window(
    signals: list[dict[str, Any]],
    window_minutes: int,
) -> list[dict[str, Any]]:
    """Group raw check records sharing the same target within `window_minutes` UTC.

    Why: A Kali NOC probe and a Windows 4625 log query taken a few minutes apart
    belong to the same operational picture, whereas events separated by hours
    belong to different windows.
    """
    by_host: dict[str, list[dict[str, Any]]] = {}
    for sig in signals:
        target = sig.get("target") or "unknown"
        by_host.setdefault(target, []).append(sig)

    window_delta = timedelta(minutes=max(1, window_minutes))
    groups: list[dict[str, Any]] = []

    for target, host_signals in sorted(by_host.items()):
        ordered = sorted(
            host_signals,
            key=lambda item: item.get("timestamp_utc") or utc_now_iso(),
        )
        current_bucket: list[dict[str, Any]] = []
        bucket_start = None

        for sig in ordered:
            sig_ts = sig.get("timestamp_utc") or utc_now_iso()
            sig_dt = parse_utc_iso(sig_ts)
            if bucket_start is None:
                bucket_start = sig_dt
                current_bucket = [sig]
            elif sig_dt - bucket_start <= window_delta:
                current_bucket.append(sig)
            else:
                groups.append(
                    {
                        "target": target,
                        "window_start_utc": current_bucket[0].get("timestamp_utc"),
                        "window_end_utc": current_bucket[-1].get("timestamp_utc"),
                        "signals": current_bucket,
                    }
                )
                bucket_start = sig_dt
                current_bucket = [sig]

        if current_bucket:
            groups.append(
                {
                    "target": target,
                    "window_start_utc": current_bucket[0].get("timestamp_utc"),
                    "window_end_utc": current_bucket[-1].get("timestamp_utc"),
                    "signals": current_bucket,
                }
            )

    return groups


def _extract_group_facts(group: dict[str, Any]) -> dict[str, Any]:
    """Separate raw observed facts from raw records without interpreting them yet."""
    noc_records = [s for s in group["signals"] if s.get("check_type") == "noc"]
    drift_records = [s for s in group["signals"] if s.get("check_type") == "drift"]
    soc_records = [s for s in group["signals"] if s.get("check_type") == "soc"]

    observed_evidence: list[str] = []
    signal_tags: set[str] = set()

    noc_failed = False
    dns_failed = False
    for noc in noc_records:
        ts = noc.get("timestamp_utc", "unknown")
        dns = noc.get("dns", {})
        ping = noc.get("ping", {})
        open_ports = noc.get("open_ports", [])
        responding = noc.get("host_responding", False)

        if dns.get("dns_status") == "failed":
            dns_failed = True
            noc_failed = True
            observed_evidence.append(
                f"[{ts}] DNS lookup failed for {noc.get('target')}: {dns.get('error')}"
            )
        else:
            ping_status = ping.get("ping_status", "unknown")
            port_summary = ", ".join(
                f"{p['port']}:{p['state']}" for p in noc.get("ports", [])
            ) or "none probed"
            observed_evidence.append(
                f"[{ts}] NOC probe: ping={ping_status}, open_ports={open_ports}, ports=({port_summary})"
            )
            if not responding:
                noc_failed = True

    planned_changes: list[dict[str, Any]] = []
    unapproved_drift: list[dict[str, Any]] = []
    tamper_detected = False
    drift_config_failed = False

    for drift in drift_records:
        ts = drift.get("timestamp_utc", "unknown")
        integrity = drift.get("integrity", {})
        if integrity.get("high_priority_signal"):
            tamper_detected = True
            signal_tags.add("config_tamper")
            observed_evidence.append(
                f"[{ts}] Config integrity alert ({integrity.get('status')}): "
                + "; ".join(integrity.get("details", []))
            )

        if drift.get("config_status") == "failed":
            drift_config_failed = True
            observed_evidence.append(
                f"[{ts}] Drift config read failed: {drift.get('error_reason')}"
            )
            continue

        for item in drift.get("planned_changes", []):
            planned_changes.append(item)
            signal_tags.add("planned_change")
            observed_evidence.append(
                f"[{ts}] Planned port change observed: TCP {item['port']} "
                f"(change_id={item.get('change_id')}, window={item.get('window_start_utc')}..{item.get('window_end_utc')})"
            )

        for item in drift.get("unapproved_drift", []):
            unapproved_drift.append(item)
            signal_tags.add("unapproved_port_drift")
            risk_label = "HIGH-RISK " if item.get("high_risk") else ""
            observed_evidence.append(
                f"[{ts}] Unapproved {risk_label}port drift observed: TCP {item['port']} ({item.get('risk_note')})"
            )

        if drift.get("drift_status") == "clean" and not integrity.get("high_priority_signal"):
            observed_evidence.append(
                f"[{ts}] Port drift check clean against baseline {drift.get('baseline_ports', [])}"
            )

    soc_alerts: list[dict[str, Any]] = []
    soc_collection_failed = False
    soc_remote_unavailable = False
    soc_failure_reasons: list[str] = []

    for soc in soc_records:
        ts = soc.get("timestamp_utc", "unknown")
        status = soc.get("collection_status")
        source = soc.get("source", "auth_logs")
        if status == "not_collected_remote":
            soc_remote_unavailable = True
            continue
        if status != "ok":
            soc_collection_failed = True
            reason = soc.get("error_reason") or "Unknown log collection failure"
            soc_failure_reasons.append(f"{source}: {reason}")
            observed_evidence.append(
                f"[{ts}] SOC log collection FAILED ({source}): {reason}"
            )
            continue

        failure_count = soc.get("failure_count", 0)
        alerts = soc.get("alerts", [])
        if alerts:
            for alert in alerts:
                soc_alerts.append({**alert, "source": source})
                signal_tags.add("failed_logon_threshold")
                observed_evidence.append(
                    f"[{ts}] SOC threshold reached ({source} / {alert['rule_name']}): "
                    f"{alert['count']} failures in {alert['window_start_utc']}..{alert['window_end_utc']} "
                    f"(users={alert.get('target_usernames', [])}, src_ips={alert.get('source_ips', [])}, "
                    f"sub_statuses={alert.get('sub_statuses', [])})"
                )
        else:
            observed_evidence.append(
                f"[{ts}] SOC log check ok ({source}): {failure_count} failed logon(s), no threshold triggered"
            )

    return {
        "target": group["target"],
        "window_start_utc": group["window_start_utc"],
        "window_end_utc": group["window_end_utc"],
        "noc_present": bool(noc_records),
        "noc_failed": noc_failed,
        "dns_failed": dns_failed,
        "drift_present": bool(drift_records),
        "drift_config_failed": drift_config_failed,
        "tamper_detected": tamper_detected,
        "planned_changes": planned_changes,
        "unapproved_drift": unapproved_drift,
        "soc_present": bool(soc_records) and not soc_remote_unavailable,
        "soc_remote_unavailable": soc_remote_unavailable,
        "soc_collection_failed": soc_collection_failed,
        "soc_failure_reasons": soc_failure_reasons,
        "soc_alerts": soc_alerts,
        "observed_evidence": observed_evidence,
        "signal_tags": sorted(signal_tags),
    }


def _collect_unknowns(facts: dict[str, Any]) -> list[str]:
    """Explicitly list every coverage gap, missing log source, or unverified cause."""
    unknowns: list[str] = []

    if not facts["noc_present"]:
        unknowns.append("No network reachability or port-state checks were provided in this window.")
    if not facts["drift_present"]:
        unknowns.append("Port baseline/maintenance drift comparison was not run in this window.")
    if facts.get("soc_remote_unavailable"):
        unknowns.append(
            "Remote target OS authentication logs are not collected by this probe."
        )
    elif not facts["soc_present"]:
        unknowns.append("No host authentication logs (Windows 4625 / Linux SSH) were collected in this window.")
    if facts["soc_collection_failed"]:
        unknowns.append(
            "Authentication log collection failed ("
            + "; ".join(facts["soc_failure_reasons"])
            + "), so failed or successful logins during this window cannot be verified."
        )
    if facts["drift_config_failed"]:
        unknowns.append("Baseline or maintenance configuration could not be loaded cleanly.")
    if facts["tamper_detected"]:
        unknowns.append("Who modified baseline.json, maintenance.json, or .hashes.json and whether the change was authorized.")

    return unknowns


def correlate_group(facts: dict[str, Any]) -> dict[str, Any] | None:
    """Apply deterministic epistemic rules to one host/window group.

    Returns a structured correlation record when any issue, change, or coverage
    failure occurred, or None when all telemetry is verified healthy and clean.
    """
    has_security_signal = bool(
        facts["soc_alerts"] or facts["unapproved_drift"] or facts["tamper_detected"]
    )
    has_planned_change = bool(facts["planned_changes"])
    has_outage_signal = bool(facts["noc_failed"])
    has_collection_gap = bool(facts["soc_collection_failed"] or facts["drift_config_failed"])

    if not (
        has_security_signal
        or has_planned_change
        or has_outage_signal
        or has_collection_gap
    ):
        return None

    unknowns = _collect_unknowns(facts)
    why_it_fits: list[str] = []

    # Rule 1: Both network outage AND security signals occurred in the same UTC window.
    if has_outage_signal and has_security_signal:
        possible_explanation = "mixed signals"
        why_it_fits.append(
            "Both a host reachability/DNS failure and a security signal occurred within the same UTC correlation window."
        )
        why_it_fits.append(
            "Temporal overlap alone does not prove one event caused the other."
        )
        unknowns.append(
            "Whether the network failure interrupted an active security event, resulted from remediation/firewall action, or is an unrelated coincidence."
        )
        next_l1_action = (
            "Verify host uptime and local console/NIC status first, then review raw authentication logs and recent firewall/service changes."
        )

    # Rule 2: Host does not respond (or DNS failed) with no security signals present.
    elif has_outage_signal:
        possible_explanation = "availability issue"
        if facts["dns_failed"]:
            why_it_fits.append(
                "DNS resolution failed for the target hostname with no security signals observed in the window."
            )
        else:
            why_it_fits.append(
                "Host failed ICMP/TCP reachability probes with no security alerts or drift observed in the window."
            )
        unknowns.append(
            "Root cause of the unreachability is unknown (could be host powered off, NIC/VM network issue, firewall drop, or service outage)."
        )
        next_l1_action = (
            "Check physical/VM power state, local firewall rules, and DNS/switch connectivity before escalating to NOC L2."
        )

    # Rule 3: Log/config collection failed with no stronger outage or security signal overriding it.
    elif has_collection_gap and not has_security_signal:
        possible_explanation = "insufficient evidence"
        why_it_fits.append(
            "Log or configuration collection failed, leaving authentication visibility unverified despite any healthy network probes."
        )
        next_l1_action = (
            "Re-run ShiftWatch with elevated log-read permissions (Administrator on Windows or sudo/systemd-journal on Kali) and verify collector health."
        )

    # Rule 4: Security signal (failed-logon threshold, unapproved drift, or config tamper) while host is reachable.
    elif has_security_signal:
        possible_explanation = "security signal"
        if facts["soc_alerts"]:
            why_it_fits.append(
                "Authentication failure thresholds fired while network connectivity remained responsive; requires L1 analyst review to separate brute-force attempts from benign failures."
            )
            unknowns.append(
                "Whether failed logons came from an automated brute-force attempt, a misconfigured script/service, or an authorized test."
            )
        if facts["unapproved_drift"]:
            ports_list = [str(d["port"]) for d in facts["unapproved_drift"]]
            why_it_fits.append(
                f"Newly open port(s) ({', '.join(ports_list)}) are not in baseline.json and do not match any active maintenance window."
            )
            unknowns.append(
                "Which local process opened the unexpected port(s) and whether an undocumented admin change occurred."
            )
        if facts["tamper_detected"]:
            why_it_fits.append(
                "SHA-256 verification detected modified or missing integrity state for baseline.json / maintenance.json."
            )
        next_l1_action = (
            "Inspect source IP(s), target username(s), and local listening processes (netstat/ss), and confirm with the host owner before blocking or isolating."
        )

    # Rule 5: New open port(s) fall cleanly inside an approved UTC maintenance window.
    else:
        possible_explanation = "planned change"
        change_ids = sorted(
            {str(p.get("change_id", "unknown")) for p in facts["planned_changes"]}
        )
        why_it_fits.append(
            f"Newly observed open port(s) match approved maintenance window(s) {', '.join(change_ids)} with verified config integrity."
        )
        unknowns.append(
            "Whether the change owner has completed post-change validation and when the temporary port should close."
        )
        next_l1_action = (
            "Confirm completion with the change ticket owner and verify the port returns to baseline once the maintenance window ends."
        )

    assert possible_explanation in ALLOWED_EXPLANATIONS

    return {
        "target": facts["target"],
        "window_start_utc": facts["window_start_utc"],
        "window_end_utc": facts["window_end_utc"],
        "observed_evidence": facts["observed_evidence"],
        "possible_explanation": possible_explanation,
        "why_it_fits": why_it_fits,
        "what_is_unknown": unknowns,
        "next_l1_action": next_l1_action,
        "signal_tags": facts["signal_tags"],
        "raw_facts": {
            "planned_changes": facts["planned_changes"],
            "unapproved_drift": facts["unapproved_drift"],
            "soc_alerts": facts["soc_alerts"],
            "tamper_detected": facts["tamper_detected"],
            "soc_collection_failed": facts["soc_collection_failed"],
            "noc_failed": facts["noc_failed"],
        },
    }


def correlate_events(
    signals: list[dict[str, Any]],
    window_minutes: int = 10,
) -> list[dict[str, Any]]:
    """Group all signals by host + UTC window and return explainable correlation records."""
    groups = _group_signals_by_host_and_window(signals, window_minutes=window_minutes)
    records: list[dict[str, Any]] = []
    for group in groups:
        facts = _extract_group_facts(group)
        record = correlate_group(facts)
        if record is not None:
            records.append(record)
    return records
