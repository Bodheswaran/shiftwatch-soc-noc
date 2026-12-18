"""Module 5: ShiftWatch SOC/NOC CLI & Interactive L1 Console Runner.

Ties together raw collectors (`noc_soc_checks.py`), port drift & config integrity
(`drift_watcher.py`), explainable correlation (`correlator.py`), and shift
handover / compliance reporting (`report_builder.py`).

Supports both non-interactive CLI flags (`--mode noc|soc|all`) and a default
interactive numbered CMD console with a thread-safe background monitor daemon.
"""

from __future__ import annotations

import argparse
from datetime import timedelta
import json
import os
import shutil
import threading
from typing import Any, Callable

from correlator import correlate_events
from drift_watcher import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_HASHES_PATH,
    DEFAULT_MAINTENANCE_PATH,
    compute_sha256,
    init_config_hashes,
    run_drift_check,
    verify_config_hashes,
)
from noc_soc_checks import parse_utc_iso, run_noc_checks, run_soc_checks, utc_now_iso
from report_builder import (
    build_and_write_reports,
    colorize,
    export_compliance_evidence,
    format_drift_summary,
    format_noc_table,
    format_soc_summary,
    format_triage_summary,
    should_use_color,
    status_badge_style,
    update_shift_handover,
)

# Priority order so the top status badge never hides a more severe or uncertain signal.
_EXPLANATION_PRIORITY = (
    ("mixed signals", "MIXED SIGNALS"),
    ("security signal", "SECURITY SIGNAL"),
    ("availability issue", "AVAILABILITY ISSUE"),
    ("insufficient evidence", "INSUFFICIENT EVIDENCE"),
    ("planned change", "PLANNED CHANGE"),
)


def classify_bg_status(correlations: list[dict[str, Any]]) -> str:
    """Map correlation records to a single crisp top-banner status badge."""
    if not correlations:
        return "HEALTHY TELEMETRY"
    present = {rec.get("possible_explanation") for rec in correlations}
    for key, label in _EXPLANATION_PRIORITY:
        if key in present:
            return label
    return "INSUFFICIENT EVIDENCE"


def compute_cycle_fingerprint(
    target: str,
    status_label: str,
    correlations: list[dict[str, Any]],
) -> str:
    """Build a deterministic fingerprint of a target's verdict and key signal details.

    Why: Background polling every 30s should not flood shift_handover.md with
    identical entries when nothing changed since the previous cycle.
    """
    items: list[Any] = []
    for rec in correlations:
        raw = rec.get("raw_facts", {})
        items.append(
            {
                "explanation": rec.get("possible_explanation"),
                "tags": sorted(rec.get("signal_tags", [])),
                "unapproved_ports": sorted(
                    d.get("port") for d in raw.get("unapproved_drift", [])
                ),
                "planned_ports": sorted(
                    p.get("port") for p in raw.get("planned_changes", [])
                ),
                "soc_rules": sorted(
                    a.get("rule_name") for a in raw.get("soc_alerts", [])
                ),
                "tamper": bool(raw.get("tamper_detected", False)),
                "soc_failed": bool(raw.get("soc_collection_failed", False)),
                "noc_failed": bool(raw.get("noc_failed", False)),
            }
        )
    return json.dumps(
        {"target": target, "status": status_label, "items": items},
        sort_keys=True,
    )


class BackgroundMonitor:
    """Daemon thread that silently polls NOC + Drift + SOC on an interval."""

    def __init__(
        self,
        target: str = "127.0.0.1",
        window_minutes: int = 10,
        interval_seconds: int = 30,
        cooldown_minutes: int = 15,
        reports_dir: str = "reports",
        baseline_path: str = DEFAULT_BASELINE_PATH,
        maintenance_path: str = DEFAULT_MAINTENANCE_PATH,
        hashes_path: str = DEFAULT_HASHES_PATH,
        report_lock: threading.Lock | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._report_lock = report_lock or threading.Lock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._target = target
        self._window_minutes = max(1, window_minutes)
        self._interval_seconds = max(1, interval_seconds)
        self._cooldown_minutes = max(1, cooldown_minutes)
        self._reports_dir = reports_dir
        self._baseline_path = baseline_path
        self._maintenance_path = maintenance_path
        self._hashes_path = hashes_path

        self._paused = False
        self._bg_runs = 0
        self._unread_alerts = 0
        self._last_bg_status = "PENDING"
        self._last_bg_run_utc: str | None = None
        self._last_reported_fingerprint: str | None = None
        self._last_reported_utc: str | None = None
        self._history: list[dict[str, Any]] = []
        self._unread_correlations: list[dict[str, Any]] = []

    def start(self) -> None:
        """Start the background daemon thread if not already running."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._wake_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="ShiftWatch-BG-Monitor",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Signal the background thread to stop cleanly and wait for exit."""
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def is_running(self) -> bool:
        """Return True if the daemon thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    def toggle_pause(self) -> bool:
        """Toggle paused state and return the new `paused` boolean."""
        with self._lock:
            self._paused = not self._paused
            paused = self._paused
        if not paused:
            self._wake_event.set()
        return paused

    def update_settings(
        self,
        target: str | None = None,
        window_minutes: int | None = None,
        interval_seconds: int | None = None,
    ) -> None:
        """Update target, correlation window, or polling interval thread-safely."""
        with self._lock:
            if target:
                self._target = target
            if window_minutes is not None:
                self._window_minutes = max(1, window_minutes)
            if interval_seconds is not None:
                self._interval_seconds = max(1, interval_seconds)
        self._wake_event.set()

    def snapshot(self) -> dict[str, Any]:
        """Return a thread-safe copy of monitor state for the banner and menus."""
        with self._lock:
            return {
                "target": self._target,
                "window_minutes": self._window_minutes,
                "interval_seconds": self._interval_seconds,
                "paused": self._paused,
                "bg_runs": self._bg_runs,
                "unread_alerts": self._unread_alerts,
                "last_bg_status": self._last_bg_status,
                "last_bg_run_utc": self._last_bg_run_utc,
                "history": list(self._history),
            }

    def consume_unread_feed(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Return recent run history and unread correlation cards, marking alerts read."""
        with self._lock:
            history_copy = list(self._history)
            unread_copy = list(self._unread_correlations)
            self._unread_correlations.clear()
            self._unread_alerts = 0
        return history_copy, unread_copy

    def run_once(self, run_ts_override: str | None = None) -> dict[str, Any]:
        """Execute one silent background collection + correlation + deduplicated report cycle."""
        with self._lock:
            target = self._target
            window_minutes = self._window_minutes
            cooldown_minutes = self._cooldown_minutes
            reports_dir = self._reports_dir
            baseline_path = self._baseline_path
            maintenance_path = self._maintenance_path
            hashes_path = self._hashes_path
            prev_fp = self._last_reported_fingerprint
            prev_reported_utc = self._last_reported_utc

        run_ts = run_ts_override or utc_now_iso()
        try:
            noc_result, drift_result = run_drift_check(
                target=target,
                baseline_path=baseline_path,
                maintenance_path=maintenance_path,
                hashes_path=hashes_path,
            )
            soc_result = (
                run_soc_checks(target=target, window_minutes=window_minutes)
                if window_minutes > 60
                else run_soc_checks(target=target)
            )
            correlations = correlate_events(
                [noc_result, drift_result, soc_result],
                window_minutes=window_minutes,
            )
            status_label = classify_bg_status(correlations)
        except Exception as exc:
            # Never swallow collector errors silently: surface as insufficient evidence.
            correlations = [
                {
                    "target": target,
                    "window_start_utc": run_ts,
                    "window_end_utc": run_ts,
                    "observed_evidence": [f"[{run_ts}] Background monitor error: {exc}"],
                    "possible_explanation": "insufficient evidence",
                    "why_it_fits": [
                        "Background monitor encountered an unexpected runtime error during collection."
                    ],
                    "what_is_unknown": [
                        "Host availability, port drift, and auth log state could not be verified for this cycle."
                    ],
                    "next_l1_action": "Inspect config files and run a manual check from menu option [4].",
                    "signal_tags": [],
                }
            ]
            status_label = "INSUFFICIENT EVIDENCE"

        fingerprint = compute_cycle_fingerprint(target, status_label, correlations)
        cooldown_expired = (
            prev_reported_utc is None
            or (parse_utc_iso(run_ts) - parse_utc_iso(prev_reported_utc))
            >= timedelta(minutes=cooldown_minutes)
        )
        should_record = (fingerprint != prev_fp) or cooldown_expired

        if should_record:
            with self._report_lock:
                update_shift_handover(
                    correlations=correlations,
                    target=target,
                    mode="bg-all",
                    run_timestamp_utc=run_ts,
                    reports_dir=reports_dir,
                )
                export_compliance_evidence(
                    correlations=correlations,
                    run_timestamp_utc=run_ts,
                    reports_dir=reports_dir,
                )

        run_entry = {
            "timestamp_utc": run_ts,
            "target": target,
            "status": status_label,
            "alert_count": len(correlations),
            "recorded_to_handover": should_record,
        }

        with self._lock:
            self._bg_runs += 1
            self._last_bg_status = status_label
            self._last_bg_run_utc = run_ts
            if should_record:
                self._last_reported_fingerprint = fingerprint
                self._last_reported_utc = run_ts
            self._history.append(run_entry)
            if len(self._history) > 25:
                self._history = self._history[-25:]
            if should_record and correlations:
                self._unread_alerts += len(correlations)
                self._unread_correlations.extend(correlations)
                if len(self._unread_correlations) > 50:
                    self._unread_correlations = self._unread_correlations[-50:]

        return run_entry

    def _run_loop(self) -> None:
        """Background thread loop; never writes to stdout so user input stays clean."""
        while not self._stop_event.is_set():
            with self._lock:
                paused = self._paused
                interval = self._interval_seconds

            if not paused:
                self.run_once()

            # Wait up to `interval` seconds unless woken by stop(), resume(), or settings change.
            self._wake_event.wait(timeout=interval)
            self._wake_event.clear()


def render_status_banner(state: dict[str, Any], use_color: bool = False) -> str:
    """Build the aligned top live status banner for the interactive CMD console."""
    term_cols = shutil.get_terminal_size((88, 24)).columns
    width = max(72, min(92, term_cols - 2))
    inner = width - 4

    bg_state = (
        "PAUSED"
        if state["paused"]
        else f"RUNNING ({state['interval_seconds']}s)"
    )
    bg_state_colored = colorize(
        bg_state, "yellow" if state["paused"] else "green", use_color
    )

    badge_text = state["last_bg_status"]
    badge_colored = colorize(
        f"[{badge_text}]", status_badge_style(badge_text), use_color
    )

    title_line = colorize("SHIFTWATCH SOC/NOC - INTERACTIVE L1 CONSOLE", "bold", use_color)
    line_1 = f"UTC Clock : {utc_now_iso()}  |  Target: {state['target']}  |  Window: {state['window_minutes']}m"
    line_2 = f"BG Monitor: {bg_state_colored}  |  BG Runs: {state['bg_runs']}  |  Unread BG Alerts: {state['unread_alerts']}"
    line_3 = f"Last BG Status: {badge_colored}" + (
        f"  (last run: {state['last_bg_run_utc']})" if state.get("last_bg_run_utc") else ""
    )

    border = "+" + "-" * (width - 2) + "+"
    rows = [
        border,
        f"| {title_line}",
        border,
        f"| {line_1}",
        f"| {line_2}",
        f"| {line_3}",
        border,
    ]
    # Keep right edges tidy on plain-text rows without ANSI codes breaking alignment.
    if not use_color:
        rows = [
            border,
            f"| {'SHIFTWATCH SOC/NOC - INTERACTIVE L1 CONSOLE':<{inner}} |",
            border,
            f"| {line_1:<{inner}} |",
            f"| {line_2:<{inner}} |",
            f"| {line_3:<{inner}} |",
            border,
        ]
    return "\n".join(rows)


def render_menu() -> str:
    """Return the numbered L1 SOC/NOC interactive menu."""
    return "\n".join(
        [
            "Select an operation:",
            "  [1] NOC Reachability & Port States",
            "  [2] SOC Auth Log Check",
            "  [3] Port Drift & Maintenance Check",
            "  [4] Full Correlated L1 Triage",
            "  [5] Config Integrity Check / Init",
            "  [6] View Background Monitor Feed",
            "  [7] View Shift Handover & Compliance Status",
            "  [8] Settings (Target / Window / Interval)",
            "  [9] Pause / Resume Background Monitor",
            "  [0] Exit Safely",
        ]
    )


def _verify_compliance_checksum(reports_dir: str) -> str:
    """Verify reports/compliance_evidence.json against its .sha256 companion file."""
    evidence_path = os.path.join(reports_dir, "compliance_evidence.json")
    hash_path = f"{evidence_path}.sha256"
    if not os.path.exists(evidence_path):
        return "NOT YET GENERATED (run option [4] or wait for background cycle)"
    if not os.path.exists(hash_path):
        return "MISSING .sha256 FILE (integrity cannot be verified)"
    with open(hash_path, "r", encoding="utf-8") as handle:
        expected = handle.read().strip().split()[0]
    actual = compute_sha256(evidence_path)
    if actual == expected:
        return f"VERIFIED OK (sha256={actual[:16]}...)"
    return f"TAMPER DETECTED (expected {expected[:12]}..., got {actual[:12]}...)"


def handle_menu_choice(
    choice: str,
    monitor: BackgroundMonitor,
    report_lock: threading.Lock,
    reports_dir: str,
    use_color: bool,
    no_color: bool,
    input_fn: Callable[[str], str] = input,
) -> bool:
    """Execute one menu selection. Returns False when user chooses to exit."""
    cmd = choice.strip()
    state = monitor.snapshot()
    target = state["target"]
    window = state["window_minutes"]

    if cmd == "0":
        return False

    if cmd == "1":
        noc_res = run_noc_checks(target)
        print("\n" + format_noc_table(noc_res, use_color=use_color))

    elif cmd == "2":
        soc_res = (
            run_soc_checks(target=target, window_minutes=window)
            if window > 60
            else run_soc_checks(target=target)
        )
        print("\n" + format_soc_summary(soc_res, use_color=use_color))

    elif cmd == "3":
        _noc_res, drift_res = run_drift_check(
            target=target,
            baseline_path=DEFAULT_BASELINE_PATH,
            maintenance_path=DEFAULT_MAINTENANCE_PATH,
            hashes_path=DEFAULT_HASHES_PATH,
        )
        print("\n" + format_drift_summary(drift_res, use_color=use_color))

    elif cmd == "4":
        run_ts = utc_now_iso()
        noc_res, drift_res = run_drift_check(
            target=target,
            baseline_path=DEFAULT_BASELINE_PATH,
            maintenance_path=DEFAULT_MAINTENANCE_PATH,
            hashes_path=DEFAULT_HASHES_PATH,
        )
        soc_res = (
            run_soc_checks(target=target, window_minutes=window)
            if window > 60
            else run_soc_checks(target=target)
        )
        correlations = correlate_events(
            [noc_res, drift_res, soc_res],
            window_minutes=window,
        )
        print("")
        with report_lock:
            build_and_write_reports(
                correlations=correlations,
                target=target,
                mode="all",
                no_color=no_color,
                reports_dir=reports_dir,
                run_timestamp_utc=run_ts,
            )

    elif cmd == "5":
        integrity = verify_config_hashes(
            DEFAULT_BASELINE_PATH,
            DEFAULT_MAINTENANCE_PATH,
            DEFAULT_HASHES_PATH,
        )
        print(f"\nConfig Integrity Status: {integrity['status'].upper()}")
        for detail in integrity["details"]:
            print(f"  - {detail}")
        confirm = input_fn("\nRe-initialize .hashes.json now? [y/N]: ").strip().lower()
        if confirm in ("y", "yes"):
            manifest = init_config_hashes(
                DEFAULT_BASELINE_PATH,
                DEFAULT_MAINTENANCE_PATH,
                DEFAULT_HASHES_PATH,
            )
            print("[+] Updated .hashes.json:")
            for fname, digest in manifest["files"].items():
                print(f"  - {fname}: {digest}")

    elif cmd == "6":
        history, unread = monitor.consume_unread_feed()
        print("\n=== Background Monitor Run History (latest 10) ===")
        if not history:
            print("  (No background runs completed yet.)")
        else:
            for item in history[-10:]:
                note = "recorded" if item.get("recorded_to_handover", True) else "deduped"
                print(
                    f"  - [{item['timestamp_utc']}] target={item['target']} "
                    f"status={item['status']} alerts={item['alert_count']} ({note})"
                )
        print("")
        if unread:
            print(
                format_triage_summary(
                    correlations=unread,
                    target=target,
                    mode="bg-feed",
                    run_timestamp_utc=utc_now_iso(),
                    no_color=no_color,
                )
            )
            print("\n[+] Marked unread background alerts as read.")
        else:
            print("[+] No unread background alerts.")

    elif cmd == "7":
        handover_path = os.path.join(reports_dir, "shift_handover.md")
        print("\n=== Shift Handover & Compliance Status ===")
        print(f"Compliance Evidence Check : {_verify_compliance_checksum(reports_dir)}")
        if os.path.exists(handover_path):
            with open(handover_path, "r", encoding="utf-8") as handle:
                lines = handle.read().splitlines()
            print(f"\nLatest lines from {handover_path}:")
            for line in lines[-30:]:
                print(f"  {line}")
        else:
            print(f"Shift handover file not yet generated ({handover_path}).")

    elif cmd == "8":
        print("\n=== Settings (press Enter to keep current value) ===")
        new_target = input_fn(f"Target IP/host [{target}]: ").strip() or None
        raw_window = input_fn(f"Correlation window in minutes [{window}]: ").strip()
        raw_interval = input_fn(
            f"Background check interval in seconds [{state['interval_seconds']}]: "
        ).strip()

        new_window: int | None = None
        new_interval: int | None = None
        if raw_window:
            try:
                parsed_w = int(raw_window)
                if parsed_w < 1:
                    raise ValueError
                new_window = parsed_w
            except ValueError:
                print("[!] Invalid window value; keeping existing setting.")
        if raw_interval:
            try:
                parsed_i = int(raw_interval)
                if parsed_i < 1:
                    raise ValueError
                new_interval = parsed_i
            except ValueError:
                print("[!] Invalid interval value; keeping existing setting.")

        monitor.update_settings(
            target=new_target,
            window_minutes=new_window,
            interval_seconds=new_interval,
        )
        updated = monitor.snapshot()
        print(
            f"[+] Settings updated: target={updated['target']}, "
            f"window={updated['window_minutes']}m, interval={updated['interval_seconds']}s"
        )

    elif cmd == "9":
        now_paused = monitor.toggle_pause()
        print(
            "\n[+] Background monitor is now "
            + ("PAUSED." if now_paused else "RESUMED.")
        )

    else:
        print(f"\n[!] Unknown menu option '{cmd}'. Choose 0-9.")

    return True


def run_interactive_console(
    target: str = "127.0.0.1",
    window_minutes: int = 10,
    interval_seconds: int = 30,
    cooldown_minutes: int = 15,
    no_color: bool = False,
    reports_dir: str = "reports",
    input_fn: Callable[[str], str] = input,
    pause_fn: Callable[[str], Any] | None = None,
    start_monitor: bool = True,
    monitor: BackgroundMonitor | None = None,
) -> int:
    """Launch the interactive ShiftWatch CMD console with background monitoring."""
    use_color = should_use_color(no_color)
    report_lock = threading.Lock()
    bg_monitor = monitor or BackgroundMonitor(
        target=target,
        window_minutes=window_minutes,
        interval_seconds=interval_seconds,
        cooldown_minutes=cooldown_minutes,
        reports_dir=reports_dir,
        report_lock=report_lock,
    )
    pauser = pause_fn or input_fn

    if start_monitor:
        bg_monitor.start()

    try:
        while True:
            print("")
            print(render_status_banner(bg_monitor.snapshot(), use_color=use_color))
            print(render_menu())
            try:
                choice = input_fn("\nshiftwatch> ")
            except (EOFError, KeyboardInterrupt):
                print("\n[*] Exit signal received.")
                break

            keep_going = handle_menu_choice(
                choice=choice,
                monitor=bg_monitor,
                report_lock=report_lock,
                reports_dir=reports_dir,
                use_color=use_color,
                no_color=no_color,
                input_fn=input_fn,
            )
            if not keep_going:
                break

            try:
                pauser("\nPress Enter to return to menu...")
            except (EOFError, KeyboardInterrupt):
                break
    finally:
        bg_monitor.stop()
        print("[+] Background monitor stopped cleanly. Goodbye.")

    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the ShiftWatch CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="shiftwatch.py",
        description=(
            "ShiftWatch SOC/NOC: lightweight monitoring, explainable correlation, "
            "interactive CMD console, and shift-handover evidence tool."
        ),
    )
    parser.add_argument(
        "--mode",
        choices=("noc", "soc", "all"),
        default=None,
        help="Non-interactive check mode: noc, soc, or all (omit to launch interactive console)",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Target IP or hostname (required for non-interactive noc/all; defaults to 127.0.0.1 in soc/interactive)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help="UTC correlation window in minutes (default: 10)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=30,
        help="Background monitor polling interval in seconds for interactive mode (default: 30)",
    )
    parser.add_argument(
        "--cooldown",
        type=int,
        default=15,
        help="Minutes before identical background verdicts re-log to handover/compliance (default: 15)",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Force launch of the interactive CMD console with background monitoring",
    )
    parser.add_argument(
        "--init-hashes",
        action="store_true",
        help="Generate/update .hashes.json SHA-256 manifest for baseline.json & maintenance.json and exit",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors for plain-text logs and cmd.exe compatibility",
    )
    parser.add_argument(
        "--reports-dir",
        default="reports",
        help="Directory for shift_handover.md and compliance_evidence.json (default: reports)",
    )
    return parser


def run_shiftwatch(args: argparse.Namespace) -> int:
    """Execute the selected ShiftWatch workflow and return an exit code."""
    if args.init_hashes:
        manifest = init_config_hashes(
            baseline_path=DEFAULT_BASELINE_PATH,
            maintenance_path=DEFAULT_MAINTENANCE_PATH,
            hashes_path=DEFAULT_HASHES_PATH,
        )
        print("[+] Initialized SHA-256 config manifest (.hashes.json):")
        for fname, digest in manifest["files"].items():
            print(f"  - {fname}: {digest}")
        return 0

    if args.interactive or args.mode is None:
        return run_interactive_console(
            target=args.target or "127.0.0.1",
            window_minutes=args.window,
            interval_seconds=args.interval,
            cooldown_minutes=args.cooldown,
            no_color=args.no_color,
            reports_dir=args.reports_dir,
        )

    if args.mode in ("noc", "all") and not args.target:
        print(
            "[!] Error: --target <IP_OR_HOST> is required for --mode noc and --mode all "
            "(for local testing use --target 127.0.0.1)."
        )
        return 2

    target = args.target or "127.0.0.1"
    run_ts = utc_now_iso()
    signals: list[dict[str, Any]] = []

    if args.mode in ("noc", "all"):
        noc_result, drift_result = run_drift_check(
            target=target,
            baseline_path=DEFAULT_BASELINE_PATH,
            maintenance_path=DEFAULT_MAINTENANCE_PATH,
            hashes_path=DEFAULT_HASHES_PATH,
        )
        signals.append(noc_result)
        signals.append(drift_result)

    if args.mode in ("soc", "all"):
        soc_result = (
            run_soc_checks(target=target, window_minutes=args.window)
            if args.window > 60
            else run_soc_checks(target=target)
        )
        signals.append(soc_result)

    correlations = correlate_events(signals, window_minutes=args.window)
    build_and_write_reports(
        correlations=correlations,
        target=target,
        mode=args.mode,
        no_color=args.no_color,
        reports_dir=args.reports_dir,
        run_timestamp_utc=run_ts,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return run_shiftwatch(args)


if __name__ == "__main__":
    raise SystemExit(main())
