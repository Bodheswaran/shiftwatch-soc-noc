# ShiftWatch 8-Hour Shift Handover Digest

All timestamps are normalized to **UTC (ISO 8601)**.

## Shift Check — 2026-12-17T12:54:48Z (Target: `127.0.0.1`, Mode: `soc`)
### Group #1: `127.0.0.1` (`2026-12-17T12:54:48Z` .. `2026-12-17T12:54:48Z`)
- **Possible Explanation:** `insufficient evidence`
- **Observed Evidence:**
  - [2026-12-17T12:54:48Z] SOC log collection FAILED (windows_4625): wevtutil failed (exit 5): Failed to open event query.
Access is denied.
- **Why It Fits:**
  - Log or configuration collection failed, so a healthy network probe cannot be treated as 'no alerts' or 'all clear'.
- **Unknowns / Coverage Gaps:**
  - No network reachability or port-state checks were provided in this window.
  - Port baseline/maintenance drift comparison was not run in this window.
  - Authentication log collection failed (windows_4625: wevtutil failed (exit 5): Failed to open event query.
Access is denied.), so failed or successful logins during this window cannot be verified.
- **Next L1 Action:** Re-run ShiftWatch with elevated log-read permissions (Administrator on Windows or sudo/systemd-journal on Kali) and verify collector health.


## Shift Check — 2026-12-17T13:26:57Z (Target: `127.0.0.1`, Mode: `bg-all`)
### Group #1: `127.0.0.1` (`2026-12-17T13:26:57Z` .. `2026-12-17T13:27:03Z`)
- **Possible Explanation:** `insufficient evidence`
- **Observed Evidence:**
  - [2026-12-17T13:26:57Z] NOC probe: ping=reachable, open_ports=[135, 445], ports=(23:FILTERED / Timed Out, 135:OPEN, 139:FILTERED / Timed Out, 445:OPEN, 3389:FILTERED / Timed Out, 8080:FILTERED / Timed Out)
  - [2026-12-17T13:26:57Z] Port drift check clean against baseline [135, 139, 445]
  - [2026-12-17T13:27:03Z] SOC log collection FAILED (windows_4625): wevtutil failed (exit 5): Access is denied.

Failed to open event query.
Access is denied.
- **Why It Fits:**
  - Log or configuration collection failed, leaving authentication visibility unverified despite any healthy network probes.
- **Unknowns / Coverage Gaps:**
  - Authentication log collection failed (windows_4625: wevtutil failed (exit 5): Access is denied.

Failed to open event query.
Access is denied.), so failed or successful logins during this window cannot be verified.
- **Next L1 Action:** Re-run ShiftWatch with elevated log-read permissions (Administrator on Windows or sudo/systemd-journal on Kali) and verify collector health.

