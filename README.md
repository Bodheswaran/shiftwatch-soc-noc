# ShiftWatch SOC/NOC

Lightweight, zero-dependency **Python 3** L1 SOC/NOC triage console, port-drift watchdog, explainable UTC correlator, and compliance handover exporter built for a 2-machine **Windows 11 + Kali Linux** home lab.

![Python 3 | Standard Library Only](https://img.shields.io/badge/Python%203-Standard%20Library%20Only-blue)
![Zero External Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)
![Lab | Windows 11 + Kali Linux](https://img.shields.io/badge/Lab-Windows%2011%20%2B%20Kali%20Linux-informational)
![Frameworks | MITRE / ISO 27001 / SOC 2](https://img.shields.io/badge/Compliance-MITRE%20%7C%20ISO%2027001%20%7C%20SOC%202-blueviolet)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow)

### Why I Built This

In 24/7 L1 SOC/NOC operations, routine outages and security triage often stall on three avoidable operational gaps:

- **Cross-host clock drift:** Remote network probes launched from Linux and Windows Event logs recorded in local time zones fail to line up unless every check and log event is normalized to **UTC (ISO 8601)**.
- **Silent log-collector blind spots:** A broken or unprivileged log query (`Access is denied`) often surfaces as "0 alerts" instead of an explicit coverage gap—letting healthy pings mask missing security telemetry.
- **Informal shift handovers & audit trails:** L1 analysts need structured triage notes (`Observed Evidence`, `Possible Explanation`, `Why It Fits`, `What Is Unknown`, `Next L1 Action`) and tamper-evident compliance records rather than raw terminal dumps.

> **Epistemic Guardrail:** ShiftWatch strictly separates raw observations from interpretations. It never labels local telemetry as a `"confirmed attack"` or `"confirmed outage"`—instead assigning one transparent `possible_explanation`: `availability issue`, `planned change`, `security signal`, `mixed signals`, or `insufficient evidence` (with `HEALTHY TELEMETRY` shown on the live banner only when every enabled check completes cleanly with zero incidents).

---

## Architecture & 5-File Core Overview

![ShiftWatch SOC/NOC System Architecture](images/architecture.png)

```text
+------------------------------------------+          ICMP / DNS / TCP           +------------------------------------------+
|         Kali Linux (192.168.12.129)      | ----------------------------------> |         Windows 11 (192.168.12.128)      |
|                                          |   Remote NOC & Port-Drift Probes    |                                          |
|  - shiftwatch.py (CLI + [0-9] + BG)      |   - OPEN / CLOSED (RST) / FILTERED  |  - Baseline ports: 135, 139, 445         |
|  - noc_soc_checks.py (Ping, DNS, TCP,    |                                     |  - Test drift port: 8080                 |
|    journalctl -u ssh)                    |                                     |  - noc_soc_checks.py (wevtutil Event     |
|  - drift_watcher.py (baseline,           |                                     |    ID 4625 XML + SubStatus codes)        |
|    maintenance, .hashes.json SHA-256)    |                                     |                                          |
+------------------------------------------+                                     +------------------------------------------+
                     |                                                                                |
                     +---------------------------------------+----------------------------------------+
                                                             v
                                        +-----------------------------------------+
                                        |             correlator.py               |
                                        |   Deterministic UTC-Window Rule Engine  |
                                        |   - availability issue | planned change |
                                        |   - security signal    | mixed signals  |
                                        |   - insufficient evidence               |
                                        +-----------------------------------------+
                                                             |
                                                             v
                                        +-----------------------------------------+
                                        |            report_builder.py            |
                                        |   - Terminal L1 Triage Card             |
                                        |   - reports/shift_handover.md           |
                                        |   - reports/compliance_evidence.json    |
                                        |   - reports/compliance_evidence.json    |
                                        |     .sha256 (MITRE / ISO 27001 / SOC 2) |
                                        +-----------------------------------------+
```

<details>
<summary>View Editable Mermaid Diagram</summary>

```mermaid
flowchart TB
    subgraph KALI["Kali Linux VM (192.168.12.129)"]
        SW["shiftwatch.py\nInteractive [0-9] Console & BG Daemon"]
        K_NOC["noc_soc_checks.py\nPing, DNS, TCP & journalctl SSH"]
    end

    subgraph WIN["Windows 11 VM (192.168.12.128)"]
        W_PORTS["Open Ports\nBaseline: 135, 139, 445 | Test: 8080"]
        W_SOC["noc_soc_checks.py\nEvent ID 4625 (wevtutil XML)"]
    end

    K_NOC -->|"ICMP / DNS / TCP Probe"| W_PORTS
    W_PORTS -->|"OPEN / RST / FILTERED"| K_NOC

    subgraph DRIFT["Configuration & Drift Watchdog"]
        BASE["baseline.json"]
        MAINT["maintenance.json"]
        HASH[".hashes.json (SHA-256)"]
        DW["drift_watcher.py\nPort Drift, UTC Maintenance & Tamper Check"]
        BASE --> DW
        MAINT --> DW
        HASH --> DW
    end

    K_NOC --> DW
    W_SOC --> CORR
    DW --> CORR

    subgraph CORR_BOX["Explainable Incident Correlation"]
        CORR["correlator.py — Explainable UTC Correlation\nVerdicts: availability issue | planned change |\nsecurity signal | mixed signals | insufficient evidence |\nhealthy telemetry"]
    end

    CORR --> RB

    subgraph REP["Reporting & Compliance Evidence (report_builder.py)"]
        TERM["Terminal Triage Card"]
        MD["reports/shift_handover.md"]
        JSON["reports/compliance_evidence.json\nMITRE T1110/T1046 | ISO 27001 | SOC 2"]
        SHA["reports/compliance_evidence.json.sha256"]
    end

    RB["report_builder.py"] --> TERM
    RB --> MD
    RB --> JSON
    RB --> SHA
```

</details>

### 5-Python-File Core

| # | Module | Role | Inputs & Outputs |
|---|---|---|---|
| 1 | [noc_soc_checks.py](noc_soc_checks.py) | Raw NOC & SOC collectors | **Inputs:** Target IP/host, shared default ports (`22, 23, 135, 139, 445, 3389, 8080`), Windows `wevtutil` XML / Linux `journalctl -u ssh`.<br>**Outputs:** UTC ISO 8601 DNS, ping, TCP state (`OPEN`, `CLOSED / Connection Refused (TCP RST)`, `FILTERED / Timed Out`), dual brute-force alerts (`>=3/2m`, `>=10/60m`), and explicit `collection_status` (`ok`, `failed`, `not_collected_remote`). |
| 2 | [drift_watcher.py](drift_watcher.py) | Port drift & tamper guard | **Inputs:** Observed open ports, `baseline.json`, `maintenance.json`, `.hashes.json`.<br>**Outputs:** `planned_change`, `unapproved_drift` (highlighting `23, 445, 3389, 8080`), and SHA-256 `TAMPER_DETECTED` signals. |
| 3 | [correlator.py](correlator.py) | Explainable UTC rule engine | **Inputs:** NOC, Drift, and SOC records + `--window` minutes.<br>**Outputs:** Grouped host records with `observed_evidence`, `possible_explanation`, `why_it_fits`, `what_is_unknown`, and `next_l1_action`. |
| 4 | [report_builder.py](report_builder.py) | Handover & audit exporter | **Inputs:** Correlation records + terminal color/ASCII formatters.<br>**Outputs:** L1 Triage Card, `reports/shift_handover.md`, `reports/compliance_evidence.json`, and `reports/compliance_evidence.json.sha256`. |
| 5 | [shiftwatch.py](shiftwatch.py) | Interactive console & CLI | **Inputs:** Numbered menu `[0]`–`[9]` + CLI flags (`--mode`, `--target`, `--window`, `--interval`, `--cooldown`, `--init-hashes`, `--no-color`, `--interactive`).<br>**Outputs:** Runs manual actions and manages the thread-safe `BackgroundMonitor` daemon (`threading.Thread` + `Lock`/`Event`). |

---

## Quick Start (Interactive Console + CLI Flags)

### Interactive Launch (Default)

Run with no `--mode` flag to open the numbered L1 console and start the background daemon monitor (`30s` default interval, `15m` handover deduplication cooldown):

- **Windows 11 (run from Administrator CMD for Event ID `4625` access):**
  ```cmd
  python shiftwatch.py
  ```
- **Kali Linux (use `sudo` if your user is not in `systemd-journal`):**
  ```bash
  python3 shiftwatch.py
  ```

| Option | Console Action |
|---|---|
| `[1]` | **NOC Reachability & Port States** — DNS, Ping, and TCP `OPEN` / `CLOSED (TCP RST)` / `FILTERED (Timed Out)` table |
| `[2]` | **SOC Auth Log Check** — Windows Event `4625` / Linux `journalctl -u ssh` fast & slow brute-force checks |
| `[3]` | **Port Drift & Maintenance Check** — Open ports vs. `baseline.json` + UTC `maintenance.json` + `.hashes.json` |
| `[4]` | **Full Correlated L1 Triage** — Runs NOC + Drift + SOC through `correlator.py` and updates `reports/` |
| `[5]` | **Config Integrity Check / Init** — Verifies `.hashes.json` or re-initializes SHA-256 digests on confirmation |
| `[6]` | **View Background Monitor Feed** — Displays background run history and unread correlation cards (marking them read) |
| `[7]` | **View Shift Handover & Compliance Status** — Shows latest `reports/shift_handover.md` lines and verifies `.sha256` live |
| `[8]` | **Settings** — Updates Target IP, correlation `--window` (minutes), or background polling `--interval` (seconds) |
| `[9]` | **Pause / Resume Background Monitor** — Cleanly toggles the background daemon thread |
| `[0]` | **Exit Safely** — Signals `threading.Event`, joins the background thread, and exits |

<details>
<summary>Interactive Console Startup & Settings Screenshots (3 captures)</summary>

- **Windows CMD startup & Option `[5]` (SHA-256 verification + `.hashes.json` initialization):**
  ![Windows CMD Interactive Console Startup and Option 5](images/Screenshot%202026-12-17%20190031.png)
- **Windows CMD live top status banner after background runs (`BG Runs: 2 | Unread BG Alerts: 2 | Last BG Status: [INSUFFICIENT EVIDENCE]`):**
  ![Windows CMD Live Banner with Insufficient Evidence](images/Screenshot%202026-12-17%20190053.png)
- **Kali Linux startup & Option `[8]` updating target to Windows 11 (`192.168.12.128`):**
  ![Kali Interactive Console Option 8 Settings](images/Screenshot%202026-12-17%20190736.png)

</details>

### Non-Interactive CLI Flags

All non-interactive flags remain fully supported for scripts, scheduled jobs, or quick terminal runs:

```bash
# Initialize / re-sign .hashes.json after authorized baseline or maintenance edits
python3 shiftwatch.py --init-hashes

# Remote NOC + port drift probe from Kali against Windows 11
python3 shiftwatch.py --mode noc --target 192.168.12.128 --no-color

# Local SOC log check (defaults to 127.0.0.1 when --target is omitted)
python3 shiftwatch.py --mode soc

# Full correlated triage with custom UTC window, background interval, and cooldown
python3 shiftwatch.py --mode all --target 127.0.0.1 --window 10 --no-color
python3 shiftwatch.py --interactive --target 192.168.12.128 --interval 30 --cooldown 15
```

---

## Live Home-Lab Outputs & Screenshot Gallery (`images/`)

All 8 scenarios below were executed live across **Kali Linux (`192.168.12.129`)** and **Windows 11 (`192.168.12.128`)**.

### Action 1 — NOC Reachability (`FILTERED / Timed Out` vs. `OPEN` / `TCP RST`)

Probing an unused address (`192.168.12.250`) yields `100%` packet loss and `FILTERED / Timed Out` across every port, whereas probing Windows 11 (`192.168.12.128`) cleanly separates open SMB/RPC services (`135, 139, 445`) from closed ports returning active `TCP RST` (`22, 3389`).

![Action 1 Unused IP Filtered Timed Out](images/Screenshot%202026-12-18%20192826.png)
![Action 1 Windows 11 Open vs TCP RST](images/Screenshot%202026-12-18%20192852.png)

```text
=== NOC Reachability & Port States (2026-12-18T13:57:55Z) ===
Target      : 192.168.12.250 (resolved: 192.168.12.250)
Ping Status : unreachable (1 packets transmitted, 0 received, 100% packet loss, time 0ms)
Responding  : NO
22..3389    : FILTERED / Timed Out

=== NOC Reachability & Port States (2026-12-18T13:58:47Z) ===
Target      : 192.168.12.128 (resolved: 192.168.12.128)
Ping Status : reachable (rtt min/avg/max/mdev = 0.509/0.509/0.509/0.000 ms)
Responding  : YES
135,139,445 : OPEN
22, 3389    : CLOSED / Connection Refused (TCP RST)
```

**What This Proves:** Distinguishing `CLOSED (TCP RST)` from `FILTERED / Timed Out` tells an L1 NOC analyst immediately whether a host stack is online or packets are being dropped.

---

### Action 2 — Approved Maintenance Change (`planned_change`)

Opening `TCP 8080` on Windows 11 while `maintenance.json` contains an active signed UTC window (`CHG-2026-001`, `2026-12-18T13:30:00Z .. 2026-12-18T14:30:00Z`) tags the new port as an approved `planned_change` instead of a rogue exposure.

![Action 2 Planned Change Port 8080](images/Screenshot%202026-12-18%20192601.png)

```text
=== Port Drift & Maintenance Check (2026-12-18T13:55:56Z) ===
Target         : 192.168.12.128
Config SHA-256 : OK
  - SHA-256 hashes verified for baseline.json and maintenance.json.
Baseline Ports : [135, 139, 445]
Observed Open  : [135, 139, 445, 8080]
Drift Status   : planned_change
Planned Changes (inside UTC maintenance):
  - TCP 8080 | change_id=CHG-2026-001 | 2026-12-18T13:30:00Z .. 2026-12-18T14:30:00Z
```

<details>
<summary>Companion capture: editing maintenance.json in UTC (1 capture)</summary>

![Editing maintenance.json UTC Window](images/Screenshot%202026-12-18%20192436.png)

</details>

**What This Proves:** UTC-normalized change windows reduce false-positive port alerts during authorized maintenance (`ISO 27001:2022 A.8.32` | `SOC 2 CC8.1`).

---

### Action 3 — Unapproved High-Risk Port Drift (`unapproved_drift`)

When `TCP 8080` listens outside any active UTC window in `maintenance.json`, both Option `[3]` (`Port Drift & Maintenance Check`) and Option `[4]` (`Full Correlated L1 Triage`) flag it as `[HIGH-RISK]` unapproved configuration drift (`MITRE T1046`).

![Action 3 Option 3 Unapproved Port Drift](images/Screenshot%202026-12-18%20190639.png)
![Action 3 Option 4 Full Correlated Triage](images/Screenshot%202026-12-18%20190624.png)

```text
=== Port Drift & Maintenance Check (2026-12-18T13:36:36Z) ===
Target         : 192.168.12.128
Config SHA-256 : OK
Baseline Ports : [135, 139, 445]
Observed Open  : [135, 139, 445, 8080]
Drift Status   : unapproved_drift
Unapproved Port Drift:
  - [HIGH-RISK] TCP 8080: HTTP-Alt (common rogue web proxy or admin console)
```

<details>
<summary>Additional captures for Action 3 (3 captures)</summary>

![Action 3 Additional Capture 1](images/Screenshot%202026-12-17%20191440.png)
![Action 3 Additional Capture 2](images/Screenshot%202026-12-18%20191541.png)
![Action 3 Additional Capture 3](images/Screenshot%202026-12-18%20191955.png)

</details>

**What This Proves:** Unauthorized exposed services are caught against a signed baseline and mapped to `MITRE T1046`, `ISO 27001:2022 A.8.9 / A.8.32`, and `SOC 2 CC7.1 / CC8.1`.

---

### Action 4 — Brute-Force Threshold (`security signal`)

Running `smbclient` from Kali with invalid credentials (`fakehacker`) triggers Windows Security Event ID `4625`. Elevated ShiftWatch extracts the `fast_brute_force` rule (`3` failures), source IP (`192.168.12.129`), and SubStatus `0xc0000064` (unknown username) and labels it `security signal`—never `"confirmed attack"`.

![Action 4 Windows 4625 Fast Brute Force Security Signal](images/Screenshot%202026-12-18%20184418.png)

```text
--- Incident Group #1: 192.168.12.129 (2026-12-18T13:13:30Z .. 2026-12-18T13:13:39Z) [SECURITY SIGNAL] ---
Observed Evidence:
  - [2026-12-18T13:13:39Z] SOC threshold reached (windows_4625 / fast_brute_force): 3 failures in
    2026-12-15T13:49:59Z..2026-12-15T13:50:45Z (users=['fakehacker'], src_ips=['192.168.12.129'],
    sub_statuses=['0xc0000064'])
Possible Explanation: security signal
Why It Fits:
  - Authentication failure thresholds fired while network connectivity remained responsive; requires L1 analyst review to separate brute-force attempts from benign failures.
```

<details>
<summary>Companion & cross-host captures for Action 4 (3 captures)</summary>

![Kali smbclient Failed Auth Stimulus](images/Screenshot%202026-12-17%20192020.png)
![Kali SSH Security Signal Capture 1](images/Screenshot%202026-12-17%20190750.png)
![Kali SSH Security Signal Capture 2](images/Screenshot%202026-12-18%20184808.png)

</details>

**What This Proves:** Extracting Windows SubStatus (`0xc0000064` unknown account vs. `0xc000006a` wrong password) gives L1 analysts immediate triage context mapped to `MITRE T1110`, `ISO A.8.16`, and `SOC 2 CC7.2`.

---

### Action 5 — Overlapping Network & Auth Failure (`mixed signals`)

When `192.168.12.250` fails reachability checks in the same UTC window as a `windows_4625` threshold alert, `correlator.py` outputs `mixed signals`—presenting both facts without claiming that one caused the other.

![Action 5 Windows Mixed Signals](images/Screenshot%202026-12-18%20184950.png)

```text
--- Incident Group #1: 192.168.12.250 (2026-12-18T13:19:15Z .. 2026-12-18T13:19:25Z) [MIXED SIGNALS] ---
Observed Evidence:
  - [2026-12-18T13:19:15Z] NOC probe: ping=unreachable, open_ports=[], ports=(23:FILTERED / Timed Out, ..., 8080:FILTERED / Timed Out)
  - [2026-12-18T13:19:25Z] SOC threshold reached (windows_4625 / fast_brute_force): 3 failures ... (users=['fakehacker'], src_ips=['192.168.12.129'], sub_statuses=['0xc0000064'])
Possible Explanation: mixed signals
Why It Fits:
  - Both a host reachability/DNS failure and a security signal occurred within the same UTC correlation window.
  - Temporal overlap alone does not prove one event caused the other.
What Is Unknown:
  - Whether the network failure interrupted an active security event, resulted from remediation/firewall action, or is an unrelated coincidence.
```

<details>
<summary>Companion Kali capture for Action 5 (1 capture)</summary>

![Action 5 Kali Mixed Signals](images/Screenshot%202026-12-17%20190900.png)

</details>

**What This Proves:** ShiftWatch enforces epistemic discipline by surfacing overlapping outages and security alerts side by side instead of inventing false causation.

---

### Action 6 — Blind Log Collector (`insufficient evidence`)

Running ShiftWatch from a standard (non-Administrator) Windows CMD and PowerShell prompt causes `wevtutil` to exit with code `5` (`Access is denied`). Even when `ping` and baseline ports look healthy, ShiftWatch refuses to say `"0 alerts"` and explicitly flags `insufficient evidence`.

![Action 6 Non-Admin CMD and PowerShell Insufficient Evidence](images/Screenshot%202026-12-18%20183600.png)

```text
--- Incident Group #1: 192.168.12.129 (2026-12-18T12:59:52Z .. 2026-12-18T13:00:01Z) [INSUFFICIENT EVIDENCE] ---
Observed Evidence:
  - [2026-12-18T12:59:52Z] NOC probe: ping=reachable, open_ports=[], ports=(...)
  - [2026-12-18T12:59:52Z] Port drift check clean against baseline [135, 139, 445]
  - [2026-12-18T13:00:01Z] SOC log collection FAILED (windows_4625): wevtutil failed (exit 5): Access is denied.
Possible Explanation: insufficient evidence
Next L1 Action: Re-run ShiftWatch with elevated log-read permissions (Administrator on Windows or sudo/systemd-journal on Kali) and verify collector health.
```

<details>
<summary>Additional non-Admin Windows captures for Action 6 (3 captures)</summary>

![Action 6 Capture 1](images/Screenshot%202026-12-17%20192011.png)
![Action 6 Capture 2](images/Screenshot%202026-12-17%20192205.png)
![Action 6 Capture 3](images/Screenshot%202026-12-17%20192502.png)

</details>

**What This Proves:** Broken log-collection permissions are surfaced immediately as a blind spot rather than silently masquerading as a clean security bill.

---

### Action 7 — Config Integrity Tamper Alert (`TAMPER_DETECTED`)

Editing `baseline.json` (on Windows) or `maintenance.json` (on Kali) without re-signing `.hashes.json` triggers a startup SHA-256 mismatch (`TAMPER_DETECTED`) showing both expected and actual digest prefixes.

![Action 7 Windows Baseline Tamper Detected](images/Screenshot%202026-12-18%20190159.png)
![Action 7 Kali Maintenance Tamper Detected](images/Screenshot%202026-12-18%20192306.png)

```text
=== Port Drift & Maintenance Check (2026-12-18T13:31:39Z) ===
Target         : 127.0.0.1
Config SHA-256 : TAMPER_DETECTED
  - CONFIG TAMPER DETECTED for baseline.json: expected ab00fe36536a..., got a00705c41ace...

=== Port Drift & Maintenance Check (2026-12-18T13:52:54Z) ===
Target         : 192.168.12.128
Config SHA-256 : TAMPER_DETECTED
  - CONFIG TAMPER DETECTED for maintenance.json: expected a41ad0357536 ..., got b4088c72eb6b ...
Drift Status   : unapproved_drift
  - [HIGH-RISK] TCP 8080: HTTP-Alt (common rogue web proxy or admin console)
```

<details>
<summary>Companion tamper captures for Action 7 (2 captures)</summary>

![Notepad Edit to baseline.json](images/Screenshot%202026-12-18%20190130.png)
![Zoomed maintenance.json Tamper Alert](images/Screenshot%202026-12-18%20192303.png)

</details>

**What This Proves:** Attackers or unauthorized users cannot silently whitelist a rogue port or fake maintenance window without breaking the `.hashes.json` SHA-256 manifest.

---

### Action 8 — Post-Cleanup Drift, Background Monitor & Shift Handover

Stopping the temporary `8080` service returns `TCP 8080` to `CLOSED / Connection Refused (TCP RST)` and confirms `Port drift check clean against baseline [135, 139, 445]`, while the background monitor (`bg-all`) writes structured entries into `reports/shift_handover.md` alongside `reports/compliance_evidence.json` + `.sha256`.

![Action 8 Post-Cleanup Port Drift Clean](images/Screenshot%202026-12-18%20193042.png)
![Action 8 Live Shift Handover Digest](images/Screenshot%202026-12-18%20193125.png)

```markdown
## Shift Check — 2026-12-18T14:00:16Z (Target: `192.168.12.128`, Mode: `bg-all`)
### Group #1: `192.168.12.128` (`2026-12-18T14:00:16Z` .. `2026-12-18T14:00:16Z`)
- **Possible Explanation:** `security signal`
- **Observed Evidence:**
  - [2026-12-18T14:00:16Z] NOC probe: ping=reachable, open_ports=[135, 139, 445], ports=(23:CLOSED / Connection Refused (TCP RST), 135:OPEN, 139:OPEN, 445:OPEN, 3389:CLOSED / Connection Refused (TCP RST))
  - [2026-12-18T14:00:16Z] Port drift check clean against baseline [135, 139, 445]
  - [2026-12-18T14:00:16Z] SOC threshold reached (linux_ssh / fast_brute_force): ...
- **Next L1 Action:** Inspect source IP(s), target username(s), and local listening processes (netstat/ss), and confirm with the host owner before blocking or isolating.
```

<details>
<summary>Additional post-cleanup captures for Action 8 (2 captures)</summary>

![Post-Cleanup Capture 1](images/Screenshot%202026-12-17%20191633.png)
![Post-Cleanup Capture 2](images/Screenshot%202026-12-18%20191514.png)

</details>

**What This Proves:** Incoming shift analysts receive an auditable Markdown handover and SHA-256-verified JSON evidence (`reports/compliance_evidence.json.sha256`: `e8aca0d1f2971daa36ce6bfa43d284b1f4752a829b15d9b3bb0aba58154dfc03`).

---

## Correlation Decision Matrix & Compliance Mapping

| Observed Signal | `possible_explanation` | MITRE ATT&CK | ISO 27001:2022 | SOC 2 |
|---|---|---|---|---|
| Host unreachable / DNS failure + no security signals | `availability issue` | — | — | — |
| New open port inside active UTC `maintenance.json` window | `planned change` | — | `A.8.32` | `CC8.1` |
| Failed-logon threshold (`4625` / SSH `>=3/2m` or `>=10/60m`) | `security signal` | `T1110` | `A.8.16` | `CC7.2` |
| Unapproved open port outside maintenance (`23, 445, 3389, 8080`) | `security signal` | `T1046` | `A.8.9`, `A.8.32` | `CC7.1`, `CC8.1` |
| Network outage + security signal in same UTC window | `mixed signals` | *(inherits signal)* | *(inherits signal)* | *(inherits signal)* |
| Log or config collection failed (`Access is denied`, missing manifest) | `insufficient evidence` | — | — | — |

---

## Verification & Tests

Run the full Python `unittest` suite (mocking subprocesses, sockets, and temporary directories so tests run deterministically offline):

```bash
python -m unittest discover -s tests -v
```

**Latest verified run:** `Ran 37 tests in 0.182s — OK` (`python3 -m unittest discover -s tests -v` on Linux).

Test coverage highlights:
- **5 synthetic correlation scenarios (`tests/test_correlator.py`):** unreachable host (`availability issue`), maintenance port (`planned change`), brute-force alert (`security signal`), outage + auth alert (`mixed signals`), and failed log collection (`insufficient evidence`), plus UTC window separation and remote SOC scoping.
- **NOC & SOC collectors (`tests/test_noc_soc_checks.py`):** UTC ISO 8601 normalization, DNS vs. ping separation, TCP `OPEN` / `CLOSED (TCP RST)` / `FILTERED` states, Windows `4625` XML + SubStatus extraction, Kali `journalctl -u ssh` lookback filtering, and fast/low-and-slow thresholds.
- **Drift & integrity (`tests/test_drift_watcher.py`):** baseline matching, high-risk port alerts, UTC maintenance bounds, and `.hashes.json` tamper detection.
- **Reporting, CLI & background daemon (`tests/test_shiftwatch_e2e.py`):** compliance mappings, `.sha256` checksum verification, `BackgroundMonitor` thread lifecycle & cooldown deduplication, and interactive menu `[0]`–`[9]` dispatch.

---

## Known Limitations & Production Roadmap

ShiftWatch is intentionally scoped to 5 standard-library Python modules for L1 learning. Real-world enterprise deployments require the following upgrades:

| Area | Home-Lab Design | Production Roadmap |
|---|---|---|
| **Log Collection & Transport** | Queries local `wevtutil.exe` / `journalctl` on the same host. | Forward logs over mutual TLS to a central SIEM (**Sysmon + Winlogbeat / Wazuh Agent -> OpenSearch or Splunk**) so endpoint compromise cannot hide local logs. |
| **Handover & Evidence Storage** | Writes local `reports/shift_handover.md` and `reports/compliance_evidence.json` + `.sha256`. | Push incidents via ITSM APIs (**ServiceNow / Jira**) and archive evidence into immutable WORM storage (**S3 Object Lock**). |
| **Detection Thresholds** | Static `>=3/2m` & `>=10/60m` thresholds and TCP connect probes. | Correlate `4625` bursts with subsequent `4624` successful logons and `4740` lockouts; tune per-asset baselines and false-positive allowlists. |

### Lessons Learned During Live 2-VM Testing

The initial live test screenshots above (captured on `2026-12-17` and `2026-12-18`) uncovered three real-world SOC tuning issues that were subsequently addressed in code:

1. **Cross-host SOC log scoping:** Earlier runs probing a remote IP (`192.168.12.128` from Kali or `192.168.12.129` from Windows) attached the *probe machine's own* local `linux_ssh` / `windows_4625` logs to the remote target. `run_soc_checks()` now checks `is_local_target()` and marks remote targets as `not_collected_remote` so local auth logs never taint remote verdicts.
2. **Auth-log lookback filtering:** Without a `--since` / `TimeCreated` lookback filter, `2026-12-15` lab test failures replayed as fresh `fast_brute_force` alerts days later. Collectors now enforce a `max(60, window_minutes)` lookback window.
3. **Background `bg-all` handover deduplication:** Writing every 30-second cycle unconditionally caused repeated identical entries in `reports/shift_handover.md`. `BackgroundMonitor` now deduplicates identical verdict fingerprints within a configurable cooldown (`--cooldown 15` minutes by default).

---

## Repository Layout & Disclaimer

```text
shiftwatch-soc-noc/
|-- .github/
|   `-- workflows/
|       `-- tests.yml                # Cross-platform CI (Ubuntu + Windows unittest matrix)
|-- noc_soc_checks.py                # Module 1: Ping, DNS, TCP state, Event 4625 & SSH collectors
|-- drift_watcher.py                 # Module 2: Port drift, UTC maintenance & SHA-256 tamper guard
|-- correlator.py                    # Module 3: Deterministic UTC-window correlation engine
|-- report_builder.py                # Module 4: Triage cards, shift_handover.md & compliance JSON/.sha256
|-- shiftwatch.py                    # Module 5: Interactive [0-9] CMD console, BG daemon & CLI runner
|-- baseline.json                    # Approved open ports per host (default: 135, 139, 445)
|-- maintenance.json                 # Approved UTC change windows
|-- .hashes.json                     # SHA-256 integrity manifest for config files
|-- .gitignore
|-- LICENSE                          # MIT License
|-- images/                          # Architecture diagram & 30 live Windows 11 / Kali Linux screenshots
|-- reports/
|   |-- shift_handover.md            # 8-hour rotational shift handover digest
|   |-- compliance_evidence.json     # MITRE / ISO 27001:2022 / SOC 2 evidence records
|   `-- compliance_evidence.json.sha256
|-- tests/
|   |-- test_noc_soc_checks.py
|   |-- test_drift_watcher.py
|   |-- test_correlator.py
|   `-- test_shiftwatch_e2e.py
`-- README.md
```

**License & Authorized Lab Disclaimer:** Released under the [MIT License](LICENSE). ShiftWatch SOC/NOC is designed strictly for authorized home-lab environments, defensive monitoring practice, and L1 SOC/NOC analyst interview preparation. Only probe hosts and networks you own or have explicit permission to test.

---

## Author & AI-Assisted Development
Designed, directed, verified, and tested in a Windows 11 + Kali Linux lab by **Bodheswaran S**.
Architecture reviews, scaffolding, and documentation drafts were assisted by AI tools (**Gemini** and **Google Antigravity**), with all code, rules, unit tests, and live VM outputs reviewed and validated manually.
