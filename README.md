<div align="center">

# LogShield: Automated SIEM & Incident Response Simulation Suite

**A beginner-friendly, end-to-end pipeline that turns noisy web access logs into actionable security alerts — without drowning analysts in false positives.**

<br/>

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![License](https://img.shields.io/badge/License-Educational-8B5CF6?style=for-the-badge)](.)
[![SIEM](https://img.shields.io/badge/Mode-Simulation-10B981?style=for-the-badge)](.)

*Parse · Correlate · Alert · Visualize · Simulate*

</div>

---

## Table of Contents

1. [Introduction](#introduction)
2. [What LogShield Does](#what-logshield-does)
3. [Technical Architecture](#technical-architecture)
4. [Project Structure](#project-structure)
5. [Detection Logic](#detection-logic)
6. [Prerequisites & Installation](#prerequisites--installation)
7. [Configuration](#configuration)
8. [How to Run the Demo (Evaluator Guide)](#how-to-run-the-demo-evaluator-guide)
9. [Expected Outcomes](#expected-outcomes)
10. [Security & Ethics Notice](#security--ethics-notice)

---

## Introduction

Modern security teams rely on **SIEM** (Security Information and Event Management) platforms to ingest millions of events per day from firewalls, endpoints, identity systems, and **web server access logs**. The goal is simple: detect attacks early and coordinate **incident response**.

In practice, analysts face a growing crisis: **alert fatigue**.

| Symptom | Impact |
|--------|--------|
| Thousands of low-fidelity alerts per shift | Critical signals are missed |
| Repetitive 404 scans and auth failures | Time wasted on noise |
| Alert channels (email, chat) flooded | Real breaches blend into the background |
| Burnout and slower mean-time-to-respond | Organizational risk increases |

**LogShield** is a deliberately small, transparent simulation of a real SOC workflow. It does not replace enterprise SIEM tooling — it **models** how raw Apache/Nginx combined logs flow through parsing, threshold-based correlation, multi-channel alerting, and live visualization so evaluators can see *why* good detection rules matter.

> **Design philosophy:** Procedural Python, shared regex parsers, one canonical log file (`mock_access.log`), and clear separation between *data generation*, *detection*, and *visualization*.

---

## What LogShield Does

| Component | Role | Output |
|-----------|------|--------|
| `mock_access.log` | Central event store (simulated web server) | Apache combined log lines |
| `attacker.py` | Red-team simulator | Appends malicious probe lines in real time |
| `detector.py` | Detection & response engine | Terminal alerts + Discord webhook |
| `dashboard.py` | Analyst console (Streamlit) | KPIs, bar chart, security log table |

Together they demonstrate a complete loop:

**Simulate attack → Write logs → Detect & alert → Visualize live**

---

## Technical Architecture

LogShield uses a **file-based event bus**: every component reads or writes the same log file. This mirrors how many small teams start (log tailing + scripts) before adopting Kafka, Elasticsearch, or a commercial SIEM.

### Data-flow diagram

```mermaid
flowchart LR
    subgraph GENERATE["🔴 Attack Simulation"]
        A["attacker.py"]
    end

    subgraph STORE["📁 Event Store"]
        L[("mock_access.log<br/>Apache Combined Format")]
    end

    subgraph DETECT["🟡 Detection & IR"]
        D["detector.py<br/>regex parse · threshold · alert"]
        W["Discord Webhook<br/>Incident Notification"]
    end

    subgraph VISUALIZE["🟢 SOC Dashboard"]
        S["dashboard.py<br/>Pandas · Streamlit · auto-refresh"]
    end

    A -->|"append + 1s delay"| L
    L -->|"read line-by-line"| D
    D -->|"POST json content"| W
    L -->|"reload every 3s"| S

    style A fill:#7f1d1d,stroke:#fca5a5,color:#fff
    style L fill:#1e3a5f,stroke:#93c5fd,color:#fff
    style D fill:#713f12,stroke:#fcd34d,color:#fff
    style S fill:#14532d,stroke:#86efac,color:#fff
    style W fill:#4c1d95,stroke:#c4b5fd,color:#fff
```

### Processing pipeline (per log line)

```mermaid
sequenceDiagram
    participant Attacker as attacker.py
    participant Log as mock_access.log
    participant Detector as detector.py
    participant Discord as Discord Webhook
    participant UI as dashboard.py

    Attacker->>Log: append GET /wp-login.php (401)
    Note over Log: Line persisted in combined format

  loop Every 3 seconds
        UI->>Log: read all lines
        UI->>UI: parse → DataFrame → metrics/chart
    end

    Detector->>Log: read all lines
    Detector->>Detector: count 401/404 per IP
    alt failures > 3 for one IP
        Detector->>Detector: print red terminal alert
        Detector->>Discord: POST {"content": "..."}
    end
```

### Log format contract

All tools share this **Apache combined log** pattern (parsed via regex):

```text
<IP> - - [<timestamp>] "GET <path> HTTP/1.1" <status> <bytes> "-" "<user-agent>"
```

**Example (malicious probe):**

```text
10.0.0.99 - - [05/Jun/2026:11:39:10 +0000] "GET /wp-login.php HTTP/1.1" 401 172 "-" "LogShield-Attacker/1.0"
```

Extracted fields: `ip`, `timestamp`, `url`, `status`.

---

## Project Structure

```text
log-shield/
├── mock_access.log      # Simulated web server access log (seed + live append)
├── attacker.py          # Red-team: appends 5 malicious lines (10.0.0.99)
├── detector.py          # Blue-team: threshold alerts + Discord webhook
├── dashboard.py         # Streamlit SOC dashboard (live refresh)
├── 1.cursorrules        # Project coding guidelines
└── README.md            # You are here
```

---

## Detection Logic

LogShield implements a **minimal but realistic** correlation rule set:

| Rule | Value | Rationale |
|------|-------|-----------|
| Suspicious HTTP codes | `401`, `404` | Auth failures & path enumeration |
| Threshold | **> 3** failures per IP | Reduces noise from single typos |
| Alert channels | Terminal (ANSI red) + Discord | Simulates tier-1 notify |
| Dashboard refresh | Every **3 seconds** | Near-real-time analyst view |

**Pre-seeded threat actor in mock data:** `192.168.1.99` (5 failures on `/admin.php`, `/wp-admin`, `/config.bak`, etc.)

**Live simulation actor:** `10.0.0.99` (injected by `attacker.py`)

---

## Prerequisites & Installation

### System requirements

- **Python 3.10+** (3.12 recommended)
- **Windows, macOS, or Linux**
- **Two terminal windows** (three for the full live demo)
- Optional: **Discord server** with an Incoming Webhook for chat alerts

### 1. Clone or open the project

```powershell
cd "C:\Users\<YOU>\OneDrive\Desktop\log-shield"
```

### 2. Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

> If script execution is blocked, run once:  
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Python dependencies

```powershell
pip install --upgrade pip
pip install requests streamlit pandas
```

| Package | Used by |
|---------|---------|
| `requests` | `detector.py` (Discord webhook) |
| `streamlit` | `dashboard.py` |
| `pandas` | `dashboard.py` (DataFrame analytics) |

---

## Configuration

### Discord webhook (optional but recommended for demo)

1. In Discord: **Server Settings → Integrations → Webhooks → New Webhook**
2. Copy the webhook URL
3. Open `detector.py` and set the constant at the top:

```python
WEBHOOK_URL = "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"
```

4. Discord expects payload key **`content`** (already configured in `detector.py`)

> **Never commit real webhook URLs to public repositories.** Rotate the webhook if exposed.

### Tunable detection settings (`detector.py` / `dashboard.py`)

```python
FAILED_THRESHOLD = 3   # Alert when IP has MORE than 3 failures (i.e., 4+)
FAILED_STATUSES = {"401", "404"}
```

---

## How to Run the Demo (Evaluator Guide)

Follow these steps **in order** for a 5-minute live SOC simulation. Total wall-clock time: ~2 minutes including attacker delays.

### Overview

| Step | Terminal | Command | What the evaluator should see |
|------|----------|---------|-------------------------------|
| 0 | — | Install deps | Environment ready |
| 1 | **Terminal A** | Start dashboard | Browser KPIs + chart + table |
| 2 | **Terminal B** | Run attacker | 5 lines appended over ~4 seconds |
| 3 | **Terminal C** | Run detector | Red alert + Discord message |

---

### Step 0 — One-time setup

```powershell
cd log-shield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install requests streamlit pandas
```

Configure `WEBHOOK_URL` in `detector.py` if Discord notifications are required.

---

### Step 1 — Start the SOC dashboard (Terminal A)

```powershell
streamlit run dashboard.py
```

- Browser opens automatically (default: `http://localhost:8501`)
- Note baseline metrics:
  - **Total Requests** (~43+ from seed data)
  - **Total Alerts** (IPs over threshold, e.g. `192.168.1.99`)
  - **Unique IPs Mocked**
- Leave this terminal **running** — the page auto-refreshes every **3 seconds**

---

### Step 2 — Simulate a live attack (Terminal B)

Open a **second** terminal, activate the venv, then run:

```powershell
python attacker.py
```

**Expected terminal output:**

```text
[1/5] Attack sent: 10.0.0.99 -> /wp-login.php (HTTP 401)
[2/5] Attack sent: 10.0.0.99 -> /phpmyadmin (HTTP 404)
...
[5/5] Attack sent: 10.0.0.99 -> /phpmyadmin (HTTP 404)
```

**Switch to the dashboard (Terminal A / browser):**

- Within ~3–6 seconds, **Total Requests** increases by 5
- **Top 5 Attacking IP Addresses** bar chart should highlight **`10.0.0.99`**
- **Raw Security Logs** table shows new `401` / `404` rows

---

### Step 3 — Run detection & incident response (Terminal C)

```powershell
python detector.py
```

**Expected terminal output (ANSI red alert):**

```text
============================================================
  SECURITY ALERT - SUSPICIOUS ACTIVITY DETECTED
============================================================
  Offender IP:     10.0.0.99
  Failed attempts: 5 (401/404)
  Targets:
    - [timestamp] /wp-login.php -> HTTP 401
    ...
============================================================

Alert sent to webhook successfully.
```

**Discord channel:** A message with the same summary should appear if `WEBHOOK_URL` is valid.

---

### Step 4 — Re-run for repeatable evaluation (optional)

| Action | Command |
|--------|---------|
| Inject another attack wave | `python attacker.py` |
| Re-scan all logs | `python detector.py` |
| Reset log to seed only | Restore `mock_access.log` from version control or delete appended lines |

> Each `attacker.py` run adds **5 more** lines. Threshold alerts will fire again for `10.0.0.99` (cumulative failures increase).

---

## Expected Outcomes

After completing the demo, an evaluator should be able to confirm:

- [ ] **Parsing works** — IP, timestamp, URL, and status are extracted from combined logs
- [ ] **Correlation works** — Only IPs with **> 3** failed attempts trigger alerts
- [ ] **Multi-channel IR works** — Terminal + Discord receive the same incident summary
- [ ] **Live telemetry works** — Dashboard updates without manual refresh
- [ ] **Red/Blue loop works** — `attacker.py` → `mock_access.log` → `detector.py` / `dashboard.py`

### Known seed-data offenders (before running attacker)

| IP | Behavior | Failures |
|----|----------|----------|
| `192.168.1.99` | Admin/backup probing | 5 |
| `10.0.0.99` | Added by `attacker.py` | 5 per run |

---

## Security & Ethics Notice

LogShield is an **educational simulation** for local learning and demonstrations.

- Do **not** point `attacker.py` at real systems or networks you do not own.
- Do **not** publish Discord webhook URLs or commit them to public Git hosts.
- The mock log contains **RFC 5737 documentation IPs** and private ranges only.
- This project does not implement blocking, firewall APIs, or production-grade authentication.

---

<div align="center">

**Built for clarity, not complexity — so the signal survives the noise.**

*LogShield · Automated SIEM & Incident Response Simulation Suite*

</div>
