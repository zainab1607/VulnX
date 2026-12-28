# VulnX — Cybersecurity Vulnerability Assessment System

**VulnX** is a full-stack Flask web application for **authorized network asset management, conservative Nmap port and service discovery, version-based CVE mapping, CVSS risk classification, security recommendations, scan comparison, and structured reporting**.

> **Ethical & Authorized Use Policy:** VulnX is designed strictly for `localhost`, private lab networks, and systems for which the operator holds explicit written permission. It performs conservative, non-destructive TCP port and service version discovery only—no exploitation, payloads, brute-force attacks, or evasion techniques are implemented.

---

## Key Features

- **Authentication & Access Control** — User registration with Werkzeug password hashing, Flask-Login session protection, CSRF protection on all state-changing forms and API endpoints, open-redirect protection, and per-asset ownership/admin authorization.
- **Network Asset Management (`/assets`)** — SQLite-backed CRUD for hosts and devices (`Server`, `Workstation`, `Router`, `Database`, `Other`) across environments (`Production`, `Development`, `Testing`, `Lab`) with strict IPv4/IPv6/RFC 1123 hostname validation and explicit authorization confirmation.
- **Authorized Nmap Assessments (`/assessments`)** — Safe `python-nmap` integration using predefined non-destructive TCP connect and lightweight version-detection profiles (`-sT -sV --version-light -T3 -Pn`, `sudo=False`). Blocks unauthorized assets, public IPs, external domains, and raw scanner flags.
- **Port & Service Discovery (`/assessments/<id>`)** — Stores and displays discovered port numbers, protocols, states, services, products, and version banners.
- **Potential Vulnerability & CVE Mapping (`/findings`)** — Maps discovered open services and version banners to potential CVEs using the NVD REST API 2.0 (with timeouts and graceful offline fallback). Clearly labels all matches as **Potential Vulnerabilities** requiring manual patch verification, with triage statuses (`Open`, `Under Review`, `Resolved`).
- **CVSS Risk Classification & Security Recommendations (`/risk`)** — Classifies findings across standard CVSS bands (`Critical` 9.0–10.0, `High` 7.0–8.9, `Medium` 4.0–6.9, `Low` 0.1–3.9, `Informational` 0.0, and `Unscored` when CVSS is absent without inventing values), computes 0–100 active asset risk scores, and generates prioritized remediation plans.
- **Assessment History & Scan Comparison (`/history`, `/history/compare`)** — Searchable, filterable historical timeline (by asset, status, and date range) plus side-by-side comparison of two assessments of the same asset highlighting new, removed, changed, and unchanged ports, service versions, vulnerabilities, and risk deltas.
- **Reports & Export (`/reports`)** — Downloadable per-assessment and workspace-wide **CSV** (with spreadsheet formula neutralization), **JSON**, and print-ready **HTML / Save-as-PDF** reports.
- **Live Security Dashboard (`/`) & Workspace Records (`/records`)** — Real-time SQLite KPI cards, assessment activity trend chart, severity distribution donut, asset risk bars, recent assessments, latest findings, records CRUD, and audit activity log.

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend** | Python 3.14, Flask 3.1.3 (Application Factory + Blueprints) |
| **Database & ORM** | SQLite, Flask-SQLAlchemy 3.1.1, SQLAlchemy 2.1.10 (`PRAGMA foreign_keys=ON`) |
| **Authentication & Security** | Flask-Login 0.6.3, Werkzeug password hashing, session CSRF tokens |
| **Network Discovery** | Nmap 7.99+, `python-nmap 0.8.3` |
| **CVE Intelligence** | NVD REST API 2.0 (`urllib.request`) + curated offline fallback catalog |
| **Frontend** | Jinja2, Bootstrap 5.3 (dark theme), custom responsive CSS & vanilla JS |
| **Testing** | Pytest 9.2.0 (109 isolated in-memory SQLite tests) |

---

## Architecture Overview

VulnX follows a modular **Flask Application Factory** architecture separating HTTP routes, business logic services, and SQLAlchemy data models:

- **Application Factory** (`vulnx/__init__.py`) initializes extensions, registers 8 blueprints (`auth`, `assets`, `assessments`, `findings`, `risk`, `history`, `reports`, `records_ui`), attaches global CSRF protection, and provides the `flask init-db` CLI command.
- **Models** (`vulnx/models/`) define 7 normalized SQLite tables (`users`, `records`, `activities`, `assets`, `assessments`, `port_results`, `vulnerability_findings`) with foreign keys and `CHECK` constraints.
- **Services** (`vulnx/services/`) encapsulate target validation, safe Nmap execution, NVD/offline CVE mapping, CVSS risk aggregation, recommendation generation, scan diffing, and CSV/JSON report building.
- **Routes** (`vulnx/routes/` & `vulnx/record_pages.py`) expose authenticated HTML pages and JSON APIs enforcing asset ownership and admin permissions.

---

## Project Folder Structure

```text
VulnX/
├── app.py                          # Application entry point
├── config.py                       # Environment-based configuration
├── requirements.txt                # Runtime dependencies
├── requirements-dev.txt            # Development & test dependencies
├── README.md
├── vulnx/
│   ├── __init__.py                 # Flask application factory & dashboard routes
│   ├── extensions.py               # SQLAlchemy, Flask-Login, SQLite FK pragma
│   ├── security.py                 # Session CSRF protection & safe redirects
│   ├── dashboard_data.py           # Live SQLite dashboard analytics queries
│   ├── record_pages.py             # Persistent workspace Records blueprint
│   ├── models/
│   │   ├── user.py                 # User model (Flask-Login + password hashing)
│   │   ├── record.py               # Workspace Record model
│   │   ├── activity.py             # Audit trail Activity model
│   │   ├── asset.py                # Network Asset model
│   │   ├── assessment.py           # Network Assessment run model
│   │   ├── port_result.py          # Discovered TCP Port & Service model
│   │   └── vulnerability.py        # Potential Vulnerability / CVE Finding model
│   ├── routes/
│   │   ├── auth.py                 # Register, login, logout, password recovery
│   │   ├── assets.py               # Asset Management UI & REST API
│   │   ├── assessments.py          # Authorized Nmap assessments UI & API
│   │   ├── findings.py             # Potential Vulnerabilities & CVE triage API
│   │   ├── risk.py                 # Risk Overview & Recommendations API
│   │   ├── history.py              # Assessment History & Scan Comparison
│   │   └── reports.py              # CSV, JSON & Printable report exports
│   ├── services/
│   │   ├── asset_service.py        # Target validation & Asset CRUD
│   │   ├── nmap_service.py         # Conservative python-nmap wrapper
│   │   ├── assessment_service.py   # Authorization policy & scan orchestration
│   │   ├── cve_service.py          # NVD API 2.0 client & offline CVE fallback
│   │   ├── vulnerability_service.py# Finding persistence & ownership checks
│   │   ├── risk_service.py         # CVSS classification & asset risk scoring
│   │   ├── recommendation_service.py # Prioritized remediation generator
│   │   ├── history_service.py      # History filters & side-by-side scan diff
│   │   ├── report_service.py       # CSV/JSON/printable report builders
│   │   └── record_service.py       # Workspace Records CRUD & validation
│   ├── templates/                  # Jinja2 HTML templates & partials
│   └── static/                     # Responsive dark CSS & vanilla JS assets
└── tests/                          # Pytest test suite (109 tests)
```

---

## Installation & Setup

### Prerequisites

- **Python 3.11+** (tested on Python 3.14.7)
- **Nmap** installed locally (e.g., `D:\Tools\Nmap\nmap.exe` on Windows or `nmap` on `PATH`)

### 1. Clone the Repository

```bash
git clone https://github.com/zainab1607/VulnX.git
cd VulnX
```

### 2. Create a Virtual Environment & Install Dependencies

On **Windows (PowerShell)**:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

On **macOS / Linux**:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### 3. Initialize the SQLite Database

Creates any missing tables in `instance/vulnx.db` without deleting existing data:

```powershell
.\.venv\Scripts\python.exe -m flask --app app init-db
```

---

## Configuration

VulnX reads configuration from environment variables (see `config.py`):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECRET_KEY` | Random per startup | Flask session signing key (set a fixed value for persistent logins) |
| `DATABASE_URL` | `sqlite:///vulnx.db` | SQLAlchemy database URI |
| `NMAP_PATH` | `D:\Tools\Nmap\nmap.exe` | Path to the local Nmap executable |
| `SCAN_TIMEOUT` | `120` | Maximum scan timeout in seconds |
| `ALLOWED_SCAN_TARGETS` | *(empty)* | Optional comma-separated extra lab targets allowed for scanning |
| `NVD_ENABLED` | `true` | Enable live NVD API 2.0 enrichment (`false` forces instant offline fallback) |
| `NVD_API_KEY` | *(empty)* | Optional NVD API key for higher request rate limits |
| `NVD_TIMEOUT` | `6` | HTTP timeout in seconds for NVD requests |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` when serving behind HTTPS |

---

## Running VulnX

In PowerShell:

```powershell
$env:SECRET_KEY = "change-this-to-a-long-random-secret"
$env:NMAP_PATH = "D:\Tools\Nmap\nmap.exe"
.\.venv\Scripts\python.exe app.py
```

Then open **`http://127.0.0.1:5000`** in your browser:

1. **Register & Sign In** at `/register` and `/login`.
2. **Add an Authorized Asset** at `/assets` (e.g., `127.0.0.1` in the `Lab` environment) and check **Authorization confirmation**.
3. **Run an Assessment** at `/assessments` using a conservative TCP profile (`Quick Service Check` or `Standard Discovery`).
4. **Triage Potential Vulnerabilities** at `/findings`, review **Risk Overview & Recommendations** at `/risk`, compare scans over time at `/history/compare`, and export **CSV / JSON / Printable Reports** at `/reports`.

---

## Running the Test Suite

All tests run against isolated in-memory SQLite databases and mocked scanner/NVD clients so live data is never modified:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Expected result: **109 passed**.

---

## Screenshots

> Add screenshots of your running local instance to `docs/screenshots/` and link them below for your project presentation:

- **Dashboard Overview** — Live security KPIs, Assessment Activity trend chart, Severity Distribution donut, and Asset Risk bars.
- **Network Assets** — Asset inventory table, authorization badges, and Add/Edit modal.
- **Network Assessments & Detail Report** — Safe Nmap launcher, discovered TCP ports/services, and mapped potential CVEs.
- **Risk Overview & Security Recommendations** — CVSS classification cards, asset risk ranking, and prioritized remediation plans.
- **Assessment History & Scan Comparison** — Chronological timeline and side-by-side port/vulnerability diff view.
- **Printable Security Report** — Print/Save-as-PDF executive summary and findings report.
