# VulnX — Vulnerability Assessment and Management System

**VulnX** is a full-stack cybersecurity web application built with **Python**, **Flask**, **SQLite**, and **Nmap** for authorized network asset management, conservative TCP port and service discovery, version-based CVE mapping, CVSS risk classification, prioritized security recommendations, historical scan comparison, and structured reporting.

Developed as a university Computer Science group project, VulnX demonstrates defensive security engineering practices including authentication, CSRF protection, role/ownership authorization, input validation, audit logging, and automated testing.

---

## Table of Contents

1. [Project Objectives](#project-objectives)
2. [Implemented Features](#implemented-features)
3. [Technology Stack](#technology-stack)
4. [System Architecture](#system-architecture)
5. [Project Folder Structure](#project-folder-structure)
6. [Windows Installation & Setup](#windows-installation--setup)
7. [Configuring Nmap & Running VulnX](#configuring-nmap--running-vulnx)
8. [Major Modules & Application Routes](#major-modules--application-routes)
9. [Database Schema & Relationships](#database-schema--relationships)
10. [Running the Pytest Test Suite](#running-the-pytest-test-suite)
11. [Security Limitations & Authorized-Use Disclaimer](#security-limitations--authorized-use-disclaimer)

---

## Project Objectives

- Provide a centralized, authenticated web workspace for tracking authorized network assets and security assessments.
- Integrate **Nmap** safely via `python-nmap` using strictly non-destructive TCP connect and lightweight version-detection profiles.
- Map discovered open services and version banners to **Potential Vulnerabilities (CVEs)** using NVD API 2.0 with an automatic offline fallback.
- Classify risk objectively using standard **CVSS base score bands** without fabricating scores when CVSS data is unavailable.
- Generate actionable, prioritized **Security Recommendations** directly from stored assessment findings.
- Enable **Assessment History** auditing, **Side-by-Side Scan Comparison**, **CSV/JSON/Printable Reporting**, and **Live Dashboard Analytics** backed by SQLite.

---

## Implemented Features

1. **Authentication & Session Security** — Registration with Werkzeug password hashing, Flask-Login authentication (`session_protection = "strong"`), `POST`-only CSRF-protected logout, open-redirect validation, and per-asset ownership/admin enforcement.
2. **Network Asset Management** — Full CRUD for assets (`Server`, `Workstation`, `Router`, `Database`, `Other`) across environments (`Production`, `Development`, `Testing`, `Lab`) with strict IPv4/IPv6 and RFC 1123 hostname validation, live statistics, search/filters, and explicit authorization confirmation.
3. **Authorized Nmap Network Assessments** — Predefined conservative TCP scan profiles (`quick` and `standard`, using `-sT -sV --version-light -T3 -Pn` with `sudo=False`), pre-scan authorization and target re-validation, public IP/external domain blocking, raw argument rejection, progress indicator, and graceful error persistence.
4. **Port & Service Discovery** — Stores and displays port numbers, protocols, states (`open`, `closed`, `filtered`), service names, products, versions, and extra version banners.
5. **Vulnerability Assessment & CVE Mapping** — Automatically analyzes open services on completed scans using NVD REST API 2.0 (with configurable timeout and optional API key) plus a curated offline CVE catalog fallback. Clearly labels all results as **Potential Vulnerabilities** and supports triage statuses (`Open`, `Under Review`, `Resolved`).
6. **CVSS Risk Classification** — Maps numeric CVSS scores to standard levels (`Critical` 9.0–10.0, `High` 7.0–8.9, `Medium` 4.0–6.9, `Low` 0.1–3.9, `Informational` 0.0, and `Unscored` for missing CVSS), computes active 0–100 asset risk scores, and ranks highest-risk assets.
7. **Security Recommendations** — Generates prioritized remediation guidance (`P1 - Immediate` through `P5 - Informational`, `Review Required`, and `Completed`) solely from persisted findings, with inline status updates.
8. **Assessment History & Scan Comparison** — Filterable chronological timeline (search, asset, status, date range), enriched assessment detail pages, and side-by-side comparison of two assessments of the same asset highlighting new, removed, changed, and unchanged ports, service versions, findings, severity shifts, and risk deltas.
9. **Reports & Export** — Per-assessment and workspace-wide **CSV** (with spreadsheet formula neutralization), **JSON**, and print-ready **HTML / Save-as-PDF** reports.
10. **Live Dashboard Analytics & Persistent Records** — Clickable security KPI cards, assessment activity trend chart (7-day / 4-week), severity distribution donut, asset risk bars, recent assessments, latest findings, SQLite-backed workspace Records CRUD, and an Activity audit trail.

---

## Technology Stack

| Layer | Technology / Package | Verified Version |
| :--- | :--- | :--- |
| **Language** | Python | 3.14.7 |
| **Web Framework** | Flask (Application Factory + Blueprints) | 3.1.3 |
| **ORM & Database** | SQLite, Flask-SQLAlchemy, SQLAlchemy (`PRAGMA foreign_keys=ON`) | 3.1.1 / 2.1.10 |
| **Authentication & Security** | Flask-Login, Werkzeug, session CSRF tokens (`hmac.compare_digest`) | 0.6.3 / 3.1.9 |
| **Network Discovery** | Nmap, `python-nmap` (`from python_nmap import nmap`) | 7.993 / 0.8.3 |
| **CVE Intelligence** | NVD REST API 2.0 (`urllib.request`) + built-in offline CVE catalog | Standard library |
| **Frontend** | Jinja2, Bootstrap 5.3 (dark theme), responsive CSS, vanilla JavaScript | Jinja2 3.1.6 |
| **Testing** | Pytest (isolated in-memory SQLite + mocked Nmap & NVD) | 9.2.0 |

---

## System Architecture

VulnX uses a layered **Flask Application Factory** design that cleanly separates HTTP routing, business logic, and data persistence:

```text
Browser (Jinja2 + Dark CSS + Vanilla JS)
        │  HTTP / JSON + X-CSRFToken
        ▼
Flask App Factory (vulnx/__init__.py)
 ├── Global CSRF Hook (vulnx/security.py)
 ├── Flask-Login Session Guard (vulnx/extensions.py)
 └── 8 Blueprints (vulnx/routes/* & vulnx/record_pages.py)
        │
        ▼
Service Layer (vulnx/services/* & vulnx/dashboard_data.py)
 ├── asset_service.py          (IP/hostname validation, Asset CRUD)
 ├── nmap_service.py           (Conservative python-nmap wrapper)
 ├── assessment_service.py     (Target policy, scan orchestration)
 ├── cve_service.py            (NVD API 2.0 client + offline fallback)
 ├── vulnerability_service.py  (Finding mapping, triage, ownership)
 ├── risk_service.py           (CVSS bands, active asset risk scoring)
 ├── recommendation_service.py (Prioritized remediation plans)
 ├── history_service.py        (History filters, side-by-side diff)
 ├── report_service.py         (CSV, JSON & printable report builders)
 └── record_service.py         (Workspace Records CRUD)
        │
        ▼
SQLAlchemy Models (vulnx/models/*) ──► SQLite (instance/vulnx.db)
```

---

## Project Folder Structure

```text
VulnX/
├── app.py                                # Entry point calling create_app()
├── config.py                             # Environment-based configuration
├── requirements.txt                      # Runtime Python dependencies
├── requirements-dev.txt                  # Runtime + pytest dependencies
├── README.md                             # Project documentation
├── .gitignore                            # Excludes .venv, instance/, *.db, .env, caches
├── instance/                             # Local runtime SQLite DB & backups (gitignored)
├── vulnx/
│   ├── __init__.py                       # Application factory, CLI init-db, dashboard routes
│   ├── extensions.py                     # SQLAlchemy, LoginManager, SQLite FK pragma
│   ├── security.py                       # Session CSRF tokens & safe redirect validation
│   ├── dashboard_data.py                 # Live SQLite security analytics queries
│   ├── record_pages.py                   # Protected workspace Records blueprint
│   ├── models/
│   │   ├── __init__.py                   # Exports all 7 ORM models
│   │   ├── user.py                       # User model (users)
│   │   ├── record.py                     # Workspace Record model (records)
│   │   ├── activity.py                   # Audit trail Activity model (activities)
│   │   ├── asset.py                      # Network Asset model (assets)
│   │   ├── assessment.py                 # Assessment run model (assessments)
│   │   ├── port_result.py                # Discovered Port/Service model (port_results)
│   │   └── vulnerability.py              # Potential Vulnerability model (vulnerability_findings)
│   ├── routes/
│   │   ├── auth.py                       # /login, /register, /logout, /forgot-password
│   │   ├── assets.py                     # /assets & /api/assets*
│   │   ├── assessments.py                # /assessments, /assessments/<id> & /api/assessments*
│   │   ├── findings.py                   # /findings, /api/findings*, /api/assessments/<id>/analyze
│   │   ├── risk.py                       # /risk, /api/risk/overview, /api/risk/recommendations
│   │   ├── history.py                    # /history, /history/compare & /api/history*
│   │   └── reports.py                    # /reports & CSV/JSON/Print export routes
│   ├── services/                         # Modular business-logic services (10 modules)
│   ├── templates/                        # Jinja2 templates (auth, assets, assessments, findings,
│   │                                     # risk, history, reports, records, partials, home, base)
│   └── static/
│       ├── css/                          # main, dashboard, records, assets, assessments,
│       │                                 # findings, risk, history, reports
│       └── js/                           # auth, dashboard, records, assets, assessments,
│                                         # findings, risk, history, compare
└── tests/                                # 14 pytest modules + conftest.py (109 tests)
```

---

## Windows Installation & Setup

### Prerequisites

- **Windows 11** (or Windows 10) with **PowerShell**
- **Python 3.11+** (project verified on Python **3.14.7**)
- **Nmap** installed locally (project verified with Nmap **7.993** at `D:\Tools\Nmap\nmap.exe`)

### Using the Existing Virtual Environment (`.venv`)

If `.venv` already exists in the project folder, run all Python commands directly through it:

```powershell
# Verify Python version inside .venv
.\.venv\Scripts\python.exe --version

# Install or sync runtime + test dependencies if needed
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# Safely create any missing SQLite tables (never drops existing data)
.\.venv\Scripts\python.exe -m flask --app app init-db
```

### Fresh Setup (After Cloning on a New Machine)

```powershell
git clone https://github.com/zainab1607/VulnX.git
cd VulnX
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m flask --app app init-db
```

---

## Configuring Nmap & Running VulnX

### Environment Variables (`config.py`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SECRET_KEY` | Random per startup | Signs Flask sessions & CSRF tokens (set a fixed secret so logins persist across restarts) |
| `DATABASE_URL` | `sqlite:///vulnx.db` | SQLAlchemy URI (defaults to `instance/vulnx.db`) |
| `NMAP_PATH` | `D:\Tools\Nmap\nmap.exe` | Full path to your local `nmap.exe` executable |
| `SCAN_TIMEOUT` | `120` | Maximum scan duration in seconds |
| `ALLOWED_SCAN_TARGETS` | *(empty)* | Optional comma-separated extra authorized lab hosts beyond localhost/private subnets |
| `NVD_ENABLED` | `true` | Enables live NVD API 2.0 lookups (`false` uses the offline CVE catalog immediately) |
| `NVD_API_KEY` | *(empty)* | Optional NVD API key for higher rate limits |
| `NVD_TIMEOUT` | `6` | HTTP timeout (seconds) for NVD API calls |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` only when serving behind HTTPS |

### Verify the Python-Nmap Connection

```powershell
.\.venv\Scripts\python.exe -c "from python_nmap import nmap; s = nmap.PortScanner(nmap_search_path=(r'D:\Tools\Nmap\nmap.exe', 'nmap')); print('Nmap version:', s.nmap_version())"
```

### Start the Flask Application

```powershell
$env:SECRET_KEY = "change-this-to-a-strong-local-secret"
$env:NMAP_PATH = "D:\Tools\Nmap\nmap.exe"
# Optional for guaranteed fast offline viva demos:
# $env:NVD_ENABLED = "false"

.\.venv\Scripts\python.exe app.py
```

Open **`http://127.0.0.1:5000`** in your browser.

### Safe Localhost Walkthrough (for Demos & Viva)

1. Navigate to `/register` to create an account, then sign in at `/login`.
2. Open **Assets** (`/assets`), click **Add asset**, enter `127.0.0.1` (`Server`, `Lab`), check **Authorization confirmation**, and save.
3. Open **Assessments** (`/assessments`), select the authorized localhost asset, choose **Quick Service Check (Common TCP Ports)**, and click **Start Assessment**.
4. Open **Details** (`/assessments/<id>`) to inspect discovered localhost TCP ports/services, mapped **Potential Vulnerabilities**, CVSS risk classification, and security recommendations.
5. Explore **Findings** (`/findings`), **Risk Overview** (`/risk`), **History** (`/history`), **Scan Comparison** (`/history/compare`), and **Reports & Export** (`/reports`).

---

## Major Modules & Application Routes

All workspace routes require Flask-Login authentication (unauthenticated browser requests redirect to `/login`; unauthenticated `/api/*` requests return `401`). All `POST`, `PUT`, `PATCH`, and `DELETE` requests require a valid CSRF token (`csrf_token` form field or `X-CSRFToken` header).

### Web Pages (HTML)

| Module | Route | Methods | Access | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Dashboard** | `/` | `GET` | Public preview / Live when signed in | Security analytics dashboard, charts, recent scans, findings, records & activity |
| **Authentication** | `/register`, `/login`, `/forgot-password` | `GET`, `POST` | Public | Account creation, sign-in, and local recovery notice |
| **Authentication** | `/logout` | `POST` | Authenticated | CSRF-protected logout with Activity logging |
| **Assets** | `/assets` | `GET` | Authenticated | Network asset inventory, stats cards, Add/View/Edit/Delete modals |
| **Assessments** | `/assessments` | `GET` | Authenticated | Authorized Nmap launcher, latest port results & scan history |
| **Assessment Detail** | `/assessments/<id>` | `GET` | Owner / Admin | Full scan report: ports, potential CVEs, risk summary, recommendations & exports |
| **Findings** | `/findings` | `GET` | Authenticated | Potential vulnerability triage table, filters & detail modal |
| **Risk Overview** | `/risk` | `GET` | Authenticated | CVSS severity summary, distribution donut, asset ranking & recommendations |
| **History** | `/history` | `GET` | Authenticated | Filterable assessment history table and chronological timeline |
| **Scan Comparison** | `/history/compare` | `GET` | Authenticated | Side-by-side comparison of two scans of the same asset |
| **Reports** | `/reports` | `GET` | Authenticated | Per-assessment and workspace CSV, JSON & printable report hub |
| **Printable Reports** | `/reports/assessment/<id>/print`, `/reports/workspace/print` | `GET` | Owner / Admin | Print / Save-as-PDF formatted security reports |
| **Records** | `/records` | `GET` | Authenticated | Persistent workspace records CRUD interface |

### JSON & File Export Endpoints

| Module | Endpoint | Methods | Access | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Dashboard API** | `/api/dashboard/analytics` | `GET` | Authenticated | Live JSON analytics payload for dashboard refresh |
| **Assets API** | `/api/assets`, `/api/assets/<id>` | `GET`, `POST`, `PUT`, `DELETE` | Owner / Admin | Asset CRUD and live inventory stats |
| **Assessments API** | `/api/assessments`, `/api/assessments/<id>` | `GET`, `POST` | Owner / Admin | Start authorized Nmap scan and retrieve results |
| **CVE Analysis API** | `/api/assessments/<id>/analyze` | `POST` | Owner / Admin | Re-run version-based CVE mapping on a completed scan |
| **Findings API** | `/api/findings`, `/api/findings/<id>` | `GET` | Owner / Admin | Filter and inspect potential vulnerabilities |
| **Findings Triage** | `/api/findings/<id>/status` | `PATCH`, `PUT` | Owner / Admin | Update status (`Open`, `Under Review`, `Resolved`) |
| **Risk API** | `/api/risk/overview`, `/api/risk/recommendations` | `GET` | Authenticated | Live CVSS risk posture and filtered recommendations |
| **History API** | `/api/history`, `/api/history/compare` | `GET` | Owner / Admin | Filtered history list and structured two-scan diff JSON |
| **Export Downloads** | `/reports/assessment/<id>/export.csv`, `export.json` | `GET` | Owner / Admin | Download single-assessment CSV or JSON report |
| **Workspace Exports** | `/reports/workspace/export.csv`, `export.json` | `GET` | Authenticated | Download consolidated workspace CSV or JSON report |
| **Records API** | `/api/records`, `/api/records/<id>` | `GET`, `POST`, `PUT`, `DELETE` | Authenticated (edit/delete: Owner / Admin) | Persistent workspace Records CRUD |

---

## Database Schema & Relationships

SQLite enforces referential integrity on every connection via `PRAGMA foreign_keys=ON` (`vulnx/extensions.py`). All 7 tables reside in `instance/vulnx.db`:

| Table | Primary Key | Foreign Keys | Key Constraints & Purpose |
| :--- | :--- | :--- | :--- |
| **`users`** | `id` | — | `UNIQUE(email)`, `CHECK (role IN ('admin', 'user'))`. Stores user accounts and Werkzeug password hashes. |
| **`records`** | `id` | `user_id → users.id` | `CHECK (severity IN ('Critical', 'High', 'Medium', 'Low'))`, `CHECK (status IN ('Open', 'In Progress', 'Resolved'))`. General workspace security records. |
| **`activities`** | `id` | `user_id → users.id` | Audit log for auth events, asset/record CRUD, scans, CVE analysis, status changes, and report exports. |
| **`assets`** | `id` | `owner_id → users.id` | `CHECK (asset_type IN ('Server', 'Workstation', 'Router', 'Database', 'Other'))`, `CHECK (environment IN ('Production', 'Development', 'Testing', 'Lab'))`, `is_authorized` flag. |
| **`assessments`** | `id` | `asset_id → assets.id` (`ON DELETE CASCADE`), `owner_id → users.id` | `CHECK (status IN ('Pending', 'Running', 'Completed', 'Failed'))`. Stores scan profile, target snapshot, timestamps, and error details. |
| **`port_results`** | `id` | `assessment_id → assessments.id` (`ON DELETE CASCADE`) | Stores discovered TCP port number, protocol, state, service, product, version, and extra info. |
| **`vulnerability_findings`** | `id` | `assessment_id → assessments.id` (`ON DELETE CASCADE`), `asset_id → assets.id` (`ON DELETE CASCADE`), `port_result_id → port_results.id` (`ON DELETE SET NULL`) | `CHECK (severity IN ('Critical', 'High', 'Medium', 'Low'))`, `CHECK (status IN ('Open', 'Under Review', 'Resolved'))`. Stores CVE ID, CVSS score (nullable), description, remediation, and data source. |

### Relationship Summary

- One **User** owns many **Assets**, **Assessments**, **Records**, and **Activities**.
- One **Asset** has many **Assessments** and **VulnerabilityFindings** (deleting an asset cascades cleanly).
- One **Assessment** has many **PortResults** and **VulnerabilityFindings**.
- One **PortResult** may be linked to zero or more **VulnerabilityFindings**.

---

## Running the Pytest Test Suite

All automated tests run against an isolated **in-memory SQLite** database (`sqlite:///:memory:`) with mocked `python-nmap` and NVD HTTP responses, leaving `instance/vulnx.db` untouched.

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Verified Test Coverage (**109 passed, 0 failed**)

- `tests/test_factory.py` & `tests/test_errors.py` — Application factory, blueprint registration, 404 handling.
- `tests/test_account_pages.py` & `tests/test_auth.py` — Registration, password hashing, login/logout, CSRF protection, route guards, open-redirect blocking, environment config.
- `tests/test_records_page.py` & `tests/test_records_crud.py` — Persistent Records CRUD, severity/status validation, ownership, and dashboard visibility.
- `tests/test_assets.py` — Asset CRUD, IPv4/IPv6/hostname validation, malformed/injection rejection, authorization flags, and ownership enforcement.
- `tests/test_assessments.py` — Mocked Nmap execution, safe flag checks, missing binary/timeout errors, public IP blocking, raw flag rejection, and persistence.
- `tests/test_findings.py` — CVSS severity mapping, mocked NVD API 2.0 responses, timeout/HTTP-503 offline fallback, filtering, status updates, and ownership checks.
- `tests/test_risk.py` — Exact CVSS band boundaries, missing/invalid CVSS `Unscored` handling, asset risk ranking, and stored-finding recommendations.
- `tests/test_history.py` — History filters, duration formatting, enriched details, and side-by-side scan comparison diffs.
- `tests/test_dashboard.py` & `tests/test_dashboard_integration.py` — Live dashboard analytics, dynamic recalculation, CSV/JSON/printable exports, and end-to-end pipeline verification.
- `tests/test_static_assets.py` — Local CSS and JS asset serving and MIME types.

---

## Security Limitations & Authorized-Use Disclaimer

### Authorized-Use Disclaimer

VulnX is intended **solely for educational, defensive, and authorized security assessment purposes** on `localhost`, owned private lab networks, or systems for which you have explicit written permission. Unauthorized network scanning may violate institutional policies and applicable laws.

### Known Technical & Security Limitations

- **Version-Based Detection Only (Potential Vulnerabilities):** CVE findings are inferred from service names and version banners. Because operating systems frequently backport security fixes without changing banner version numbers, a CVE match is **not proof that a host is vulnerable**—manual patch and configuration verification is always required.
- **No Exploitation or Intrusive Testing:** VulnX intentionally uses non-destructive TCP connect and lightweight version probes (`-sT -sV --version-light -T3 -Pn`). It does not perform exploit execution, credential brute-forcing, NSE vulnerability scripts, stealth scanning (`-sS`), or firewall evasion.
- **Target Scope Enforcement:** By default, assessments are blocked for public IP addresses and arbitrary external domains unless explicitly allowlisted via `ALLOWED_SCAN_TARGETS` and registered with confirmed authorization.
- **Local Password Recovery:** `/forgot-password` validates email format and displays a local-workspace notice because outbound SMTP email delivery is not configured.
- **NVD API Rate Limits & Offline Behavior:** Public NVD API 2.0 endpoints enforce rate limits without an API key. VulnX applies a short timeout (`NVD_TIMEOUT=6`s) and automatically falls back to its built-in offline CVE catalog when NVD is unreachable, rate-limited, or disabled (`NVD_ENABLED=false`).
- **Session Persistence:** If `SECRET_KEY` is not set in the environment, Flask generates a random key at startup, which invalidates active sessions on server restart.
- **Deployment Scope:** The built-in Flask development server (`app.py`) is suitable for local academic demonstrations only; production deployment requires a WSGI server behind HTTPS with `SESSION_COOKIE_SECURE=true`.
