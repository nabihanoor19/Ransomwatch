# RansomWatch — File Activity Early Warning System

RansomWatch is a full-stack, real-time ransomware early-detection and file-monitoring system built as a group information security project. It combines a FastAPI backend with a React/Vite frontend and an ML-powered security detection engine.

---

## 👥 Team Contributions

| Member | Role | Deliverables |
|--------|------|-------------|
| **Member A** | Backend & Auth | FastAPI REST API, SQLite/SQLAlchemy models, Argon2id password hashing, JWT RBAC, audit logging |
| **Member B** | Security Engine | Watchdog file monitor, Shannon entropy analysis, canary decoy detection, IsolationForest anomaly detection, rule engine |
| **Member C** | Frontend | React + Vite SPA — 7 pages, JWT auth flow, role-based UI controls, real-time dashboard, all API integrations |
| **Member D** | Simulation, Testing & Documentation | Safe file-activity simulator, simulator integration tests, functional and security testing, evaluation, test documentation, architecture and data-flow diagrams |

---

## 📌 Architecture & Technology Stack

### Backend (Member A)
- **Framework**: FastAPI (Python 3.12)
- **Database & ORM**: SQLite + SQLAlchemy 2.0
- **Data Validation**: Pydantic v2
- **Password Hashing**: `pwdlib` with **Argon2id** (memory-hard, GPU-resistant)
- **Session Tokens**: JWT (PyJWT, HS256), 30-minute expiration
- **Authorization**: Server-side RBAC — `admin` and `operator` roles
- **Audit Logging**: Append-only trail with automatic secret scrubbing (`[REDACTED]`)
- **Tests**: `pytest` + FastAPI `TestClient` (44 test cases, 0 failures)

### Security Engine (Member B)
- **File Monitoring**: `watchdog` Watchdog observer with sandbox boundary validation
- **Entropy Analysis**: Shannon entropy + SHA-256 baseline delta detection
- **Canary Detection**: Decoy file tamper detection with CRITICAL alerts
- **Rule Engine**: Configurable sliding-window heuristics (rapid modification, bulk rename, mass delete, suspicious extensions)
- **Anomaly Detection**: IsolationForest behavioral model with fallback scoring

### Frontend (Member C)
- **Framework**: React 18 + Vite 6
- **HTTP Client**: Axios with Bearer token injection & 401 auto-logout
- **Routing**: React Router v7 with protected and admin-only routes
- **State**: React Context (AuthContext) + localStorage JWT persistence

### Simulation, Testing & Evaluation (Member D)
- **Process Simulation**: Controlled simulation of normal and suspicious file activity inside a designated sandbox
- **Normal Activity**: Simulated file creation and modification
- **Suspicious Activity**: Simulated bulk file activity and suspicious-extension renaming
- **Canary Simulation**: Simulated canary access to exercise the detection pipeline
- **Integration Testing**: Verification that simulated events reach the existing detection pipeline
- **Security Testing**: Input validation, sandbox boundaries, authentication, authorization, and sensitive-data handling
- **Evaluation**: Normal-versus-suspicious activity checks, preliminary event-processing latency measurements, and incident status audit logging
- **Testing Results**: Expanded the automated test suite to 95 passing tests, including 8 process-simulator tests and 3 simulator integration tests
- **Documentation**: Test results, test matrix updates, system architecture diagram, and data-flow diagram

---

## 📁 Project Structure

```text
RansomWatch/
├── backend/
│   ├── main.py                   # FastAPI entrypoint & router assembly
│   ├── database.py               # SQLite engine, SessionLocal, Base
│   ├── models.py                 # 6 SQLAlchemy models
│   ├── schemas.py                # Pydantic v2 DTOs
│   ├── auth.py                   # Argon2 hashing, JWT, RBAC dependencies
│   ├── config.py                 # Pydantic Settings (.env loader)
│   ├── routers/
│   │   ├── auth_routes.py        # /auth  (register, login, me, logout)
│   │   ├── monitor_routes.py     # /monitor (folders, start, stop, scan)
│   │   ├── event_routes.py       # /events (submit, list, get)
│   │   ├── incident_routes.py   # /incidents (list, get, patch status)
│   │   ├── dashboard_routes.py  # /dashboard (stats, recent-events, severity)
│   │   ├── admin_routes.py       # /admin (users, configurations, audit-logs)
│   │   └── report_routes.py      # /reports (CSV & JSON export)
│   ├── security/
│   │   ├── entropy.py            # Shannon entropy & SHA-256 baseline
│   │   ├── canary.py             # Canary decoy deployment & tamper detection
│   │   ├── rules.py              # Sliding-window deterministic rule engine
│   │   ├── anomaly.py            # IsolationForest behavioral detector
│   │   ├── pipeline.py            # End-to-end detection orchestrator
│   │   └── process_simulation.py # Safe file-activity simulator (Member D)
│   ├── monitor/
│   │   └── folder_monitor.py     # Watchdog observer & sandbox boundary validation
│   └── services/
│       ├── audit_service.py      # Append-only audit logging & redaction
│       └── incident_service.py   # Incident correlation & lifecycle
│
├── frontend/                     # Member C — React/Vite SPA
│   ├── index.html
│   ├── vite.config.js
│   ├── package.json
│   ├── .env.example              # Set VITE_API_BASE_URL here
│   ├── src/
│   │   ├── main.jsx              # React entry point
│   │   ├── App.jsx               # Route definitions
│   │   ├── index.css             # Dark-theme design system (CSS variables)
│   │   ├── api/
│   │   │   ├── client.js         # Axios instance, token injection, 401 handler
│   │   │   └── services.js       # Typed wrappers for all backend endpoints
│   │   ├── context/
│   │   │   └── AuthContext.jsx   # Auth state, login/logout, role helpers
│   │   ├── components/
│   │   │   ├── Layout.jsx        # Sidebar + topbar shell, /health indicator
│   │   │   ├── Modal.jsx         # Reusable modal dialog
│   │   │   └── ProtectedRoute.jsx # Auth & admin route guards
│   │   ├── pages/
│   │   │   ├── LoginPage.jsx     # OAuth2 form-urlencoded login
│   │   │   ├── RegisterPage.jsx  # Operator self-registration
│   │   │   ├── DashboardPage.jsx # KPIs, severity breakdown, recent feed
│   │   │   ├── MonitorPage.jsx   # Register folders, start/stop, canary scan
│   │   │   ├── EventsPage.jsx    # File events table + evidence modal
│   │   │   ├── IncidentsPage.jsx # Incident timeline + status transitions
│   │   │   ├── ReportsPage.jsx   # Sanitized CSV/JSON export
│   │   │   └── AdminPage.jsx     # Users, thresholds, audit log (admin only)
│   │   └── utils/
│   │       └── formatters.js     # Timestamps, severity badges, risk colours
│   └── README.md                 # Frontend-specific setup guide
│
├── tests/
│   ├── conftest.py
│   ├── test_auth.py              # 8 auth tests
│   ├── test_rbac.py              # 4 RBAC tests
│   ├── test_api.py               # 29 API tests
│   ├── test_audit.py             # 6 audit logging tests
│   ├── test_canary.py
│   ├── test_detection.py
│   ├── test_entropy.py
│   ├── test_integration.py
│   ├── test_monitor.py
│   ├── test_process_simulation.py      # Member D — simulator tests
│   ├── test_simulation_integration.py  # Member D — pipeline integration tests
│   └── test_task9.py
│
├── docs/
│   ├── test_matrix_and_user_roles.md
│   ├── test_results.md
│   ├── threat_model.md
│   ├── architecture.png
│   ├── architecture Diagram.png       # Member D — system architecture
│   └── DataFlow Diagram.png            # Member D — data-flow diagram
│
├── requirements.txt              # Python dependencies
└── .gitignore
```

---

## 📊 Architecture Diagrams

### System Architecture

![RansomWatch System Architecture](<docs/architecture Diagram.png>)

### Data-Flow Diagram

![RansomWatch Data Flow](<docs/DataFlow Diagram.png>)

---

## 🚀 Quickstart — Run Locally (Full Stack)

### 1. Backend Setup

```powershell
cd RansomWatch
python -m venv backend\venv
.\backend\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Create `backend\.env` (or project root `.env`):

```ini
SECRET_KEY=1fd3865f14347267957eee3c5d7c73c513cec1cf6e6dc01c7785d1f8a171d384
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30
DATABASE_URL=sqlite:///./ransomwatch.db
```

Start FastAPI:

```powershell
cd backend
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

- **Swagger UI**: http://127.0.0.1:8000/docs
- **ReDoc**: http://127.0.0.1:8000/redoc

### 2. Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

App runs at **http://localhost:5173**

> The frontend is pre-configured to call `http://127.0.0.1:8000`. To use a different backend URL, copy `.env.example` to `.env` and set `VITE_API_BASE_URL`.

### 3. First Login

1. Open http://localhost:5173/register and create an operator account.
2. Sign in at http://localhost:5173/login.
3. To promote an account to **admin** (run once in PowerShell):

```powershell
# Replace 'yourusername' with your registered username
backend\venv\Scripts\python.exe -c @"
import sqlite3
c = sqlite3.connect(r'backend\ransomwatch.db')
c.execute('UPDATE users SET role = ? WHERE username = ?', ('admin', 'yourusername'))
c.commit()
print('Done:', c.execute('SELECT username, role FROM users').fetchall())
"@
```

Then sign out and sign back in to gain Admin Console access.

---

## 👥 Role Permissions Matrix

| Feature | Endpoint | Administrator | Operator | Anonymous |
|---|---|:---:|:---:|:---:|
| Register | `POST /auth/register` | ✅ | ✅ | ✅ |
| Login | `POST /auth/login` | ✅ | ✅ | ✅ |
| View Profile | `GET /auth/me` | ✅ | ✅ | ❌ 401 |
| Dashboard Stats | `GET /dashboard/*` | ✅ | ✅ | ❌ 401 |
| Manage Folders | `POST/GET /monitor/*` | ✅ | ✅ | ❌ 401 |
| Start/Stop Monitoring | `POST /monitor/start,stop` | ✅ | ✅ | ❌ 401 |
| View Events & Incidents | `GET /events`, `/incidents` | ✅ | ✅ | ❌ 401 |
| Update Incident Status | `PATCH /incidents/{id}` | ✅ | ✅ | ❌ 401 |
| Export Reports (CSV/JSON) | `GET /reports/export` | ✅ | ✅ | ❌ 401 |
| **Manage Users** | `GET/PATCH /admin/users/*` | ✅ | ❌ 403 | ❌ 401 |
| **Change Detection Thresholds** | `PATCH /admin/configurations/*` | ✅ | ❌ 403 | ❌ 401 |
| **View Audit Logs** | `GET /admin/audit-logs` | ✅ | ❌ 403 | ❌ 401 |

---

## 🧪 Automated Test Verification

Run the complete test suite from the project root:

```powershell
.\backend\venv\Scripts\python.exe -m pytest tests\ -v
```

### Latest Verified Test Results

**Execution date:** 28 November 2026
**Test environment:** Python 3.14.7, pytest 9.2.0, Windows x64
**Execution command used for the latest full run:** `D:\Python314\python.exe -m pytest -v`

| Suite | Tests | Status |
|---|---:|---|
| `test_api.py` | 29 | ✅ PASSED |
| `test_audit.py` | 6 | ✅ PASSED |
| `test_auth.py` | 8 | ✅ PASSED |
| `test_canary.py` | 4 | ✅ PASSED |
| `test_detection.py` | 4 | ✅ PASSED |
| `test_entropy.py` | 3 | ✅ PASSED |
| `test_integration.py` | 18 | ✅ PASSED |
| `test_monitor.py` | 4 | ✅ PASSED |
| `test_process_simulation.py` | 8 | ✅ PASSED |
| `test_rbac.py` | 4 | ✅ PASSED |
| `test_simulation_integration.py` | 3 | ✅ PASSED |
| `test_task9.py` | 4 | ✅ PASSED |
| **Total** | **95** | **95 passed, 0 failed** |

| Metric | Result |
|---|---:|
| Total tests | 95 |
| Passed | 95 |
| Failed | 0 |
| Pass rate | 100% |
| Execution time | 29.74 seconds |
| Warnings | 189 |

The latest full test execution completed successfully with 95 passing tests and no failures.

Detailed test execution results and the test matrix are available in:

- `docs/test_results.md`
- `docs/test_matrix_and_user_roles.md`

---

## 🛡️ Security Design Highlights

- **Argon2id** password hashing — memory-hard, GPU/ASIC-resistant
- **JWT (HS256)** with 30-minute expiration; server-side `is_active` check on every request
- **Mass assignment prevention** — `role` field ignored on registration, always forced to `operator`
- **Canary decoy files** — 3 synthetic files deployed per sandbox; any tamper triggers CRITICAL alert
- **Shannon entropy** baseline delta analysis — detects encryption-in-progress
- **IsolationForest** anomaly detection — catches statistically unusual file-activity bursts
- **Append-only audit trail** — no DELETE or PATCH route exists for audit logs; all actions recorded
- **Secret scrubbing** — passwords and tokens automatically `[REDACTED]` before audit storage
- **CORS** locked to `localhost:5173`, `localhost:3000`, `localhost:8080` only

---

## 🧪 Member D — Simulation and Evaluation

### Safe File-Activity Simulation

The simulator implemented in `backend/security/process_simulation.py` generates controlled file activity within a designated sandbox.

It supports:

- Normal activity involving file creation and modification.
- Suspicious activity involving multiple file operations and suspicious-extension renaming.
- Simulated canary access to exercise the detection pipeline.
- Process information and event recording.
- Cleanup of files created by the simulator while preserving unrelated files.

The simulator does not encrypt files. Suspicious activity is simulated through controlled file operations and generated events.

### Simulator Testing

The simulator's dedicated tests are located in:

- `tests/test_process_simulation.py`
- `tests/test_simulation_integration.py`

The tests cover normal activity, suspicious activity, canary access, process information, invalid inputs, sandbox-boundary enforcement, protection against overwriting existing files, cleanup behavior, and integration with the detection pipeline.

### Evaluation Results

The following evaluation checks were executed:

- **Normal versus suspicious activity:** Normal simulated activity passed through the detection pipeline without HIGH or CRITICAL alerts. Suspicious bulk-renaming activity triggered detection rules.
- **Alert processing latency:** Four HIGH/CRITICAL event-processing measurements were 16.18 ms, 35.59 ms, 23.97 ms, and 15.38 ms, giving an average of approximately **22.78 ms**. These are pipeline-processing measurements, not end-to-end filesystem-to-alert latency.
- **False-positive check:** The normal simulation test verified that benign simulated activity did not produce HIGH or CRITICAL alerts.
- **Canary detection:** Simulated canary access reached the detection pipeline and produced a HIGH or CRITICAL result.
- **Incident status audit logging:** An incident status change was verified to record the previous and new status in the audit log.
- **Folder-boundary enforcement:** Tests verified that paths outside the permitted sandbox are rejected.
- **SQLite persistence:** Integration tests verified that processed events are stored and can subsequently be retrieved through the API.
- **Authentication and authorization:** Tests covered unauthenticated requests and role-based access restrictions.
- **Input validation:** Tests covered invalid event severity, risk scores, and folder IDs.
- **Sensitive-data handling:** Tests covered sensitive-value redaction in audit and report output.

---

## 📚 Member D — Documentation Deliverables

The following documentation and diagrams were added/updated as part of Member D's work:

- `docs/test_results.md` — latest automated test execution results.
- `docs/test_matrix_and_user_roles.md` — test matrix and role-related test documentation.
- `docs/architecture Diagram.png` — system architecture diagram.
- `docs/DataFlow Diagram.png` — system data-flow diagram.
