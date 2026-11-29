# RansomWatch Threat Model

**Project:** RansomWatch — File Activity Early Warning System
**Scope:** Local academic prototype consisting of a React/Vite frontend, FastAPI backend, SQLite database, filesystem monitor, detection pipeline, simulator, and report/audit functionality.

---

## 1. Purpose

This threat model identifies the principal assets, trust boundaries, threat actors, attack surfaces, threats, existing controls, and residual risks relevant to RansomWatch.

RansomWatch is intended to provide early warnings about potentially malicious file activity in selected folders. It is not a production endpoint-protection platform and does not claim to prevent every ransomware attack, automatically contain every malicious process, or restore affected files.

## 2. System Overview

RansomWatch uses the following components:

1. **Frontend:** React/Vite single-page application used by operators and administrators.
2. **API layer:** FastAPI endpoints for authentication, folder monitoring, events, incidents, dashboard data, administration, and reports.
3. **Authentication and authorization:** Password hashing, JWT authentication, and server-side role checks for `admin` and `operator`.
4. **Filesystem monitor:** Watchdog observers monitor registered folders and generate file activity events.
5. **Detection pipeline:** Validates sandbox boundaries and evaluates canary activity, entropy/baseline changes, rule-engine results, and anomaly-detection results.
6. **Persistence:** SQLite stores users, folders, file events, incidents, audit logs, and configuration records.
7. **Audit/reporting:** Security-relevant actions are recorded, sensitive values are redacted, and report data can be exported.
8. **Simulator and tests:** Member D's simulator generates controlled file activity for evaluation without encrypting files.

## 3. Assets to Protect

| Asset | Why it matters |
|---|---|
| User credentials | Compromise can enable unauthorized account access |
| JWT signing secret | Compromise can undermine token trust |
| User and role records | Unauthorized role changes can grant administrative access |
| Monitored folder contents | Files may contain personal, academic, or business information |
| Folder paths and monitor configuration | Manipulation can cause monitoring of unintended locations or weaken boundaries |
| File-event and incident records | Needed for investigation and evaluation |
| Audit logs | Needed to trace security-relevant actions |
| Detection thresholds and configuration | Changes can weaken or over-trigger detection |
| Canary files and their baselines | Tampering is an indicator used by the detection engine |
| Exported reports | May contain operational details and file metadata |
| Application availability | Required for monitoring, reviewing, and exporting results |

## 4. Trust Boundaries

### TB-1: Browser to API

The browser sends credentials, JWT-authenticated requests, folder information, and other API input to FastAPI. All client-provided values must be treated as untrusted and validated by the backend.

### TB-2: API to privileged backend services

The API invokes authentication, monitoring, incident, administration, and reporting services. Authorization must be enforced on the server; hiding a frontend control is not sufficient.

### TB-3: Backend to filesystem

The monitor and simulator interact with local filesystem paths. A registered sandbox is the intended boundary. Source and destination paths for file operations must remain within that boundary.

### TB-4: Detection pipeline to database

Detection results, incidents, configuration, and audit records are persisted in SQLite. Database access and direct database-file access must be restricted.

### TB-5: Administrator to privileged controls

User management, configuration changes, and audit-log access are restricted to administrator accounts. Administrative operations can materially affect system security.

### TB-6: Application to exported files

CSV and JSON reports leave the application and may be copied or shared. Exported data must be treated as sensitive operational information.

## 5. Threat Actors

- **Unauthenticated external user:** Attempts to access protected API endpoints without an account or valid token.
- **Malicious or compromised operator:** Uses a legitimate operator account to access data or attempt actions beyond operator permissions.
- **Malicious administrator or stolen admin account:** Changes users, detection thresholds, or other privileged settings.
- **Local untrusted process or user:** Attempts to access files outside a monitored sandbox, alter canary files, or interfere with the database.
- **Accidental user:** Selects an inappropriate folder, changes a threshold incorrectly, or mishandles an exported report.
- **Malicious input source:** Sends malformed, oversized, or unexpected data to API endpoints.

## 6. Threat Analysis and Existing Controls

| ID | Threat | Potential impact | Existing controls / mitigations | Residual risk |
|---|---|---|---|---|
| T1 | Unauthorized API access | Exposure or modification of protected data | JWT authentication and protected API routes; unauthenticated access tests return 401 for tested protected operations | Tokens can still be stolen; deployment and transport security remain important |
| T2 | Privilege escalation by an operator | Unauthorized user/configuration/audit access | Server-side RBAC; registration forces the operator role; admin endpoints are restricted; RBAC tests cover denied access | A compromised administrator account or direct database access can bypass application-level role boundaries |
| T3 | Path traversal or sandbox escape | Monitoring or processing files outside the approved folder | Sandbox path validation in monitor and detection flow; source and destination paths are checked; simulator rejects outside paths; boundary tests exist | Filesystem edge cases, symlinks, permissions, and platform-specific behavior require continued testing |
| T4 | Ransomware-like rapid modification or bulk renaming | Data loss or disruption in monitored folders | Watchdog event collection, sliding-window rules, entropy/baseline analysis, anomaly detection, severity scoring, and incident generation | Detection is not guaranteed; false negatives and false positives are possible; the system does not itself guarantee process containment or file restoration |
| T5 | Canary file tampering | An attacker may attempt to alter or remove decoy indicators | Synthetic canary files are deployed and tracked using SHA-256 hashes; modification, deletion, or rename can trigger high-severity alerts | An attacker aware of the implementation may avoid or target canaries; canaries are detection indicators, not a complete prevention control |
| T6 | Malformed or invalid API input | Application errors, inconsistent records, or unexpected behavior | Pydantic request schemas constrain fields, types, lengths, severity values, IDs, and risk-score ranges; tests cover selected invalid values | Not every endpoint and input combination has exhaustive negative testing |
| T7 | Sensitive information exposed in logs or reports | Disclosure of credentials, tokens, or internal data | Audit redaction replaces sensitive values; report tests check secret redaction and CSV formula-injection handling | File names and event metadata may still be sensitive; exported files and database backups need access controls |
| T8 | Audit record tampering or repudiation | Reduced ability to investigate actions | Audit records are written by backend services; the application does not expose ordinary DELETE/PATCH audit routes; tested status changes record old and new values | SQLite file access by a local user with sufficient filesystem permissions is outside application RBAC; this is not tamper-proof external logging |
| T9 | Unauthorized detection-threshold changes | Weakened detection or excessive alerts | Configuration management is administrator-restricted; enabled threshold values are loaded by the rule engine; audit logging records security-relevant administrative actions | A compromised admin account or direct database modification can change thresholds; changes should be reviewed and tested |
| T10 | Denial of service through excessive requests or large request bodies | Reduced API availability or resource exhaustion | Input schemas and file-read size controls exist in relevant components; local development deployment limits exposure when kept on the local machine | An explicit global HTTP request-body size limit was not identified in the reviewed backend configuration; rate limiting and production-grade resource controls are not established by the reviewed evidence |
| T11 | Theft or disclosure of signing secret / database | Forged-token risk, account compromise, or exposure of stored records | Environment-based configuration is supported; `.env` and database files should be excluded from version control and protected by filesystem permissions | A committed or reused secret, weak host security, or exposed database file can compromise the deployment; rotate secrets if exposed |
| T12 | Misuse of simulator or test data | Accidental damage to real files or misleading test results | Member D simulator is designed for a sandbox, creates controlled file activity, avoids encryption, and cleans up files it created; tests cover preservation of unrelated files | Users can still select the wrong directory or run unrelated destructive tools; use disposable test data only |

## 7. Security Controls by Layer

### Frontend
- Provides separate operator and administrator application areas.
- Uses authenticated API requests with bearer tokens.
- Provides protected and administrator-only route handling.
- Frontend route protection is supplementary; backend authorization remains authoritative.

### Backend and API
- Authenticates requests using JWTs.
- Applies server-side role checks.
- Uses Pydantic schemas for request validation.
- Returns authorization and validation errors for rejected requests.
- Provides separate routers for authentication, monitoring, events, incidents, dashboard, administration, and reports.

### Monitoring and Detection
- Restricts monitoring to registered sandbox folders.
- Collects file creation, modification, deletion, and rename events.
- Evaluates canary activity, entropy/baseline changes, rule patterns, and anomaly scores.
- Produces severity, evidence, and recommended-action information.
- Persists processed events and correlated incidents when persistence is enabled.

### Storage and Audit
- Stores application data in SQLite.
- Records security-relevant events in audit logs.
- Redacts sensitive values in supported audit/report paths.
- Restricts audit-log modification through the application API.

### Simulation and Testing
- Uses non-encrypting simulated file operations.
- Tests normal and suspicious scenarios against the detection pipeline.
- Tests selected input-validation, authorization, sandbox-boundary, redaction, and persistence behavior.

## 8. Risk Priorities and Recommended Follow-up

The following improvements are recommended before any deployment beyond a controlled academic/local environment:

1. Add and test a global HTTP request-body size limit.
2. Add rate limiting or equivalent abuse controls to authentication and other sensitive endpoints.
3. Use HTTPS and a securely managed, unique signing secret for any network-accessible deployment.
4. Restrict operating-system access to the SQLite database, `.env` file, backups, and exported reports.
5. Consider forwarding audit events to a separately protected log destination for stronger tamper resistance.
6. Expand sandbox testing for symbolic links, junctions, unusual path encodings, and platform-specific filesystem behavior.
7. Add operational alerting and documented response procedures; do not assume an alert automatically stops a process.
8. Perform additional testing for false positives, false negatives, concurrency, resource exhaustion, and recovery procedures.

These are recommendations, not claims that the listed controls are already implemented.

## 9. Scope and Limitations

- The system is an academic early-warning prototype intended for controlled local evaluation.
- The simulator does not encrypt files or execute ransomware.
- Detection results are indicators and require human review.
- The application records incident status changes but does not provide verified file restoration.
- Verified persistence coverage is limited to processed records being stored in SQLite and subsequently retrieved through the API. Full application restart recovery is not claimed here.
- The reviewed tests verify duplicate folder registration behavior; they do not establish duplicate incident/event-submission coverage.
- An explicit global HTTP request-body size cap was not identified in the reviewed backend configuration.
- No claim is made that the application prevents all ransomware activity or provides production-grade endpoint protection.

## 10. Conclusion

RansomWatch uses layered controls across authentication, authorization, input validation, sandbox monitoring, detection, persistence, and audit logging to identify suspicious file activity and provide explainable alerts. The most important residual risks concern local host/database access, deployment hardening, resource-exhaustion protection, and the limits of heuristic detection. The system should remain restricted to approved test or monitoring folders and controlled environments unless additional production security controls are implemented.
