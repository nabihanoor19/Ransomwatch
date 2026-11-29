# RansomWatch User Guide

**Audience:** Operators and users who monitor folders, review file activity, investigate incidents, and export reports.  
**Application:** RansomWatch — File Activity Early Warning System

---

## 1. Purpose

RansomWatch monitors selected folders for file activity that may indicate ransomware-like behavior. It analyzes file events using entropy/change analysis, canary-file checks, rule-based heuristics, and anomaly detection. Results can appear as file events and incidents with severity, evidence, and recommended actions.

RansomWatch is an academic early-warning prototype. It is not a replacement for endpoint protection, offline backups, or a production incident-response platform.

## 2. Before You Begin

You need:

- The RansomWatch backend running locally.
- The React frontend running locally.
- An account registered through the application.
- A folder that you are authorized to monitor and that can safely be used for testing.

Follow the installation and startup instructions in the project README. The usual local addresses are:

- Frontend: `http://localhost:5173`
- Backend API documentation: `http://127.0.0.1:8000/docs`

Do not select folders containing important personal, business, or system files for demonstration. Use a dedicated test folder with disposable files.

## 3. Register and Sign In

1. Open `http://localhost:5173/register`.
2. Create an operator account using the registration form.
3. Open `http://localhost:5173/login`.
4. Sign in using the account you registered.
5. After successful login, use the application navigation to open the dashboard and other available pages.

Newly registered accounts are assigned the `operator` role. Administrative functions are restricted to administrator accounts.

If login fails, check that the backend is running and that the frontend is configured to use the correct backend URL.

## 4. Understand the Main Pages

The frontend includes the following application areas:

| Page | Purpose |
|---|---|
| Dashboard | Overview of monitoring activity, event information, and severity information |
| Monitor | Register folders and start or stop folder monitoring |
| Events | Review detected file events and their evidence |
| Incidents | Review incident records and update their status |
| Reports | Export available report data in CSV or JSON format |
| Admin | Administrator-only user, configuration, and audit-log functions |

The exact data visible on each page depends on the records currently stored in the local database.

## 5. Register a Folder and Start Monitoring

1. Open the **Monitor** page.
2. Choose a dedicated test folder that already exists on the machine.
3. Register the folder using the folder-registration controls.
4. Start monitoring for the registered folder.
5. Confirm that the folder is shown as monitored in the application.

RansomWatch uses a sandbox boundary for monitored folders. File activity outside the registered sandbox should not be treated as authorized activity for that monitor. Do not attempt to bypass this boundary.

When a folder is initialized, the detection pipeline can deploy synthetic canary files and seed initial file entropy/hash baselines. These files are decoys used by the detection engine; do not edit or delete them during ordinary monitoring.

## 6. Generate Safe Test Activity

For a basic demonstration, use disposable text files inside the test folder.

### Normal activity

1. Create a small text file inside the monitored folder.
2. Add or change a few lines.
3. Save the file.
4. Open the **Events** page and review the resulting file activity.

### Suspicious-pattern demonstration

Use only the project's controlled simulator or disposable test files. The Member D simulator creates controlled activity such as multiple file operations and suspicious-extension renaming. It does not encrypt files.

Do not run real ransomware, encryption scripts, destructive batch operations, or unknown executables as a test.

## 7. Review Events and Alerts

1. Open the **Events** page.
2. Review the event type, file name, severity, risk score, and available evidence.
3. Open the event's evidence/details view when available.
4. Use the evidence and recommended action to understand why the detection pipeline produced the result.

The detection pipeline may consider:

- Whether the file path is inside the permitted sandbox.
- Whether a canary file was modified, deleted, or renamed.
- File entropy and changes from the stored baseline.
- Activity patterns such as rapid modifications, bulk renaming, or mass deletion.
- Anomaly-detection output.

### Severity levels

The current risk-score mapping is:

| Severity | Risk score |
|---|---:|
| LOW | Below 35 |
| MEDIUM | 35–64.99 |
| HIGH | 65–84.99 |
| CRITICAL | 85–100 |

A canary hit or sandbox-boundary violation can produce a CRITICAL result.

A detection is an alert for investigation, not proof by itself that ransomware is present. Check the file activity and evidence before taking action.

## 8. Review and Update Incidents

1. Open the **Incidents** page.
2. Select an incident to review its severity, associated events, and timeline information.
3. Review the evidence and recommended action.
4. If you have permission, update the incident status as investigation progresses.

The supported incident statuses are:

- `open`
- `investigating`
- `resolved`

Status changes are recorded in the audit log with the previous and new status.

Mark an incident resolved only after the responsible person has completed the investigation and any required response outside the application.

## 9. Export Reports

1. Open the **Reports** page.
2. Select the available CSV or JSON export option.
3. Save the generated report to an appropriate location.
4. Treat exported reports as security records. Share them only with authorized recipients.

The report functionality sanitizes sensitive output, but exported files should still be protected and handled carefully.

## 10. Stop Monitoring and Finish

1. Open the **Monitor** page.
2. Stop monitoring for the folder when the test or monitoring session is complete.
3. Confirm that the monitor is no longer active.
4. Keep or remove test files as appropriate. Do not remove files that belong to another user or application.

Stopping a monitor through the application is the expected way to stop its observer.

## 11. Troubleshooting

| Problem | What to check |
|---|---|
| Frontend does not open | Confirm that the frontend development server is running and use the displayed local URL |
| Login or API requests fail | Confirm that the backend is running at `http://127.0.0.1:8000` and that the frontend API URL is correct |
| Folder registration fails | Confirm that the folder exists and that the application process has permission to access it |
| Monitoring does not start | Check that the folder is valid and is not already being monitored |
| No events appear | Confirm that monitoring is active and that you are changing files inside the registered folder |
| Access is denied on an admin page | The signed-in account may have the operator role; ask an administrator to verify the account role |
| Unexpected alert appears | Review the event evidence, file activity, and whether the activity was authorized before deciding it is malicious |

For technical diagnostics, the backend terminal and the API documentation at `http://127.0.0.1:8000/docs` can help identify request or server errors.

## 12. Safe-Use Guidance

- Use a dedicated, disposable test directory.
- Do not monitor operating-system, application-installation, or personal-data directories for a classroom demonstration.
- Do not execute real ransomware or destructive scripts.
- Do not modify or delete canary files during normal use.
- Do not share passwords, JWTs, `.env` files, or database files.
- Treat alerts as indicators requiring investigation, not as a definitive malware verdict.
- Maintain independent backups; RansomWatch does not restore encrypted or deleted files.
