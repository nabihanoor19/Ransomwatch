# RansomWatch Administrator Guide

**Audience:** Users assigned the `admin` role and personnel responsible for configuring and administering a local RansomWatch deployment.

---

## 1. Administrator Responsibilities

An administrator can access the administrative functions exposed by RansomWatch. These include:

- Managing user accounts.
- Reviewing and changing supported detection configurations.
- Reviewing audit logs.
- Using the same monitoring, event, incident, dashboard, and reporting features available to operators.

Administrator access should be limited to trusted personnel. Use a separate administrator account for administrative work.

## 2. Start the Application

Follow the installation instructions in the project README.

In summary:

1. Create and activate the Python virtual environment.
2. Install the dependencies from `requirements.txt`.
3. Configure the backend environment variables.
4. Start the FastAPI backend.
5. Install frontend dependencies and start the Vite development server.
6. Open `http://localhost:5173`.

The backend API documentation is available at `http://127.0.0.1:8000/docs` while the backend is running.

## 3. Obtain Administrator Access

New self-registered accounts are assigned the `operator` role. The original project setup procedure promotes a designated account directly in the SQLite database.

Run the following from the project root in PowerShell after registering the intended account. Replace `yourusername` with that account's registered username:

```powershell
backend\venv\Scripts\python.exe -c @"
import sqlite3
c = sqlite3.connect(r'backend\ransomwatch.db')
c.execute('UPDATE users SET role = ? WHERE username = ?', ('admin', 'yourusername'))
c.commit()
print('Done:', c.execute('SELECT username, role FROM users').fetchall())
"@
```

Then sign out and sign back in so the application obtains a token for the updated role.

**Important:** Protect the database file and restrict access to the machine and project directory. Direct database role changes are privileged administrative operations. Do not give ordinary operators write access to the database.

## 4. Manage User Accounts

1. Sign in using an administrator account.
2. Open the **Admin** page.
3. Open the user-management area.
4. Review the available user records and use only the administrative actions presented by the application.
5. Confirm that the intended account and role are selected before saving a change.

The backend enforces role-based access control. Operator accounts are not authorized to use administrator-only user-management endpoints. Registration does not allow a user to assign themselves the administrator role.

If a user cannot access an administrator function, verify the account's role and ask the user to sign out and sign in again after a role change.

## 5. Manage Detection Configurations

The detection engine supports configurable threshold values stored in the SQLite `Configuration` table. Enabled configuration rows are loaded by the backend and used by the rule engine; missing or invalid values fall back to defaults.

The current rule-engine threshold names are:

| Configuration key | Default value | Purpose |
|---|---:|---|
| `entropy_threshold` | 7.5 | Entropy level threshold |
| `entropy_delta_threshold` | 1.5 | Change from the stored entropy baseline |
| `rapid_mod_count` | 5 | Rapid file-modification activity threshold |
| `bulk_rename_count` | 4 | Bulk-renaming activity threshold |
| `mass_delete_count` | 5 | Mass-deletion activity threshold |
| `window_seconds` | 10.0 | Sliding-window duration in seconds |

Use the Admin page's configuration controls where available. Change only supported keys and use values appropriate for the test environment.

### Configuration change procedure

1. Record the current value and the reason for the proposed change.
2. Change one threshold at a time.
3. Save the change through the authorized administrative interface.
4. Run a controlled test using disposable files.
5. Review the resulting events and evidence.
6. Record the outcome and restore the intended configuration if the test is complete.

Threshold changes can affect detection sensitivity. Lower thresholds may increase alerts; higher thresholds may allow suspicious activity to go undetected. Do not change thresholds casually in an environment used for real monitoring.

## 6. Review Audit Logs

1. Open the **Admin** page.
2. Open the audit-log view.
3. Review the available action, resource, status, details, and timestamp information.
4. Investigate unexpected failed logins, denied administrative access, configuration changes, user-management actions, incident status changes, and report-related activity where recorded.

Audit entries are intended to provide a trace of security-relevant actions. Sensitive values are redacted before audit storage. The project does not provide an ordinary user-facing delete or edit workflow for audit logs.

Restrict access to the database and its backups because direct filesystem/database access is outside the application's role checks.

## 7. Monitoring Administration

Administrators can use the Monitor page to register folders and start or stop monitoring.

Recommended operating procedure:

1. Select a folder explicitly approved for monitoring.
2. Confirm that the folder exists and is accessible to the backend process.
3. Register the folder.
4. Start its monitor.
5. Confirm that the monitor is active.
6. Review incoming events and incidents.
7. Stop the monitor when it is no longer required.

Use dedicated sandbox directories for demonstrations and testing. Do not select broad system directories or folders containing sensitive personal or business information.

When a folder is initialized, the detection pipeline can deploy synthetic canary files and seed file baselines. Avoid manually editing or removing those canaries while monitoring is active.

## 8. Incident Administration

Administrators can review incidents and update their status using the supported status values:

- `open`
- `investigating`
- `resolved`

When changing a status:

1. Open the incident.
2. Review its related events and evidence.
3. Select the appropriate status.
4. Save the update.
5. Verify the resulting status and audit record.

The status-change audit entry records the old and new status. A status update does not restore files or automatically remediate a compromised endpoint.

## 9. Reports and Data Handling

Administrators can use the Reports page to export available report data in CSV or JSON format.

- Export only when there is a legitimate operational or evaluation need.
- Store exports in an access-controlled location.
- Do not email or publicly upload reports that may contain file names, event details, or other sensitive operational information.
- Delete temporary copies according to the organization's retention requirements.

## 10. Database and Secret Protection

- Keep `.env` files, JWT signing keys, and the SQLite database out of source control.
- Use a unique secret key for each deployment.
- Limit access to the project directory and database file.
- Back up the database using an approved process before administrative maintenance.
- Do not expose the local development server directly to untrusted networks.
- Do not edit database records manually except for documented administrative recovery/setup tasks.

## 11. Operational Limitations

RansomWatch is an academic prototype. Administrators should be aware of the following:

- It detects and records suspicious file activity; it does not provide a complete endpoint containment or file-restoration service.
- Recommended actions are guidance for an operator; they should not be interpreted as proof that the system automatically stops a malicious process or restores data.
- An explicit maximum HTTP request-body size limit was not identified in the reviewed backend configuration. Do not expose the application to untrusted traffic without additional deployment-level protections.
- SQLite and the local development setup are intended for the project environment, not as a hardened multi-user production deployment.
- Detection results can include false positives and false negatives. Investigate evidence and validate alerts.

## 12. Administrator Checklist

- [ ] Backend and frontend start successfully.
- [ ] Administrator account is restricted to authorized personnel.
- [ ] Unique deployment secret is configured and not committed.
- [ ] Database and `.env` access is restricted.
- [ ] Only approved sandbox folders are monitored.
- [ ] Threshold changes are documented and tested.
- [ ] Audit logs are reviewed when investigating administrative or security events.
- [ ] Reports are stored securely.
- [ ] Test monitors are stopped after demonstrations.
