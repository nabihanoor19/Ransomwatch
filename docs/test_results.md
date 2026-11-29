# RansomWatch — Test Execution Results

**Date of Execution:** 2026-11-28
**Environment:** Python 3.14.7, pytest 9.2.0, Windows x64
**Total Tests:** 95
**Passed:** 95 (100%)
**Failed:** 0


## Test Suite Breakdown

| Test File | Tests | Coverage |
|---|---:|---|
| test_api.py | 29 | API endpoints, monitoring, events, incidents, dashboard, administration and reports |
| test_audit.py | 6 | Audit logging, sensitive-data redaction and append-only behavior |
| test_auth.py | 8 | Authentication, password verification, JWT validation and logout |
| test_canary.py | 4 | Canary deployment, integrity, detection and cleanup |
| test_detection.py | 4 | Rule engine, anomaly detection and detection pipeline |
| test_entropy.py | 3 | Shannon entropy and safe file-reading validation |
| test_integration.py | 18 | End-to-end monitoring, event processing and security constraints |
| test_monitor.py | 4 | Folder monitoring, sandbox boundaries and event reporting |
| test_process_simulation.py | 8 | Safe normal and suspicious activity simulation |
| test_rbac.py | 4 | Role-based access control |
| test_simulation_integration.py | 3 | Simulator integration with the detection pipeline |
| test_task9.py | 4 | Dashboard, incident filtering and sanitized report exports |
| **Total** | **95** | |

## Member D — Simulator Testing

The process simulator is tested independently and through the detection pipeline.

- Normal activity simulation creates and modifies disposable test files.
- Suspicious activity simulation creates, modifies and renames disposable files.
- Canary access simulation is tested.
- Attempts to access files outside the sandbox are rejected.
- Existing files are protected from accidental overwriting.
- Cleanup preserves unrelated files.
- Simulated events are passed into the detection pipeline and checked for detection results.

## Test Warnings

The test execution reported 189 warnings, mainly related to dependency/API deprecations and datetime handling. These warnings did not cause test failures.

## Result

All 95 collected automated tests passed in the recorded full-suite execution (29.74 seconds; 189 warnings).

**Automated test pass rate: 100%.**

The test breakdown reflects the test files collected in the latest full-suite run.
