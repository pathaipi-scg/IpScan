# IpScan Phase 1.5 - Range Management and Scan Orchestration

**Date:** 3 December 2026
**Status:** Implemented and verified offline; no live probes were run and no Phase 1.5 commit or push was created.

## Scope and Safety Boundary

Phase 1.5 implements database-backed range management, server-side scan-scope selection, session/range execution snapshots, overlap-aware persistence, and session/range progress using only the eight existing IpScan tables. No SQL migration, table, column, index, trigger, or other schema object was added or changed. The OpcTagManager application, configuration, and database were not accessed or modified. The real `.env` was not edited.

Live scans are disabled by default. Verification used synthetic profiles, fake SQL connections, and mocked probe providers; it did not send ICMP, hostname, neighbor-cache, or other network probes. A guarded, read-only query through the exact IpScan project virtualenv confirmed all eight IpScan application tables still contain zero rows.

## Range Management

`GET /api/ranges` returns active profiles by default; `include_inactive=true` also returns deactivated profiles. `POST /api/ranges` creates a range, `PUT /api/ranges/{id}` updates it, and `POST /api/ranges/{id}/deactivate` preserves it while disabling future selection. There is no hard-delete operation, preserving profile references and scan history.

The server validates names, IPv4 endpoints, ordering, per-range target limits, optional subnet prefix, description, active state, and display order. Posted display names are never used as identity; scan requests carry only database profile IDs. The IP Range Management view supports create, edit, refresh, and deactivate actions. The scanner supports single, multiple, and all-active selection and estimates the unique target count for overlaps before enabling the action.

## Scan Authorization and Limits

The scan API accepts only `selection_mode` and `range_ids`; arbitrary posted IP addresses are rejected by the request model. Live execution requires the process environment variable `IPSCAN_ENABLE_LIVE_SCANS` to be set to `true`, `yes`, or `1`. The application does not read scan-control settings from `.env`.

- Default unique target limit: 4,096.
- Allowed unique target limit: 1 through 65,536, configured by `IPSCAN_MAX_TARGETS`.
- Default ICMP and hostname worker limit: 8.
- Allowed worker limit: 1 through 64, configured by `IPSCAN_MAX_CONCURRENCY`.
- Per-operation ICMP, hostname, and neighbor-cache timeouts remain bounded.

The browser displays whether probes are enabled and the effective server limits. These controls are resource/scope safeguards, not a substitute for authorization: only run probes against explicitly approved ranges.

## Session and Persistence Behavior

Before scanning, the SQL repository opens a serializable transaction, rejects any currently running session, locks and re-reads the selected active `NetworkProfile` rows, validates that requested IDs resolve to active profiles, expands their stored endpoints, deduplicates unique targets, enforces the target cap, creates one `ScanSession`, and creates immutable `ScanRangeExecution` snapshots. Any failure rolls back the admission transaction. `ALL_ACTIVE` resolves all active profiles in the database; it does not trust a browser-supplied profile list.

ICMP and hostname resolution use bounded worker pools. One unique address is probed once per session, even when intervals overlap. Progress is committed in batches and tracked at both session and range level. Completion persists one `DeviceObservation` per session/IP, one basic `UNKNOWN` classification-evidence row per observation, and one `ObservationRange` link for every selected range containing that IP. Composite database foreign keys ensure each association references an execution from the same session. Range target/probed counts include their own interval, while session counts represent unique targets. Probe or local neighbor-cache errors result in `PARTIAL`; a persistence/orchestration failure marks the running work failed/partial where possible. No-response is not represented as an unused address.

The `RUNNING` session guard also applies across application processes through SQL locking. If the application process terminates unexpectedly, an operator may need to inspect/recover the stale running session before another scan is admitted; Phase 1.5 adds no automatic stale-session policy or schema.

## API and UI

- Range APIs: `GET /api/ranges`, `POST /api/ranges`, `PUT /api/ranges/{id}`, `POST /api/ranges/{id}/deactivate`.
- Scan configuration: `GET /api/discovery/config` reports live-scan enablement and effective limits without opening a database connection.
- Scan execution: `POST /api/discovery/scan` accepts database range IDs only.
- Progress: `GET /api/discovery/progress` reads the most recent database session and its range executions.
- The scanner presents active-range selection, unique-target count, global progress, per-range counts/status, observations from the current response, and partial-result messaging.
- Computers and Other Devices remain Phase 1.7 views. Windows collection tables remain unused.

## Verification

The exact project interpreter and command completed with **80 passed**:

`D:\AI\IpScan\.venv\Scripts\python.exe -m pytest tests -q`

Coverage includes strict profile validation, safe scan configuration, default-off probe execution, active-ID selection, serializable session snapshots, single-running-session exclusion, target limits before session creation, overlap deduplication and all range associations, bounded ICMP/hostname concurrency, progress counters, partial probe and neighbor errors, persistence rollback, CRUD parameterization, API rejection of arbitrary targets, and empty/default states.

`node --check static/network_inventory.js` passed. Pylance reported no errors in `app/` or `tests/`. Tracked and new text files passed the whitespace audit. Read-only counts through `D:\AI\IpScan\.venv\Scripts\python.exe`:

| IpScan table | Rows |
|---|---:|
| NetworkProfile | 0 |
| ScanSession | 0 |
| ScanRangeExecution | 0 |
| DeviceObservation | 0 |
| ObservationRange | 0 |
| DeviceClassificationEvidence | 0 |
| WindowsCollectionAttempt | 0 |
| ComputerInterfaceObservation | 0 |

## Files Changed

- `app/db/repository.py`
- `app/main.py`
- `app/services/discovery.py`
- `app/services/orchestration.py`
- `static/app.css`
- `static/network_inventory.js`
- `templates/index.html`
- `tests/test_app.py`
- `tests/test_discovery.py`
- `tests/test_orchestration.py`
- `tests/test_repository.py`
- `README.md`
- `docs/IpScan_Project_Handoff_2026-12-02.md`
- This report

The Phase 1.4 checkpoint remains at `834308acf08f6b5833adf32c66c35a918a7ef370` on both local `main` and `origin/main`. Phase 1.5 changes are intentionally local, uncommitted, and unpushed. The work stops before Phase 1.6.

## Remaining Work

- Obtain explicit authorization before enabling any live scan and validate the approved ranges operationally.
- Phase 1.6: Windows collection guarded by COMPUTER classification evidence; do not begin until approved.
- Phase 1.7: complete the Computers and Other Devices views.
- Review deployment and repository publication plans before any further commit or push.
