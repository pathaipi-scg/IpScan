# IpScan

IpScan is a standalone FastAPI application for IT/OT network discovery. It does not import the OpcTagManager application or connect to its database. Network ranges, scan sessions, observations, and range associations are stored only in IpScan's existing eight-table schema.

## Runtime

Python 3.11.1 is used by the project virtual environment. FastAPI serves the application on `0.0.0.0:1864`; timestamps use Asia/Bangkok (UTC+07:00).

From the project root in PowerShell, start the local application with:

`D:\AI\IpScan\.venv\Scripts\python.exe -m app`

This command is documented only; no persistent server was started for Phase 1.4 verification.

The Network Scanner accepts only active NetworkProfile IDs selected in the UI; it never accepts arbitrary target addresses from the browser. The server re-reads and locks the selected active profiles, expands their IPv4 intervals, enforces the target cap, creates one ScanSession and immutable ScanRangeExecution snapshots, then probes each unique IP once. Overlapping ranges retain all matching ObservationRange associations. Range edits do not rewrite historical snapshots, and referenced profiles should be deactivated rather than deleted.

Live scanning is disabled by default. To explicitly enable it for an authorized environment, set the process environment variable `IPSCAN_ENABLE_LIVE_SCANS=true` before starting IpScan. Scan settings are process-environment-only and do not require editing `.env`:

- `IPSCAN_MAX_TARGETS`: unique target limit, default `4096`, allowed `1` through `65536`.
- `IPSCAN_MAX_CONCURRENCY`: simultaneous ICMP workers, default `8`, allowed `1` through `64`.
- `IPSCAN_ENABLE_LIVE_SCANS`: default `false`; only `true`, `yes`, or `1` enable probes.

Each ICMP/hostname/neighbor operation remains bounded by its configured timeout. The UI shows the server's target and concurrency caps and polls session/range counters from the database. Do not enable live scans without explicit scope authorization. Phase 1.5 verification uses mocked probes only.

## OUI Reference Data

The offline loader uses `data\oui.csv` (MA-L), `data\mam.csv` (MA-M), and `data\oui36.csv` (MA-S), with longest-prefix lookup in MA-S, MA-M, MA-L order. Existing `OT_OUI_FILE` remains the MA-L fallback. Optional per-registry overrides are `OT_OUI_MAL_FILE`, `OT_OUI_MAM_FILE`, and `OT_OUI_MAS_FILE`. Environment variables take precedence over values read from the existing environment file. Do not edit the real `.env` without approval.

## Tests

Run offline tests with the exact project interpreter:

`D:\AI\IpScan\.venv\Scripts\python.exe -m pytest tests -q`

Tests use synthetic fixtures and mocked network/persistence interfaces. Phase 1.5 verification does not perform live network probes, remote authentication, or permanent database writes.

## Data Boundary

Never connect to the OpcTagManager database or migrate, import, copy, or synchronize any of its records. Only source code, functionality, UI patterns, and the approved local IEEE OUI reference CSVs may be reused. Inventory observations must originate from new IpScan scans. Phase 1.5 reuses the existing eight IpScan tables and adds no migration or schema object.
