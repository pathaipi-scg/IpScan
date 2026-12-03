# IpScan

IpScan is a standalone FastAPI foundation for IT/OT network discovery. It does not import the OpcTagManager application or connect to its database. IpScan's application tables remain empty until approved IpScan ranges and scan-session orchestration are completed in later phases.

## Runtime

Python 3.11.1 is used by the project virtual environment. FastAPI serves the application on `0.0.0.0:1864`; timestamps use Asia/Bangkok (UTC+07:00).

From the project root in PowerShell, start the local application with:

`D:\AI\IpScan\.venv\Scripts\python.exe -m app`

This command is documented only; no persistent server was started for Phase 1.4 verification.

The scanner engine uses injectable ICMP, neighbor-cache, hostname, and repository interfaces. The HTTP scan endpoint fails closed unless an IpScan scan-scope authorizer is supplied. Database-backed range selection and scan-session orchestration are Phase 1.5 work.

## OUI Reference Data

The offline loader uses `data\oui.csv` (MA-L), `data\mam.csv` (MA-M), and `data\oui36.csv` (MA-S), with longest-prefix lookup in MA-S, MA-M, MA-L order. Existing `OT_OUI_FILE` remains the MA-L fallback. Optional per-registry overrides are `OT_OUI_MAL_FILE`, `OT_OUI_MAM_FILE`, and `OT_OUI_MAS_FILE`. Environment variables take precedence over values read from the existing environment file. Do not edit the real `.env` without approval.

## Tests

Run offline tests with the exact project interpreter:

`D:\AI\IpScan\.venv\Scripts\python.exe -m pytest tests -q`

Tests use synthetic fixtures and mocked network/persistence interfaces. Phase verification does not perform live network probes, remote authentication, or permanent database writes.

## Data Boundary

IpScan starts with empty application tables. Never connect to the OpcTagManager database or migrate, import, copy, or synchronize any of its records. Only source code, functionality, UI patterns, and the approved local IEEE OUI reference CSVs may be reused. Future inventory observations must originate from new IpScan scans.
