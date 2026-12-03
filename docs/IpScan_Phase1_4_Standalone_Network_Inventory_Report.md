# IpScan Phase 1.4 — Standalone Network Inventory Foundation

**Date:** 3 December 2026
**Status:** Implemented and verified offline; no persistent service or real network probe was started.

## Scope and Data Boundary

IpScan remains an independent application with a fresh database. No connection to the OpcTagManager database was made, and no existing range, profile, inventory, classification, manual device information, scan history, or Kepware record was copied, imported, synchronized, or migrated. The OpcTagManager source project was not modified. The three IpScan IEEE OUI CSV files are reference data only. The real `.env` was not modified.

Phase 1.4 adds no SQL migration and no tables. Read-only counts after implementation confirm all eight existing IpScan application tables remain empty. No network probes, remote Windows collection, database writes, or service restarts were performed.

## Source Extraction

The implementation reviewed these authorized source files and offline tests:

- `services/network_inventory.py`
- `services/network_inventory_routes.py`
- `templates/network_inventory.html`
- `static/network_inventory.js`
- Relevant inventory selectors in `static/app.css`
- Offline probe, progress, OUI, identity, route, and API tests under `tests/`

Selected behavior was adapted into IpScan-owned modules rather than importing the source service. Retained concepts include IPv4 validation and range expansion, target deduplication, MAC normalization, bounded single-echo ICMP, hostname lookup with a timeout, local neighbor-cache parsing, progress snapshots, and IEEE registry longest-prefix matching. The UI carries forward the source inventory toolbar/table/progress approach while removing manual asset forms, Kepware data, and legacy-history presentation.

The source service's Kepware API import, source-schema `InventoryStore`, source-table names, Kepware snapshots, manual legacy records, OPC/Historian/Alarm services, source startup routines, and source application imports were not copied into IpScan runtime code. Source integration tests requiring `OpcTagManager` were not copied; new tests use fakes and synthetic fixtures.

## Standalone Application

- FastAPI application factory and routes: `app/main.py`.
- Module entry point: `app/__main__.py`.
- Host: `0.0.0.0`; port: `1864`; application timezone: Asia/Bangkok, fixed UTC+07:00.
- Startup command from the project root: `D:\AI\IpScan\.venv\Scripts\python.exe -m app`.
- No server was started for this phase.
- Application import and health checks do not connect to SQL Server or invoke network tools.
- The HTTP scan route denies requests with 409 until an IpScan scan-scope authorizer is supplied. This prevents an unconfigured endpoint from probing arbitrary targets. The discovery engine itself accepts validated target collections and is tested only with mocked providers in Phase 1.4.
- The first view is the Network Scanner. Computers and Other Devices show truthful empty states. IP Range Management is reserved for Phase 1.5. No synthetic scan results appear in the UI.

## Discovery and Classification

`app/services/discovery.py` provides validated IPv4 targets, inclusive partial/single-IP range expansion, overlap deduplication, a configurable target cap, injected ICMP/neighbor/hostname providers, and session progress. The interface is independent of range-profile IDs and does not assume `/24` ranges. ICMP timeouts are bounded; tool errors remain distinct from `NO_RESPONSE`. A no-response result is not described as an unused address.

The system neighbor resolver reads local route and neighbor-cache data once per discovery run. It accepts only on-link routes, rejects ambiguous MACs, and excludes MAC addresses associated with routed gateways so a router address is not attributed to a remote endpoint. Cache evidence is explicitly marked as not proving liveness. A missing MAC or hostname stays unknown.

`app/services/classification.py` preserves evidence records. Basic discovery produces `UNKNOWN`; MAC/OUI/manufacturer, hostname, TTL, and a single open-port signal cannot make a COMPUTER or OTHER_DEVICE decision. Explicit classification evidence is retained for later authorized workflows. No Windows-specific collection implementation exists in this phase.

## OUI Lookup

`app/services/oui.py` loads the local MA-L, MA-M, and MA-S IEEE CSV registries, caches parsed files by path and file metadata, normalizes colon/dash/dotted MAC notation, rejects invalid/group/zero MACs, and withholds OUI assignment for locally administered MACs. Matching is MA-S (36-bit), then MA-M (28-bit), then MA-L (24-bit). Missing or invalid one-file data does not discard successfully loaded sibling registries; unmatched vendors remain unknown.

The existing `OT_OUI_FILE` setting remains the MA-L fallback. Optional per-registry settings are `OT_OUI_MAL_FILE`, `OT_OUI_MAM_FILE`, and `OT_OUI_MAS_FILE`. Values are read from the existing environment configuration and process environment; no configuration file was changed.

Read-only verification loaded 40,133 MA-L records, 6,587 MA-M records, and 7,190 MA-S records. A known local Siemens reference MAC resolved to Siemens AG through MA-L. Synthetic fixtures verify MA-S/MA-M/MA-L precedence, invalid and locally administered MAC handling, unknown vendors, missing files, bad headers, and legacy environment compatibility.

## Database Integration

`app/db/repository.py` defines a discovery repository interface and an IpScan SQL Server implementation that reuses `app.config` and the existing guarded `database_connection()`. It appends observations, classification evidence, and range associations only to the existing `DeviceObservation`, `DeviceClassificationEvidence`, and `ObservationRange` tables, using caller-provided positive `ScanSession.id` and `ScanRangeExecution.id` values. It creates no tables and does not use any source-project schema. Transaction behavior is exercised through fake persistence only.

Creation of profiles, scan sessions/range executions, complete multi-range orchestration, and progress-counter updates belong to Phase 1.5. The repository adapter therefore requires existing parent IDs and is not invoked by the Phase 1.4 HTTP scan route. No permanent test records were inserted.

Read-only guarded counts after implementation:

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

## Dependencies and Verification

Verified direct project dependencies in `requirements.txt`:

- FastAPI 0.165.0
- Uvicorn 0.55.0
- Jinja2 3.1.6
- python-dotenv 1.2.2
- pyodbc 5.3.0
- pytest 8.4.2

All are installed in `D:\AI\IpScan\.venv`; FastAPI, Uvicorn, and Jinja2 were installed and checked with that exact interpreter. No dependency on OpcTagManager, Kepware, OPC UA, Historian, InfluxDB, Alarm services, or the source SQL connection helper remains in application runtime imports.

The exact project test command completed with **60 passed in 1.02s**. This includes all 18 Phase 1.3 tests and new offline tests for app imports/startup, no source-runtime imports, empty-state HTML, scope denial, target validation and deduplication, mocked ICMP/MAC/hostname, OUI matching, classification evidence, progress, timeout/error handling, gateway filtering, and mocked repository commit/rollback. Pylance reported no diagnostics for `app/` or `tests/`; `node --check static/network_inventory.js` passed. No test issued a real network probe.

## Files Created or Modified

Created or adapted within IpScan:

- `app/main.py`, `app/__main__.py`
- `app/services/discovery.py`, `app/services/classification.py`, `app/services/oui.py`
- `app/db/repository.py`
- `templates/index.html`, `static/network_inventory.js`, `static/app.css`
- `tests/test_app.py`, `tests/test_discovery.py`, `tests/test_oui.py`, `tests/test_repository.py`
- `README.md`
- This implementation report

Modified:

- `requirements.txt`
- `docs/IpScan_Project_Handoff_2026-12-02.md` to mark Phase 1.4 complete and record the Phase 1.5 boundary.

No source-project files, `.env`, IEEE CSVs, SQL migration, SQL credentials, or database permissions were changed. No source file is imported at runtime. The extraction is selective and IpScan-owned; the source application module and its coupled routes/store were not copied wholesale.

## Deferred Work and Next Phase

- Phase 1.5: database-backed range management, approved scan-scope authorization, session/range orchestration, overlapping-range associations, persistence wiring, and session/range progress.
- Phase 1.6: Windows collection only for observations supported as COMPUTER, with classification-evidence guards.
- Phase 1.7: complete Computers and Other Devices result views.
- Live scans require approved scan scope and explicit authorization; none were run in Phase 1.4.

There is no Phase 1.4 blocker. The HTTP scan endpoint intentionally remains closed until Phase 1.5 supplies an IpScan scope authorizer. Git changes are local and uncommitted; no commit or push was created because approval was not granted.
