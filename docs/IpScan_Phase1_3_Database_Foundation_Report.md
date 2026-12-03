# IpScan Phase 1.3 — Database Foundation

**Date:** 3 December 2026
**Status:** Implemented and verified on the IpScan SQL Server database.

## Scope

Phase 1.3 implements only the guarded SQL connection and the initial database foundation. It does not implement a scanner, network probe, API, or Web UI. No sample profiles, scan sessions, observations, or production inventory data were inserted.

IpScan is a fresh database. No connection to the OpcTagManager database was made for data extraction, and no existing network profiles/ranges, device inventory, IP/MAC addresses, classifications, manual information, scan history, or Kepware device records were migrated, imported, synchronized, or copied. Only relevant source code, functionality, UI components, and design patterns may be reused from OpcTagManager. The IEEE OUI CSV files in `data/` remain approved reference data and are not inventory records. Users will configure new ranges through the IpScan IP Range Management tab, and all inventory data will come from fresh IpScan scans in a later phase.

The existing OpcTagManager project and its production service were not modified or restarted. No network scans were run.

## Connection Correction

Configuration continues to use `python-dotenv` through `dotenv_values`; no SQL credentials were changed or printed. A synthetic quoted password containing a semicolon and `#` was parsed correctly by the regression tests.

The original target identity query returned `CONNECTIONPROPERTY('local_tcp_port')` as an ODBC SQL variant that pyodbc rejected with SQL type -15. `verify_database_target()` now explicitly casts the database name, server and instance properties, product version, edition, TCP port, login, and database user to supported SQL types. The existing database and configured-port guards remain active.

The normal `database_connection()` context manager was verified using the project `.env`. It connected to database `IpScan`, server instance `SQLEXPRESS2025`, TCP port 1833; `SELECT 1` returned 1. The connection and identity-query cursors are closed by their owning context/function.

Effective permission checks returned 1 for CREATE TABLE, ALTER, SELECT, and INSERT. No additional SQL permissions were requested. The earlier transaction DMV permission denial remains non-blocking; DBCC OPENTRAN reported no active open transactions during recovery.

## Schema

Migration file: `sql/migrations/001_initial_schema.sql`
Guarded runner: `app/db/migrations.py`

The migration creates exactly these eight tables:

1. `dbo.NetworkProfile` — independently managed IPv4 ranges, optional prefix, active/display settings, and update time.
2. `dbo.ScanSession` — selection mode, session status, timestamps, and aggregate progress/counts.
3. `dbo.ScanRangeExecution` — profile/range snapshot, range status, and range-level progress.
4. `dbo.DeviceObservation` — one observation per session/IP with reachability, ping, MAC, hostname, OUI, classification, evidence, and errors.
5. `dbo.ObservationRange` — associates one observation with every selected range that covers it, using session-scoped ID relationships.
6. `dbo.DeviceClassificationEvidence` — timestamped classification, source, method, and supporting evidence.
7. `dbo.WindowsCollectionAttempt` — appendable Windows collection results and the approved status values, linked to COMPUTER classification evidence.
8. `dbo.ComputerInterfaceObservation` — adapter-level IP/MAC rows associated with a specific computer observation and scan session.

Every table uses `id bigint IDENTITY(1,1)` as its single-column primary key and `Rectime datetime NOT NULL DEFAULT (GETDATE())`. Foreign keys use internal IDs, have no cascading deletes, and do not use IP addresses as persistent entity identity. A unique session/IP constraint prevents duplicate observations across overlapping ranges while `ObservationRange` retains all range associations.

IPv4 constraints validate four numeric octets and numeric range ordering without imposing a `/24` limit. `NO_RESPONSE` is distinct from confirmed unused. Classification values are COMPUTER, OTHER_DEVICE, and UNKNOWN. Windows attempts must reference COMPUTER evidence, and a database trigger blocks insertion when the associated observation is currently classified as OTHER_DEVICE or UNKNOWN. A second trigger prevents edits to range-boundary snapshots while allowing progress fields to change.

The migration is transaction-wrapped, restricted to database `IpScan` and instance `SQLEXPRESS2025`, rejects partial initial schemas, creates tables/indexes only when absent, and the runner validates table/column sets, required constraints, ID/Rectime definitions, indexes, and delete behavior before accepting a repeated run. It does not drop objects or insert seed data.

## Applied Database Verification

The migration was run through the corrected `database_connection()` path using the project `.env`, after checking database identity, TCP port, `SELECT 1`, catalog access, and effective permissions.

Catalog verification found:

- 8 required tables, with column counts 10, 11, 15, 14, 5, 8, 25, and 11 respectively.
- 8 single-column primary keys on `id`; all `id` columns are bigint identities and all `Rectime` columns are non-null datetime with GETDATE defaults.
- 16 primary/unique key constraints, 9 foreign-key constraints, and 25 enabled/trusted check constraints.
- The composite `ObservationRange` foreign keys bind both `DeviceObservationID`/`ScanRangeExecutionID` and `ScanSessionID` to the same session; `ComputerInterfaceObservation` similarly binds its observation and session. The Windows evidence foreign key binds evidence ID, observation ID, and COMPUTER classification. All composite mappings were compared with live SQL Server catalog metadata.
- 11 supporting indexes in addition to primary/unique indexes; all 27 catalog indexes are enabled.
- All 9 foreign-key constraints are enabled and trusted, and use NO ACTION on delete; no cascading delete relationship exists.
- All 25 CHECK constraints are enabled and trusted.
- Both required triggers are enabled.
- Every application table has zero data rows.

The initial migration run created the schema. The final normal application runner execution used IpScan's own `.venv` and project `.env`, returned `created=false`, `table_count=8`, and zero rows in all eight tables. It revalidated the exact simple and composite foreign-key column mappings, confirmed every FK was enabled and trusted, and confirmed every CHECK constraint was enabled and trusted. It also checked the required base columns/defaults, expected constraints/indexes, and absence of cascading deletes. This verified repeat execution without duplicate objects or seed data.

No dedicated migration-history table was added; the initial SQL migration and catalog validation are the migration record for this eight-table foundation.

## Tests

The final offline suite reports **18 passed in 0.13s** on 3 December 2026 using the required IpScan interpreter and exact command `D:\AI\IpScan\.venv\Scripts\python.exe -m pytest tests -q`. It covers dotenv loading with synthetic quoted credentials, SQL port validation, ODBC driver selection, connection-string escaping and password redaction, casted identity SQL, wrong-database/port refusal, cursor/connection cleanup, table/base-column design, migration target and transaction safeguards, repeatability guards, and Windows eligibility.

Environment note: the IpScan venv uses Python 3.11.1, python-dotenv 1.2.2, and pyodbc 5.3.0. Initially pytest was absent despite being declared in `requirements.txt`; the package installation helper reported success but did not install it into the target interpreter. The exact IpScan interpreter's pip then installed pytest 8.4.2. Its existing Pygments dependency had invalid package metadata and source containing null bytes, preventing pytest startup, so Pygments 2.21.0 was force-reinstalled with the same IpScan interpreter. No shared or global environment was changed. The required command then completed successfully: **18 passed in 0.13s**. `requirements.txt` was not changed.

## Migration Procedure

From the `D:\AI\IpScan` project root, run the guarded schema creation/validation runner with the project environment:

```powershell
D:\AI\IpScan\.venv\Scripts\python.exe -m app.db.migrations
```

The runner refuses a different database, instance, or port; requires effective DDL/read permissions; checks schema consistency; applies the SQL migration through the application connection context; and prints only non-secret identity/schema results. This is schema creation/validation only, with no legacy data import or seed step. Do not connect this process to `OpcTagMgr` or execute this migration against it.

## Remaining Work

- Implement the approved Network Scanner workflow and shared discovery data access.
- Implement the four planned views: Network Scanner, Computers, Other Devices, and IP Range Management.
- Add offline behavioral tests for discovery, classification, Windows collection eligibility, and interface correlation.
- Obtain explicit authorized scope before running any live scans.
- Keep Excel business-data entry, full asset management, obsolete-technology dashboards, and non-computer firmware discovery out of scope.