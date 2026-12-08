# IpScan Phase 1.6 - Windows Computer Collection

**Status:** Implemented and verified offline. The approved additive migration was applied and verified. No remote Windows authentication, network scan, or inventory write was performed. Phase 1.6 was committed and pushed as `ef86bd9a108cfb1950bfb490d404e244f03b40a0`.

## Scope and Safety

Phase 1.6 adds default-off Windows inventory collection for observations with approved COMPUTER classification evidence. It does not add a computer/other-device UI, automatic classification workflow, credentials, authentication fallback, or any changes to OpcTagManager. The implementation uses only the IpScan SQL database and existing application tables, apart from the one nullable `ComputerName` column approved for this phase.

Windows collection uses CIM over WS-Man through `New-CimSession -Authentication Kerberos` and the current Windows process identity. The provider has no credential parameter, does not reuse SQL credentials, and does not prompt, retry credentials, change target configuration, or enable remote services. The target must be an authorized Windows computer with administrator-provisioned WinRM/CIM, suitable firewall and domain/Kerberos trust, a usable Kerberos SPN for the target identity, and narrowly scoped read permissions. No such remote prerequisite was tested against a target.

At the time Phase 1.6 was implemented, live network scans and Windows collection were effectively disabled in the local IpScan environment. The local environment file has since changed: current hostname resolution is enabled, while Windows collection remains effectively disabled because its enable flag is read from the process environment only. Live scanning remains disabled. No live probes or remote authentication were performed for Phase 1.6, and no synthetic or permanent inventory rows were inserted. OpcTagManager source, configuration, and database were not accessed.

## Configuration and Environment

`app/config.py` loads and validates the effective host, port, timezone, and log level. The project environment specifies `APP_HOST=0.0.0.0`, `APP_PORT=1864`, `APP_TIMEZONE=Asia/Bangkok`, and `LOG_LEVEL=INFO`; `tzdata` is included for IANA timezone support on Windows. The `.env` cleanup removed inherited, unused IpScan entries while preserving the SQL and OUI lines. Their protected-line hash check matched before and after the edit; secret values are intentionally not reproduced here.

The hostname resolver defaults off in code and reads `IPSCAN_RESOLVE_HOSTNAMES` from the environment file unless overridden by the process environment. Windows collection is controlled by the process-environment-only `IPSCAN_ENABLE_WINDOWS_COLLECTION` flag. Its configured/default limits are four concurrent targets (allowed 1-16) and a 15-second timeout per target (allowed 1-60 seconds). Live scan controls remain disabled and separately controlled by the process environment. No setting enables Windows collection as a side effect of enabling scanning.

Phase 1.8 rechecked the current effective local configuration without changing `.env`: hostname resolution is enabled, live scanning is disabled, and Windows collection is disabled because its process-environment enable flag is absent. Treat the preceding Phase 1.6 configuration description as historical; do not expose the environment file or its SQL values.

## Eligibility and Collection Behavior

The service requires the observation and evidence IDs to match, both current classifications to be `COMPUTER`, and non-empty evidence detail from an exact allowlisted source/method pair:

| Evidence method | Required source |
|---|---|
| `manual_verification` | `IpScan.OperatorReview` |
| `directory_computer_account` | `IpScan.ActiveDirectory` |
| `managed_endpoint_inventory` | `IpScan.ManagedEndpointInventory` |

Unknown, missing, mismatched, or non-COMPUTER evidence is not collected. The repository repeats eligibility checks under a serializable transaction and locks the observation/evidence rows before persisting, protecting against classification changes between collection and write. The existing scan path produces UNKNOWN evidence and this phase does not add a workflow to produce the approved COMPUTER evidence; normal scan observations therefore remain ineligible until a separately authorized evidence-producing workflow exists.

The application currently has no authenticated-user authorization layer. The evidence checks gate which observations may be collected but do not authorize the API caller. Keep the application on a trusted network and do not expose the collection endpoint until deployment access controls or an approved application authorization layer are in place.

The CIM provider reads Windows product, edition/release/build, architecture, client/server type, manufacturer/model, serial, CPU, RAM, BIOS, domain/workgroup, installation/boot times, computer name, and network adapter/address data. It pairs IPv4 addresses with their own adapter's MAC; IPv6 addresses and interface status are retained in the evidence JSON. It reports `NOT_APPLICABLE`, `NOT_ATTEMPTED`, `SUCCESS`, `PARTIAL`, `ACCESS_DENIED`, `UNREACHABLE`, `TIMEOUT`, or `FAILED`. History is queried by observation ID and presents the latest attempt and latest successful attempt separately.

## Database Change

Migration `sql/migrations/002_verified_computer_name.sql` adds only nullable `dbo.WindowsCollectionAttempt.ComputerName nvarchar(512)`. It validates the database name, instance, port, and existing table, is repeatable, and refuses an unexpected pre-existing column definition. The corresponding rollback script refuses to drop the column if it contains data. No other schema change was made or proposed as part of this phase.

The migration was applied through the project interpreter using `app.db.migrations --computer-name-only`. Its post-migration schema validator passed. A separate read-only verification confirmed target `IpScan` / `SQLEXPRESS2025` / TCP 1833, the nullable `nvarchar(512)` definition, 8 expected tables, and 11 expected indexes. All eight application tables had zero rows:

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

## Interface History Limitation

The existing `ComputerInterfaceObservation` table has no `CollectionAttemptID`, and its unique key prevents inserting the same observation/session/adapter/IP/MAC tuple again. Interface writes are therefore idempotent and do not overwrite existing evidence, while collection attempts remain append-only. An interface snapshot cannot be attributed to each individual attempt. Doing so requires a separately approved schema change; no such change was made.

## Verification

The complete offline suite passed using the exact project environment:

`D:\AI\IpScan\.venv\Scripts\python.exe -m pytest tests -q`

Result: **113 passed**. Tests use mocked providers and persistence. Pylance reported no errors in `app/` or `tests/`. `node --check static/network_inventory.js` and `git diff --check` passed. Local PowerShell command syntax for the CIM invocation was checked without contacting a remote target.

## Changed Files and Git State

Phase 1.6 changes are in `README.md`, `app/config.py`, `app/db/migrations.py`, `app/db/repository.py`, `app/main.py`, `app/services/discovery.py`, `app/services/orchestration.py`, `app/services/windows_cim.py`, `app/services/windows_collection.py`, `requirements.txt`, migration 002 and its guarded rollback, the focused app/service/schema tests, this report, and the project handoff. The ignored local `.env` was cleaned and configured as described above.

Phase 1.5 was committed and pushed as `9c7ef660497aaa35e9678bee66cdac7d9c0fbb80` (`feat: implement database-backed IP range management and multi-range scan orchestration`). Phase 1.6 was committed and pushed as `ef86bd9a108cfb1950bfb490d404e244f03b40a0` (`feat: implement authorized Windows computer inventory collection`). Phase 1.7 is documented in [IpScan_Phase1_7_Inventory_Views_Report.md](IpScan_Phase1_7_Inventory_Views_Report.md); its changes remain local and uncommitted.

## Next Approval Boundary

Before enabling collection, provide an approved COMPUTER evidence source and workflow, an authorized Windows target scope, deployment access controls for API callers, and operational confirmation of WS-Man/Kerberos/SPN and least-privilege read access. A separate schema approval is needed if interface snapshots must be tied to individual collection attempts. Phase 1.7 remains pending and is outside this report's scope.