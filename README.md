# IpScan

IpScan is a standalone FastAPI application for IT/OT network discovery. It does not import the OpcTagManager application or connect to its database. Network ranges, scan sessions, observations, and range associations are stored only in IpScan's existing eight-table schema.

## Runtime

Python 3.11.1 is used by the project virtual environment. `APP_HOST`, `APP_PORT`, `APP_TIMEZONE`, and `LOG_LEVEL` are loaded from the selected IpScan environment file, with process environment values taking precedence. The supported deployment values are `0.0.0.0`, `1864`, `Asia/Bangkok`, and `INFO`. `tzdata` is included for IANA timezone support on Windows.

From the project root in PowerShell, start the local application with:

`D:\AI\IpScan\.venv\Scripts\python.exe -m app`

This command is documented only; no persistent server was started for Phase 1.4 verification.

The Network Scanner accepts only active NetworkProfile IDs selected in the UI; it never accepts arbitrary target addresses from the browser. The server re-reads and locks the selected active profiles, expands their IPv4 intervals, enforces the target cap, creates one ScanSession and immutable ScanRangeExecution snapshots, then probes each unique IP once. Overlapping ranges retain all matching ObservationRange associations. Range edits do not rewrite historical snapshots, and referenced profiles should be deactivated rather than deleted.

Live scanning is disabled by default. To explicitly enable it for an authorized environment, set the process environment variable `IPSCAN_ENABLE_LIVE_SCANS=true` before starting IpScan. Live-scan enablement and target/concurrency limits are process-environment-only. Hostname resolution reads `IPSCAN_RESOLVE_HOSTNAMES` from the process environment first, then the selected environment file:

- `IPSCAN_MAX_TARGETS`: unique target limit, default `4096`, allowed `1` through `65536`.
- `IPSCAN_MAX_CONCURRENCY`: simultaneous ICMP and hostname workers, default `8`, allowed `1` through `64`.
- `IPSCAN_ENABLE_LIVE_SCANS`: default `false`; only `true`, `yes`, or `1` enable probes.
- `IPSCAN_RESOLVE_HOSTNAMES`: default `false`; only `true`, `yes`, or `1` permit reverse hostname lookups for reachable addresses.

Each ICMP probe has a 2.5-second subprocess timeout, each hostname lookup has a 2-second timeout, and the local route/neighbor cache operation has a 3-second timeout. The UI shows the server's target and concurrency caps and polls session/range counters from the database. Do not enable live scans without explicit scope authorization. Offline tests use mocked providers only.

## Windows Computer Collection

Windows collection is a separate, read-only follow-up to a verified COMPUTER observation. Classification and Windows identity are distinct: the collector confirms Windows through the target's `Win32_OperatingSystem` CIM data and does not infer a Windows OS from hostname, OUI, TTL, or reachability. Eligibility requires a matching observation and COMPUTER evidence from one of the approved IpScan sources and methods; the repository repeats this check under a serializable transaction before persistence.

The provider uses CIM over WS-Man through `New-CimSession` with Kerberos and the current Windows process identity. It accepts no credential fields, does not reuse SQL credentials, and never prompts, retries alternate credentials, changes target settings, or enables remote services. The target must be an authorized Windows computer with WinRM/CIM enabled by its administrator, reachable WS-Man, suitable firewall policy, domain/Kerberos trust, and a registered Kerberos service principal usable for the target name/address. The process identity should have only the read access required for the selected CIM classes and adapter/IP queries. This implementation does not configure those prerequisites or attempt real authentication.

Collection is disabled unless `IPSCAN_ENABLE_WINDOWS_COLLECTION=true|yes|1` is set in the process environment. Defaults are at most `4` simultaneous targets (allowed `1` through `16`) and a `15`-second per-target timeout (allowed `1` through `60`). Statuses are append-only and distinguish `NOT_APPLICABLE`, `NOT_ATTEMPTED`, `SUCCESS`, `PARTIAL`, `ACCESS_DENIED`, `UNREACHABLE`, `TIMEOUT`, and `FAILED`. The history endpoint reports latest attempt and latest successful attempt separately, scoped by observation ID rather than IP alone.

The approved additive migration `002_verified_computer_name.sql` adds nullable `WindowsCollectionAttempt.ComputerName nvarchar(512)`. Interface rows retain adapter, each associated IPv4 address, and that adapter's MAC; IPv6 addresses and interface status are kept in the same row's evidence JSON because no other schema change was approved. No Excel data-entry or full asset management workflow is included.

The current interface table has no collection-attempt key. Repeated identical interface tuples are left unchanged to honor its unique constraint and preserve the first stored snapshot; interface history cannot be attributed to each Windows attempt without a separately approved schema change. The three approved COMPUTER evidence source/method pairs are enforced at both service and persistence boundaries, but the application does not yet include a workflow that creates those evidence records. Basic scan evidence remains UNKNOWN and is not eligible.

The current API has no authenticated-user authorization layer. Evidence eligibility prevents collection of unverified observations but does not establish who may invoke the endpoint; keep the application on a trusted network and do not expose Windows collection until deployment access controls or an approved application authorization layer are in place.
To apply only this additive migration after review, run `D:\AI\IpScan\.venv\Scripts\python.exe -m app.db.migrations --computer-name-only`. The command validates the existing IpScan schema before and after the guarded migration and does not replay the initial schema migration.

## OUI Reference Data

The offline loader uses `data\oui.csv` (MA-L), `data\mam.csv` (MA-M), and `data\oui36.csv` (MA-S), with longest-prefix lookup in MA-S, MA-M, MA-L order. Existing `OT_OUI_FILE` remains the MA-L fallback. Optional per-registry overrides are `OT_OUI_MAL_FILE`, `OT_OUI_MAM_FILE`, and `OT_OUI_MAS_FILE`. Environment variables take precedence over values read from the selected environment file. Current local effective settings have hostname resolution enabled; live scanning remains disabled. Windows collection remains disabled because its enable flag is read from the process environment only. Do not expose the environment file or its SQL values.

## Tests

Run offline tests with the exact project interpreter:

`D:\AI\IpScan\.venv\Scripts\python.exe -m pytest tests -q`

Tests use synthetic fixtures and mocked network/persistence interfaces. The suite does not perform live network probes, remote authentication, or permanent synthetic inventory writes.

## Data Boundary

Never connect to the OpcTagManager database or migrate, import, copy, or synchronize any of its records. Only source code, functionality, UI patterns, and the approved local IEEE OUI reference CSVs may be reused. Inventory observations must originate from new IpScan scans. Phase 1.5 reused the existing eight IpScan tables without schema changes; Phase 1.6 adds only the approved nullable ComputerName column through migration 002.
