# IpScan Phase 1.8 - Offline Integration Testing

**Date:** 8 December 2026
**Status:** Offline integration testing completed. The Phase 1.8 checkpoint is authorized for commit and push to `origin/main`. Phase 1.9 has not started.

## Scope and Safety

Phase 1.8 exercised the range-to-discovery-to-classification-to-Windows-collection workflow using synthetic in-memory fixtures and mocked providers. No live network scan, remote Windows authentication, synthetic inventory write to SQL Server, schema change, production service restart, or OpcTagManager access was performed. The ignored `.env` was reviewed with secret values redacted and was not edited.

Phase 1.7 remains the committed baseline: `281e235f138f1b3f16529b92daa3583fd7176b3c` (`feat: complete computer and non-computer inventory views and classification workflow`), pushed to `origin/main`.

## Integration Results

The new workflow tests cover active/inactive range management, overlap deduplication and range associations, mocked discovery outcomes, scanner results, operator classification and evidence history, Windows client/server collection, collection failures, latest-attempt versus latest-success behavior, interface details, and inventory refresh while preserving observation identity and scan context.

A separate restart test confirms that a persisted `RUNNING` session remains visible after a simulated process restart and blocks another scan. No automatic recovery policy was added. An operator must first establish that no scan process is active and then use an approved, audited recovery procedure; history must not be deleted or silently rewritten.

One UI behavior defect was corrected in `static/network_inventory.js`: progress polling had been tied to the page-local scan flag, so refreshing during a database-persisted `RUNNING` session stopped polling. Startup now reads persisted progress and continues polling while the stored status is `RUNNING`, without submitting a scan. JavaScript syntax validation passed. The shared browser environment could not complete its API fetches, so an actual browser refresh-during-running interaction remains unverified.

## Verification

- Full offline Python suite: **124 passed**.
- Focused Windows repository suite after correcting a missing `datetime` import: **4 passed**.
- Node inventory helper suite: **3 passed**.
- `node --check` passed for `static/network_inventory.js` and `static/inventory_view.js`.
- Pylance found the missing `datetime` import in `app/db/repository.py`; it was added, focused repository tests passed, and the file then had no diagnostics. Remaining diagnostics were non-error unused-symbol warnings in other modules/tests.
- `git diff --check` is rerun for the final Phase 1.8 diff.

The loopback-only application startup was verified using the project interpreter from the project root on `127.0.0.1:1875`. `/api/health` returned status `ok`, application `IpScan`, phase `1.7`; the discovery configuration returned live scans disabled, limit 4096, concurrency 8, and hostname resolution enabled. The temporary server and fixture preview server were stopped, and neither temporary port remains in use. Configured deployment port `1864` had no listener during verification. The requested path `D:\AI\IpScan.venv\Scripts\python.exe` does not exist; the project interpreter is `D:\AI\IpScan\.venv\Scripts\python.exe`.

## Browser and Database Checks

The browser preview confirmed the four application tabs, empty-state layout, disabled scan action, navigation, visible search/filter/sort controls, and a 390-pixel viewport without horizontal body overflow. The fixture-only preview server returned data when queried directly from PowerShell, but requests initiated by the shared browser did not complete; the browser routing hook did not intercept them. Consequently, populated details, browser classification submission, browser collection submission, and the progress-resume interaction are not claimed as browser-verified. Service/workflow behavior is covered by offline tests.

Read-only SQL Server verification connected only to `IpScan` on `SQLEXPRESS2025`, TCP 1833. The schema validator found the expected 8 tables and 11 secondary indexes; SQL Server metadata reported 27 total indexes including primary-key and unique-constraint indexes. All eight application tables contained zero rows. `WindowsCollectionAttempt.ComputerName` remains nullable `nvarchar(512)`. No SQL writes or migrations were performed.

## Configuration and Security

The current local configuration is `APP_HOST=0.0.0.0`, `APP_PORT=1864`, and `APP_TIMEZONE=Asia/Bangkok`; no listener was running on port 1864. Hostname resolution is currently enabled through the environment file. Live scans remain disabled. Windows collection remains effectively disabled because `IPSCAN_ENABLE_WINDOWS_COLLECTION` is read from the process environment only, and the enable flag was absent there. The environment file was not changed.

The application has no authenticated-caller authorization layer. Operator classification can create evidence that qualifies an observation for Windows collection if collection is enabled, and inventory APIs expose device details. Before deployment beyond a trusted isolated management network, require an approved network ACL/firewall allowlist or an approved reverse proxy with caller restrictions. Do not enable collection or expose these APIs to untrusted callers.

Real Windows collection still requires an explicitly authorized target, administrator-provisioned WS-Man/CIM, suitable firewall and DNS, domain/Kerberos trust, a usable SPN for the target identity, and least-privilege read access. No remote target prerequisites or authentication were tested.

## Excel Compatibility

The workbook `docs/Template_obsolete_technology rev01.xlsx` was inspected read-only as an OOXML package. It includes client/notebook-PC and server categories, IP address, MAC address, OS version, device type, lease dates, status, owner/project team, station, location, company/unit, business system, zone, criticality, risk treatment, upgrade plan, and target completion date.

IpScan can supply discovered IP address, a MAC address only when local neighbor data provides it, optional hostname, and OUI manufacturer. Authorized Windows collection can supply verified computer name, OS name/edition/version/build, architecture, client/server type, manufacturer/model/serial, CPU/RAM, BIOS, domain/workgroup, dates, and interfaces. Current IpScan does not store or infer the workbook's owner, station, location, lease/purchase, business-system, criticality, risk-treatment, or upgrade-planning fields. Those values require approved manual asset metadata and must not be fabricated from discovery signals. No workbook import/export or asset-management feature was added.

## Remaining Boundaries

- Do not begin Phase 1.9 until the user explicitly approves the scope and acceptance criteria.
- Obtain explicit authorized target ranges before any live scan.
- Obtain deployment caller restrictions and an authorized Windows target before enabling remote collection.
- Define an operator-approved, audited recovery process for stale `RUNNING` sessions before implementing recovery behavior.
- Any schema change, including collection-attempt association for interface snapshots, requires separate approval.
- Commit and push only the reviewed Phase 1.8 file allowlist; do not include ignored environment or runtime files.

## Git State

Phase 1.7 is pushed as `281e235f138f1b3f16529b92daa3583fd7176b3c`. Phase 1.8 adds the offline workflow tests, persisted-progress recovery fix, the missing `datetime` import, this report, and handoff/configuration corrections. The approved Phase 1.8 checkpoint is recorded in Git history. No Phase 1.9 work was performed.