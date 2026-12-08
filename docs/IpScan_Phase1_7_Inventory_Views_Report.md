# IpScan Phase 1.7 - Inventory Views and Operator Classification

**Date:** 8 December 2026
**Status:** Implemented, verified offline, committed, and pushed to `origin/main` as `281e235f138f1b3f16529b92daa3583fd7176b3c`. Phase 1.8 integration testing is documented separately and is not part of this Phase 1.7 commit.

## Scope and Safety

Phase 1.7 adds database-backed Computers and Other Devices views, observation details, and an operator classification workflow to the existing native HTML/JavaScript/CSS application. The four existing tabs remain: Network Scanner, Computers, Other Devices, and IP Range Management. The UI displays only records already stored in the IpScan database; it creates no sample inventory rows. No scan, remote Windows authentication, collection, migration, or database write was performed during implementation or verification. OpcTagManager source, configuration, and database were not accessed.

The operator classification route is an implemented write capability, but it was not invoked against the live database. It requires explicit confirmation, a positive observation database ID, a supported classification, and 1-2000 characters of operator evidence detail. The repository locks and checks that exact observation in a serializable transaction, appends evidence using the server-fixed `IpScan.OperatorReview` / `manual_verification` source and method, then updates that observation's current classification in the same transaction. It does not join or update observations by IP address.

## Inventory Behavior

- Network Scanner shows observations from the latest stored scan session by default and supports an explicit session ID through the API. It displays discovery identity, reachability, response time, current classification, observation time, and associated range snapshots.
- Computers includes only observations currently classified `COMPUTER`. Its list keeps the latest Windows collection attempt separate from the latest successful collection. The successful result supplies Windows identity and OS fields; an unsuccessful later attempt does not replace the displayed last successful data.
- Other Devices includes current `OTHER_DEVICE` and `UNKNOWN` observations while keeping those classifications distinct in the list and filter.
- All three result views support case-insensitive search, combined filters, and numeric-aware sortable columns. Refresh reloads from the database.
- Observation details are fetched by observation ID and include scan/range context, current evidence, and classification history. COMPUTER details add complete collection-attempt history, latest attempt and latest successful values, and the observation's interface records.
- Interface history is explicitly labeled observation/session-level. The existing schema has no `CollectionAttemptID`, so an interface snapshot cannot be attributed to an individual attempt. No schema change was made; any such change remains a separately reviewed and approved recommendation.
- Tab switching lazily fetches the selected inventory view. It does not submit a discovery scan. The Start discovery control remains governed by the existing default-off scan configuration. Windows collection remains default-off and unavailable unless server configuration enables it and the observation has current approved COMPUTER evidence.

The ComputerName nullable-column migration was approved and applied in Phase 1.6. Phase 1.7 adds no schema change and no migration.

## Windows Compatibility and Collection Prerequisites

The existing collector uses CIM over WS-Man with Kerberos and the current Windows process identity. It has no credential parameter or authentication fallback. Collection requires an authorized target with reachable, provisioned WinRM/CIM, suitable firewall and domain/Kerberos trust, a usable SPN for the target identity, and least-privilege read access.

- Domain-joined Windows targets can work when DNS/FQDN resolution, SPN registration, domain trust, WinRM/CIM availability, and read permissions align.
- Kerberos to an IP address often cannot find a matching SPN. The collector does not fall back to another authentication method.
- Workgroup computers are not supported by this Kerberos-only design. A separately approved managed endpoint agent or centrally authorized domain-joined collector is a safer future option; do not enable TrustedHosts or add credential fallback without separate security approval.
- Windows Server is supported only when its configured WS-Man/CIM services and queried providers are available and authorized.
- Older Windows releases may lack required WMF, WinRM, CIM cmdlets, or providers. Missing provider data may produce partial or unsupported results.
- Disabled or unreachable WinRM is reported as unreachable; insufficient permissions as access denied. No target prerequisites were tested against a remote system in this phase.

## Security and Deployment Boundary

The application has no authenticated-caller authorization layer. The local project configuration binds to `0.0.0.0` on port `1864`; the classification and Windows collection APIs must not be exposed on an untrusted network. Before deployment, restrict reachability to a trusted isolated management network and apply a network ACL/firewall allowlist or an approved reverse proxy with caller restrictions. A loopback bind behind an approved proxy may be considered in a separately reviewed deployment change. No authentication framework, firewall rule, or network change was added.

Live scanning and Windows collection were not enabled. The browser preview used only `127.0.0.1:1874`; tab changes produced inventory GET requests and no POST to `/api/discovery/scan`.

## Database Verification

Read-only checks verified the target `IpScan` / `SQLEXPRESS2025` / TCP `1833`. The schema validator passed with 8 expected tables and 11 expected secondary indexes. SQL Server metadata showed 27 total indexes when the 8 primary-key indexes and 8 unique-constraint indexes are also counted. This is the same known counting distinction; no schema adjustment was needed.

All eight application tables were empty at verification:

| Table | Rows |
|---|---:|
| NetworkProfile | 0 |
| ScanSession | 0 |
| ScanRangeExecution | 0 |
| DeviceObservation | 0 |
| ObservationRange | 0 |
| DeviceClassificationEvidence | 0 |
| WindowsCollectionAttempt | 0 |
| ComputerInterfaceObservation | 0 |

The read-only repository query paths for latest scanner observations, an absent session, Computers, Other Devices, and a nonexistent observation detail all executed successfully. Each list was empty and missing details returned no record. No fixture or permanent row was inserted.

## Verification

- Full offline Python suite using the selected project interpreter: **120 passed**.
- Node built-in inventory helper suite: **3 passed**.
- `node --check` passed for `static/network_inventory.js` and `static/inventory_view.js`.
- Pylance reported no errors in the changed Python modules; `git diff --check` passed.
- Local browser preview verified all four tabs, database-backed empty states, the responsive inventory layout, and no scan POST when switching tabs.
- No live network scan, remote CIM call, or write test was performed.

The project interpreter used was `D:\AI\IpScan\.venv\Scripts\python.exe`. The path `D:\AI\IpScan.venv\Scripts\python.exe` is absent; the existing environment is the `.venv` directory beneath the project root.

## Changed Files and Git State

Implementation changes are in `app/db/repository.py`, `app/main.py`, `templates/index.html`, `static/network_inventory.js`, `static/inventory_view.js`, and `static/app.css`, with offline tests in `tests/test_repository.py`, `tests/test_app.py`, and `tests/test_inventory_view.js`. This report and the project handoff document the phase and its verification.

Phase 1.6 was committed and pushed to `origin/main` as `ef86bd9a108cfb1950bfb490d404e244f03b40a0` (`feat: implement authorized Windows computer inventory collection`). Phase 1.7 was committed and pushed to `origin/main` as `281e235f138f1b3f16529b92daa3583fd7176b3c` (`feat: complete computer and non-computer inventory views and classification workflow`). Phase 1.8 testing and its follow-up progress recovery fix are documented in the separate Phase 1.8 integration report.

## Remaining Approval Boundaries

Before enabling live scans, obtain explicit authorized target scope. Before enabling Windows collection, confirm target prerequisites and deployment caller restrictions. The application still needs an approved caller authorization boundary before APIs are exposed beyond a trusted isolated management network. A schema change to associate interfaces with individual collection attempts requires separate approval. Phase 1.8 has completed offline testing; see the Phase 1.8 integration report for remaining boundaries.