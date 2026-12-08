# IpScan — Project Handoff

**Date:** 8 December 2026
**Purpose:** Use this document to start a new chat and begin developing IpScan without reviewing the entire OpcTagManager conversation.

## 1. Project Overview

| Item | Details |
|---|---|
| Project Name | IpScan |
| Proposed Project Title | IpScan – IT/OT Network & Asset Inventory |
| Local Workspace | `D:\AI\IpScan` |
| Target GitHub Repository | `https://github.com/pathaipi-scg/IpScan` |
| Repository Visibility | Private recommended |
| Source Project | `D:\AI\OpcTagManager` |
| Source Repository | `https://github.com/pathaipi-scg/OpcTagManager` |
| Source Server | `10.28.255.115` (LP2) |
| Last Confirmed Source Branch / Commit | `main` / `cb43ae0` |
| Proposed New Database | Microsoft SQL Server — `IpScan` |

**Proposed GitHub Description:**

> IT/OT Network Discovery, IP and MAC Address Scanning, Device Identification, OS Detection, Network Monitoring, and Asset Inventory Management.

IpScan is the confirmed project name, replacing OTScan because the application is intended to support both IT and OT networks in the future, rather than being limited to industrial devices.

## 2. Objectives and Core Principles

OpcTagManager already includes an operational **OT Network Inventory** page. The objective is to extract its Network Scanner and Network Inventory capabilities into an independent application, reusing working code rather than unnecessarily rewriting the scanner from scratch.

- Follow **COPY → EXTRACT → REFACTOR**, not MOVE.
- Preserve the existing OpcTagManager application and its OT Network Inventory module in full.
- IpScan must run independently of OpcTagManager, Kepware, OPC UA, Historian, and Alarm Sound.
- Use a separate Git repository, Python virtual environment, configuration, application port, and database.
- Do not copy `.git`, `.venv`, real `.env` files, credentials, logs, or complete production datasets into the new repository.
- Reuse only relevant source code, functionality, UI components, and design patterns from OpcTagManager. Never connect to the OpcTagManager database for IpScan data extraction.
- IpScan starts with a fresh database. Do not migrate, import, copy, synchronize, or otherwise transfer any OpcTagManager records, including network profiles/ranges, device inventory, IP/MAC addresses, classifications, manual information, scan history, or Kepware device information.
- All IpScan application tables start empty. Users create new IP ranges in the IP Range Management tab, and IpScan inventory is generated only by future scans performed by IpScan.
- The IEEE OUI CSV files under `D:\AI\IpScan\data` are approved reference data and may continue to be used; they are not legacy inventory records.
- Do not modify, move, or migrate OpcTagManager data. The IpScan Phase 1.3 migration creates and validates only the IpScan schema; it is not a legacy data migration.

## 3. Latest Source Project Status

### Git

The Git Maintenance/Repack issue on LP2 was resolved by stopping stuck Git processes, running `git fsck --connectivity-only`, and fetching with automatic maintenance disabled for that command.

- Restored `checkMapDrive.bat` from HEAD; the working tree was clean before pulling.
- Git pull completed successfully as a fast-forward from `0d13dfd` to `cb43ae0` (10 commits, 48 files).
- Successful command:

```cmd
cd /d D:\AI\OpcTagManager
git -c maintenance.auto=false -c gc.auto=0 pull --ff-only origin main
```

Before copying, verify `git status` and `git log -1 --oneline` again because the source status may have changed after the pull and LP2 troubleshooting. No additional pull or restart is required solely to begin IpScan.

### LP2 Runtime

- OpcTagManager Web: `http://10.28.255.115:1865`
- Existing SQL Database: `OpcTagMgr`
- `LINE_NAME=LP2`, `PRODUCTION_LINE=LP2`
- After correcting legacy TagMaster ownership (`LineName=NULL`), startup reconciliation succeeded: 1,319/1,319 tags, zero inserts, zero TagLevel deletes, successful commit, and reconciliation time of 0.443 s.
- Historian Worker and Web Server startup succeeded, but post-restart InfluxDB writes have not been verified in this document.
- The Alarm List displayed 225 alarms again, and existing mappings could be retrieved.
- New UInt16 0/1 alarms reached the Mini PC. Duplicate mappings (AlarmId 433/435) were observed after saving again; duplicate resolution and automatic reload have not been fully verified.

LP2 Alarm/OPC troubleshooting is separate from IpScan. Do not include OpcTagManager ownership repairs, alarm mapping changes, or SQL migrations in the new project.

## 4. Phase 1 — Extract Existing Network Scanner

### 4.1 Read-only Discovery Before Implementation

Ask GitHub Copilot to inspect the source code at `D:\AI\OpcTagManager` and produce a verified dependency inventory:

| Area | Items to Inspect |
|---|---|
| Backend | Scanner engine, discovery, device identification, inventory services, API routes, validation, background tasks |
| Frontend | OT Network Inventory tab, HTML/JS/CSS, scan controls, device list, profiles, history, API calls |
| Database | Inspect source code and checked-in SQL files for tables, columns, keys, indexes, queries, and migrations; never connect to the OpcTagManager database |
| Configuration | SQL connection, scan settings, timeouts, network profiles, paths, application settings |
| Dependencies | Python packages, Windows commands, external executables, privileges |
| Tests | Relevant scanner/API/database/UI tests and test fixtures |
| Coupling | References to OpcTagManager, LineName, OPC, Kepware, Alarm, Historian, or shared utilities |

Starting points include `OpcTagManager.py`, `services/`, `static/app.js`, `templates/opc_tag_manager.html`, `config/`, `sql/`, `tests/`, and search terms such as `OT Network Inventory`, `NetworkScan`, `NetworkDevice`, and `OTNetworkProfile`. Copilot must verify exact scanner/API filenames and schema definitions from the actual code rather than assuming them.

The existing SSMS screenshots show table names beginning with `NetworkDeviceM`, `NetworkInventor`, `NetworkScanHist`, and `OTNetworkProfil`, but the names are truncated. Verify their complete names and actual structures before designing the new database.

### 4.2 Create the Standalone Application

Once the discovery report has been reviewed and approved:

1. Create `D:\AI\IpScan` and a new Python virtual environment.
2. Copy only the source code, UI, tests, and utilities required for Network Inventory.
3. Separate the API/application entry point and remove dependencies unrelated to the Network Scanner.
4. Create a new `.env.example`, `.gitignore`, dependency manifest, and README without exposing secrets.
5. Design a separate SQL schema for IpScan with reviewable bootstrap/migration scripts.
6. Use the existing UI as the baseline before rebranding and adapting it to IpScan.
7. Run offline/mock tests before testing real networks within authorized scope.
8. Initialize Git and push to the new repository after user approval and secret checks.

**Proposed technology approach:** Retain Python/FastAPI and the existing frontend in Phase 1 if source inspection confirms their suitability. A framework change or complete UI redesign is unnecessary at this stage. MSSQL is the proposed database technology; the new database name, schema, runtime login, and port still require confirmation.

### 4.3 Acceptance Criteria

- IpScan runs without OpcTagManager or Kepware.
- All agreed existing scanner/inventory capabilities operate correctly.
- API, UI, and SQL use only IpScan configuration and its own database.
- No changes are made to the OpcTagManager source code or production data.
- Tests pass, and no credentials or real inventory data are committed to Git.
- The README documents installation, configuration, execution, testing, and scanning limitations.

## 5. Phase 2 — IT/OT Asset Inventory

Extend Network Discovery into an IT/OT asset register for inventory management and IT audits, based on the previously discussed Excel asset register.

| Category | Target Information |
|---|---|
| Network | IP Address, MAC Address, Hostname, Network/Subnet, Last Seen, Online/Offline |
| Device | Device Name, Device Type, Manufacturer/Vendor, Model (when supported by evidence) |
| Windows / OS | OS Name, Version, Edition, Build, Client/Server classification |
| Asset Management | Owner/Team, Station/Location, Active Status, Purchase/Lease, Purchase Date, Lease Dates |
| Reporting | Excel Export for IT Audit, search/filter, scan history |

Proposed design requirements:

- Separate scanner-discovered data from manually maintained data so that subsequent scans do not overwrite Owner, Station, or procurement information.
- Support multiple IP/MAC addresses per device; do not use IP alone as a permanent asset identifier.
- Detect Windows OS details through authorized WMI/CIM or other organization-approved methods when access is available. Do not infer OS details from ping or hostname alone.
- ARP generally exposes MAC addresses within the same Layer 2 network; scanning across VLANs does not guarantee visibility of the destination MAC address.
- A device that does not respond to ping is not necessarily offline.
- Display Unknown/Not Available for information that cannot be verified; do not fabricate values.
- Confirm the exact Excel format and data model with the user before implementation.

## 6. Phase 3 — Network Monitoring (Future)

- Support multiple subnets, VLANs, sites, and plants across IT and OT networks.
- Maintain network profiles and separate scan scopes for each area.
- Provide scheduled discovery, last-seen tracking, online/offline history, and notifications for new devices or IP/MAC changes according to agreed policies.
- Provide dashboards and inventory comparisons between scan runs.
- Configure rate limits, concurrency, timeouts, and exclusion lists appropriate for OT networks.

These are future capabilities and are not required during Phase 1.

## 7. Safety / Production Constraints

- Initial discovery means read-only source inspection, not live network scanning.
- Do not scan subnets or devices outside authorized scope.
- Do not perform aggressive port scanning, credential guessing, or PLC/OPC writes.
- Do not restart OpcTagManager, Kepware, MSSQL, InfluxDB, or Alarm Sound for the IpScan project.
- Do not execute SQL migrations against `OpcTagMgr` to create IpScan.
- Never import or migrate historical records from OpcTagManager into IpScan; this is prohibited, not an approval-gated option.
- Configure new ranges only through IpScan and populate its inventory only through future IpScan scans, after scan scope is approved.
- Never commit real passwords to Git or expose them in reports.

## 8. GitHub Copilot Prompt — Start in a New Chat

Use the following prompt in Copilot with a workspace that can read `D:\AI\OpcTagManager`.

```text
We are starting a new standalone project named IpScan for IT/OT Network Discovery and Asset Inventory.

Source project: D:\AI\OpcTagManager
Source server: 10.28.255.115 (LP2)
Source repository: pathaipi-scg/OpcTagManager
Last confirmed source commit: cb43ae0 on main
Target workspace: D:\AI\IpScan
Target repository: pathaipi-scg/IpScan (private recommended)

The existing OpcTagManager contains an OT Network Inventory module. We want to COPY and EXTRACT this module into IpScan, not move or remove it from the production application. Preserve the existing OpcTagManager and its data.

Start with a read-only discovery phase only.

1. Verify the current source Git branch, HEAD and working-tree status. Do not pull, merge or reset.
2. Locate the complete OT Network Inventory implementation, including scanner services, API routes, frontend components, SQL schema, configuration, background jobs, dependencies and tests.
3. Trace the full workflow from scan request to device discovery, database persistence, inventory display and scan history.
4. Identify all dependencies on OpcTagManager, OPC UA, Kepware, Historian, Alarm and shared utilities. Explain how to isolate or replace each dependency.
5. Identify the exact source files or code sections to copy, refactor or exclude. Do not assume filenames or table names; verify them in the actual source.
6. Propose a standalone IpScan project structure, independent Python environment, configuration, application entry point and SQL Server schema. The proposed database name is IpScan; do not create it yet.
7. Preserve existing scanner functionality in Phase 1. Avoid unnecessary framework changes or redesign.
8. Prepare a future extension plan for IT/OT asset inventory: hostname, IP/MAC, Windows OS version/edition/build, device type, multiple interfaces, owner/team, station, purchase/lease information and Excel export. Separate discovered data from manually maintained asset metadata.
9. Describe tests and acceptance criteria, including running IpScan without OpcTagManager or Kepware.

Safety constraints:
- Do not modify the existing OpcTagManager source code, configuration or database.
- Reuse source code and UI patterns only; never connect to the OpcTagManager database or migrate/import/synchronize/copy its records into IpScan.
- Start IpScan with empty application tables. Create ranges through IpScan's IP Range Management UI; populate inventory only through new IpScan scans. The existing IEEE OUI CSV files in IpScan/data remain approved reference data.
- Do not restart production services or execute network scans.
- Do not create or modify the OpcTagManager database or copy live inventory records.
- An approved IpScan-only schema migration is not a legacy data migration and must not seed sample or production data.
- Do not copy .git, .venv, real .env files, credentials or production logs into the new repository.
- Do not commit or push anything during discovery.
- Report actual evidence and limitations, and wait for approval before implementation.

Deliver a discovery report containing the verified file inventory, API and SQL dependency map, extraction plan, proposed project tree, risks, test plan and exact next steps.
```

## 9. Current Status / Next Action

- [x] Confirmed the project name `IpScan` to support both IT and OT.
- [x] Identified the source project and LP2 server.
- [x] Phase 1.1 source discovery and Phase 1.2 consolidated design reviewed and approved by the user.
- [x] Phase 1.3 database foundation applied and verified; details are in [IpScan_Phase1_3_Database_Foundation_Report.md](IpScan_Phase1_3_Database_Foundation_Report.md).
- [x] Phase 1.4 standalone network inventory foundation implemented and verified; details are in [IpScan_Phase1_4_Standalone_Network_Inventory_Report.md](IpScan_Phase1_4_Standalone_Network_Inventory_Report.md).
- [x] Phase 1.5 database-backed range management, active-range authorization, multi-range scan sessions, overlap handling, persistence, and progress implemented; details are in [IpScan_Phase1_5_Range_Management_and_Scan_Orchestration_Report.md](IpScan_Phase1_5_Range_Management_and_Scan_Orchestration_Report.md).
- [x] Phase 1.5 checkpoint committed and pushed as `9c7ef660497aaa35e9678bee66cdac7d9c0fbb80` (`feat: implement database-backed IP range management and multi-range scan orchestration`).
- [x] Phase 1.6 Windows CIM collection and approved ComputerName migration implemented and verified; details are in [IpScan_Phase1_6_Windows_Computer_Collection_Report.md](IpScan_Phase1_6_Windows_Computer_Collection_Report.md). Phase 1.6 was committed and pushed as `ef86bd9a108cfb1950bfb490d404e244f03b40a0` (`feat: implement authorized Windows computer inventory collection`).
- [x] Phase 1.7 database-backed Computers and Other Devices views, operator classification evidence, observation details/history, filters, and UI tests implemented, verified, committed, and pushed to `origin/main` as `281e235f138f1b3f16529b92daa3583fd7176b3c`; details are in [IpScan_Phase1_7_Inventory_Views_Report.md](IpScan_Phase1_7_Inventory_Views_Report.md).
- [x] Phase 1.8 offline integration testing completed; details and limitations are in [IpScan_Phase1_8_Integration_Testing_Report.md](IpScan_Phase1_8_Integration_Testing_Report.md). The user authorized the Phase 1.8 checkpoint commit and push to `origin/main`.
- [x] Confirmed fresh-database rule: no OpcTagManager records may be extracted, migrated, imported, synchronized, or copied; only source code/design patterns and IpScan's IEEE OUI reference CSVs may be reused.
- [ ] Obtain explicit scan-scope approval before any live network scans.
- [ ] Establish approved API caller restrictions before exposing the app beyond a trusted isolated management network.
- [ ] Obtain explicit approval before starting Phase 1.9, live scans, remote Windows authentication, or any production-facing deployment change.

**Resume note:** Phases 1.1 through 1.8 are complete. Phase 1.7 is pushed as `281e235f138f1b3f16529b92daa3583fd7176b3c`. The Phase 1.8 checkpoint is authorized for commit and push to `origin/main`; its report records scope and validation. Phase 1.9 has not started; stop here until the user explicitly approves its scope. Do not repeat project initialization, discovery, design, database foundation, range/orchestration, Windows collection, or Phase 1.7 implementation. Live probes and Windows collection remain disabled and must not run without approved scope and target authorization. Operator classification is recorded against an exact observation ID with fixed `IpScan.OperatorReview` / `manual_verification` evidence. The application has no authenticated-caller authorization; restrict it to a trusted isolated management network with an approved ACL/firewall allowlist or reverse proxy before exposure. The existing nullable ComputerName migration is the only approved schema change; interface snapshots cannot be attributed to individual collection attempts unless a separate schema change is approved. Never access or transfer OpcTagManager records.

This document records the approved project direction and current handoff status. The Phase 1.3 through Phase 1.6 reports record their implementation and verification evidence.
