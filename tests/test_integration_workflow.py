from __future__ import annotations

from datetime import datetime
from threading import Event, Thread
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.main import (
    NetworkProfileRequest,
    OperatorClassificationRequest,
    ScanRequest,
    WindowsCollectionRequest,
    create_app,
)
from app.services.discovery import NetworkDiscoveryService, PingResult
from app.services.oui import load_oui_files
from app.services.orchestration import ScanOrchestrator, ScanRuntimeConfig, validate_network_profile
from app.services.windows_collection import (
    NetworkInterfaceData,
    WindowsCollectionConfig,
    WindowsCollectionFailure,
    WindowsCollectionService,
    WindowsCollectionStatus,
    WindowsComputerData,
)


class MemoryWorkflowRepository:
    def __init__(self):
        self.profiles = {}
        self.sessions = []
        self.observations = {}
        self.next_profile_id = 1
        self.next_session_id = 1
        self.next_execution_id = 1
        self.next_observation_id = 1
        self.next_evidence_id = 1
        self.next_attempt_id = 1
        self.progress_updates = []

    def list_network_profiles(self, *, include_inactive=False):
        return [
            dict(profile)
            for profile in self.profiles.values()
            if include_inactive or profile["is_active"]
        ]

    def save_network_profile(self, values, profile_id=None):
        if profile_id is None:
            profile_id = self.next_profile_id
            self.next_profile_id += 1
        elif profile_id not in self.profiles:
            raise LookupError("Network profile was not found.")
        self.profiles[profile_id] = {"id": profile_id, **dict(values)}
        return profile_id

    def deactivate_network_profile(self, profile_id):
        profile = self.profiles.get(profile_id)
        if profile is None or not profile["is_active"]:
            raise LookupError("Active network profile was not found.")
        profile["is_active"] = False

    def begin_scan(self, selection_mode, profile_ids, *, max_targets):
        if any(session["status"] == "RUNNING" for session in self.sessions):
            raise RuntimeError("A scan session is already running.")
        if selection_mode == "ALL_ACTIVE":
            if profile_ids:
                raise ValueError("ALL_ACTIVE mode does not accept range IDs.")
            selected = self.list_network_profiles()
        else:
            selected = [self.profiles[item] for item in profile_ids if item in self.profiles and self.profiles[item]["is_active"]]
            if len(selected) != len(profile_ids):
                raise LookupError("One or more selected ranges do not exist or are inactive.")
        if selection_mode == "SINGLE" and len(selected) != 1:
            raise ValueError("Select exactly one active range for SINGLE mode.")
        if selection_mode == "MULTIPLE" and len(selected) < 2:
            raise ValueError("Select at least two active ranges for MULTIPLE mode.")
        if not selected:
            raise LookupError("No active ranges are available for this scan.")

        from app.services.discovery import combine_target_ranges, expand_ipv4_range

        ranges = []
        for profile in selected:
            addresses = expand_ipv4_range(
                profile["start_ip_address"], profile["end_ip_address"], max_targets=max_targets
            )
            ranges.append({
                "id": profile["id"],
                "network_name": profile["network_name"],
                "start_ip_address": profile["start_ip_address"],
                "end_ip_address": profile["end_ip_address"],
                "subnet_prefix": profile["subnet_prefix"],
                "addresses": addresses,
                "scan_range_execution_id": self.next_execution_id,
            })
            self.next_execution_id += 1
        targets = combine_target_ranges(
            ((item["start_ip_address"], item["end_ip_address"]) for item in ranges),
            max_targets=max_targets,
        )
        session_id = self.next_session_id
        self.next_session_id += 1
        self.sessions.append({
            "session_id": session_id,
            "selection_mode": selection_mode,
            "status": "RUNNING",
            "target_count": len(targets),
            "completed_targets": 0,
            "discovered_count": 0,
            "ranges": ranges,
            "observations": [],
        })
        return {"session_id": session_id, "targets": targets, "ranges": ranges}

    def update_scan_progress(self, session_id, completed_count, discovered_count, range_counts):
        self.progress_updates.append((session_id, completed_count, discovered_count, list(range_counts)))
        session = self._session(session_id)
        session["completed_targets"] = completed_count
        session["discovered_count"] = discovered_count
        for item, counts in zip(session["ranges"], range_counts):
            item.update(counts)

    def complete_scan(self, session_id, observations, range_ids_by_ip, range_counts):
        session = self._session(session_id)
        range_names = {
            item["scan_range_execution_id"]: item["network_name"]
            for item in session["ranges"]
        }
        inserted_ids = []
        for record in observations:
            observation_id = self.next_observation_id
            self.next_observation_id += 1
            evidence_id = self.next_evidence_id
            self.next_evidence_id += 1
            names = list(dict.fromkeys(
                range_names[item] for item in range_ids_by_ip.get(record["ip_address"], ())
            ))
            evidence = {
                "evidence_id": evidence_id,
                "classification": record["classification"],
                "source": "IpScan.NetworkDiscovery",
                "method": "basic_discovery",
                "detail": "Discovery signals are not definitive classification evidence.",
                "evidenced_at": record["observed_at"].isoformat(sep=" "),
            }
            self.observations[observation_id] = {
                **record,
                "observation_id": observation_id,
                "scan_session_id": session_id,
                "manufacturer": record.get("oui_manufacturer"),
                "device_type": None,
                "associated_ip_ranges": names,
                "classification_evidence": evidence,
                "classification_history": [dict(evidence)],
                "collection_attempts": [],
                "interfaces": [],
            }
            inserted_ids.append(observation_id)
        session["observations"] = inserted_ids
        session["completed_targets"] = len(observations)
        session["discovered_count"] = sum(
            item["reachability_status"] == "REACHABLE" for item in observations
        )
        session["status"] = "PARTIAL" if any(
            item.get("error_message") or item["reachability_status"] == "ERROR"
            for item in observations
        ) else "COMPLETED"
        for item, counts in zip(session["ranges"], range_counts):
            item.update(counts)
            item["status"] = "PARTIAL" if counts.get("has_errors") else "COMPLETED"
        return inserted_ids

    def fail_scan(self, session_id, _error_message):
        session = self._session(session_id)
        session["status"] = "FAILED" if session["completed_targets"] == 0 else "PARTIAL"

    def latest_scan_progress(self):
        if not self.sessions:
            return {"status": "idle", "ranges": []}
        session = self.sessions[-1]
        return {
            "session_id": session["session_id"],
            "selection_mode": session["selection_mode"],
            "status": session["status"],
            "total_targets": session["target_count"],
            "completed_targets": session["completed_targets"],
            "discovered_count": session["discovered_count"],
            "ranges": [{
                "scan_range_execution_id": item["scan_range_execution_id"],
                "network_profile_id": item["id"],
                "network_name": item["network_name"],
                "status": item.get("status", "RUNNING"),
                "target_count": len(item["addresses"]),
                "probed_count": item.get("probed_count", 0),
                "discovered_count": item.get("discovered_count", 0),
            } for item in session["ranges"]],
        }

    def record_operator_classification(self, observation_id, classification, evidence_detail):
        observation = self.observations.get(observation_id)
        if observation is None:
            raise LookupError("Observation was not found.")
        evidence = {
            "evidence_id": self.next_evidence_id,
            "classification": classification,
            "source": "IpScan.OperatorReview",
            "method": "manual_verification",
            "detail": evidence_detail,
            "evidenced_at": datetime(2026, 12, 8, 11).isoformat(sep=" "),
        }
        self.next_evidence_id += 1
        observation["classification"] = classification
        observation["classification_evidence"] = evidence
        observation["classification_history"].insert(0, dict(evidence))
        return {"observation_id": observation_id, **evidence}

    def get_windows_collection_subject(self, observation_id, evidence_id):
        observation = self.observations.get(observation_id)
        if observation is None:
            return None
        evidence = observation["classification_evidence"]
        if evidence["evidence_id"] != evidence_id:
            return None
        return {
            "observation": {
                "observation_id": observation_id,
                "ip_address": observation["ip_address"],
                "classification": observation["classification"],
            },
            "evidence": {
                "observation_id": observation_id,
                "classification": evidence["classification"],
                "source": evidence["source"],
                "method": evidence["method"],
                "detail": evidence["detail"],
            },
        }

    def persist_windows_collection(
        self, observation_id, evidence_id, status, data, *, started_at, completed_at, error_message
    ):
        observation = self.observations[observation_id]
        if observation["classification_evidence"]["evidence_id"] != evidence_id:
            raise LookupError("Current classification evidence changed.")
        attempt = {
            "attempt_id": self.next_attempt_id,
            "status": status.value,
            "started_at": started_at.isoformat(sep=" ") if started_at else None,
            "completed_at": completed_at.isoformat(sep=" "),
            "computer_name": data.computer_name if data else None,
            "windows_product_name": data.windows_product_name if data else None,
            "edition": data.edition if data else None,
            "release_version": data.release_version if data else None,
            "build_number": data.build_number if data else None,
            "architecture": data.architecture if data else None,
            "client_server_classification": data.client_server_classification if data else None,
            "manufacturer": data.manufacturer if data else None,
            "model": data.model if data else None,
            "serial_number": data.serial_number if data else None,
            "cpu": data.cpu if data else None,
            "ram_bytes": data.ram_bytes if data else None,
            "bios": data.bios if data else None,
            "domain_or_workgroup": data.domain_or_workgroup if data else None,
            "installation_date": data.installation_date.isoformat(sep=" ") if data and data.installation_date else None,
            "last_boot_time": data.last_boot_time.isoformat(sep=" ") if data and data.last_boot_time else None,
            "error_message": error_message,
        }
        self.next_attempt_id += 1
        observation["collection_attempts"].insert(0, attempt)
        if data and status in {WindowsCollectionStatus.SUCCESS, WindowsCollectionStatus.PARTIAL}:
            for interface in data.interfaces:
                for address in interface.ipv4_addresses or (None,):
                    observation["interfaces"].append({
                        "adapter_name": interface.adapter_name,
                        "description": interface.description,
                        "ipv4_address": address,
                        "ipv6_addresses": list(interface.ipv6_addresses),
                        "mac_address": interface.mac_address,
                        "status": interface.status,
                        "observed_at": completed_at.isoformat(sep=" "),
                    })
        return attempt["attempt_id"]

    def list_inventory_observations(self, view, *, session_id=None):
        records = list(self.observations.values())
        if view == "scanner":
            if session_id is None:
                session_id = self.sessions[-1]["session_id"] if self.sessions else None
            records = [item for item in records if item["scan_session_id"] == session_id]
        elif view == "computers":
            records = [item for item in records if item["classification"] == "COMPUTER"]
        else:
            records = [item for item in records if item["classification"] in {"OTHER_DEVICE", "UNKNOWN"}]
        output = []
        for record in records:
            current = {
                key: value for key, value in record.items()
                if key not in {"classification_history", "collection_attempts", "interfaces"}
            }
            if view == "computers":
                attempts = record["collection_attempts"]
                current["latest_collection_attempt"] = dict(attempts[0]) if attempts else None
                current["latest_successful_collection"] = next(
                    (dict(item) for item in attempts if item["status"] == "SUCCESS"), None
                )
            output.append(current)
        return {"view": view, "session": None, "observations": output}

    def observation_inventory_details(self, observation_id):
        record = self.observations.get(observation_id)
        if record is None:
            return None
        attempts = record["collection_attempts"]
        details = {
            key: value for key, value in record.items()
            if key not in {"collection_attempts", "interfaces"}
        }
        details["classification_history"] = [dict(item) for item in record["classification_history"]]
        if record["classification"] == "COMPUTER":
            details["latest_collection_attempt"] = dict(attempts[0]) if attempts else None
            details["latest_successful_collection"] = next(
                (dict(item) for item in attempts if item["status"] == "SUCCESS"), None
            )
            details["collection_history"] = [dict(item) for item in attempts]
            details["interfaces"] = [dict(item) for item in record["interfaces"]]
            details["interface_scope"] = "observation-level; not associated with an individual collection attempt"
        return details

    def windows_collection_history(self, observation_id):
        record = self.observations.get(observation_id)
        attempts = record["collection_attempts"] if record else []
        return {
            "observation_id": observation_id,
            "latest_attempt": dict(attempts[0]) if attempts else None,
            "latest_successful_attempt": next(
                (dict(item) for item in attempts if item["status"] == "SUCCESS"), None
            ),
        }

    def _session(self, session_id):
        return next(item for item in self.sessions if item["session_id"] == session_id)


class FakeNeighborProvider:
    def resolve(self, addresses):
        return {
            address: "00:50:C2:00:00:01"
            for address in addresses
            if address.endswith((".10", ".12"))
        }


class FakeHostnameProvider:
    def resolve(self, address):
        return f"host-{address.rsplit('.', 1)[-1]}.example.test"


class FakeWindowsProvider:
    def __init__(self, data=None, failure=None):
        self.data = data or WindowsComputerData(computer_name="VERIFIED-WS-10")
        self.failure = failure
        self.calls = []

    def collect(self, target_ip, *, timeout_seconds):
        self.calls.append((target_ip, timeout_seconds))
        if self.failure:
            raise self.failure
        return self.data


def get_route(application, path, method="GET"):
    return next(route for route in application.routes if route.path == path and method in route.methods)


def range_payload(name, start, end):
    return NetworkProfileRequest(
        network_name=name,
        start_ip_address=start,
        end_ip_address=end,
        subnet_prefix=24,
        description=None,
        is_active=True,
        display_order=0,
    )


def test_end_to_end_mocked_range_scan_classification_and_windows_collection(tmp_path):
    oui_file = tmp_path / "oui.csv"
    oui_file.write_text(
        "Registry,Assignment,Organization Name,Organization Address\nMA-L,0050C2,Synthetic Vendor,Test\n",
        encoding="utf-8-sig",
    )
    oui = load_oui_files({"MA-L": oui_file})

    def ping(address):
        if address.endswith(".11"):
            return PingResult(False)
        if address.endswith(".13"):
            return PingResult(False, error="mock ICMP timeout")
        return PingResult(True, 1.25)

    discovery = NetworkDiscoveryService(
        ping=ping,
        neighbors=FakeNeighborProvider(),
        hostnames=FakeHostnameProvider(),
        oui=oui,
        max_targets=16,
        max_concurrency=2,
        resolve_hostnames=True,
    )
    repository = MemoryWorkflowRepository()
    config = ScanRuntimeConfig(live_scans_enabled=True, max_targets=16, max_concurrency=2)
    application = create_app(discovery=discovery, repository=repository, scan_config=config)
    request = SimpleNamespace(app=application)

    create_range = get_route(application, "/api/ranges", "POST")
    north_id = create_range.endpoint(range_payload("North", "192.0.2.10", "192.0.2.12"), request)["id"]
    south_id = create_range.endpoint(range_payload("South", "192.0.2.12", "192.0.2.14"), request)["id"]
    inactive_id = create_range.endpoint(range_payload("Retired", "192.0.2.30", "192.0.2.30"), request)["id"]
    update_range = get_route(application, "/api/ranges/{profile_id}", "PUT")
    update_range.endpoint(north_id, range_payload("North revised", "192.0.2.10", "192.0.2.12"), request)
    get_route(application, "/api/ranges/{profile_id}/deactivate", "POST").endpoint(inactive_id, request)
    assert [item["network_name"] for item in repository.list_network_profiles()] == ["North revised", "South"]

    scan_route = get_route(application, "/api/discovery/scan", "POST")
    with pytest.raises(HTTPException) as inactive:
        scan_route.endpoint(ScanRequest(selection_mode="MULTIPLE", range_ids=[north_id, inactive_id]), request)
    assert inactive.value.status_code == 422
    assert repository.sessions == []

    result = scan_route.endpoint(ScanRequest(selection_mode="MULTIPLE", range_ids=[north_id, south_id]), request)
    session_id = result["session_id"]
    assert len(result["observations"]) == 5
    assert result["progress"]["status"] == "PARTIAL"
    assert result["progress"]["total_targets"] == 5
    assert result["progress"]["completed_targets"] == 5
    assert discovery.progress()["status"] == "completed"
    assert repository.progress_updates[-1][1:3] == (5, 3)
    assert len({item["ip_address"] for item in result["observations"]}) == 5

    scanner_route = get_route(application, "/api/inventory/{view}")
    scanner_results = scanner_route.endpoint("scanner", request, session_id)
    assert len(scanner_results["observations"]) == 5
    overlapping = next(item for item in scanner_results["observations"] if item["ip_address"].endswith(".12"))
    assert overlapping["associated_ip_ranges"] == ["North revised", "South"]
    assert overlapping["classification"] == "UNKNOWN"
    assert overlapping["manufacturer"] == "Synthetic Vendor"
    assert next(item for item in scanner_results["observations"] if item["ip_address"].endswith(".11"))["hostname"] is None
    assert next(item for item in scanner_results["observations"] if item["ip_address"].endswith(".13"))["reachability_status"] == "ERROR"

    records_by_ip = {item["ip_address"]: item for item in scanner_results["observations"]}
    computer_id = records_by_ip["192.0.2.10"]["observation_id"]
    other_id = records_by_ip["192.0.2.12"]["observation_id"]
    classify_route = get_route(application, "/api/observations/{observation_id}/classification", "POST")
    computer_result = classify_route.endpoint(
        computer_id,
        OperatorClassificationRequest(
            classification="COMPUTER",
            evidence_detail="Verified in the authorized workstation inventory.",
            operator_confirmed=True,
        ),
        request,
    )
    other_result = classify_route.endpoint(
        other_id,
        OperatorClassificationRequest(
            classification="OTHER_DEVICE",
            evidence_detail="Matched to the authorized switch inventory as network equipment.",
            operator_confirmed=True,
        ),
        request,
    )
    assert computer_result["observation_id"] == computer_id
    assert other_result["observation_id"] == other_id
    assert len(repository.observations[computer_id]["classification_history"]) == 2
    with pytest.raises(HTTPException) as wrong_id:
        classify_route.endpoint(9999, OperatorClassificationRequest(
            classification="COMPUTER", evidence_detail="Verified", operator_confirmed=True
        ), request)
    assert wrong_id.value.status_code == 404

    interfaces = (
        NetworkInterfaceData(
            "Ethernet 1", "Wired adapter", "00:11:22:33:44:55",
            ("192.0.2.10", "192.0.2.110"), ("2001:db8::10",), "Up",
        ),
        NetworkInterfaceData(
            "Wi-Fi", "Wireless adapter", "00:11:22:33:44:66",
            ("192.0.2.111",), (), "Up",
        ),
    )
    windows_data = WindowsComputerData(
        computer_name="VERIFIED-WS-10",
        windows_product_name="Windows 11 Pro",
        edition="Professional",
        release_version="24H2",
        build_number="26100",
        architecture="64-bit",
        client_server_classification="CLIENT",
        manufacturer="Example OEM",
        model="Model A",
        interfaces=interfaces,
    )
    collection_config = WindowsCollectionConfig(enabled=True, max_concurrency=2, timeout_seconds=10)
    provider = FakeWindowsProvider(windows_data)
    application.state.windows_collection_config = collection_config
    application.state.windows_collection = WindowsCollectionService(repository, provider, config=collection_config)
    collect_route = get_route(application, "/api/windows-collection", "POST")
    collected = collect_route.endpoint(
        WindowsCollectionRequest(
            observation_id=computer_id,
            classification_evidence_id=computer_result["evidence_id"],
        ),
        request,
    )
    assert collected["status"] == "SUCCESS"
    assert collected["data"].computer_name == "VERIFIED-WS-10"
    assert provider.calls == [("192.0.2.10", 10)]

    denied_provider = FakeWindowsProvider(failure=WindowsCollectionFailure(WindowsCollectionStatus.ACCESS_DENIED))
    application.state.windows_collection = WindowsCollectionService(repository, denied_provider, config=collection_config)
    latest = collect_route.endpoint(
        WindowsCollectionRequest(
            observation_id=computer_id,
            classification_evidence_id=computer_result["evidence_id"],
        ),
        request,
    )
    assert latest["status"] == "ACCESS_DENIED"

    refreshed_other_devices = scanner_route.endpoint("other-devices", request)["observations"]
    unknown_record = next(item for item in refreshed_other_devices if item["classification"] == "UNKNOWN")
    unknown_evidence_id = repository.observations[unknown_record["observation_id"]]["classification_evidence"]["evidence_id"]
    other_evidence_id = other_result["evidence_id"]
    for observation_id, evidence_id in (
        (unknown_record["observation_id"], unknown_evidence_id),
        (other_id, other_evidence_id),
    ):
        not_applicable = collect_route.endpoint(
            WindowsCollectionRequest(observation_id=observation_id, classification_evidence_id=evidence_id),
            request,
        )
        assert not_applicable["status"] == "NOT_APPLICABLE"
    assert denied_provider.calls == [("192.0.2.10", 10)]

    computers = scanner_route.endpoint("computers", request)["observations"]
    other_devices = scanner_route.endpoint("other-devices", request)["observations"]
    computer_row = next(item for item in computers if item["observation_id"] == computer_id)
    assert computer_row["hostname"] == "host-10.example.test"
    assert computer_row["latest_collection_attempt"]["status"] == "ACCESS_DENIED"
    assert computer_row["latest_successful_collection"]["computer_name"] == "VERIFIED-WS-10"
    assert {item["classification"] for item in other_devices} == {"UNKNOWN", "OTHER_DEVICE"}

    details_route = get_route(application, "/api/observations/{observation_id}")
    details = details_route.endpoint(computer_id, request)
    assert details["classification_history"][0]["evidence_id"] == computer_result["evidence_id"]
    assert len(details["classification_history"]) == 2
    assert [item["status"] for item in details["collection_history"]] == ["ACCESS_DENIED", "SUCCESS"]
    assert len(details["interfaces"]) == 3
    assert details["interfaces"][0]["ipv6_addresses"] == ["2001:db8::10"]
    history = get_route(application, "/api/windows-collection/{observation_id}/history").endpoint(computer_id, request)
    assert history["latest_attempt"]["status"] == "ACCESS_DENIED"
    assert history["latest_successful_attempt"]["computer_name"] == "VERIFIED-WS-10"
    refreshed_scanner = scanner_route.endpoint("scanner", request, session_id)["observations"]
    refreshed_by_id = {item["observation_id"]: item for item in refreshed_scanner}
    assert set(refreshed_by_id) == {item["observation_id"] for item in scanner_results["observations"]}
    assert refreshed_by_id[computer_id]["classification"] == "COMPUTER"
    assert refreshed_by_id[computer_id]["ip_address"] == "192.0.2.10"
    assert refreshed_by_id[computer_id]["scan_session_id"] == session_id
    assert refreshed_by_id[computer_id]["associated_ip_ranges"] == ["North revised"]
    assert repository.latest_scan_progress()["session_id"] == session_id


def test_duplicate_scan_submission_and_restart_leave_session_state_explicit():
    repository = MemoryWorkflowRepository()
    profile = validate_network_profile({
        "network_name": "Test",
        "start_ip_address": "192.0.2.50",
        "end_ip_address": "192.0.2.50",
    }, max_targets=4)
    profile_id = repository.save_network_profile(profile)
    entered = Event()
    release = Event()

    def slow_ping(_address):
        entered.set()
        assert release.wait(timeout=3)
        return PingResult(True, 1.0)

    discovery = NetworkDiscoveryService(
        ping=slow_ping,
        neighbors=FakeNeighborProvider(),
        hostnames=FakeHostnameProvider(),
        resolve_hostnames=False,
        max_concurrency=1,
    )
    config = ScanRuntimeConfig(live_scans_enabled=True, max_targets=4, max_concurrency=1)
    orchestrator = ScanOrchestrator(repository, discovery, config=config)
    outcome = []

    def run_scan():
        outcome.append(orchestrator.scan("SINGLE", [profile_id]))

    worker = Thread(target=run_scan)
    worker.start()
    assert entered.wait(timeout=2)
    with pytest.raises(RuntimeError, match="already running"):
        orchestrator.scan("SINGLE", [profile_id])
    assert len(repository.sessions) == 1
    release.set()
    worker.join(timeout=3)
    assert not worker.is_alive()
    assert outcome[0]["progress"]["status"] == "COMPLETED"

    interrupted_repository = MemoryWorkflowRepository()
    interrupted_profile_id = interrupted_repository.save_network_profile(profile)
    interrupted_repository.sessions.append({
        "session_id": 900,
        "selection_mode": "SINGLE",
        "status": "RUNNING",
        "target_count": 1,
        "completed_targets": 0,
        "discovered_count": 0,
        "ranges": [],
        "observations": [],
    })
    restarted = ScanOrchestrator(interrupted_repository, discovery, config=config)
    with pytest.raises(RuntimeError, match="already running"):
        restarted.scan("SINGLE", [interrupted_profile_id])
    assert interrupted_repository.sessions[0]["status"] == "RUNNING"
    assert len(interrupted_repository.sessions) == 1


@pytest.mark.parametrize("server_type", ["CLIENT", "SERVER"])
def test_windows_client_and_server_collection_keep_verified_identity(server_type):
    repository = MemoryWorkflowRepository()
    repository.observations[7] = {
        "observation_id": 7,
        "ip_address": "192.0.2.70",
        "classification": "COMPUTER",
        "scan_session_id": 1,
        "classification_evidence": {
            "evidence_id": 8,
            "classification": "COMPUTER",
            "source": "IpScan.OperatorReview",
            "method": "manual_verification",
            "detail": "Verified from authorized inventory.",
        },
        "classification_history": [],
        "collection_attempts": [],
        "interfaces": [],
    }
    data = WindowsComputerData(
        computer_name=f"VERIFIED-{server_type}",
        windows_product_name="Windows Server" if server_type == "SERVER" else "Windows 11 Pro",
        edition="Datacenter" if server_type == "SERVER" else "Professional",
        release_version="2025" if server_type == "SERVER" else "24H2",
        build_number="26100",
        architecture="64-bit",
        client_server_classification=server_type,
    )
    outcome = WindowsCollectionService(
        repository,
        FakeWindowsProvider(data),
        config=WindowsCollectionConfig(enabled=True),
    ).collect(7, 8)
    assert outcome.status is WindowsCollectionStatus.SUCCESS
    attempt = repository.observations[7]["collection_attempts"][0]
    assert attempt["computer_name"] == f"VERIFIED-{server_type}"
    assert attempt["windows_product_name"] == data.windows_product_name
    assert attempt["edition"] == data.edition
    assert attempt["release_version"] == data.release_version
    assert attempt["build_number"] == "26100"
    assert attempt["architecture"] == "64-bit"
    assert attempt["client_server_classification"] == server_type