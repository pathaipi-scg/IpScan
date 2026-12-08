from __future__ import annotations

from datetime import datetime

import pytest

from app.services.discovery import PingResult
from app.services.orchestration import (
    CONCURRENCY_ENVIRONMENT_VARIABLE,
    DEFAULT_SCAN_TARGET_LIMIT,
    LIVE_SCAN_ENVIRONMENT_VARIABLE,
    TARGET_LIMIT_ENVIRONMENT_VARIABLE,
    ScanOrchestrator,
    ScanRuntimeConfig,
    validate_network_profile,
)


class FakeRepository:
    def __init__(self):
        self.begin_calls = []
        self.progress_calls = []
        self.completed = None
        self.failed = []

    def list_network_profiles(self, *, include_inactive=False):
        return []

    def save_network_profile(self, values, profile_id=None):
        return profile_id or 81

    def deactivate_network_profile(self, profile_id):
        return None

    def begin_scan(self, mode, profile_ids, *, max_targets):
        self.begin_calls.append((mode, tuple(profile_ids), max_targets))
        ranges = [
            {
                "id": 10,
                "network_name": "Plant north",
                "addresses": ("192.168.30.1", "192.168.30.2"),
                "scan_range_execution_id": 101,
            },
            {
                "id": 11,
                "network_name": "Plant south",
                "addresses": ("192.168.30.2", "192.168.30.3"),
                "scan_range_execution_id": 102,
            },
        ]
        return {
            "session_id": 501,
            "targets": ("192.168.30.1", "192.168.30.2", "192.168.30.3"),
            "ranges": ranges,
        }

    def update_scan_progress(self, session_id, completed_count, discovered_count, range_counts):
        self.progress_calls.append((session_id, completed_count, discovered_count, range_counts))

    def complete_scan(self, session_id, observations, range_ids_by_ip, range_counts):
        self.completed = (session_id, observations, range_ids_by_ip, range_counts)
        return [701, 702, 703]

    def fail_scan(self, session_id, error_message):
        self.failed.append((session_id, error_message))

    def latest_scan_progress(self):
        return {"status": "idle", "ranges": []}


class FakeDiscovery:
    def __init__(self, *, error_ip=None):
        self.error_ip = error_ip
        self.targets = ()

    def scan(self, targets, *, on_target_complete=None):
        self.targets = tuple(targets)
        observations = []
        for address in self.targets:
            error = address == self.error_ip
            result = PingResult(not error, 1.0 if not error else None, "synthetic failure" if error else None)
            if on_target_complete:
                on_target_complete(address, result)
            observations.append({
                "ip_address": address,
                "reachability_status": "ERROR" if error else "REACHABLE",
                "observed_at": datetime(2026, 12, 3),
            })
        return {"observations": observations, "progress": {"status": "completed"}}


def test_live_scans_are_disabled_by_default_before_database_or_probe_work():
    repository = FakeRepository()
    discovery = FakeDiscovery()
    service = ScanOrchestrator(repository, discovery, config=ScanRuntimeConfig())

    with pytest.raises(PermissionError, match="disabled"):
        service.scan("SINGLE", [10])

    assert repository.begin_calls == []
    assert discovery.targets == ()


def test_scan_deduplicates_overlapping_ranges_and_persists_every_range_link():
    repository = FakeRepository()
    discovery = FakeDiscovery()
    service = ScanOrchestrator(
        repository,
        discovery,
        config=ScanRuntimeConfig(live_scans_enabled=True, max_targets=10, max_concurrency=2),
    )

    result = service.scan("MULTIPLE", [10, 11])

    assert repository.begin_calls == [("MULTIPLE", (10, 11), 10)]
    assert discovery.targets == ("192.168.30.1", "192.168.30.2", "192.168.30.3")
    assert repository.completed[0] == 501
    assert repository.completed[2]["192.168.30.2"] == [101, 102]
    assert len(repository.completed[1]) == 3
    assert result["progress"]["status"] == "COMPLETED"
    assert result["progress"]["completed_targets"] == 3
    assert repository.progress_calls[-1][1:3] == (3, 3)


def test_partial_probe_failures_are_reported_without_stopping_other_targets():
    repository = FakeRepository()
    discovery = FakeDiscovery(error_ip="192.168.30.2")
    service = ScanOrchestrator(
        repository,
        discovery,
        config=ScanRuntimeConfig(live_scans_enabled=True, max_targets=10, max_concurrency=2),
    )

    result = service.scan("MULTIPLE", [10, 11])

    assert len(result["observations"]) == 3
    assert result["progress"]["status"] == "PARTIAL"
    assert result["progress"]["ranges"][0]["status"] == "PARTIAL"
    assert result["progress"]["ranges"][1]["status"] == "PARTIAL"


def test_neighbor_cache_error_is_reported_as_partial_discovery():
    class NeighborErrorDiscovery(FakeDiscovery):
        def scan(self, targets, *, on_target_complete=None):
            result = super().scan(targets, on_target_complete=on_target_complete)
            result["observations"][0]["error_message"] = "Neighbor cache unavailable"
            result["observations"][0]["reachability_status"] = "NO_RESPONSE"
            return result

    repository = FakeRepository()
    service = ScanOrchestrator(
        repository,
        NeighborErrorDiscovery(),
        config=ScanRuntimeConfig(live_scans_enabled=True, max_targets=10, max_concurrency=2),
    )

    result = service.scan("MULTIPLE", [10, 11])

    assert result["progress"]["status"] == "PARTIAL"
    assert any(item["has_errors"] for item in repository.completed[3])


def test_network_profile_validation_and_runtime_limit_defaults():
    profile = validate_network_profile({
        "network_name": "  Line A  ",
        "start_ip_address": "192.168.1.1",
        "end_ip_address": "192.168.1.8",
        "subnet_prefix": 24,
    }, max_targets=8)
    assert profile["network_name"] == "Line A"
    assert profile["description"] is None
    assert ScanRuntimeConfig.from_environment({}).max_targets == DEFAULT_SCAN_TARGET_LIMIT
    configured = ScanRuntimeConfig.from_environment({
        LIVE_SCAN_ENVIRONMENT_VARIABLE: "true",
        TARGET_LIMIT_ENVIRONMENT_VARIABLE: "512",
        CONCURRENCY_ENVIRONMENT_VARIABLE: "4",
    })
    assert configured == ScanRuntimeConfig(True, 512, 4)
    with pytest.raises(ValueError, match="between"):
        ScanRuntimeConfig.from_environment({TARGET_LIMIT_ENVIRONMENT_VARIABLE: "65537"})
    with pytest.raises(ValueError, match="between"):
        ScanRuntimeConfig.from_environment({CONCURRENCY_ENVIRONMENT_VARIABLE: "65"})
    with pytest.raises(ValueError, match="limit"):
        validate_network_profile({
            "network_name": "Too large",
            "start_ip_address": "192.168.1.1",
            "end_ip_address": "192.168.1.9",
        }, max_targets=8)
    with pytest.raises(ValueError, match="prefix"):
        validate_network_profile({
            "network_name": "Bad prefix",
            "start_ip_address": "192.168.1.1",
            "end_ip_address": "192.168.1.1",
            "subnet_prefix": 33,
        }, max_targets=8)
