from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from fastapi import HTTPException, Request
import pytest
from pydantic import ValidationError

from app.main import (
    APP_HOST,
    APP_PORT,
    APP_TIMEZONE_NAME,
    NetworkProfileRequest,
    OperatorClassificationRequest,
    ScanRequest,
    app,
    create_app,
)
from app.services.discovery import PingResult
from app.services.orchestration import ScanRuntimeConfig


class RecordingDiscovery:
    def __init__(self):
        self.calls = []
        self.oui = SimpleNamespace(diagnostics=())

    def scan(self, targets, *, on_target_complete=None):
        self.calls.append(tuple(targets))
        observations = []
        for address in targets:
            if on_target_complete:
                on_target_complete(address, PingResult(True, 1.0))
            observations.append({"ip_address": address, "reachability_status": "REACHABLE"})
        return {"observations": observations, "progress": {"status": "completed"}}

    def progress(self):
        return {"status": "idle"}


def request_for(application):
    return Request({
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": [],
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 1234),
        "root_path": "",
        "app": application,
    })


def test_standalone_application_imports_and_has_expected_runtime_settings():
    assert app.title == "IpScan"
    assert (APP_HOST, APP_PORT, APP_TIMEZONE_NAME) == ("0.0.0.0", 1864, "Asia/Bangkok")
    paths = {route.path for route in app.routes}
    assert {
        "/", "/api/health", "/api/oui", "/api/ranges", "/api/discovery/config",
        "/api/discovery/progress", "/api/discovery/scan", "/api/windows-collection/config",
        "/api/windows-collection", "/api/windows-collection/{observation_id}/history",
        "/api/inventory/{view}", "/api/observations/{observation_id}",
        "/api/observations/{observation_id}/classification",
    } <= paths


def test_application_sources_have_no_opctagmanager_or_unrelated_runtime_imports():
    project = Path(__file__).parents[1]
    forbidden_imports = {"OpcTagManager", "services.kepware_config_api", "services.sql_connection"}
    for path in (project / "app").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                names = {node.module or ""}
            else:
                continue
            assert not names & forbidden_imports, path


def test_home_view_has_real_empty_states_and_no_synthetic_scan_results():
    route = next(route for route in app.routes if route.path == "/")
    response = route.endpoint(request_for(app))
    html = response.body.decode("utf-8")
    assert response.status_code == 200
    assert "No observations in IpScan" in html
    assert 'data-view="computers"' in html
    assert 'data-view="other-devices"' in html
    assert "172.28.231" not in html
    assert "10.28.255" not in html
    assert "Kepware" not in html and "OPC UA" not in html and "Historian" not in html


def test_scan_endpoint_is_disabled_by_default_and_rejects_arbitrary_targets():
    discovery = RecordingDiscovery()
    application = create_app(discovery=discovery, repository=object())
    route = next(route for route in application.routes if route.path == "/api/discovery/scan")
    request = SimpleNamespace(app=application)
    with pytest.raises(ValidationError):
        ScanRequest(selection_mode="SINGLE", range_ids=[1], targets=["192.168.10.1"])
    with pytest.raises(HTTPException) as error:
        route.endpoint(ScanRequest(selection_mode="SINGLE", range_ids=[1]), request)
    assert error.value.status_code == 409
    assert discovery.calls == []


class ApiScanRepository:
    def __init__(self):
        self.started = None
        self.completed = None
        self.saved_profile = None
        self.deactivated = None

    def list_network_profiles(self, *, include_inactive=False):
        return [{"id": 8, "network_name": "Test range", "is_active": True, "description": None}]

    def save_network_profile(self, values, profile_id=None):
        self.saved_profile = (values, profile_id)
        return profile_id or 8

    def deactivate_network_profile(self, profile_id):
        self.deactivated = profile_id

    def begin_scan(self, mode, profile_ids, *, max_targets):
        self.started = (mode, tuple(profile_ids), max_targets)
        return {
            "session_id": 40,
            "targets": ("192.168.10.1", "192.168.10.2"),
            "ranges": [{
                "id": 8,
                "network_name": "Test range",
                "addresses": ("192.168.10.1", "192.168.10.2"),
                "scan_range_execution_id": 90,
            }],
        }

    def update_scan_progress(self, *_args):
        return None

    def complete_scan(self, *args):
        self.completed = args
        return [100, 101]

    def fail_scan(self, *_args):
        raise AssertionError("The mocked scan should complete")


def test_enabled_test_scan_uses_only_database_selected_range_ids():
    discovery = RecordingDiscovery()
    repository = ApiScanRepository()
    application = create_app(
        discovery=discovery,
        repository=repository,
        scan_config=ScanRuntimeConfig(live_scans_enabled=True, max_targets=10, max_concurrency=2),
    )
    route = next(route for route in application.routes if route.path == "/api/discovery/scan")
    response = route.endpoint(
        ScanRequest(selection_mode="SINGLE", range_ids=[8]),
        SimpleNamespace(app=application),
    )
    assert response["progress"]["status"] == "COMPLETED"
    assert discovery.calls == [("192.168.10.1", "192.168.10.2")]
    assert repository.started == ("SINGLE", (8,), 10)
    assert repository.completed[2] == {"192.168.10.1": [90], "192.168.10.2": [90]}


def test_health_route_does_not_open_database_or_start_discovery():
    route = next(route for route in app.routes if route.path == "/api/health")
    assert route.endpoint() == {"status": "ok", "application": "IpScan", "phase": "1.7"}


class InventoryApiRepository(ApiScanRepository):
    def __init__(self):
        super().__init__()
        self.classification = None

    def list_inventory_observations(self, view, *, session_id=None):
        return {"view": view, "session": None, "observations": []}

    def observation_inventory_details(self, observation_id):
        return {"observation_id": observation_id, "classification": "UNKNOWN"}

    def record_operator_classification(self, observation_id, classification, evidence_detail):
        self.classification = (observation_id, classification, evidence_detail)
        return {
            "observation_id": observation_id,
            "classification": classification,
            "evidence_id": 83,
            "evidence_source": "IpScan.OperatorReview",
            "method": "manual_verification",
            "evidence_detail": evidence_detail,
            "evidenced_at": "2026-12-08 11:30:00",
        }


def test_inventory_routes_use_repository_and_confirmed_operator_classification():
    repository = InventoryApiRepository()
    application = create_app(repository=repository)
    request = SimpleNamespace(app=application)
    inventory_route = next(route for route in application.routes if route.path == "/api/inventory/{view}")
    detail_route = next(route for route in application.routes if route.path == "/api/observations/{observation_id}")
    classify_route = next(route for route in application.routes if route.path == "/api/observations/{observation_id}/classification")

    assert inventory_route.endpoint("computers", request) == {
        "view": "computers", "session": None, "observations": []
    }
    assert detail_route.endpoint(82, request) == {"observation_id": 82, "classification": "UNKNOWN"}
    payload = OperatorClassificationRequest(
        classification="COMPUTER",
        evidence_detail="Confirmed in the authorized workstation inventory.",
        operator_confirmed=True,
    )
    result = classify_route.endpoint(82, payload, request)
    assert result["evidence_source"] == "IpScan.OperatorReview"
    assert result["method"] == "manual_verification"
    assert repository.classification == (82, "COMPUTER", payload.evidence_detail)


def test_operator_classification_api_requires_explicit_confirmation():
    repository = InventoryApiRepository()
    application = create_app(repository=repository)
    classify_route = next(route for route in application.routes if route.path == "/api/observations/{observation_id}/classification")
    payload = OperatorClassificationRequest(
        classification="OTHER_DEVICE",
        evidence_detail="Confirmed from authorized inventory.",
        operator_confirmed=False,
    )

    with pytest.raises(HTTPException) as error:
        classify_route.endpoint(82, payload, SimpleNamespace(app=application))

    assert error.value.status_code == 422
    assert repository.classification is None


def test_windows_collection_api_is_off_by_default_and_accepts_only_observation_ids():
    from app.main import WindowsCollectionRequest

    repository = ApiScanRepository()
    application = create_app(repository=repository)
    config_route = next(route for route in application.routes if route.path == "/api/windows-collection/config")
    config = config_route.endpoint(SimpleNamespace(app=application))
    assert config["enabled"] is False
    assert config["transport"] == "CIM over WS-Man with Kerberos process identity"

    with pytest.raises(ValidationError):
        WindowsCollectionRequest(observation_id=10, classification_evidence_id=5, ip_address="192.168.10.1")


def test_range_api_validates_before_saving_and_supports_soft_deactivation():
    repository = ApiScanRepository()
    application = create_app(repository=repository)
    request = SimpleNamespace(app=application)
    create_route = next(route for route in application.routes if route.path == "/api/ranges" and "POST" in route.methods)
    valid_payload = {
        "network_name": "Line A",
        "start_ip_address": "192.168.10.1",
        "end_ip_address": "192.168.10.20",
        "subnet_prefix": 24,
        "description": None,
        "is_active": True,
        "display_order": 0,
    }
    assert create_route.endpoint(NetworkProfileRequest(**valid_payload), request) == {"id": 8}
    assert repository.saved_profile[0]["network_name"] == "Line A"

    invalid_payload = {**valid_payload, "start_ip_address": "192.168.10.20", "end_ip_address": "192.168.10.1"}
    with pytest.raises(HTTPException) as invalid:
        create_route.endpoint(NetworkProfileRequest(**invalid_payload), request)
    assert invalid.value.status_code == 422
    assert repository.saved_profile[0]["start_ip_address"] == "192.168.10.1"

    deactivate_route = next(route for route in application.routes if route.path == "/api/ranges/{profile_id}/deactivate")
    assert deactivate_route.endpoint(8, request) == {"id": 8, "is_active": False}
    assert repository.deactivated == 8