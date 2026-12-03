from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from fastapi import HTTPException, Request

from app.main import APP_HOST, APP_PORT, APP_TIMEZONE_NAME, ScanRequest, app, create_app


class RecordingDiscovery:
    def __init__(self):
        self.calls = []
        self.oui = SimpleNamespace(diagnostics=())

    def scan(self, targets):
        self.calls.append(tuple(targets))
        return {"observations": [], "progress": {"status": "completed"}}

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
    assert {"/", "/api/health", "/api/oui", "/api/discovery/progress", "/api/discovery/scan"} <= paths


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
    assert "No observations yet" in html
    assert "No computer observations yet" in html
    assert "No other-device observations yet" in html
    assert "172.28.231" not in html
    assert "10.28.255" not in html
    assert "Kepware" not in html and "OPC UA" not in html and "Historian" not in html


def test_scan_endpoint_denies_requests_until_an_ipscan_scope_is_authorized():
    discovery = RecordingDiscovery()
    application = create_app(discovery=discovery, repository=object())
    route = next(route for route in application.routes if route.path == "/api/discovery/scan")
    request = SimpleNamespace(app=application)
    try:
        route.endpoint(ScanRequest(targets=["192.168.10.1"]), request)
    except HTTPException as error:
        assert error.status_code == 409
    else:
        raise AssertionError("An unconfigured scan scope was accepted")
    assert discovery.calls == []


def test_authorized_test_scope_uses_only_the_injected_discovery_service():
    discovery = RecordingDiscovery()
    application = create_app(
        discovery=discovery,
        repository=object(),
        scan_authorizer=lambda targets: targets == ("192.168.10.1", "192.168.10.2"),
    )
    route = next(route for route in application.routes if route.path == "/api/discovery/scan")
    response = route.endpoint(
        ScanRequest(targets=["192.168.10.1", "192.168.10.2"]),
        SimpleNamespace(app=application),
    )
    assert response["progress"]["status"] == "completed"
    assert discovery.calls == [("192.168.10.1", "192.168.10.2")]


def test_health_route_does_not_open_database_or_start_discovery():
    route = next(route for route in app.routes if route.path == "/api/health")
    assert route.endpoint() == {"status": "ok", "application": "IpScan", "phase": "1.4"}