from __future__ import annotations

from threading import Barrier, Lock
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.services.classification import ClassificationEvidence, decide_classification
from app.services.discovery import (
    DiscoveryError,
    NetworkDiscoveryService,
    PingResult,
    SystemNeighborResolver,
    SystemPing,
    combine_target_ranges,
    expand_ipv4_range,
    parse_target_text,
)
from app.services.oui import load_oui_files


def oui_database(tmp_path):
    path = tmp_path / "oui.csv"
    path.write_text(
        "Registry,Assignment,Organization Name,Organization Address\nMA-L,0050C2,Synthetic Owner,Test\n",
        encoding="utf-8-sig",
    )
    return load_oui_files({"MA-L": path})


def test_target_ranges_are_validated_deduplicated_and_not_limited_to_a_slash24():
    assert expand_ipv4_range("192.168.10.254", "192.168.11.1") == (
        "192.168.10.254", "192.168.10.255", "192.168.11.0", "192.168.11.1"
    )
    assert combine_target_ranges([
        ("192.168.10.1", "192.168.10.2"),
        ("192.168.10.2", "192.168.10.3"),
        ("192.168.10.8", "192.168.10.8"),
    ]) == ("192.168.10.1", "192.168.10.2", "192.168.10.3", "192.168.10.8")
    assert parse_target_text("192.168.10.1, 192.168.10.2\n192.168.10.1") == (
        "192.168.10.1", "192.168.10.2"
    )


@pytest.mark.parametrize("start,end", [
    ("not-an-ip", "192.168.1.1"),
    ("192.168.1.2", "192.168.1.1"),
    ("127.0.0.1", "127.0.0.1"),
    ("169.254.1.1", "169.254.1.1"),
    ("224.0.0.1", "224.0.0.1"),
    ("0.0.0.0", "0.0.0.0"),
    ("255.255.255.255", "255.255.255.255"),
])
def test_invalid_target_ranges_fail_closed(start, end):
    with pytest.raises(DiscoveryError):
        expand_ipv4_range(start, end)


def test_target_limit_is_enforced():
    with pytest.raises(DiscoveryError, match="limit"):
        expand_ipv4_range("192.168.0.1", "192.168.0.5", max_targets=4)


def test_scan_bounds_parallel_probes_and_reports_each_completed_target():
    barrier = Barrier(2)
    lock = Lock()
    active = 0
    maximum_active = 0
    completed = []

    def ping(address):
        nonlocal active, maximum_active
        with lock:
            active += 1
            maximum_active = max(maximum_active, active)
        try:
            barrier.wait(timeout=2)
            return PingResult(address.endswith(".1"), 1.0)
        finally:
            with lock:
                active -= 1

    class NoNeighbors:
        def resolve(self, _addresses):
            return {}

    class NoHostnames:
        def resolve(self, _address):
            return None

    service = NetworkDiscoveryService(
        ping=ping,
        neighbors=NoNeighbors(),
        hostnames=NoHostnames(),
        max_concurrency=2,
    )
    addresses = [f"192.168.20.{index}" for index in range(1, 5)]

    result = service.scan(addresses, on_target_complete=lambda address, ping_result: completed.append((address, ping_result)))

    assert maximum_active == 2
    assert {address for address, _ in completed} == set(addresses)
    assert len(completed) == len(addresses)
    assert result["progress"]["completed_targets"] == len(addresses)


def test_hostname_resolution_uses_the_same_concurrency_bound():
    barrier = Barrier(2)
    lock = Lock()
    active = 0
    maximum_active = 0

    def hostname(address):
        nonlocal active, maximum_active
        with lock:
            active += 1
            maximum_active = max(maximum_active, active)
        try:
            if address.endswith((".1", ".2")):
                barrier.wait(timeout=2)
            return f"host-{address.rsplit('.', 1)[-1]}.example.test"
        finally:
            with lock:
                active -= 1

    class NoNeighbors:
        def resolve(self, _addresses):
            return {}

    class Hostnames:
        resolve = staticmethod(hostname)

    service = NetworkDiscoveryService(
        ping=lambda _address: PingResult(True, 1.0),
        neighbors=NoNeighbors(),
        hostnames=Hostnames(),
        max_concurrency=2,
    )

    observations = service.scan(["192.168.21.1", "192.168.21.2", "192.168.21.3"])['observations']

    assert maximum_active == 2
    assert all(item["hostname"].endswith(".example.test") for item in observations)


def test_hostname_resolution_can_be_disabled_without_calling_provider():
    class ForbiddenHostnames:
        def resolve(self, _address):
            pytest.fail("Hostname provider must not run when disabled")

    class NoNeighbors:
        def resolve(self, _addresses):
            return {}

    service = NetworkDiscoveryService(
        ping=lambda _address: PingResult(True, 1.0),
        neighbors=NoNeighbors(),
        hostnames=ForbiddenHostnames(),
        resolve_hostnames=False,
    )

    observation = service.scan(["192.168.10.1"])["observations"][0]

    assert observation["hostname"] is None


def test_mocked_icmp_mac_hostname_oui_and_unknown_reachability(tmp_path):
    ping_calls = []
    hostname_calls = []

    def ping(address):
        ping_calls.append(address)
        if address.endswith(".2"):
            return PingResult(False)
        return PingResult(True, 1.25)

    class Neighbors:
        def resolve(self, addresses):
            assert tuple(addresses) == ("192.168.10.1", "192.168.10.2")
            return {
                "192.168.10.1": "00-50-C2-CE-AE-47",
                "192.168.10.2": "00:50:C2:00:00:01",
            }

    class Hostnames:
        def resolve(self, address):
            hostname_calls.append(address)
            return "device.example.test"

    service = NetworkDiscoveryService(
        ping=ping,
        neighbors=Neighbors(),
        hostnames=Hostnames(),
        oui=oui_database(tmp_path),
    )
    result = service.scan(["192.168.10.1", "192.168.10.2"])
    first, second = result["observations"]

    assert ping_calls == ["192.168.10.1", "192.168.10.2"]
    assert hostname_calls == ["192.168.10.1"]
    assert first["reachability_status"] == "REACHABLE"
    assert first["ping_response_ms"] == 1.25
    assert first["mac_address"] == "00:50:C2:CE:AE:47"
    assert first["hostname"] == "device.example.test"
    assert first["oui_manufacturer"] == "Synthetic Owner"
    assert second["reachability_status"] == "NO_RESPONSE"
    assert second["mac_address"] == "00:50:C2:00:00:01"
    assert second["evidence"]["neighbor_cache"]["proves_liveness"] is False
    assert {row["classification"] for row in result["observations"]} == {"UNKNOWN"}
    assert result["progress"]["status"] == "completed"
    assert result["progress"]["completed_targets"] == 2
    assert result["progress"]["reachable_count"] == 1
    assert result["progress"]["mac_count"] == 2


def test_progress_tracks_targets_and_probe_errors_without_claiming_unused():
    service = None
    snapshots = []

    def ping(address):
        snapshots.append(service.progress())
        if address.endswith(".2"):
            raise TimeoutError("synthetic timeout")
        return PingResult(True, 2.5)

    class NoNeighbors:
        def resolve(self, _addresses):
            return {}

    class NoHostnames:
        def resolve(self, _address):
            return None

    service = NetworkDiscoveryService(ping=ping, neighbors=NoNeighbors(), hostnames=NoHostnames())
    result = service.scan(["192.168.10.1", "192.168.10.2"])
    assert [item["completed_targets"] for item in snapshots] == [0, 1]
    assert all(item["status"] == "running" for item in snapshots)
    assert result["observations"][1]["reachability_status"] == "ERROR"
    assert result["observations"][1]["error_message"] == "ICMP probe failed"
    assert "unused" not in result["observations"][1]["evidence"]
    assert result["progress"]["completed_targets"] == 2


def test_system_ping_timeout_is_bounded_and_reported(monkeypatch):
    def timeout(*_args, **_kwargs):
        raise __import__("subprocess").TimeoutExpired("ping", 1)

    with patch("app.services.discovery.subprocess.run", side_effect=timeout) as run:
        result = SystemPing(timeout=1.0)("192.168.10.1")
    assert result.reachable is False
    assert result.error == "ICMP probe unavailable or timed out"
    assert run.call_args.kwargs["timeout"] == 1.0


def test_neighbor_cache_errors_are_preserved_without_claiming_unused():
    class BrokenNeighbors:
        def resolve(self, _addresses):
            raise TimeoutError("synthetic neighbor timeout")

    class NoHostnames:
        def resolve(self, _address):
            return None

    service = NetworkDiscoveryService(
        ping=lambda _address: PingResult(True, 1.0),
        neighbors=BrokenNeighbors(),
        hostnames=NoHostnames(),
    )
    observation = service.scan(["192.168.10.1"])["observations"][0]
    assert observation["mac_address"] is None
    assert observation["error_message"] == "Neighbor cache unavailable or timed out"
    assert observation["evidence"]["neighbor_cache"]["proves_liveness"] is False


def test_neighbor_resolver_accepts_only_on_link_unique_mac_and_excludes_gateway():
    routes = """IPv4 Route Table
0.0.0.0 0.0.0.0 192.168.10.1 192.168.10.20 25
10.20.0.0 255.255.0.0 192.168.10.1 192.168.10.20 10
192.168.10.0 255.255.255.0 On-link 192.168.10.20 281
"""
    arp = """Interface: 192.168.10.20 --- 0x7
  192.168.10.1 00-11-22-33-44-55 dynamic
  192.168.10.22 00-11-22-33-44-55 dynamic
  192.168.10.23 00-50-C2-CE-AE-47 dynamic
  10.20.1.9 00-50-C2-CE-AE-47 dynamic
"""
    with patch("app.services.discovery.subprocess.run", side_effect=[
        SimpleNamespace(returncode=0, stdout=routes),
        SimpleNamespace(returncode=0, stdout=arp),
    ]):
        found = SystemNeighborResolver().resolve([
            "192.168.10.22", "192.168.10.23", "10.20.1.9"
        ])
    assert found == {"192.168.10.23": "00:50:C2:CE:AE:47"}


@pytest.mark.parametrize("source", [
    "mac", "oui", "mac_manufacturer", "hostname", "ttl", "single_open_port"
])
def test_weak_signals_cannot_make_computer_or_other_device_classification(source):
    evidence = [ClassificationEvidence(source, "synthetic", "synthetic evidence")]
    assert decide_classification("COMPUTER", evidence).classification.value == "UNKNOWN"
    assert decide_classification("OTHER_DEVICE", evidence).classification.value == "UNKNOWN"


def test_classification_decision_preserves_explicit_supporting_evidence():
    evidence = ClassificationEvidence("operator_review", "manual_verification", "Reviewed device owner record")
    decision = decide_classification("COMPUTER", [evidence])
    assert decision.classification.value == "COMPUTER"
    assert decision.evidence == (evidence,)


def test_windows_route_and_neighbor_parsers_reject_invalid_entries():
    from app.services.discovery import parse_windows_neighbors, parse_windows_routes

    assert parse_windows_routes("not a route\n192.168.1.0 255.255.0.1 On-link 192.168.1.4 2") == ()
    assert parse_windows_neighbors("999.1.1.1 00-11-22-33-44-55 dynamic") == {}