from __future__ import annotations

from datetime import datetime
import json
from threading import Event, Thread
from unittest.mock import patch

import pytest

from app.services.windows_cim import WindowsCimProvider
from app.services.windows_collection import (
    NetworkInterfaceData,
    WindowsCollectionConfig,
    WindowsCollectionFailure,
    WindowsCollectionService,
    WindowsCollectionStatus,
    WindowsComputerData,
    eligible_computer_observation,
)


def eligible_subject():
    observation = {"observation_id": 21, "ip_address": "192.168.10.21", "classification": "COMPUTER"}
    evidence = {
        "id": 71,
        "observation_id": 21,
        "classification": "COMPUTER",
        "source": "IpScan.ManagedEndpointInventory",
        "method": "managed_endpoint_inventory",
        "detail": "Approved managed endpoint record verified for this observation.",
    }
    return {"observation": observation, "evidence": evidence}


class FakeRepository:
    def __init__(self, subject=None):
        self.subject = eligible_subject() if subject is None else subject
        self.persisted = []

    def get_windows_collection_subject(self, observation_id, evidence_id):
        return self.subject

    def persist_windows_collection(self, observation_id, evidence_id, status, data, **kwargs):
        self.persisted.append((observation_id, evidence_id, status, data, kwargs))
        return 800 + len(self.persisted)


class FakeProvider:
    def __init__(self, result=None, failure=None):
        self.result = result or WindowsComputerData(computer_name="PC-21", windows_product_name="Windows 11 Pro")
        self.failure = failure
        self.calls = []

    def collect(self, target_ip, *, timeout_seconds):
        self.calls.append((target_ip, timeout_seconds))
        if self.failure:
            raise self.failure
        return self.result


@pytest.mark.parametrize("classification", ["UNKNOWN", "OTHER_DEVICE"])
def test_non_computer_observations_are_never_sent_to_windows_provider(classification):
    subject = eligible_subject()
    subject["observation"]["classification"] = classification
    repository = FakeRepository(subject)
    provider = FakeProvider()
    service = WindowsCollectionService(repository, provider, config=WindowsCollectionConfig(enabled=True))

    outcome = service.collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.NOT_APPLICABLE
    assert provider.calls == []
    assert repository.persisted == []


def test_computer_classification_without_credible_matching_evidence_is_ineligible():
    subject = eligible_subject()
    subject["evidence"]["method"] = "basic_discovery"
    provider = FakeProvider()

    outcome = WindowsCollectionService(
        FakeRepository(subject), provider, config=WindowsCollectionConfig(enabled=True)
    ).collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.NOT_APPLICABLE
    assert provider.calls == []
    assert eligible_computer_observation(subject["observation"], subject["evidence"]) is False


def test_approved_method_with_untrusted_source_is_ineligible():
    subject = eligible_subject()
    subject["evidence"]["source"] = "user-controlled-source"
    provider = FakeProvider()

    outcome = WindowsCollectionService(
        FakeRepository(subject), provider, config=WindowsCollectionConfig(enabled=True)
    ).collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.NOT_APPLICABLE
    assert provider.calls == []


def test_collection_disabled_records_not_attempted_without_provider_call():
    repository = FakeRepository()
    provider = FakeProvider()

    outcome = WindowsCollectionService(
        repository, provider, config=WindowsCollectionConfig(enabled=False)
    ).collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.NOT_ATTEMPTED
    assert provider.calls == []
    assert repository.persisted[0][2] is WindowsCollectionStatus.NOT_ATTEMPTED


def test_windows_collection_configuration_is_default_off_and_bounded():
    defaults = WindowsCollectionConfig.from_environment({})
    assert defaults.enabled is False
    assert defaults.max_concurrency == 4
    assert defaults.timeout_seconds == 15
    enabled = WindowsCollectionConfig.from_environment({
        "IPSCAN_ENABLE_WINDOWS_COLLECTION": "yes",
        "IPSCAN_WINDOWS_MAX_CONCURRENCY": "2",
        "IPSCAN_WINDOWS_TIMEOUT_SECONDS": "10",
    })
    assert enabled == WindowsCollectionConfig(True, 2, 10)
    with pytest.raises(ValueError, match="between"):
        WindowsCollectionConfig.from_environment({"IPSCAN_WINDOWS_MAX_CONCURRENCY": "17"})
    with pytest.raises(ValueError, match="between"):
        WindowsCollectionConfig.from_environment({"IPSCAN_WINDOWS_TIMEOUT_SECONDS": "61"})


def test_windows_computer_data_is_returned_and_persisted():
    data = WindowsComputerData(
        computer_name="PC-21",
        windows_product_name="Windows 11 Pro",
        edition="Professional",
        release_version="24H2",
        build_number="26100",
        architecture="64-bit",
        client_server_classification="CLIENT",
        manufacturer="Example OEM",
        model="Model A",
        serial_number="SERIAL-21",
        cpu="Example CPU",
        ram_bytes=16_000_000_000,
        bios={"version": "1.2"},
        domain_or_workgroup="example.test",
        installation_date=datetime(2026, 1, 1),
        last_boot_time=datetime(2026, 12, 1),
    )
    repository = FakeRepository()
    provider = FakeProvider(data)

    outcome = WindowsCollectionService(
        repository, provider, config=WindowsCollectionConfig(enabled=True, timeout_seconds=9)
    ).collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.SUCCESS
    assert outcome.data.computer_name == "PC-21"
    assert outcome.data.windows_product_name == "Windows 11 Pro"
    assert repository.persisted[0][3] is data
    assert provider.calls == [("192.168.10.21", 9)]


def test_non_windows_computer_is_not_mislabeled_and_is_not_saved_as_windows_facts():
    repository = FakeRepository()
    provider = FakeProvider(WindowsComputerData(is_windows=False, computer_name="UNVERIFIED"))

    outcome = WindowsCollectionService(
        repository, provider, config=WindowsCollectionConfig(enabled=True)
    ).collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.NOT_APPLICABLE
    assert outcome.data is None
    assert repository.persisted[0][2] is WindowsCollectionStatus.NOT_APPLICABLE
    assert repository.persisted[0][3] is None


@pytest.mark.parametrize(
    ("failure", "status"),
    [
        (WindowsCollectionFailure(WindowsCollectionStatus.ACCESS_DENIED), WindowsCollectionStatus.ACCESS_DENIED),
        (WindowsCollectionFailure(WindowsCollectionStatus.UNREACHABLE), WindowsCollectionStatus.UNREACHABLE),
        (TimeoutError(), WindowsCollectionStatus.TIMEOUT),
        (RuntimeError("private provider exception"), WindowsCollectionStatus.FAILED),
    ],
)
def test_collection_failure_statuses_are_persisted_without_exception_details(failure, status):
    repository = FakeRepository()
    provider = FakeProvider(failure=failure)

    outcome = WindowsCollectionService(
        repository, provider, config=WindowsCollectionConfig(enabled=True)
    ).collect(21, 71)

    assert outcome.status is status
    assert outcome.error_message
    assert "private provider exception" not in outcome.error_message
    assert repository.persisted[0][2] is status


def test_partial_collection_is_preserved_as_partial_with_missing_values():
    data = WindowsComputerData(
        computer_name="PC-21",
        windows_product_name="Windows Server",
        partial=True,
        unavailable_fields=("serial_number", "bios"),
    )
    repository = FakeRepository()

    outcome = WindowsCollectionService(
        repository, FakeProvider(data), config=WindowsCollectionConfig(enabled=True)
    ).collect(21, 71)

    assert outcome.status is WindowsCollectionStatus.PARTIAL
    assert outcome.data.serial_number is None
    assert outcome.data.unavailable_fields == ("serial_number", "bios")


def test_collection_concurrency_is_bounded_and_excess_request_is_not_attempted():
    entered = Event()
    release = Event()

    class BlockingProvider(FakeProvider):
        def collect(self, target_ip, *, timeout_seconds):
            self.calls.append((target_ip, timeout_seconds))
            entered.set()
            assert release.wait(timeout=2)
            return self.result

    repository = FakeRepository()
    provider = BlockingProvider()
    service = WindowsCollectionService(
        repository, provider, config=WindowsCollectionConfig(enabled=True, max_concurrency=1)
    )
    first = []
    worker = Thread(target=lambda: first.append(service.collect(21, 71)))
    worker.start()
    assert entered.wait(timeout=2)
    second = service.collect(21, 71)
    release.set()
    worker.join(timeout=2)

    assert not worker.is_alive()
    assert first[0].status is WindowsCollectionStatus.SUCCESS
    assert second.status is WindowsCollectionStatus.NOT_ATTEMPTED
    assert len(provider.calls) == 1


def test_cim_provider_maps_verified_fields_and_correlates_interface_addresses(monkeypatch):
    payload = {
        "outcome": "SUCCESS",
        "computer_name": "VERIFIED-PC",
        "windows_product_name": "Windows 11 Pro",
        "edition": "Professional",
        "release_version": "24H2",
        "build_number": "26100",
        "architecture": "64-bit",
        "client_server_classification": "CLIENT",
        "manufacturer": "Example OEM",
        "model": "Model A",
        "serial_number": "SERIAL-21",
        "cpu": "Example CPU",
        "ram_bytes": 16000000000,
        "bios": {"version": "1.2"},
        "domain_or_workgroup": "example.test",
        "installation_date": "2026-01-01T00:00:00Z",
        "last_boot_time": "2026-12-01T00:00:00Z",
        "interfaces": [{
            "adapter_name": "Ethernet 1",
            "description": "Adapter A",
            "mac_address": "00:11:22:33:44:55",
            "status": "Up",
            "ipv4_addresses": ["192.168.10.21", "192.168.10.22"],
            "ipv6_addresses": ["2001:db8::21"],
        }],
    }
    monkeypatch.setattr("app.services.windows_cim.os.name", "nt")
    with patch("app.services.windows_cim.subprocess.run", return_value=type("Result", (), {
        "stdout": json.dumps(payload), "returncode": 0
    })()) as run:
        data = WindowsCimProvider().collect("192.168.10.21", timeout_seconds=12)

    command = run.call_args.args[0]
    assert "-EncodedCommand" in command
    assert run.call_args.kwargs["timeout"] == 12
    assert data.computer_name == "VERIFIED-PC"
    assert data.installation_date is not None
    assert data.interfaces[0].ipv4_addresses == ("192.168.10.21", "192.168.10.22")
    assert data.interfaces[0].ipv6_addresses == ("2001:db8::21",)
    assert data.interfaces[0].mac_address == "00:11:22:33:44:55"


def test_cim_provider_timeout_is_explicit_and_never_uses_credentials(monkeypatch):
    import subprocess

    monkeypatch.setattr("app.services.windows_cim.os.name", "nt")
    with patch("app.services.windows_cim.subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 2)) as run:
        with pytest.raises(WindowsCollectionFailure) as error:
            WindowsCimProvider().collect("192.168.10.21", timeout_seconds=2)

    assert error.value.status is WindowsCollectionStatus.TIMEOUT
    assert run.call_args.kwargs["timeout"] == 2
    command = " ".join(run.call_args.args[0])
    assert "Credential" not in command
    assert "Password" not in command


def test_invalid_target_and_timeout_are_rejected_before_provider_execution():
    provider = WindowsCimProvider()
    with pytest.raises(ValueError, match="IPv4"):
        provider.collect("not-an-ip", timeout_seconds=10)
    with pytest.raises(ValueError, match="timeout"):
        provider.collect("192.168.10.21", timeout_seconds=0)


def test_cim_provider_does_not_invoke_remote_command_off_windows(monkeypatch):
    monkeypatch.setattr("app.services.windows_cim.os.name", "posix")
    with patch("app.services.windows_cim.subprocess.run") as run:
        with pytest.raises(WindowsCollectionFailure) as error:
            WindowsCimProvider().collect("192.168.10.21", timeout_seconds=10)

    assert error.value.status is WindowsCollectionStatus.NOT_APPLICABLE
    run.assert_not_called()


def test_interface_payload_preserves_adapter_owned_ip_and_mac_values():
    first = NetworkInterfaceData(
        "Ethernet 1", mac_address="00:11:22:33:44:55", ipv4_addresses=("192.168.1.10",)
    )
    second = NetworkInterfaceData(
        "Ethernet 2", mac_address="00:11:22:33:44:66", ipv4_addresses=("10.0.0.10",)
    )
    assert first.mac_address != second.mac_address
    assert first.ipv4_addresses == ("192.168.1.10",)
    assert second.ipv4_addresses == ("10.0.0.10",)