from __future__ import annotations

from datetime import datetime

import pytest

from app.db.repository import SqlServerDiscoveryRepository
from app.services.windows_collection import (
    NetworkInterfaceData,
    WindowsCollectionStatus,
    WindowsComputerData,
)
from tests.test_repository import FakeConnection


ELIGIBLE_ROW = (
    "COMPUTER",
    "COMPUTER",
    "IpScan.ManagedEndpointInventory",
    "managed_endpoint_inventory",
    "Verified managed endpoint entry.",
    21,
    301,
)


def test_persistence_revalidates_current_classification_and_matching_evidence():
    connection = FakeConnection(fetchone_responses=[("UNKNOWN", *ELIGIBLE_ROW[1:])])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    with pytest.raises(PermissionError, match="requires current COMPUTER"):
        repository.persist_windows_collection(
            21,
            71,
            WindowsCollectionStatus.SUCCESS,
            WindowsComputerData(computer_name="PC-21"),
            started_at=datetime(2026, 12, 8),
            completed_at=datetime(2026, 12, 8),
            error_message=None,
        )

    assert connection.rolled_back and not connection.committed
    assert not any("INSERT INTO dbo.WindowsCollectionAttempt" in sql for sql, _ in connection.fake_cursor.calls)


def test_persistence_appends_computer_name_and_related_interface_rows_atomically():
    connection = FakeConnection(fetchone_responses=[ELIGIBLE_ROW])
    repository = SqlServerDiscoveryRepository(lambda: connection)
    data = WindowsComputerData(
        computer_name="VERIFIED-PC-21",
        windows_product_name="Windows 11 Pro",
        interfaces=(
            NetworkInterfaceData(
                "Ethernet 1",
                "Adapter A",
                "00:11:22:33:44:55",
                ("192.168.10.21", "192.168.10.22"),
                ("2001:db8::21",),
                "Up",
            ),
            NetworkInterfaceData(
                "Ethernet 2",
                "Adapter B",
                "00:11:22:33:44:66",
                ("10.0.0.21",),
                (),
                "Down",
            ),
        ),
    )

    attempt_id = repository.persist_windows_collection(
        21,
        71,
        WindowsCollectionStatus.SUCCESS,
        data,
        started_at=datetime(2026, 12, 8, 10),
        completed_at=datetime(2026, 12, 8, 10, 1),
        error_message=None,
    )

    assert attempt_id == 101
    assert connection.committed and not connection.rolled_back
    statements = connection.fake_cursor.calls
    assert "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE" in statements[0][0]
    assert "WITH (UPDLOCK, HOLDLOCK)" in statements[1][0]
    attempt_insert = next(call for call in statements if "INSERT INTO dbo.WindowsCollectionAttempt" in call[0])
    assert "ComputerName" in attempt_insert[0]
    assert "VERIFIED-PC-21" in attempt_insert[1]
    interfaces = [call for call in statements if "INSERT INTO dbo.ComputerInterfaceObservation" in call[0]]
    assert len(interfaces) == 3
    assert [(call[1][2], call[1][11], call[1][12]) for call in interfaces] == [
        ("Ethernet 1", "192.168.10.21", "00:11:22:33:44:55"),
        ("Ethernet 1", "192.168.10.22", "00:11:22:33:44:55"),
        ("Ethernet 2", "10.0.0.21", "00:11:22:33:44:66"),
    ]
    assert all(call[1][8] == 301 for call in interfaces)
    assert "2001:db8::21" in interfaces[0][1][-1]
    assert '"interface_status": "Up"' in interfaces[0][1][-1]


def test_interface_and_attempt_writes_roll_back_together_on_persistence_error():
    connection = FakeConnection(fail_on="INSERT INTO dbo.ComputerInterfaceObservation", fetchone_responses=[ELIGIBLE_ROW])
    repository = SqlServerDiscoveryRepository(lambda: connection)
    data = WindowsComputerData(
        computer_name="VERIFIED-PC-21",
        interfaces=(NetworkInterfaceData("Ethernet", ipv4_addresses=("192.168.10.21",)),),
    )

    with pytest.raises(RuntimeError, match="synthetic persistence failure"):
        repository.persist_windows_collection(
            21,
            71,
            WindowsCollectionStatus.PARTIAL,
            data,
            started_at=datetime(2026, 12, 8),
            completed_at=datetime(2026, 12, 8),
            error_message="partial",
        )

    assert connection.rolled_back and not connection.committed


def test_history_reads_latest_attempt_and_latest_success_separately():
    latest = (103, "ACCESS_DENIED", "cim", datetime(2026, 12, 8), datetime(2026, 12, 8), None, None, None, "denied")
    success = (102, "SUCCESS", "cim", datetime(2026, 12, 7), datetime(2026, 12, 7), "PC-21", "Windows 11", "26100", None)
    connection = FakeConnection(fetchone_responses=[latest, success])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    result = repository.windows_collection_history(21)

    assert result["latest_attempt"]["status"] == "ACCESS_DENIED"
    assert result["latest_successful_attempt"]["attempt_id"] == 102
    assert all(call[1] == (21,) for call in connection.fake_cursor.calls)
    assert "DeviceObservationID=?" in connection.fake_cursor.calls[0][0]
    assert "CollectionStatus='SUCCESS'" in connection.fake_cursor.calls[1][0]