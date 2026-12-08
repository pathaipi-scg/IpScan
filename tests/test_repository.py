from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime

import pytest

from app.db.repository import SqlServerDiscoveryRepository
from app.services.discovery import DiscoveryObservation


class FakeCursor:
    def __init__(self, *, fail_on=None, rows=(), fetchone_responses=(), fetchall_responses=()):
        self.calls = []
        self.row = None
        self.fail_on = fail_on
        self.closed = False
        self.next_id = 100
        self.rowcount = 1
        self.rows = list(rows)
        self.fetchone_responses = list(fetchone_responses)
        self.fetchall_responses = list(fetchall_responses)

    def execute(self, statement, *params):
        self.calls.append((statement, params))
        if self.fail_on and self.fail_on in statement:
            raise RuntimeError("synthetic persistence failure")
        if "OUTPUT INSERTED.id" in statement:
            self.next_id += 1
            self.row = (self.next_id,)
        return self

    def fetchone(self):
        if self.fetchone_responses:
            return self.fetchone_responses.pop(0)
        row, self.row = self.row, None
        return row

    def fetchall(self):
        if self.fetchall_responses:
            return self.fetchall_responses.pop(0)
        rows, self.rows = self.rows, []
        return rows

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, *, fail_on=None, rows=(), fetchone_responses=(), fetchall_responses=()):
        self.fake_cursor = FakeCursor(
            fail_on=fail_on,
            rows=rows,
            fetchone_responses=fetchone_responses,
            fetchall_responses=fetchall_responses,
        )
        self.committed = False
        self.rolled_back = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def cursor(self):
        return self.fake_cursor

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


def observation():
    return DiscoveryObservation(
        ip_address="192.168.10.20",
        reachability_status="NO_RESPONSE",
        ping_response_ms=None,
        mac_address=None,
        hostname=None,
        oui_manufacturer=None,
        classification="UNKNOWN",
        evidence={"icmp": {"reachable": False}, "neighbor_cache": {"proves_liveness": False}},
        error_message=None,
        observed_at=datetime(2026, 12, 3, 10, 0, 0),
    )


def test_repository_appends_observation_evidence_and_range_link_with_id_first_schema():
    connection = FakeConnection()
    repository = SqlServerDiscoveryRepository(lambda: connection)

    ids = repository.append_observations(12, 34, [observation()])

    assert ids == [101]
    assert connection.committed and not connection.rolled_back
    assert connection.fake_cursor.closed
    statements = [sql for sql, _ in connection.fake_cursor.calls]
    assert "dbo.DeviceObservation" in statements[0]
    assert "ScanSessionID" in statements[0] and "OUTPUT INSERTED.id" in statements[0]
    assert "dbo.DeviceClassificationEvidence" in statements[1]
    assert "dbo.ObservationRange" in statements[2]
    assert all("OpcTag" not in sql and "Kepware" not in sql for sql in statements)
    assert connection.fake_cursor.calls[0][1][0] == 12
    assert connection.fake_cursor.calls[2][1] == (101, 34, 12)


def test_repository_rolls_back_partial_observation_write():
    connection = FakeConnection(fail_on="dbo.ObservationRange")
    repository = SqlServerDiscoveryRepository(lambda: connection)

    with pytest.raises(RuntimeError, match="synthetic persistence failure"):
        repository.append_observations(12, 34, [observation()])

    assert connection.rolled_back and not connection.committed
    assert connection.fake_cursor.closed


def test_operator_classification_appends_fixed_evidence_and_updates_same_observation():
    evidenced_at = datetime(2026, 12, 8, 11, 30)
    connection = FakeConnection(fetchone_responses=[(42,), (77, evidenced_at)])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    result = repository.record_operator_classification(
        42,
        "COMPUTER",
        "Operator verified this endpoint in the authorized workstation inventory.",
    )

    calls = connection.fake_cursor.calls
    assert connection.committed and not connection.rolled_back
    assert "SERIALIZABLE" in calls[0][0]
    assert "DeviceObservation WITH (UPDLOCK, HOLDLOCK)" in calls[1][0]
    assert calls[1][1] == (42,)
    assert "INSERT INTO dbo.DeviceClassificationEvidence" in calls[2][0]
    assert "IpScan.OperatorReview" in calls[2][0]
    assert "manual_verification" in calls[2][0]
    assert calls[2][1] == (42, "COMPUTER", "Operator verified this endpoint in the authorized workstation inventory.")
    assert calls[3][0] == "UPDATE dbo.DeviceObservation SET DeviceClassification=? WHERE id=?"
    assert calls[3][1] == ("COMPUTER", 42)
    assert result["evidence_id"] == 77
    assert result["evidenced_at"] == "2026-12-08 11:30:00"


def test_operator_classification_rejects_invalid_values_before_connecting():
    repository = SqlServerDiscoveryRepository(lambda: pytest.fail("Connection must not be opened"))
    with pytest.raises(ValueError, match="Classification"):
        repository.record_operator_classification(42, "SERVER", "verified")
    with pytest.raises(ValueError, match="detail"):
        repository.record_operator_classification(42, "UNKNOWN", " ")


def test_scanner_inventory_reads_latest_session_and_preserves_range_associations():
    started = datetime(2026, 12, 8, 10)
    completed = datetime(2026, 12, 8, 10, 5)
    observed = datetime(2026, 12, 8, 10, 2)
    observation_row = (
        101, 71, "192.168.10.1", "00:11:22:33:44:55", "host-a", "Vendor A", None,
        "REACHABLE", 2.5, "UNKNOWN", observed, started, completed, 201,
        "IpScan.NetworkDiscovery", "basic_discovery", "Not definitive", observed,
    )
    connection = FakeConnection(
        fetchone_responses=[(71, started, completed)],
        fetchall_responses=[
            [observation_row],
            [(101, "Line A"), (101, "Line B")],
        ],
    )
    repository = SqlServerDiscoveryRepository(lambda: connection)

    result = repository.list_inventory_observations("scanner")

    assert result["session"]["session_id"] == 71
    assert result["observations"][0]["observation_id"] == 101
    assert result["observations"][0]["associated_ip_ranges"] == ["Line A", "Line B"]
    assert result["observations"][0]["classification_evidence"]["evidence_id"] == 201
    assert connection.fake_cursor.calls[1][1] == (71,)
    range_query = connection.fake_cursor.calls[2][0]
    assert "association.DeviceObservationID=o.id" in range_query
    assert "association.ScanSessionID=o.ScanSessionID" in range_query
    assert "IPAddress" not in range_query


def test_computer_inventory_keeps_latest_attempt_distinct_from_latest_success():
    now = datetime(2026, 12, 8, 11)
    row = (
        102, 71, "192.168.10.2", None, None, None, None, "REACHABLE", None,
        "COMPUTER", now, now, now, 202, "IpScan.OperatorReview", "manual_verification",
        "Verified", now,
    ) + (
        903, "ACCESS_DENIED", now, None, None, None, None, None, None, None,
        None, None, None, None, None, None, None, None, None,
    ) + (
        901, "SUCCESS", now, "VERIFIED-PC", "Windows 11 Pro", "Professional",
        "24H2", "26100", "64-bit", "CLIENT", "OEM", "Model A", "SERIAL-1",
        "CPU", 16_000_000_000, '{"version":"1.2"}', "example.test", now, now,
    )
    connection = FakeConnection(fetchall_responses=[[row], []])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    result = repository.list_inventory_observations("computers")
    record = result["observations"][0]

    assert record["classification"] == "COMPUTER"
    assert record["latest_collection_attempt"]["status"] == "ACCESS_DENIED"
    assert record["latest_successful_collection"]["attempt_id"] == 901
    assert record["latest_successful_collection"]["computer_name"] == "VERIFIED-PC"
    assert "WindowsCollectionAttempt" in connection.fake_cursor.calls[0][0]


def test_other_inventory_excludes_computer_windows_fields():
    now = datetime(2026, 12, 8)
    row = (
        103, 71, "192.168.10.3", None, None, None, "Printer", "NO_RESPONSE", None,
        "OTHER_DEVICE", now, now, now, 203, "IpScan.OperatorReview", "manual_verification",
        "Identified as printer from authorized inventory", now,
    )
    connection = FakeConnection(fetchall_responses=[[row], []])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    result = repository.list_inventory_observations("other-devices")

    assert result["observations"][0]["classification"] == "OTHER_DEVICE"
    assert "latest_collection_attempt" not in result["observations"][0]
    assert "WindowsCollectionAttempt" not in connection.fake_cursor.calls[0][0]


@pytest.mark.parametrize("session_id,range_id", [(0, 1), (1, 0), (True, 1), (1, True), ("1", 1)])
def test_repository_rejects_invalid_parent_ids_before_connecting(session_id, range_id):
    repository = SqlServerDiscoveryRepository(lambda: pytest.fail("Connection must not be opened"))
    with pytest.raises(ValueError):
        repository.append_observations(session_id, range_id, [])


def test_list_profiles_returns_only_active_rows_by_default():
    connection = FakeConnection(rows=[(
        10, "Line A", "192.168.10.1", "192.168.10.20", 24, None, True, 2, datetime(2026, 12, 3)
    )])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    profiles = repository.list_network_profiles()

    assert profiles[0]["id"] == 10
    assert profiles[0]["network_name"] == "Line A"
    assert profiles[0]["is_active"] is True
    assert "WHERE IsActive = 1 OR ? = 1" in connection.fake_cursor.calls[0][0]
    assert connection.fake_cursor.calls[0][1] == (0,)


def test_network_profile_create_and_update_use_parameterized_queries():
    values = {
        "network_name": "Line A",
        "start_ip_address": "192.168.10.1",
        "end_ip_address": "192.168.10.20",
        "subnet_prefix": 24,
        "description": None,
        "is_active": True,
        "display_order": 3,
    }
    created_connection = FakeConnection()
    created_id = SqlServerDiscoveryRepository(lambda: created_connection).save_network_profile(values)
    assert created_id == 101
    assert created_connection.committed
    insert = created_connection.fake_cursor.calls[0]
    assert "INSERT INTO dbo.NetworkProfile" in insert[0]
    assert "OUTPUT INSERTED.id" in insert[0]
    assert insert[1] == ("Line A", "192.168.10.1", "192.168.10.20", 24, None, True, 3)

    updated_connection = FakeConnection()
    updated_id = SqlServerDiscoveryRepository(lambda: updated_connection).save_network_profile(values, 82)
    assert updated_id == 82
    assert updated_connection.committed
    update = updated_connection.fake_cursor.calls[0]
    assert "UPDATE dbo.NetworkProfile" in update[0]
    assert update[1][-1] == 82


def test_network_profile_update_and_deactivation_report_missing_active_ids():
    update_connection = FakeConnection()
    update_connection.fake_cursor.rowcount = 0
    repository = SqlServerDiscoveryRepository(lambda: update_connection)
    with pytest.raises(LookupError, match="not found"):
        repository.save_network_profile({"network_name": "x", "start_ip_address": "x", "end_ip_address": "x"}, 82)
    assert update_connection.rolled_back

    deactivate_connection = FakeConnection()
    deactivate_connection.fake_cursor.rowcount = 0
    repository = SqlServerDiscoveryRepository(lambda: deactivate_connection)
    with pytest.raises(LookupError, match="Active"):
        repository.deactivate_network_profile(82)
    assert "IsActive=0" in deactivate_connection.fake_cursor.calls[0][0]
    assert deactivate_connection.rolled_back


def test_begin_scan_snapshots_active_ranges_and_deduplicates_overlap():
    connection = FakeConnection(rows=[
        (10, "Line A", "192.168.10.1", "192.168.10.2", 24),
        (11, "Line B", "192.168.10.2", "192.168.10.3", 24),
    ])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    prepared = repository.begin_scan("MULTIPLE", [10, 11], max_targets=10)

    assert prepared["session_id"] == 101
    assert prepared["targets"] == ("192.168.10.1", "192.168.10.2", "192.168.10.3")
    assert [item["scan_range_execution_id"] for item in prepared["ranges"]] == [102, 103]
    assert connection.committed and not connection.rolled_back
    statements = [statement for statement, _ in connection.fake_cursor.calls]
    assert "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE" in statements[0]
    assert "WITH (UPDLOCK, HOLDLOCK)" in statements[1]
    assert any("dbo.ScanSession" in statement and "OUTPUT INSERTED.id" in statement for statement in statements)
    assert sum("dbo.ScanRangeExecution" in statement and "INSERT INTO" in statement for statement in statements) == 2
    session_insert = next(call for call in connection.fake_cursor.calls if "INSERT INTO dbo.ScanSession" in call[0])
    assert session_insert[1] == ("MULTIPLE", 3)


def test_begin_scan_rejects_inactive_or_missing_ids_and_rolls_back():
    connection = FakeConnection(rows=[(10, "Line A", "192.168.10.1", "192.168.10.2", 24)])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    with pytest.raises(LookupError, match="inactive"):
        repository.begin_scan("MULTIPLE", [10, 11], max_targets=10)

    assert connection.rolled_back and not connection.committed
    assert connection.fake_cursor.closed


def test_begin_scan_rejects_duplicate_and_invalid_selection_without_connecting():
    repository = SqlServerDiscoveryRepository(lambda: pytest.fail("Connection must not be opened"))
    with pytest.raises(ValueError, match="Duplicate"):
        repository.begin_scan("MULTIPLE", [10, 10], max_targets=10)
    with pytest.raises(ValueError, match="exactly one"):
        repository.begin_scan("SINGLE", [10, 11], max_targets=10)


def test_begin_scan_enforces_unique_target_limit_before_creating_session():
    connection = FakeConnection(rows=[
        (10, "Line A", "192.168.10.1", "192.168.10.5", 24),
        (11, "Line B", "192.168.10.5", "192.168.10.9", 24),
    ])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    with pytest.raises(ValueError, match="limit"):
        repository.begin_scan("MULTIPLE", [10, 11], max_targets=8)

    assert connection.rolled_back and not connection.committed
    assert not any("INSERT INTO dbo.ScanSession" in statement for statement, _ in connection.fake_cursor.calls)


def test_begin_scan_rejects_existing_running_session_before_selecting_ranges():
    connection = FakeConnection(fetchone_responses=[(99,)])
    repository = SqlServerDiscoveryRepository(lambda: connection)

    with pytest.raises(RuntimeError, match="already running"):
        repository.begin_scan("SINGLE", [10], max_targets=10)

    assert connection.rolled_back and not connection.committed
    assert not any("dbo.NetworkProfile" in statement for statement, _ in connection.fake_cursor.calls)


def test_complete_scan_writes_one_observation_and_each_overlapping_range_link():
    connection = FakeConnection()
    repository = SqlServerDiscoveryRepository(lambda: connection)

    ids = repository.complete_scan(
        12,
        [observation()],
        {"192.168.10.20": [34, 35]},
        [
            {"scan_range_execution_id": 34, "probed_count": 1, "discovered_count": 0, "reachable_count": 0},
            {"scan_range_execution_id": 35, "probed_count": 1, "discovered_count": 0, "reachable_count": 0},
        ],
    )

    assert ids == [101]
    statements = [statement for statement, _ in connection.fake_cursor.calls]
    assert sum("INSERT INTO dbo.DeviceObservation" in statement for statement in statements) == 1
    assert sum("INSERT INTO dbo.ObservationRange" in statement for statement in statements) == 2
    link_params = [params for statement, params in connection.fake_cursor.calls if "INSERT INTO dbo.ObservationRange" in statement]
    assert link_params == [(101, 34, 12), (101, 35, 12)]
    session_update = next(params for statement, params in connection.fake_cursor.calls if "UPDATE dbo.ScanSession" in statement)
    assert session_update[:4] == ("COMPLETED", 1, 0, None)
    assert connection.committed and not connection.rolled_back


def test_complete_scan_rolls_back_observation_when_overlap_link_fails():
    connection = FakeConnection(fail_on="dbo.ObservationRange")
    repository = SqlServerDiscoveryRepository(lambda: connection)

    with pytest.raises(RuntimeError, match="synthetic persistence failure"):
        repository.complete_scan(12, [observation()], {"192.168.10.20": [34]}, [])

    assert connection.rolled_back and not connection.committed
    assert connection.fake_cursor.closed


def test_progress_updates_both_session_and_range_counts():
    connection = FakeConnection()
    repository = SqlServerDiscoveryRepository(lambda: connection)

    repository.update_scan_progress(12, 3, 1, [{
        "scan_range_execution_id": 34,
        "probed_count": 2,
        "discovered_count": 1,
    }])

    assert connection.committed
    assert connection.fake_cursor.calls[0][1] == (3, 1, 12)
    assert connection.fake_cursor.calls[1][1] == (2, 1, 34, 12)


def test_latest_progress_reads_session_and_same_session_range_executions():
    connection = FakeConnection(
        fetchone_responses=[(
            12, "MULTIPLE", "RUNNING", datetime(2026, 12, 3, 10), None, 3, 2, 1, None
        )],
        fetchall_responses=[[(34, 10, "Line A", "RUNNING", 2, 2, 1, None)]],
    )
    repository = SqlServerDiscoveryRepository(lambda: connection)

    progress = repository.latest_scan_progress()

    assert progress["session_id"] == 12
    assert progress["status"] == "RUNNING"
    assert progress["completed_targets"] == 2
    assert progress["ranges"][0]["scan_range_execution_id"] == 34
    assert progress["ranges"][0]["probed_count"] == 2
    assert connection.fake_cursor.calls[1][1] == (12,)