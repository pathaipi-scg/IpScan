from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime

import pytest

from app.db.repository import SqlServerDiscoveryRepository
from app.services.discovery import DiscoveryObservation


class FakeCursor:
    def __init__(self, *, fail_on=None):
        self.calls = []
        self.row = None
        self.fail_on = fail_on
        self.closed = False
        self.next_id = 100

    def execute(self, statement, *params):
        self.calls.append((statement, params))
        if self.fail_on and self.fail_on in statement:
            raise RuntimeError("synthetic persistence failure")
        if "OUTPUT INSERTED.id" in statement:
            self.next_id += 1
            self.row = (self.next_id,)
        return self

    def fetchone(self):
        row, self.row = self.row, None
        return row

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, *, fail_on=None):
        self.fake_cursor = FakeCursor(fail_on=fail_on)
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


@pytest.mark.parametrize("session_id,range_id", [(0, 1), (1, 0), (True, 1), (1, True), ("1", 1)])
def test_repository_rejects_invalid_parent_ids_before_connecting(session_id, range_id):
    repository = SqlServerDiscoveryRepository(lambda: pytest.fail("Connection must not be opened"))
    with pytest.raises(ValueError):
        repository.append_observations(session_id, range_id, [])