from __future__ import annotations

from contextlib import AbstractContextManager
import json
from typing import Any, Callable, Mapping, Protocol, Sequence

from app.config import PROJECT_ENV_FILE, load_settings
from app.db.connection import database_connection
from app.services.classification import DeviceClassification
from app.services.discovery import (
    DiscoveryObservation,
    combine_target_ranges,
    expand_ipv4_range,
)


class DiscoveryRepository(Protocol):
    def append_observations(
        self,
        scan_session_id: int,
        scan_range_execution_id: int,
        observations: Sequence[DiscoveryObservation | Mapping[str, Any]],
    ) -> list[int]: ...


class SqlServerDiscoveryRepository:
    """Append observations under existing session/range IDs; never creates schema."""

    def __init__(
        self,
        connection_factory: Callable[[], AbstractContextManager[Any]] | None = None,
    ):
        self.connection_factory = connection_factory or self._guarded_connection

    @staticmethod
    def _guarded_connection():
        settings = load_settings(PROJECT_ENV_FILE)
        return database_connection(settings)

    @staticmethod
    def _record(value: DiscoveryObservation | Mapping[str, Any]) -> dict[str, Any]:
        return value.as_record() if isinstance(value, DiscoveryObservation) else dict(value)

    def append_observations(
        self,
        scan_session_id: int,
        scan_range_execution_id: int,
        observations: Sequence[DiscoveryObservation | Mapping[str, Any]],
    ) -> list[int]:
        if type(scan_session_id) is not int or scan_session_id < 1:
            raise ValueError("scan_session_id must be a positive database id.")
        if type(scan_range_execution_id) is not int or scan_range_execution_id < 1:
            raise ValueError("scan_range_execution_id must be a positive database id.")

        inserted_ids: list[int] = []
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                for value in observations:
                    record = self._record(value)
                    classification = DeviceClassification(record.get("classification", "UNKNOWN")).value
                    observed_at = record.get("observed_at")
                    if hasattr(observed_at, "isoformat"):
                        observed_at = observed_at.isoformat(sep=" ")
                    evidence_json = json.dumps(record.get("evidence", {}), ensure_ascii=False, default=str)
                    cursor.execute(
                        """INSERT INTO dbo.DeviceObservation
                               (ScanSessionID, IPAddress, MACAddress, HostName, ReachabilityStatus,
                                PingResponseMs, OUIManufacturer, DeviceClassification, Evidence,
                                ErrorMessage, ObservedAt)
                           OUTPUT INSERTED.id
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        scan_session_id,
                        record["ip_address"],
                        record.get("mac_address"),
                        record.get("hostname"),
                        record["reachability_status"],
                        record.get("ping_response_ms"),
                        record.get("oui_manufacturer"),
                        classification,
                        evidence_json,
                        record.get("error_message"),
                        observed_at,
                    )
                    observation_row = cursor.fetchone()
                    if observation_row is None:
                        raise RuntimeError("SQL Server did not return the inserted observation id.")
                    observation_id = int(observation_row[0])
                    inserted_ids.append(observation_id)

                    cursor.execute(
                        """INSERT INTO dbo.DeviceClassificationEvidence
                               (DeviceObservationID, Classification, EvidenceSource, Method,
                                EvidenceDetail, EvidencedAt)
                           VALUES (?, ?, ?, ?, ?, GETDATE())""",
                        observation_id,
                        classification,
                        "IpScan.NetworkDiscovery",
                        "basic_discovery",
                        "Network observations are not definitive device-classification evidence.",
                    )
                    cursor.execute(
                        """INSERT INTO dbo.ObservationRange
                               (DeviceObservationID, ScanRangeExecutionID, ScanSessionID)
                           VALUES (?, ?, ?)""",
                        observation_id,
                        scan_range_execution_id,
                        scan_session_id,
                    )
                connection.commit()
                return inserted_ids
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def list_network_profiles(self, *, include_inactive: bool = False) -> list[dict[str, Any]]:
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """SELECT id, NetworkName, StartIPAddress, EndIPAddress, SubnetPrefix,
                              Description, IsActive, DisplayOrder, UpdatedAt
                       FROM dbo.NetworkProfile
                       WHERE IsActive = 1 OR ? = 1
                       ORDER BY DisplayOrder, NetworkName, id""",
                    int(include_inactive),
                )
                return [self._profile_record(row) for row in cursor.fetchall()]
            finally:
                cursor.close()

    @staticmethod
    def _profile_record(row: Any) -> dict[str, Any]:
        return {
            "id": int(row[0]),
            "network_name": row[1],
            "start_ip_address": row[2],
            "end_ip_address": row[3],
            "subnet_prefix": row[4],
            "description": row[5],
            "is_active": bool(row[6]),
            "display_order": int(row[7]),
            "updated_at": row[8].isoformat(sep=" ") if row[8] else None,
        }

    def save_network_profile(self, values: Mapping[str, Any], profile_id: int | None = None) -> int:
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                if profile_id is None:
                    cursor.execute(
                        """INSERT INTO dbo.NetworkProfile
                               (NetworkName, StartIPAddress, EndIPAddress, SubnetPrefix,
                                Description, IsActive, DisplayOrder, UpdatedAt)
                           OUTPUT INSERTED.id
                           VALUES (?, ?, ?, ?, ?, ?, ?, GETDATE())""",
                        values["network_name"],
                        values["start_ip_address"],
                        values["end_ip_address"],
                        values.get("subnet_prefix"),
                        values.get("description"),
                        bool(values.get("is_active", True)),
                        int(values.get("display_order", 0)),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise RuntimeError("SQL Server did not return the new network profile id.")
                    saved_id = int(row[0])
                else:
                    cursor.execute(
                        """UPDATE dbo.NetworkProfile
                           SET NetworkName=?, StartIPAddress=?, EndIPAddress=?, SubnetPrefix=?,
                               Description=?, IsActive=?, DisplayOrder=?, UpdatedAt=GETDATE()
                           WHERE id=?""",
                        values["network_name"],
                        values["start_ip_address"],
                        values["end_ip_address"],
                        values.get("subnet_prefix"),
                        values.get("description"),
                        bool(values.get("is_active", True)),
                        int(values.get("display_order", 0)),
                        profile_id,
                    )
                    if cursor.rowcount == 0:
                        raise LookupError("Network profile was not found.")
                    saved_id = profile_id
                connection.commit()
                return saved_id
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def deactivate_network_profile(self, profile_id: int) -> None:
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "UPDATE dbo.NetworkProfile SET IsActive=0, UpdatedAt=GETDATE() WHERE id=? AND IsActive=1",
                    profile_id,
                )
                if cursor.rowcount == 0:
                    raise LookupError("Active network profile was not found.")
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def begin_scan(
        self,
        selection_mode: str,
        profile_ids: Sequence[int],
        *,
        max_targets: int,
    ) -> dict[str, Any]:
        if selection_mode not in {"SINGLE", "MULTIPLE", "ALL_ACTIVE"}:
            raise ValueError("Invalid range selection mode.")
        if type(max_targets) is not int or max_targets < 1:
            raise ValueError("Maximum target count must be positive.")
        if any(type(profile_id) is not int or profile_id < 1 for profile_id in profile_ids):
            raise ValueError("Range IDs must be positive database IDs.")
        if len(set(profile_ids)) != len(profile_ids):
            raise ValueError("Duplicate range IDs are not allowed.")
        if selection_mode == "SINGLE" and len(profile_ids) != 1:
            raise ValueError("Select exactly one active range for SINGLE mode.")
        if selection_mode == "MULTIPLE" and len(profile_ids) < 2:
            raise ValueError("Select at least two active ranges for MULTIPLE mode.")
        if selection_mode == "ALL_ACTIVE" and profile_ids:
            raise ValueError("ALL_ACTIVE mode does not accept range IDs.")

        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                cursor.execute(
                    "SELECT TOP (1) id FROM dbo.ScanSession WITH (UPDLOCK, HOLDLOCK) WHERE Status='RUNNING'"
                )
                if cursor.fetchone() is not None:
                    raise RuntimeError("A scan session is already running.")

                selection_sql = """SELECT id, NetworkName, StartIPAddress, EndIPAddress, SubnetPrefix
                                   FROM dbo.NetworkProfile WITH (UPDLOCK, HOLDLOCK)
                                   WHERE IsActive=1"""
                if selection_mode == "ALL_ACTIVE":
                    cursor.execute(selection_sql + " ORDER BY DisplayOrder, NetworkName, id")
                else:
                    placeholders = ",".join("?" for _ in profile_ids)
                    cursor.execute(
                        selection_sql + f" AND id IN ({placeholders}) ORDER BY DisplayOrder, NetworkName, id",
                        *profile_ids,
                    )
                profiles = [
                    {
                        "id": int(row[0]),
                        "network_name": row[1],
                        "start_ip_address": row[2],
                        "end_ip_address": row[3],
                        "subnet_prefix": row[4],
                    }
                    for row in cursor.fetchall()
                ]
                if selection_mode != "ALL_ACTIVE" and len(profiles) != len(profile_ids):
                    raise LookupError("One or more selected ranges do not exist or are inactive.")
                if not profiles:
                    raise LookupError("No active ranges are available for this scan.")

                ranges: list[dict[str, Any]] = []
                for profile in profiles:
                    addresses = expand_ipv4_range(
                        profile["start_ip_address"],
                        profile["end_ip_address"],
                        max_targets=max_targets,
                    )
                    ranges.append({**profile, "addresses": addresses})
                targets = combine_target_ranges(
                    ((item["start_ip_address"], item["end_ip_address"]) for item in ranges),
                    max_targets=max_targets,
                )

                cursor.execute(
                    """INSERT INTO dbo.ScanSession
                           (SelectionMode, Status, StartedAt, TargetCount)
                       OUTPUT INSERTED.id
                       VALUES (?, 'RUNNING', GETDATE(), ?)""",
                    selection_mode,
                    len(targets),
                )
                session_row = cursor.fetchone()
                if session_row is None:
                    raise RuntimeError("SQL Server did not return the scan session id.")
                session_id = int(session_row[0])

                for item in ranges:
                    cursor.execute(
                        """INSERT INTO dbo.ScanRangeExecution
                               (ScanSessionID, NetworkProfileID, NetworkNameSnapshot,
                                StartIPAddressSnapshot, EndIPAddressSnapshot, SubnetPrefixSnapshot,
                                Status, StartedAt, TargetCount)
                           OUTPUT INSERTED.id
                           VALUES (?, ?, ?, ?, ?, ?, 'RUNNING', GETDATE(), ?)""",
                        session_id,
                        item["id"],
                        item["network_name"],
                        item["start_ip_address"],
                        item["end_ip_address"],
                        item["subnet_prefix"],
                        len(item["addresses"]),
                    )
                    execution_row = cursor.fetchone()
                    if execution_row is None:
                        raise RuntimeError("SQL Server did not return the range execution id.")
                    item["scan_range_execution_id"] = int(execution_row[0])
                connection.commit()
                return {"session_id": session_id, "targets": targets, "ranges": ranges}
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def update_scan_progress(
        self,
        session_id: int,
        completed_count: int,
        discovered_count: int,
        range_counts: Sequence[Mapping[str, int]],
    ) -> None:
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """UPDATE dbo.ScanSession
                       SET CompletedTargetCount=?, DiscoveredDeviceCount=?
                       WHERE id=? AND Status='RUNNING'""",
                    completed_count,
                    discovered_count,
                    session_id,
                )
                for item in range_counts:
                    cursor.execute(
                        """UPDATE dbo.ScanRangeExecution
                           SET ProbedCount=?, DiscoveredDeviceCount=?
                           WHERE id=? AND ScanSessionID=? AND Status='RUNNING'""",
                        item["probed_count"],
                        item["discovered_count"],
                        item["scan_range_execution_id"],
                        session_id,
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def complete_scan(
        self,
        session_id: int,
        observations: Sequence[DiscoveryObservation | Mapping[str, Any]],
        range_ids_by_ip: Mapping[str, Sequence[int]],
        range_counts: Sequence[Mapping[str, int]],
    ) -> list[int]:
        inserted_ids: list[int] = []
        has_target_errors = False
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                for value in observations:
                    record = self._record(value)
                    classification = DeviceClassification(record.get("classification", "UNKNOWN")).value
                    observed_at = record.get("observed_at")
                    if hasattr(observed_at, "isoformat"):
                        observed_at = observed_at.isoformat(sep=" ")
                    evidence_json = json.dumps(record.get("evidence", {}), ensure_ascii=False, default=str)
                    has_target_errors |= record["reachability_status"] == "ERROR" or bool(record.get("error_message"))
                    cursor.execute(
                        """INSERT INTO dbo.DeviceObservation
                               (ScanSessionID, IPAddress, MACAddress, HostName, ReachabilityStatus,
                                PingResponseMs, OUIManufacturer, DeviceClassification, Evidence,
                                ErrorMessage, ObservedAt)
                           OUTPUT INSERTED.id
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        session_id,
                        record["ip_address"],
                        record.get("mac_address"),
                        record.get("hostname"),
                        record["reachability_status"],
                        record.get("ping_response_ms"),
                        record.get("oui_manufacturer"),
                        classification,
                        evidence_json,
                        record.get("error_message"),
                        observed_at,
                    )
                    observation_row = cursor.fetchone()
                    if observation_row is None:
                        raise RuntimeError("SQL Server did not return the inserted observation id.")
                    observation_id = int(observation_row[0])
                    inserted_ids.append(observation_id)
                    cursor.execute(
                        """INSERT INTO dbo.DeviceClassificationEvidence
                               (DeviceObservationID, Classification, EvidenceSource, Method,
                                EvidenceDetail, EvidencedAt)
                           VALUES (?, ?, ?, ?, ?, GETDATE())""",
                        observation_id,
                        classification,
                        "IpScan.NetworkDiscovery",
                        "basic_discovery",
                        "Network observations are not definitive device-classification evidence.",
                    )
                    for range_execution_id in range_ids_by_ip.get(record["ip_address"], ()):
                        cursor.execute(
                            """INSERT INTO dbo.ObservationRange
                                   (DeviceObservationID, ScanRangeExecutionID, ScanSessionID)
                               VALUES (?, ?, ?)""",
                            observation_id,
                            range_execution_id,
                            session_id,
                        )

                for counts in range_counts:
                    range_status = "PARTIAL" if counts.get("has_errors") else "COMPLETED"
                    cursor.execute(
                        """UPDATE dbo.ScanRangeExecution
                           SET Status=?, CompletedAt=GETDATE(), ProbedCount=?,
                               DiscoveredDeviceCount=?, ErrorMessage=?
                           WHERE id=? AND ScanSessionID=?""",
                        range_status,
                        counts["probed_count"],
                        counts["discovered_count"],
                        "One or more target probes failed." if counts.get("has_errors") else None,
                        counts["scan_range_execution_id"],
                        session_id,
                    )
                session_status = "PARTIAL" if has_target_errors else "COMPLETED"
                cursor.execute(
                    """UPDATE dbo.ScanSession
                       SET Status=?, CompletedAt=GETDATE(), CompletedTargetCount=?,
                           DiscoveredDeviceCount=?, ErrorMessage=?
                       WHERE id=? AND Status='RUNNING'""",
                    session_status,
                    len(observations),
                    sum(item["reachability_status"] == "REACHABLE" for item in (
                        self._record(value) for value in observations
                    )),
                    "One or more target probes failed." if has_target_errors else None,
                    session_id,
                )
                connection.commit()
                return inserted_ids
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def fail_scan(self, session_id: int, error_message: str) -> None:
        safe_message = error_message[:2000]
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """UPDATE dbo.ScanRangeExecution
                       SET Status=CASE WHEN ProbedCount=0 THEN 'FAILED' ELSE 'PARTIAL' END,
                           CompletedAt=GETDATE(), ErrorMessage=?
                       WHERE ScanSessionID=? AND Status='RUNNING'""",
                    safe_message,
                    session_id,
                )
                cursor.execute(
                    """UPDATE dbo.ScanSession
                       SET Status=CASE WHEN CompletedTargetCount=0 THEN 'FAILED' ELSE 'PARTIAL' END,
                           CompletedAt=GETDATE(), ErrorMessage=?
                       WHERE id=? AND Status='RUNNING'""",
                    safe_message,
                    session_id,
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()

    def latest_scan_progress(self) -> dict[str, Any]:
        with self.connection_factory() as connection:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """SELECT TOP (1) id, SelectionMode, Status, StartedAt, CompletedAt,
                              TargetCount, CompletedTargetCount, DiscoveredDeviceCount, ErrorMessage
                       FROM dbo.ScanSession ORDER BY id DESC"""
                )
                row = cursor.fetchone()
                if row is None:
                    return {"status": "idle", "ranges": []}
                session_id = int(row[0])
                cursor.execute(
                    """SELECT id, NetworkProfileID, NetworkNameSnapshot, Status, TargetCount,
                              ProbedCount, DiscoveredDeviceCount, ErrorMessage
                       FROM dbo.ScanRangeExecution WHERE ScanSessionID=? ORDER BY id""",
                    session_id,
                )
                ranges = [
                    {
                        "scan_range_execution_id": int(item[0]),
                        "network_profile_id": int(item[1]),
                        "network_name": item[2],
                        "status": item[3],
                        "target_count": int(item[4]),
                        "probed_count": int(item[5]),
                        "discovered_count": int(item[6]),
                        "error_message": item[7],
                    }
                    for item in cursor.fetchall()
                ]
                return {
                    "session_id": session_id,
                    "selection_mode": row[1],
                    "status": row[2],
                    "started_at": row[3].isoformat(sep=" ") if row[3] else None,
                    "completed_at": row[4].isoformat(sep=" ") if row[4] else None,
                    "total_targets": int(row[5]),
                    "completed_targets": int(row[6]),
                    "discovered_count": int(row[7]),
                    "error_message": row[8],
                    "ranges": ranges,
                }
            finally:
                cursor.close()