from __future__ import annotations

from contextlib import AbstractContextManager
import json
from typing import Any, Callable, Mapping, Protocol, Sequence

from app.config import PROJECT_ENV_FILE, load_settings
from app.db.connection import database_connection
from app.services.classification import DeviceClassification
from app.services.discovery import DiscoveryObservation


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