from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import os
from threading import BoundedSemaphore
from typing import Any, Mapping, Protocol

from app.services.discovery import local_now


WINDOWS_COLLECTION_ENABLED_ENV = "IPSCAN_ENABLE_WINDOWS_COLLECTION"
WINDOWS_COLLECTION_CONCURRENCY_ENV = "IPSCAN_WINDOWS_MAX_CONCURRENCY"
WINDOWS_COLLECTION_TIMEOUT_ENV = "IPSCAN_WINDOWS_TIMEOUT_SECONDS"
DEFAULT_WINDOWS_CONCURRENCY = 4
DEFAULT_WINDOWS_TIMEOUT_SECONDS = 15
MAX_WINDOWS_CONCURRENCY = 16
MAX_WINDOWS_TIMEOUT_SECONDS = 60
APPROVED_COMPUTER_EVIDENCE_METHODS = {
    "manual_verification": "IpScan.OperatorReview",
    "directory_computer_account": "IpScan.ActiveDirectory",
    "managed_endpoint_inventory": "IpScan.ManagedEndpointInventory",
}


class WindowsCollectionStatus(StrEnum):
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    ACCESS_DENIED = "ACCESS_DENIED"
    UNREACHABLE = "UNREACHABLE"
    TIMEOUT = "TIMEOUT"
    FAILED = "FAILED"


class WindowsCollectionFailure(RuntimeError):
    def __init__(self, status: WindowsCollectionStatus):
        self.status = status
        super().__init__(status.value)


@dataclass(frozen=True)
class NetworkInterfaceData:
    adapter_name: str
    description: str | None = None
    mac_address: str | None = None
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()
    status: str | None = None


@dataclass(frozen=True)
class WindowsComputerData:
    is_windows: bool = True
    computer_name: str | None = None
    windows_product_name: str | None = None
    edition: str | None = None
    release_version: str | None = None
    build_number: str | None = None
    architecture: str | None = None
    client_server_classification: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    serial_number: str | None = None
    cpu: str | None = None
    ram_bytes: int | None = None
    bios: Mapping[str, Any] | None = None
    domain_or_workgroup: str | None = None
    installation_date: datetime | None = None
    last_boot_time: datetime | None = None
    interfaces: tuple[NetworkInterfaceData, ...] = ()
    partial: bool = False
    unavailable_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class WindowsCollectionOutcome:
    status: WindowsCollectionStatus
    attempt_id: int | None = None
    data: WindowsComputerData | None = None
    error_message: str | None = None


class WindowsCollectionProvider(Protocol):
    def collect(self, target_ip: str, *, timeout_seconds: int) -> WindowsComputerData: ...


class WindowsCollectionRepository(Protocol):
    def get_windows_collection_subject(
        self,
        observation_id: int,
        classification_evidence_id: int,
    ) -> Mapping[str, Any] | None: ...

    def persist_windows_collection(
        self,
        observation_id: int,
        classification_evidence_id: int,
        status: WindowsCollectionStatus,
        data: WindowsComputerData | None,
        *,
        started_at: datetime | None,
        completed_at: datetime,
        error_message: str | None,
    ) -> int: ...


@dataclass(frozen=True)
class WindowsCollectionConfig:
    enabled: bool = False
    max_concurrency: int = DEFAULT_WINDOWS_CONCURRENCY
    timeout_seconds: int = DEFAULT_WINDOWS_TIMEOUT_SECONDS

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> WindowsCollectionConfig:
        values = os.environ if environ is None else environ
        enabled = str(values.get(WINDOWS_COLLECTION_ENABLED_ENV, "false")).strip().casefold()
        concurrency = _bounded_integer(
            values.get(WINDOWS_COLLECTION_CONCURRENCY_ENV),
            default=DEFAULT_WINDOWS_CONCURRENCY,
            minimum=1,
            maximum=MAX_WINDOWS_CONCURRENCY,
            setting=WINDOWS_COLLECTION_CONCURRENCY_ENV,
        )
        timeout = _bounded_integer(
            values.get(WINDOWS_COLLECTION_TIMEOUT_ENV),
            default=DEFAULT_WINDOWS_TIMEOUT_SECONDS,
            minimum=1,
            maximum=MAX_WINDOWS_TIMEOUT_SECONDS,
            setting=WINDOWS_COLLECTION_TIMEOUT_ENV,
        )
        return cls(enabled in {"true", "yes", "1"}, concurrency, timeout)


def _bounded_integer(raw: str | None, *, default: int, minimum: int, maximum: int, setting: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{setting} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{setting} must be between {minimum} and {maximum}.")
    return value


def eligible_computer_observation(
    observation: Mapping[str, Any] | None,
    evidence: Mapping[str, Any] | None,
) -> bool:
    if not observation or not evidence:
        return False
    if observation.get("classification") != "COMPUTER":
        return False
    if evidence.get("classification") != "COMPUTER":
        return False
    if evidence.get("observation_id") != observation.get("observation_id"):
        return False
    source = str(evidence.get("source") or "").strip()
    method = str(evidence.get("method") or "").strip().casefold()
    detail = str(evidence.get("detail") or "").strip()
    return bool(
        detail
        and APPROVED_COMPUTER_EVIDENCE_METHODS.get(method) == source
    )


def _outcome_message(status: WindowsCollectionStatus) -> str:
    return {
        WindowsCollectionStatus.NOT_APPLICABLE: "Windows collection does not apply to this observation.",
        WindowsCollectionStatus.NOT_ATTEMPTED: "Windows collection is disabled or at capacity.",
        WindowsCollectionStatus.ACCESS_DENIED: "The current process identity lacks authorized remote read access.",
        WindowsCollectionStatus.UNREACHABLE: "The target or Windows management endpoint is unreachable.",
        WindowsCollectionStatus.TIMEOUT: "Windows collection exceeded the per-target timeout.",
        WindowsCollectionStatus.PARTIAL: "Windows collection completed with unavailable fields.",
        WindowsCollectionStatus.FAILED: "Windows collection failed; inspect approved operational diagnostics.",
        WindowsCollectionStatus.SUCCESS: "Windows collection completed.",
    }[status]


class WindowsCollectionService:
    def __init__(
        self,
        repository: WindowsCollectionRepository,
        provider: WindowsCollectionProvider,
        *,
        config: WindowsCollectionConfig | None = None,
    ):
        self.repository = repository
        self.provider = provider
        self.config = config or WindowsCollectionConfig.from_environment()
        self._slots = BoundedSemaphore(self.config.max_concurrency)

    def collect(self, observation_id: int, classification_evidence_id: int) -> WindowsCollectionOutcome:
        if type(observation_id) is not int or observation_id < 1:
            raise ValueError("Observation ID must be a positive database ID.")
        if type(classification_evidence_id) is not int or classification_evidence_id < 1:
            raise ValueError("Classification evidence ID must be a positive database ID.")

        subject = self.repository.get_windows_collection_subject(observation_id, classification_evidence_id)
        if not subject or not eligible_computer_observation(subject.get("observation"), subject.get("evidence")):
            return WindowsCollectionOutcome(
                WindowsCollectionStatus.NOT_APPLICABLE,
                error_message=_outcome_message(WindowsCollectionStatus.NOT_APPLICABLE),
            )

        if not self.config.enabled:
            return self._persist(
                observation_id,
                classification_evidence_id,
                WindowsCollectionStatus.NOT_ATTEMPTED,
                None,
                None,
            )

        if not self._slots.acquire(blocking=False):
            return self._persist(
                observation_id,
                classification_evidence_id,
                WindowsCollectionStatus.NOT_ATTEMPTED,
                None,
                None,
            )

        started_at = local_now()
        try:
            try:
                data = self.provider.collect(
                    str(subject["observation"]["ip_address"]),
                    timeout_seconds=self.config.timeout_seconds,
                )
            except WindowsCollectionFailure as exc:
                return self._persist(
                    observation_id,
                    classification_evidence_id,
                    exc.status,
                    None,
                    started_at,
                )
            except TimeoutError:
                return self._persist(
                    observation_id,
                    classification_evidence_id,
                    WindowsCollectionStatus.TIMEOUT,
                    None,
                    started_at,
                )
            except Exception:
                return self._persist(
                    observation_id,
                    classification_evidence_id,
                    WindowsCollectionStatus.FAILED,
                    None,
                    started_at,
                )

            status = (
                WindowsCollectionStatus.NOT_APPLICABLE
                if not data.is_windows
                else WindowsCollectionStatus.PARTIAL if data.partial
                else WindowsCollectionStatus.SUCCESS
            )
            return self._persist(
                observation_id,
                classification_evidence_id,
                status,
                data if data.is_windows else None,
                started_at,
            )
        finally:
            self._slots.release()

    def _persist(
        self,
        observation_id: int,
        classification_evidence_id: int,
        status: WindowsCollectionStatus,
        data: WindowsComputerData | None,
        started_at: datetime | None,
    ) -> WindowsCollectionOutcome:
        message = None if status is WindowsCollectionStatus.SUCCESS else _outcome_message(status)
        attempt_id = self.repository.persist_windows_collection(
            observation_id,
            classification_evidence_id,
            status,
            data,
            started_at=started_at,
            completed_at=local_now(),
            error_message=message if status not in {
                WindowsCollectionStatus.SUCCESS,
                WindowsCollectionStatus.NOT_APPLICABLE,
                WindowsCollectionStatus.NOT_ATTEMPTED,
            } else None,
        )
        return WindowsCollectionOutcome(status, attempt_id, data, message)


__all__ = [
    "APPROVED_COMPUTER_EVIDENCE_METHODS",
    "NetworkInterfaceData",
    "WindowsCollectionConfig",
    "WindowsComputerData",
    "WindowsCollectionFailure",
    "WindowsCollectionOutcome",
    "WindowsCollectionService",
    "WindowsCollectionStatus",
    "eligible_computer_observation",
]