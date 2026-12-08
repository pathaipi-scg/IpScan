from __future__ import annotations

from dataclasses import dataclass
import os
from threading import Lock
from typing import Any, Mapping, Protocol, Sequence

from app.config import PROJECT_ENV_FILE, load_environment_values
from app.services.discovery import (
    DEFAULT_MAX_CONCURRENCY,
    DiscoveryError,
    NetworkDiscoveryService,
    combine_target_ranges,
    expand_ipv4_range,
)


DEFAULT_SCAN_TARGET_LIMIT = 4096
MAX_SCAN_TARGET_LIMIT = 65536
LIVE_SCAN_ENVIRONMENT_VARIABLE = "IPSCAN_ENABLE_LIVE_SCANS"
TARGET_LIMIT_ENVIRONMENT_VARIABLE = "IPSCAN_MAX_TARGETS"
CONCURRENCY_ENVIRONMENT_VARIABLE = "IPSCAN_MAX_CONCURRENCY"
HOSTNAME_RESOLUTION_ENVIRONMENT_VARIABLE = "IPSCAN_RESOLVE_HOSTNAMES"


class ScanRepository(Protocol):
    def list_network_profiles(self, *, include_inactive: bool = False) -> list[dict[str, Any]]: ...

    def save_network_profile(self, values: Mapping[str, Any], profile_id: int | None = None) -> int: ...

    def deactivate_network_profile(self, profile_id: int) -> None: ...

    def begin_scan(self, selection_mode: str, profile_ids: Sequence[int], *, max_targets: int) -> dict[str, Any]: ...

    def update_scan_progress(
        self,
        session_id: int,
        completed_count: int,
        discovered_count: int,
        range_counts: Sequence[Mapping[str, int]],
    ) -> None: ...

    def complete_scan(
        self,
        session_id: int,
        observations: Sequence[Mapping[str, Any]],
        range_ids_by_ip: Mapping[str, Sequence[int]],
        range_counts: Sequence[Mapping[str, int]],
    ) -> list[int]: ...

    def fail_scan(self, session_id: int, error_message: str) -> None: ...

    def latest_scan_progress(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class ScanRuntimeConfig:
    live_scans_enabled: bool = False
    max_targets: int = DEFAULT_SCAN_TARGET_LIMIT
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    resolve_hostnames: bool = False

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> ScanRuntimeConfig:
        values = os.environ if environ is None else environ
        file_values = load_environment_values(PROJECT_ENV_FILE, environ={}) if environ is None else values
        enabled = str(values.get(LIVE_SCAN_ENVIRONMENT_VARIABLE, "false")).strip().casefold()
        resolve_hostnames = str(
            values.get(
                HOSTNAME_RESOLUTION_ENVIRONMENT_VARIABLE,
                file_values.get(HOSTNAME_RESOLUTION_ENVIRONMENT_VARIABLE, "false"),
            )
        ).strip().casefold()
        max_targets = _bounded_integer(
            values.get(TARGET_LIMIT_ENVIRONMENT_VARIABLE),
            default=DEFAULT_SCAN_TARGET_LIMIT,
            minimum=1,
            maximum=MAX_SCAN_TARGET_LIMIT,
            setting=TARGET_LIMIT_ENVIRONMENT_VARIABLE,
        )
        max_concurrency = _bounded_integer(
            values.get(CONCURRENCY_ENVIRONMENT_VARIABLE),
            default=DEFAULT_MAX_CONCURRENCY,
            minimum=1,
            maximum=64,
            setting=CONCURRENCY_ENVIRONMENT_VARIABLE,
        )
        return cls(
            enabled in {"1", "true", "yes"},
            max_targets,
            max_concurrency,
            resolve_hostnames in {"1", "true", "yes"},
        )


def _bounded_integer(
    raw: str | None,
    *,
    default: int,
    minimum: int,
    maximum: int,
    setting: str,
) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{setting} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{setting} must be between {minimum} and {maximum}.")
    return value


def validate_network_profile(values: Mapping[str, Any], *, max_targets: int) -> dict[str, Any]:
    name = str(values.get("network_name") or "").strip()
    if not name or len(name) > 200:
        raise ValueError("Range name is required and must be at most 200 characters.")
    try:
        start = str(values.get("start_ip_address") or "").strip()
        end = str(values.get("end_ip_address") or "").strip()
        expand_ipv4_range(start, end, max_targets=max_targets)
    except DiscoveryError as exc:
        raise ValueError(str(exc)) from exc

    prefix = values.get("subnet_prefix")
    if prefix is not None and (type(prefix) is not int or not 0 <= prefix <= 32):
        raise ValueError("Subnet prefix must be between 0 and 32.")
    description = values.get("description")
    description = str(description).strip() if description is not None else None
    if description == "":
        description = None
    if description is not None and len(description) > 1000:
        raise ValueError("Description must be at most 1000 characters.")
    display_order = values.get("display_order", 0)
    if type(display_order) is not int or not -(2**31) <= display_order < 2**31:
        raise ValueError("Display order must be a 32-bit integer.")
    is_active = values.get("is_active", True)
    if type(is_active) is not bool:
        raise ValueError("Active state must be a boolean.")
    return {
        "network_name": name,
        "start_ip_address": start,
        "end_ip_address": end,
        "subnet_prefix": prefix,
        "description": description,
        "is_active": is_active,
        "display_order": display_order,
    }


class ScanOrchestrator:
    def __init__(
        self,
        repository: ScanRepository,
        discovery: NetworkDiscoveryService,
        *,
        config: ScanRuntimeConfig | None = None,
    ):
        self.repository = repository
        self.discovery = discovery
        self.config = config or ScanRuntimeConfig.from_environment()
        self._scan_lock = Lock()

    def list_profiles(self, *, include_inactive: bool = False) -> list[dict[str, Any]]:
        return self.repository.list_network_profiles(include_inactive=include_inactive)

    def save_profile(self, values: Mapping[str, Any], profile_id: int | None = None) -> int:
        if profile_id is not None and (type(profile_id) is not int or profile_id < 1):
            raise ValueError("Network profile ID must be a positive integer.")
        normalized = validate_network_profile(values, max_targets=self.config.max_targets)
        return self.repository.save_network_profile(normalized, profile_id)

    def deactivate_profile(self, profile_id: int) -> None:
        if type(profile_id) is not int or profile_id < 1:
            raise ValueError("Network profile ID must be a positive integer.")
        self.repository.deactivate_network_profile(profile_id)

    def progress(self) -> dict[str, Any]:
        return self.repository.latest_scan_progress()

    def scan(self, selection_mode: str, profile_ids: Sequence[int]) -> dict[str, Any]:
        if not self.config.live_scans_enabled:
            raise PermissionError("Live scanning is disabled. Enable it explicitly in the process environment.")
        if not self._scan_lock.acquire(blocking=False):
            raise RuntimeError("A scan is already running in this application process.")

        session_id: int | None = None
        try:
            prepared = self.repository.begin_scan(
                selection_mode,
                profile_ids,
                max_targets=self.config.max_targets,
            )
            session_id = int(prepared["session_id"])
            targets = tuple(prepared["targets"])
            ranges = prepared["ranges"]
            range_ids_by_ip: dict[str, list[int]] = {address: [] for address in targets}
            range_addresses: dict[int, tuple[str, ...]] = {}
            for item in ranges:
                execution_id = int(item["scan_range_execution_id"])
                addresses = tuple(item["addresses"])
                range_addresses[execution_id] = addresses
                for address in addresses:
                    range_ids_by_ip[address].append(execution_id)

            completed: set[str] = set()
            reachable: set[str] = set()
            errored: set[str] = set()
            flush_interval = min(16, len(targets))

            def flush_progress() -> list[dict[str, int | bool]]:
                counts = []
                for item in ranges:
                    execution_id = int(item["scan_range_execution_id"])
                    addresses = range_addresses[execution_id]
                    counts.append({
                        "scan_range_execution_id": execution_id,
                        "probed_count": sum(address in completed for address in addresses),
                        "discovered_count": sum(address in reachable for address in addresses),
                        "reachable_count": sum(address in reachable for address in addresses),
                        "has_errors": any(address in errored for address in addresses),
                    })
                self.repository.update_scan_progress(session_id, len(completed), len(reachable), counts)
                return counts

            def on_target_complete(address: str, ping_result: Any) -> None:
                completed.add(address)
                if ping_result.reachable:
                    reachable.add(address)
                if ping_result.error:
                    errored.add(address)
                if len(completed) % flush_interval == 0 or len(completed) == len(targets):
                    flush_progress()

            result = self.discovery.scan(targets, on_target_complete=on_target_complete)
            observations = result["observations"]
            errored.update(
                item["ip_address"] for item in observations if item.get("error_message")
            )
            reachable.update(
                item["ip_address"] for item in observations if item["reachability_status"] == "REACHABLE"
            )
            range_counts = flush_progress()
            self.repository.complete_scan(session_id, observations, range_ids_by_ip, range_counts)
            progress = {
                "session_id": session_id,
                "selection_mode": selection_mode,
                "status": "PARTIAL" if errored else "COMPLETED",
                "total_targets": len(targets),
                "completed_targets": len(completed),
                "discovered_count": len(reachable),
                "ranges": [
                    {
                        "network_profile_id": int(item["id"]),
                        "network_name": item["network_name"],
                        "target_count": len(item["addresses"]),
                        "probed_count": len(range_addresses[int(item["scan_range_execution_id"])]),
                        "discovered_count": sum(
                            address in reachable for address in range_addresses[int(item["scan_range_execution_id"])]
                        ),
                        "status": "PARTIAL" if any(
                            address in errored for address in range_addresses[int(item["scan_range_execution_id"])]
                        ) else "COMPLETED",
                    }
                    for item in ranges
                ],
            }
            return {"session_id": session_id, "observations": observations, "progress": progress}
        except Exception:
            if session_id is not None:
                try:
                    self.repository.fail_scan(session_id, "Scan orchestration failed; inspect IpScan logs.")
                except Exception:
                    pass
            raise
        finally:
            self._scan_lock.release()


__all__ = [
    "DEFAULT_SCAN_TARGET_LIMIT",
    "LIVE_SCAN_ENVIRONMENT_VARIABLE",
    "TARGET_LIMIT_ENVIRONMENT_VARIABLE",
    "CONCURRENCY_ENVIRONMENT_VARIABLE",
    "HOSTNAME_RESOLUTION_ENVIRONMENT_VARIABLE",
    "ScanOrchestrator",
    "ScanRuntimeConfig",
    "validate_network_profile",
]