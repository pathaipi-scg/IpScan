from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import os
import re
import subprocess
from threading import Lock
from time import monotonic
from typing import Callable, Iterable, Mapping, Protocol
from zoneinfo import ZoneInfo

from app.config import load_application_settings
from app.services.classification import (
    ClassificationEvidence,
    DeviceClassification,
    decide_classification,
)
from app.services.oui import OUIDatabase, load_oui_files, lookup_oui, normalize_mac


APP_TIMEZONE = ZoneInfo(load_application_settings().timezone)
DEFAULT_MAX_TARGETS = 65536
DEFAULT_MAX_CONCURRENCY = 8
PING_TIMEOUT_SECONDS = 2.5
NEIGHBOR_TIMEOUT_SECONDS = 3.0
HOSTNAME_TIMEOUT_SECONDS = 2.0


class DiscoveryError(ValueError):
    pass


def local_now() -> datetime:
    return datetime.now(APP_TIMEZONE).replace(tzinfo=None)


def _validated_ipv4(value: str) -> ipaddress.IPv4Address:
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except ipaddress.AddressValueError as exc:
        raise DiscoveryError(f"Invalid IPv4 target: {value!r}.") from exc
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise DiscoveryError(f"IPv4 target is not a unicast host address: {address}.")
    if address == ipaddress.IPv4Address("255.255.255.255"):
        raise DiscoveryError("The limited broadcast address is not a valid target.")
    return address


def normalize_targets(targets: Iterable[str], *, max_targets: int = DEFAULT_MAX_TARGETS) -> tuple[str, ...]:
    if isinstance(targets, (str, bytes)):
        raise DiscoveryError("Targets must be supplied as a collection of IPv4 addresses.")
    if max_targets < 1:
        raise DiscoveryError("Maximum target count must be positive.")
    result: list[str] = []
    seen: set[str] = set()
    for raw in targets:
        address = str(_validated_ipv4(raw))
        if address not in seen:
            seen.add(address)
            result.append(address)
            if len(result) > max_targets:
                raise DiscoveryError(f"Target collection exceeds the configured limit of {max_targets}.")
    if not result:
        raise DiscoveryError("Enter at least one IPv4 target.")
    return tuple(result)


def expand_ipv4_range(start: str, end: str, *, max_targets: int = DEFAULT_MAX_TARGETS) -> tuple[str, ...]:
    first, last = _validated_ipv4(start), _validated_ipv4(end)
    if int(first) > int(last):
        raise DiscoveryError("IPv4 range start must not be greater than its end.")
    count = int(last) - int(first) + 1
    if count > max_targets:
        raise DiscoveryError(f"IPv4 range exceeds the configured limit of {max_targets} targets.")
    return tuple(str(ipaddress.IPv4Address(value)) for value in range(int(first), int(last) + 1))


def combine_target_ranges(
    ranges: Iterable[tuple[str, str]],
    *,
    max_targets: int = DEFAULT_MAX_TARGETS,
) -> tuple[str, ...]:
    targets: list[str] = []
    seen: set[str] = set()
    for start, end in ranges:
        for address in expand_ipv4_range(start, end, max_targets=max_targets):
            if address not in seen:
                seen.add(address)
                targets.append(address)
                if len(targets) > max_targets:
                    raise DiscoveryError(f"Target collection exceeds the configured limit of {max_targets}.")
    if not targets:
        raise DiscoveryError("Provide at least one non-empty IPv4 range.")
    return tuple(targets)


def parse_target_text(value: str, *, max_targets: int = DEFAULT_MAX_TARGETS) -> tuple[str, ...]:
    tokens = [item for item in re.split(r"[\s,;]+", value.strip()) if item]
    return normalize_targets(tokens, max_targets=max_targets)


@dataclass(frozen=True)
class PingResult:
    reachable: bool
    response_ms: float | None = None
    error: str | None = None


@dataclass(frozen=True)
class DiscoveryObservation:
    ip_address: str
    reachability_status: str
    ping_response_ms: float | None
    mac_address: str | None
    hostname: str | None
    oui_manufacturer: str | None
    classification: str
    evidence: Mapping[str, object]
    error_message: str | None
    observed_at: datetime

    def as_record(self) -> dict[str, object]:
        return asdict(self)


class PingProvider(Protocol):
    def __call__(self, address: str) -> PingResult: ...


class NeighborProvider(Protocol):
    def resolve(self, addresses: Iterable[str]) -> Mapping[str, str]: ...


class HostnameProvider(Protocol):
    def resolve(self, address: str) -> str | None: ...


class SystemPing:
    def __init__(self, *, timeout: float = PING_TIMEOUT_SECONDS):
        self.timeout = timeout

    def __call__(self, address: str) -> PingResult:
        windows = os.name == "nt"
        command = ["ping", "-n", "1", "-w", str(int(self.timeout * 1000)), address] if windows else [
            "ping", "-n", "-c", "1", "-W", str(max(1, int(self.timeout))), address
        ]
        kwargs: dict[str, object] = {
            "capture_output": True,
            "text": True,
            "timeout": self.timeout,
            "errors": "replace",
        }
        if windows:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            result = subprocess.run(command, **kwargs)
        except (OSError, subprocess.TimeoutExpired):
            return PingResult(False, error="ICMP probe unavailable or timed out")
        if result.returncode != 0:
            if result.returncode == 1:
                return PingResult(False)
            return PingResult(False, error="ICMP command failed")
        match = re.search(r"(?:time|เวลา)[=<]\s*([\d.]+)\s*(?:ms|msec)", result.stdout, re.IGNORECASE)
        response_ms = float(match.group(1)) if match else None
        return PingResult(True, response_ms)


def parse_windows_routes(output: str) -> tuple[tuple[ipaddress.IPv4Network, str | None], ...]:
    routes = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        try:
            destination = ipaddress.IPv4Address(fields[0])
            mask = ipaddress.IPv4Address(fields[1])
            network = ipaddress.IPv4Network(f"{destination}/{mask}", strict=False)
        except ValueError:
            continue
        gateway = fields[2]
        if gateway.casefold() == "on-link" or gateway == "0.0.0.0":
            routes.append((network, None))
        else:
            try:
                routes.append((network, str(ipaddress.IPv4Address(gateway))))
            except ipaddress.AddressValueError:
                continue
    return tuple(routes)


def parse_windows_neighbors(output: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    mac_pattern = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
    for line in output.splitlines():
        ip_match = re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", line)
        mac_match = mac_pattern.search(line)
        if not ip_match or not mac_match:
            continue
        try:
            address = str(ipaddress.IPv4Address(ip_match.group()))
        except ipaddress.AddressValueError:
            continue
        mac = normalize_mac(mac_match.group())
        if mac:
            found.setdefault(address, set()).add(mac)
    return found


class SystemNeighborResolver:
    """Returns unambiguous on-link cache MACs and excludes routed gateways."""

    def __init__(self, *, timeout: float = NEIGHBOR_TIMEOUT_SECONDS):
        self.timeout = timeout
        self.last_error: str | None = None

    def resolve(self, addresses: Iterable[str]) -> Mapping[str, str]:
        self.last_error = None
        targets = tuple(addresses)
        windows = os.name == "nt"
        route_command = ["route", "print", "-4"] if windows else ["ip", "-4", "route", "show"]
        neighbor_command = ["arp", "-a"] if windows else ["ip", "neigh", "show"]
        kwargs: dict[str, object] = {"capture_output": True, "text": True, "timeout": self.timeout, "errors": "replace"}
        if windows:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            route_result = subprocess.run(route_command, **kwargs)
            neighbor_result = subprocess.run(neighbor_command, **kwargs)
        except (OSError, subprocess.TimeoutExpired):
            self.last_error = "Neighbor cache unavailable or timed out"
            return {}
        if route_result.returncode or neighbor_result.returncode:
            self.last_error = "Neighbor cache unavailable"
            return {}

        if windows:
            routes = parse_windows_routes(route_result.stdout)
            neighbors = parse_windows_neighbors(neighbor_result.stdout)
        else:
            routes = self._parse_linux_routes(route_result.stdout)
            neighbors = self._parse_linux_neighbors(neighbor_result.stdout)

        gateways = {gateway for _, gateway in routes if gateway}
        gateway_macs = {mac for gateway in gateways for mac in neighbors.get(gateway, set())}
        captured: dict[str, str] = {}
        for target in targets:
            address = ipaddress.IPv4Address(target)
            matching_routes = [(network.prefixlen, gateway) for network, gateway in routes if address in network]
            if not matching_routes:
                continue
            _, gateway = max(matching_routes, key=lambda route: route[0])
            if gateway is not None:
                continue
            candidates = neighbors.get(target, set()) - gateway_macs
            if len(candidates) == 1:
                captured[target] = next(iter(candidates))
        return captured

    @staticmethod
    def _parse_linux_routes(output: str) -> tuple[tuple[ipaddress.IPv4Network, str | None], ...]:
        routes = []
        for line in output.splitlines():
            fields = line.split()
            if not fields:
                continue
            destination = fields[0]
            if destination == "default":
                network = ipaddress.IPv4Network("0.0.0.0/0")
            else:
                try:
                    network = ipaddress.IPv4Network(destination, strict=False)
                except ipaddress.AddressValueError:
                    continue
            gateway = fields[fields.index("via") + 1] if "via" in fields else None
            routes.append((network, gateway))
        return tuple(routes)

    @staticmethod
    def _parse_linux_neighbors(output: str) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for line in output.splitlines():
            fields = line.split()
            if len(fields) < 4 or "lladdr" not in fields:
                continue
            try:
                address = str(ipaddress.IPv4Address(fields[0]))
            except ipaddress.AddressValueError:
                continue
            mac = normalize_mac(fields[fields.index("lladdr") + 1])
            if mac:
                found.setdefault(address, set()).add(mac)
        return found


class SystemHostnameResolver:
    def __init__(self, *, timeout: float = HOSTNAME_TIMEOUT_SECONDS):
        self.timeout = timeout

    def resolve(self, address: str) -> str | None:
        try:
            result = subprocess.run(
                ["nslookup", address],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode:
            return None
        match = re.search(r"(?mi)^\s*Name:\s*(\S+)\s*$", result.stdout)
        if not match:
            return None
        name = match.group(1).rstrip(".")
        return name if name and name != address else None


class NetworkDiscoveryService:
    def __init__(
        self,
        *,
        ping: PingProvider | None = None,
        neighbors: NeighborProvider | None = None,
        hostnames: HostnameProvider | None = None,
        oui: OUIDatabase | None = None,
        max_targets: int = DEFAULT_MAX_TARGETS,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        resolve_hostnames: bool = True,
    ):
        if not 1 <= max_concurrency <= 64:
            raise DiscoveryError("Probe concurrency must be between 1 and 64 workers.")
        self.ping = ping or SystemPing()
        self.neighbors = neighbors or SystemNeighborResolver()
        self.hostnames = hostnames or SystemHostnameResolver()
        self.oui = oui or load_oui_files()
        self.max_targets = max_targets
        self.max_concurrency = max_concurrency
        self.resolve_hostnames = resolve_hostnames
        self._lock = Lock()
        self._progress_lock = Lock()
        self._progress: dict[str, object] = {"status": "idle"}

    def progress(self) -> dict[str, object]:
        with self._progress_lock:
            result = dict(self._progress)
            if result.get("status") == "running":
                result["elapsed_seconds"] = round(monotonic() - float(result["started_monotonic"]), 1)
            result.pop("started_monotonic", None)
            return result

    def scan(
        self,
        targets: Iterable[str],
        *,
        on_target_complete: Callable[[str, PingResult], None] | None = None,
    ) -> dict[str, object]:
        addresses = normalize_targets(targets, max_targets=self.max_targets)
        if not self._lock.acquire(blocking=False):
            raise DiscoveryError("A discovery session is already running.")
        started = monotonic()
        results: list[DiscoveryObservation] = []
        try:
            with self._progress_lock:
                self._progress = {
                    "status": "running",
                    "total_targets": len(addresses),
                    "completed_targets": 0,
                    "current_ip": None,
                    "reachable_count": 0,
                    "mac_count": 0,
                    "started_monotonic": started,
                    "phase": "ICMP",
                    "error": None,
                }

            pings: dict[str, PingResult] = {}
            reachable_count = 0
            with ThreadPoolExecutor(max_workers=self.max_concurrency, thread_name_prefix="ipscan-probe") as executor:
                futures = {executor.submit(self.ping, address): address for address in addresses}
                for index, future in enumerate(as_completed(futures), 1):
                    address = futures[future]
                    try:
                        ping = future.result()
                        if not isinstance(ping, PingResult):
                            raise TypeError("Ping provider must return PingResult.")
                    except Exception:
                        ping = PingResult(False, error="ICMP probe failed")
                    pings[address] = ping
                    reachable_count += int(ping.reachable)
                    with self._progress_lock:
                        self._progress.update(
                            completed_targets=index,
                            current_ip=address,
                            reachable_count=reachable_count,
                        )
                    if on_target_complete is not None:
                        on_target_complete(address, ping)

            with self._progress_lock:
                self._progress.update(current_ip=None, phase="Neighbor cache")
            try:
                resolved_neighbors = self.neighbors.resolve(addresses)
                neighbor_map = resolved_neighbors if isinstance(resolved_neighbors, Mapping) else {}
                neighbor_error = getattr(self.neighbors, "last_error", None)
                if not isinstance(resolved_neighbors, Mapping):
                    neighbor_error = "Neighbor provider returned invalid data"
            except Exception:
                neighbor_map = {}
                neighbor_error = "Neighbor cache unavailable or timed out"

            reachable_addresses = [address for address in addresses if pings[address].reachable]
            hostnames: dict[str, str | None] = {}
            if reachable_addresses and self.resolve_hostnames:
                with ThreadPoolExecutor(
                    max_workers=min(self.max_concurrency, len(reachable_addresses)),
                    thread_name_prefix="ipscan-hostname",
                ) as executor:
                    hostname_futures = {
                        executor.submit(self.hostnames.resolve, address): address
                        for address in reachable_addresses
                    }
                    for future in as_completed(hostname_futures):
                        address = hostname_futures[future]
                        try:
                            hostnames[address] = future.result()
                        except Exception:
                            hostnames[address] = None

            for address in addresses:
                ping = pings[address]
                mac = normalize_mac(neighbor_map.get(address))
                match = lookup_oui(self.oui, mac) if mac else {}
                hostname = hostnames.get(address)
                evidence = {
                    "icmp": {"reachable": ping.reachable, "response_ms": ping.response_ms},
                    "neighbor_cache": {
                        "mac_address": mac,
                        "proves_liveness": False,
                        "error": neighbor_error,
                    },
                    "hostname": hostname,
                    "oui": match or None,
                }
                classification_evidence = [ClassificationEvidence(
                    source="network_discovery",
                    method="icmp_neighbor_hostname_observation",
                    detail="Signals are observational only and are not sufficient for device classification.",
                )]
                classification = decide_classification(
                    DeviceClassification.UNKNOWN,
                    classification_evidence,
                ).classification
                errors = [item for item in (ping.error, neighbor_error) if item]
                results.append(DiscoveryObservation(
                    ip_address=address,
                    reachability_status="REACHABLE" if ping.reachable else ("ERROR" if ping.error else "NO_RESPONSE"),
                    ping_response_ms=ping.response_ms,
                    mac_address=mac,
                    hostname=hostname,
                    oui_manufacturer=str(match["matched_vendor"]) if match else None,
                    classification=classification.value,
                    evidence=evidence,
                    error_message="; ".join(errors) or None,
                    observed_at=local_now(),
                ))

            with self._progress_lock:
                self._progress.update(
                    status="completed",
                    completed_targets=len(addresses),
                    current_ip=None,
                    reachable_count=sum(item.reachability_status == "REACHABLE" for item in results),
                    mac_count=sum(bool(item.mac_address) for item in results),
                    phase="completed",
                    elapsed_seconds=round(monotonic() - started, 1),
                )
            return {"observations": [item.as_record() for item in results], "progress": self.progress()}
        except Exception:
            with self._progress_lock:
                self._progress.update(
                    status="error",
                    phase="error",
                    error="Discovery failed; no unused-address conclusion was made.",
                    elapsed_seconds=round(monotonic() - started, 1),
                )
            raise
        finally:
            self._lock.release()