from __future__ import annotations

import base64
from datetime import datetime
import ipaddress
import json
import os
import subprocess
from typing import Any, Mapping

from app.services.discovery import APP_TIMEZONE
from app.services.windows_collection import (
    NetworkInterfaceData,
    WindowsCollectionFailure,
    WindowsCollectionStatus,
    WindowsComputerData,
)


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$target = '__TARGET__'
$timeout = __TIMEOUT__
$session = $null
try {
    $session = New-CimSession -ComputerName $target -Authentication Kerberos -OperationTimeoutSec $timeout -ErrorAction Stop
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -CimSession $session -OperationTimeoutSec $timeout -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -CimSession $session -OperationTimeoutSec $timeout -ErrorAction Stop
    if ($null -eq $os) { throw 'Win32_OperatingSystem is unavailable' }
    $bios = Get-CimInstance -ClassName Win32_BIOS -CimSession $session -OperationTimeoutSec $timeout -ErrorAction SilentlyContinue
    $processors = @(Get-CimInstance -ClassName Win32_Processor -CimSession $session -OperationTimeoutSec $timeout -ErrorAction SilentlyContinue)
    $editionResult = Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{
        hDefKey = [uint32]2147483650
        sSubKeyName = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        sValueName = 'EditionID'
    } -CimSession $session -ErrorAction SilentlyContinue
    $releaseResult = Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{
        hDefKey = [uint32]2147483650
        sSubKeyName = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        sValueName = 'DisplayVersion'
    } -CimSession $session -ErrorAction SilentlyContinue
    if (-not $releaseResult.sValue) {
        $releaseResult = Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{
            hDefKey = [uint32]2147483650
            sSubKeyName = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            sValueName = 'ReleaseId'
        } -CimSession $session -ErrorAction SilentlyContinue
    }
    $partial = $false
    $unavailable = [System.Collections.Generic.List[string]]::new()
    $adapters = @()
    $addresses = @()
    try { $adapters = @(Get-NetAdapter -CimSession $session -IncludeHidden -ErrorAction Stop) }
    catch { $partial = $true; $unavailable.Add('network_interfaces') }
    try { $addresses = @(Get-NetIPAddress -CimSession $session -ErrorAction Stop) }
    catch { $partial = $true; $unavailable.Add('interface_addresses') }
    $interfaces = @(
        foreach ($adapter in $adapters) {
            if (-not $adapter.Name) { $partial = $true; $unavailable.Add('interface_name'); continue }
            $matching = @($addresses | Where-Object { $_.InterfaceIndex -eq $adapter.InterfaceIndex })
            [pscustomobject]@{
                adapter_name = [string]$adapter.Name
                description = [string]$adapter.InterfaceDescription
                mac_address = [string]$adapter.MacAddress
                status = [string]$adapter.Status
                ipv4_addresses = @($matching | Where-Object { $_.AddressFamily -eq 'IPv4' } | ForEach-Object { [string]$_.IPAddress })
                ipv6_addresses = @($matching | Where-Object { $_.AddressFamily -eq 'IPv6' } | ForEach-Object { [string]$_.IPAddress })
            }
        }
    )
    $productType = [int]$os.ProductType
    $clientServer = if ($productType -eq 1) { 'CLIENT' } elseif ($productType -in @(2, 3)) { 'SERVER' } else { 'UNKNOWN' }
    $biosData = if ($bios) {
        [pscustomobject]@{
            manufacturer = $bios.Manufacturer
            smbios_version = $bios.SMBIOSBIOSVersion
            version = $bios.Version
            release_date = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToUniversalTime().ToString('o') } else { $null }
        }
    } else { $null }
    $releaseVersion = if ($releaseResult.sValue) { $releaseResult.sValue } else { $os.Version }
    $cpuNames = @($processors | ForEach-Object { $_.Name } | Where-Object { $_ } | Sort-Object -Unique)
    $cpuValue = $cpuNames -join '; '
    $facts = @{
        computer_name = $system.Name
        windows_product_name = $os.Caption
        edition = $editionResult.sValue
        release_version = $releaseVersion
        build_number = $os.BuildNumber
        architecture = $os.OSArchitecture
        manufacturer = $system.Manufacturer
        model = $system.Model
        serial_number = if ($bios) { $bios.SerialNumber } else { $null }
        cpu = $cpuValue
        ram_bytes = $system.TotalPhysicalMemory
        bios = $biosData
        domain_or_workgroup = if ($system.PartOfDomain) { $system.Domain } else { $system.Workgroup }
        installation_date = $os.InstallDate
        last_boot_time = $os.LastBootUpTime
    }
    foreach ($field in $facts.Keys) {
        $value = $facts[$field]
        if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
            $partial = $true
            $unavailable.Add($field)
        }
    }
    $result = [pscustomobject]@{
        outcome = 'SUCCESS'
        computer_name = $system.Name
        windows_product_name = $os.Caption
        edition = $editionResult.sValue
        release_version = $releaseVersion
        build_number = $os.BuildNumber
        architecture = $os.OSArchitecture
        client_server_classification = $clientServer
        manufacturer = $system.Manufacturer
        model = $system.Model
        serial_number = if ($bios) { $bios.SerialNumber } else { $null }
        cpu = $cpuValue
        ram_bytes = if ($system.TotalPhysicalMemory) { [int64]$system.TotalPhysicalMemory } else { $null }
        bios = $biosData
        domain_or_workgroup = if ($system.PartOfDomain) { $system.Domain } else { $system.Workgroup }
        installation_date = if ($os.InstallDate) { $os.InstallDate.ToUniversalTime().ToString('o') } else { $null }
        last_boot_time = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('o') } else { $null }
        interfaces = $interfaces
        partial = $partial
        unavailable_fields = @($unavailable | Sort-Object -Unique)
    }
    $result | ConvertTo-Json -Depth 8 -Compress
}
catch {
    $message = $_.Exception.Message
    $status = 'FAILED'
    if ($message -match '(?i)access is denied|unauthorized|0x80070005') { $status = 'ACCESS_DENIED' }
    elseif ($message -match '(?i)0x800706ba|rpc server is unavailable|network path was not found|winrm cannot complete') { $status = 'UNREACHABLE' }
    elseif ($message -match '(?i)0x8004100e|0x80041010|invalid namespace|invalid class|Win32_OperatingSystem is unavailable') { $status = 'NOT_APPLICABLE' }
    [pscustomobject]@{ outcome = $status } | ConvertTo-Json -Compress
}
finally {
    if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
}
""".strip()


class WindowsCimProvider:
    """Read Windows inventory through CIM over WS-Man with the process Kerberos identity."""

    def __init__(self, *, powershell_executable: str = "powershell.exe"):
        self.powershell_executable = powershell_executable

    def collect(self, target_ip: str, *, timeout_seconds: int) -> WindowsComputerData:
        try:
            target = str(ipaddress.IPv4Address(target_ip))
        except ipaddress.AddressValueError as exc:
            raise ValueError("Windows collection target must be an IPv4 address.") from exc
        if not 1 <= timeout_seconds <= 60:
            raise ValueError("Windows collection timeout must be between 1 and 60 seconds.")
        if os.name != "nt":
            raise WindowsCollectionFailure(WindowsCollectionStatus.NOT_APPLICABLE)

        script = _POWERSHELL_SCRIPT.replace("__TARGET__", target).replace("__TIMEOUT__", str(timeout_seconds))
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": timeout_seconds,
            "check": False,
        }
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            process = subprocess.run(
                [self.powershell_executable, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                **kwargs,
            )
        except subprocess.TimeoutExpired as exc:
            raise WindowsCollectionFailure(WindowsCollectionStatus.TIMEOUT) from exc
        except FileNotFoundError as exc:
            raise WindowsCollectionFailure(WindowsCollectionStatus.FAILED) from exc
        except OSError as exc:
            raise WindowsCollectionFailure(WindowsCollectionStatus.FAILED) from exc

        try:
            payload = json.loads(process.stdout)
        except (json.JSONDecodeError, TypeError) as exc:
            raise WindowsCollectionFailure(WindowsCollectionStatus.FAILED) from exc
        if not isinstance(payload, dict):
            raise WindowsCollectionFailure(WindowsCollectionStatus.FAILED)
        outcome = payload.get("outcome")
        if outcome != "SUCCESS":
            try:
                status = WindowsCollectionStatus(outcome)
            except ValueError as exc:
                raise WindowsCollectionFailure(WindowsCollectionStatus.FAILED) from exc
            raise WindowsCollectionFailure(status)
        return _computer_data(payload)


def _parsed_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(APP_TIMEZONE).replace(tzinfo=None)
    return parsed


def _text(payload: Mapping[str, Any], key: str) -> str | None:
    value = payload.get(key)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _computer_data(payload: Mapping[str, Any]) -> WindowsComputerData:
    raw_interfaces = payload.get("interfaces")
    interfaces: list[NetworkInterfaceData] = []
    partial = bool(payload.get("partial"))
    unavailable = tuple(str(value) for value in (payload.get("unavailable_fields") or ()))
    if not isinstance(raw_interfaces, list):
        partial = True
        raw_interfaces = []
    for raw in raw_interfaces:
        if not isinstance(raw, Mapping):
            partial = True
            continue
        name = _text(raw, "adapter_name")
        if not name:
            partial = True
            continue
        ipv4 = tuple(_valid_addresses(raw.get("ipv4_addresses"), ipaddress.IPv4Address))
        ipv6 = tuple(_valid_addresses(raw.get("ipv6_addresses"), ipaddress.IPv6Address))
        interfaces.append(NetworkInterfaceData(
            adapter_name=name,
            description=_text(raw, "description"),
            mac_address=_text(raw, "mac_address"),
            ipv4_addresses=ipv4,
            ipv6_addresses=ipv6,
            status=_text(raw, "status"),
        ))

    ram = payload.get("ram_bytes")
    try:
        ram_bytes = int(ram) if ram is not None else None
    except (TypeError, ValueError):
        ram_bytes = None
        partial = True
    if ram_bytes is not None and ram_bytes < 0:
        ram_bytes = None
        partial = True

    client_server = _text(payload, "client_server_classification")
    if client_server not in {None, "CLIENT", "SERVER", "UNKNOWN"}:
        client_server = "UNKNOWN"
        partial = True
    bios = payload.get("bios") if isinstance(payload.get("bios"), Mapping) else None
    fields = {
        "computer_name": _text(payload, "computer_name"),
        "windows_product_name": _text(payload, "windows_product_name"),
        "edition": _text(payload, "edition"),
        "release_version": _text(payload, "release_version"),
        "build_number": _text(payload, "build_number"),
        "architecture": _text(payload, "architecture"),
        "manufacturer": _text(payload, "manufacturer"),
        "model": _text(payload, "model"),
        "serial_number": _text(payload, "serial_number"),
        "cpu": _text(payload, "cpu"),
        "ram_bytes": ram_bytes,
        "bios": bios,
        "domain_or_workgroup": _text(payload, "domain_or_workgroup"),
        "installation_date": _parsed_datetime(payload.get("installation_date")),
        "last_boot_time": _parsed_datetime(payload.get("last_boot_time")),
    }
    missing = tuple(key for key, value in fields.items() if value is None)
    partial = partial or bool(missing)
    unavailable = tuple(dict.fromkeys((*unavailable, *missing)))
    return WindowsComputerData(
        is_windows=True,
        computer_name=fields["computer_name"],
        windows_product_name=fields["windows_product_name"],
        edition=fields["edition"],
        release_version=fields["release_version"],
        build_number=fields["build_number"],
        architecture=fields["architecture"],
        client_server_classification=client_server,
        manufacturer=fields["manufacturer"],
        model=fields["model"],
        serial_number=fields["serial_number"],
        cpu=fields["cpu"],
        ram_bytes=fields["ram_bytes"],
        bios=fields["bios"],
        domain_or_workgroup=fields["domain_or_workgroup"],
        installation_date=fields["installation_date"],
        last_boot_time=fields["last_boot_time"],
        interfaces=tuple(interfaces),
        partial=partial,
        unavailable_fields=unavailable,
    )


def _valid_addresses(values: Any, address_type: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    result: list[str] = []
    for value in values:
        try:
            result.append(str(address_type(str(value))))
        except ipaddress.AddressValueError:
            continue
    return result


__all__ = ["WindowsCimProvider"]