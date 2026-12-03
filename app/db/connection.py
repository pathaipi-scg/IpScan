from __future__ import annotations

from contextlib import contextmanager
import re
from typing import Callable, Iterator

import pyodbc

from app.config import Settings


_DRIVER_PATTERN = re.compile(r"^ODBC Driver (\d+) for SQL Server$", re.IGNORECASE)
_PASSWORD_PATTERN = re.compile(
    r"(?i)(PWD|PASSWORD)\s*=\s*(\{(?:[^}]|}})*\}|[^;]*)"
)


class DatabaseTargetError(RuntimeError):
    pass


class DatabaseDriverError(RuntimeError):
    pass


def resolve_driver(preferred: str = "AUTO", installed: list[str] | None = None) -> str:
    drivers = pyodbc.drivers() if installed is None else installed
    requested = preferred.strip()
    if requested.upper() != "AUTO":
        if requested not in drivers:
            raise DatabaseDriverError(f"Configured SQL_DRIVER is not installed: {requested}")
        return requested

    supported = []
    for driver in drivers:
        match = _DRIVER_PATTERN.fullmatch(driver)
        if match and int(match.group(1)) >= 17:
            supported.append((int(match.group(1)), driver))
    if not supported:
        raise DatabaseDriverError("No supported Microsoft SQL Server ODBC Driver 17+ is installed")
    return max(supported, key=lambda item: item[0])[1]


def _odbc_value(value: str) -> str:
    return "{" + value.replace("}", "}}") + "}"


def build_connection_string(
    settings: Settings,
    *,
    installed_drivers: list[str] | None = None,
) -> str:
    driver = resolve_driver(settings.sql_driver, installed_drivers)
    parts = [
        f"DRIVER={_odbc_value(driver)}",
        f"SERVER={_odbc_value(settings.sql_endpoint)}",
        f"DATABASE={_odbc_value(settings.sql_database)}",
        f"UID={_odbc_value(settings.sql_username)}",
        f"PWD={_odbc_value(settings.sql_password)}",
    ]
    if settings.sql_encrypt:
        encrypt_value = settings.sql_encrypt in {"yes", "true"}
        parts.append(f"Encrypt={'yes' if encrypt_value else 'no'}")
    parts.extend(
        [
            f"TrustServerCertificate={'yes' if settings.sql_trust_server_certificate else 'no'}",
            f"Connection Timeout={settings.sql_connect_timeout}",
        ]
    )
    return ";".join(parts) + ";"


def redact_connection_string(connection_string: str) -> str:
    return _PASSWORD_PATTERN.sub(lambda match: f"{match.group(1)}=<redacted>", connection_string)


def verify_database_target(connection, settings: Settings) -> dict[str, object]:
    cursor = connection.cursor()
    try:
        cursor.execute(
            """SELECT CAST(DB_NAME() AS nvarchar(128)) AS DatabaseName,
                      CAST(SERVERPROPERTY('ServerName') AS nvarchar(128)) AS ServerName,
                      CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)) AS InstanceName,
                      CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)) AS ProductVersion,
                      CAST(SERVERPROPERTY('Edition') AS nvarchar(256)) AS Edition,
                      CAST(CONNECTIONPROPERTY('local_tcp_port') AS int) AS LocalTcpPort,
                      CAST(SUSER_SNAME() AS nvarchar(128)) AS LoginName,
                      CAST(USER_NAME() AS nvarchar(128)) AS DatabaseUser"""
        )
        row = cursor.fetchone()
    finally:
        cursor.close()

    if row is None:
        raise DatabaseTargetError("SQL Server returned no connection identity")
    actual_database, server_name, instance_name, version, edition, tcp_port, login, database_user = row
    if str(actual_database).casefold() != "ipscan":
        raise DatabaseTargetError(
            f"Refusing database operation: connected database is {actual_database!r}, not 'IpScan'"
        )
    if str(settings.sql_database).casefold() != "ipscan":
        raise DatabaseTargetError("Refusing database operation: configured SQL_DB must be 'IpScan'")
    if tcp_port is None or int(tcp_port) != settings.sql_port:
        raise DatabaseTargetError(
            f"Refusing database operation: connected TCP port {tcp_port!r} does not match configured port"
        )
    return {
        "database": actual_database,
        "server_name": server_name,
        "instance_name": instance_name,
        "product_version": version,
        "edition": edition,
        "tcp_port": int(tcp_port),
        "login": login,
        "database_user": database_user,
    }


@contextmanager
def database_connection(
    settings: Settings,
    *,
    connector: Callable[..., object] | None = None,
) -> Iterator[object]:
    if str(settings.sql_database).casefold() != "ipscan":
        raise DatabaseTargetError("Refusing connection: configured SQL_DB must be 'IpScan'")
    connect = pyodbc.connect if connector is None else connector
    connection = connect(
        build_connection_string(settings),
        timeout=settings.sql_connect_timeout,
        autocommit=False,
    )
    try:
        verify_database_target(connection, settings)
        yield connection
    finally:
        connection.close()