from __future__ import annotations

import re

import pytest

from app.config import ConfigurationError, Settings, load_settings
from app.db.connection import (
    DatabaseDriverError,
    DatabaseTargetError,
    _odbc_value,
    build_connection_string,
    database_connection,
    redact_connection_string,
    resolve_driver,
    verify_database_target,
)


def make_settings(**overrides) -> Settings:
    values = {
        "sql_driver": "AUTO",
        "sql_server": "127.0.0.1",
        "sql_port": 1833,
        "sql_database": "IpScan",
        "sql_username": "test-user",
        "sql_password": "synthetic-password",
        "sql_encrypt": "yes",
        "sql_trust_server_certificate": True,
        "sql_connect_timeout": 5,
    }
    values.update(overrides)
    return Settings(**values)


def write_env(tmp_path, *, port="1833", password='"synthetic; pass # value"'):
    env_file = tmp_path / ".env.test"
    env_file.write_text(
        "\n".join(
            [
                "SQL_DRIVER=ODBC Driver 18 for SQL Server",
                "SQL_SERVER=127.0.0.1",
                f"SQL_PORT={port}",
                "SQL_DB=IpScan",
                "SQL_USER=test-user",
                f"SQL_PASS={password}",
                "SQL_ENCRYPT=yes",
                "SQL_TRUST_SERVER_CERTIFICATE=true",
            ]
        ),
        encoding="utf-8",
    )
    return env_file


def test_load_settings_uses_python_dotenv_quoted_values(tmp_path):
    settings = load_settings(write_env(tmp_path), environ={})

    assert settings.sql_port == 1833
    assert settings.sql_password == "synthetic; pass # value"
    assert settings.sql_database == "IpScan"


@pytest.mark.parametrize("port", ["0", "65536", "not-a-port"])
def test_load_settings_rejects_invalid_sql_port(tmp_path, port):
    with pytest.raises(ConfigurationError, match="SQL_PORT"):
        load_settings(write_env(tmp_path, port=port), environ={})


def test_resolve_driver_selects_newest_supported_driver():
    assert resolve_driver(
        "AUTO",
        ["ODBC Driver 13 for SQL Server", "ODBC Driver 17 for SQL Server", "ODBC Driver 18 for SQL Server"],
    ) == "ODBC Driver 18 for SQL Server"


def test_resolve_driver_rejects_missing_explicit_driver():
    with pytest.raises(DatabaseDriverError, match="not installed"):
        resolve_driver("ODBC Driver 18 for SQL Server", ["ODBC Driver 17 for SQL Server"])


def test_connection_string_escapes_values_and_redacts_password():
    settings = make_settings(sql_password="synthetic;secret}part")
    connection_string = build_connection_string(
        settings,
        installed_drivers=["ODBC Driver 18 for SQL Server"],
    )

    assert "PWD={synthetic;secret}}part};" in connection_string
    assert _odbc_value("a}b") == "{a}}b}"
    redacted = redact_connection_string(connection_string)
    assert "synthetic;secret" not in redacted
    assert re.search(r"PWD=<redacted>", redacted)


class FakeCursor:
    def __init__(self, row):
        self.row = row
        self.statement = None
        self.closed = False

    def execute(self, statement):
        self.statement = statement

    def fetchone(self):
        return self.row

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, row):
        self.fake_cursor = FakeCursor(row)
        self.closed = False

    def cursor(self):
        return self.fake_cursor

    def close(self):
        self.closed = True


IDENTITY = (
    "IpScan",
    "D7P5Y033\\SQLEXPRESS2025",
    "SQLEXPRESS2025",
    "17.0.0.0",
    "Developer Edition",
    1833,
    "test-login",
    "IpScan",
)


def test_identity_query_casts_sql_server_variant_values_and_closes_cursor():
    connection = FakeConnection(IDENTITY)

    identity = verify_database_target(connection, make_settings())

    assert identity["database"] == "IpScan"
    assert identity["tcp_port"] == 1833
    assert identity["instance_name"] == "SQLEXPRESS2025"
    assert "CAST(CONNECTIONPROPERTY('local_tcp_port') AS int)" in connection.fake_cursor.statement
    assert "CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128))" in connection.fake_cursor.statement
    assert connection.fake_cursor.closed


@pytest.mark.parametrize(
    ("row", "settings", "message"),
    [
        (tuple(["OpcTagMgr", *IDENTITY[1:]]), make_settings(), "not 'IpScan'"),
        (tuple([*IDENTITY[:5], 1433, *IDENTITY[6:]]), make_settings(), "does not match configured port"),
        (IDENTITY, make_settings(sql_database="OpcTagMgr"), "SQL_DB must be 'IpScan'"),
    ],
)
def test_identity_guard_rejects_wrong_database_or_port_and_closes_cursor(row, settings, message):
    connection = FakeConnection(row)

    with pytest.raises(DatabaseTargetError, match=message):
        verify_database_target(connection, settings)

    assert connection.fake_cursor.closed


def test_database_connection_closes_after_successful_context():
    connection = FakeConnection(IDENTITY)
    settings = make_settings()

    with database_connection(
        settings,
        connector=lambda *_args, **_kwargs: connection,
    ) as yielded:
        assert yielded is connection

    assert connection.closed
    assert connection.fake_cursor.closed


def test_database_connection_closes_when_target_guard_fails():
    connection = FakeConnection(tuple(["OpcTagMgr", *IDENTITY[1:]]))

    with pytest.raises(DatabaseTargetError):
        with database_connection(
            make_settings(),
            connector=lambda *_args, **_kwargs: connection,
        ):
            pytest.fail("Unsafe database target was yielded")

    assert connection.closed
    assert connection.fake_cursor.closed