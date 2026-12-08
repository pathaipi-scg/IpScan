from __future__ import annotations

from pathlib import Path
from typing import Any

from app.config import PROJECT_ENV_FILE, load_settings
from app.db.connection import (
    DatabaseTargetError,
    database_connection,
    verify_database_target,
)


EXPECTED_INSTANCE = "SQLEXPRESS2025"
EXPECTED_PORT = 1833
MIGRATION_FILE = Path(__file__).resolve().parents[2] / "sql" / "migrations" / "001_initial_schema.sql"
COMPUTER_NAME_MIGRATION_FILE = Path(__file__).resolve().parents[2] / "sql" / "migrations" / "002_verified_computer_name.sql"
COMPUTER_NAME_ROLLBACK_FILE = Path(__file__).resolve().parents[2] / "sql" / "migrations" / "002_verified_computer_name_rollback.sql"
APPROVED_ADDITIVE_COLUMNS = {"WindowsCollectionAttempt": {"ComputerName"}}

EXPECTED_COLUMNS = {
    "NetworkProfile": {
        "id", "Rectime", "NetworkName", "StartIPAddress", "EndIPAddress", "SubnetPrefix",
        "Description", "IsActive", "DisplayOrder", "UpdatedAt",
    },
    "ScanSession": {
        "id", "Rectime", "SelectionMode", "Status", "StartedAt", "CompletedAt", "RequestedBy",
        "TargetCount", "CompletedTargetCount", "DiscoveredDeviceCount", "ErrorMessage",
    },
    "ScanRangeExecution": {
        "id", "Rectime", "ScanSessionID", "NetworkProfileID", "NetworkNameSnapshot",
        "StartIPAddressSnapshot", "EndIPAddressSnapshot", "SubnetPrefixSnapshot", "Status",
        "StartedAt", "CompletedAt", "TargetCount", "ProbedCount", "DiscoveredDeviceCount",
        "ErrorMessage",
    },
    "DeviceObservation": {
        "id", "Rectime", "ScanSessionID", "IPAddress", "MACAddress", "HostName",
        "ReachabilityStatus", "PingResponseMs", "OUIManufacturer", "DeviceClassification",
        "DeviceType", "Evidence", "ErrorMessage", "ObservedAt",
    },
    "ObservationRange": {
        "id", "Rectime", "DeviceObservationID", "ScanRangeExecutionID", "ScanSessionID",
    },
    "DeviceClassificationEvidence": {
        "id", "Rectime", "DeviceObservationID", "Classification", "EvidenceSource", "Method",
        "EvidenceDetail", "EvidencedAt",
    },
    "WindowsCollectionAttempt": {
        "id", "Rectime", "DeviceObservationID", "ClassificationEvidenceID", "EligibilityClassification",
        "CollectionStatus", "CollectionMethod", "StartedAt", "CompletedAt", "WindowsProductName",
        "Edition", "ReleaseVersion", "BuildNumber", "Architecture", "ClientServerClassification",
        "ComputerManufacturer", "ComputerModel", "SerialNumber", "CPU", "RAMBytes", "BIOS",
        "DomainOrWorkgroup", "InstallationDate", "LastBootTime", "ErrorMessage",
    },
    "ComputerInterfaceObservation": {
        "id", "Rectime", "DeviceObservationID", "ScanSessionID", "AdapterName",
        "InterfaceDescription", "IPAddress", "MACAddress", "CollectionMethod", "ObservedAt", "Evidence",
    },
}

EXPECTED_CONSTRAINTS = {
    "NetworkProfile": {
        "PK_NetworkProfile", "DF_NetworkProfile_Rectime", "DF_NetworkProfile_IsActive",
        "DF_NetworkProfile_DisplayOrder", "DF_NetworkProfile_UpdatedAt", "UQ_NetworkProfile_NetworkName",
        "CK_NetworkProfile_SubnetPrefix", "CK_NetworkProfile_StartIPv4", "CK_NetworkProfile_EndIPv4",
        "CK_NetworkProfile_RangeOrder",
    },
    "ScanSession": {
        "PK_ScanSession", "DF_ScanSession_Rectime", "DF_ScanSession_Status", "DF_ScanSession_TargetCount",
        "DF_ScanSession_CompletedTargetCount", "DF_ScanSession_DiscoveredDeviceCount",
        "CK_ScanSession_SelectionMode", "CK_ScanSession_Status", "CK_ScanSession_Counts", "CK_ScanSession_Times",
    },
    "ScanRangeExecution": {
        "PK_ScanRangeExecution", "DF_ScanRangeExecution_Rectime", "DF_ScanRangeExecution_Status",
        "DF_ScanRangeExecution_TargetCount", "DF_ScanRangeExecution_ProbedCount",
        "DF_ScanRangeExecution_DiscoveredDeviceCount", "FK_ScanRangeExecution_ScanSession",
        "FK_ScanRangeExecution_NetworkProfile", "UQ_ScanRangeExecution_SessionProfile",
        "UQ_ScanRangeExecution_IdSession", "CK_ScanRangeExecution_Status", "CK_ScanRangeExecution_Counts",
        "CK_ScanRangeExecution_Times", "CK_ScanRangeExecution_SubnetPrefix",
    },
    "DeviceObservation": {
        "PK_DeviceObservation", "DF_DeviceObservation_Rectime", "DF_DeviceObservation_Classification",
        "DF_DeviceObservation_ObservedAt", "FK_DeviceObservation_ScanSession", "UQ_DeviceObservation_SessionIP",
        "UQ_DeviceObservation_IdSession", "CK_DeviceObservation_Reachability", "CK_DeviceObservation_Classification",
        "CK_DeviceObservation_PingResponse", "CK_DeviceObservation_IPv4", "CK_DeviceObservation_MAC",
    },
    "ObservationRange": {
        "PK_ObservationRange", "DF_ObservationRange_Rectime", "FK_ObservationRange_DeviceObservation",
        "FK_ObservationRange_ScanRangeExecution", "UQ_ObservationRange_ObservationRange",
    },
    "DeviceClassificationEvidence": {
        "PK_DeviceClassificationEvidence", "DF_DeviceClassificationEvidence_Rectime",
        "DF_DeviceClassificationEvidence_EvidencedAt", "FK_DeviceClassificationEvidence_DeviceObservation",
        "UQ_DeviceClassificationEvidence_IdObservationClassification",
        "CK_DeviceClassificationEvidence_Classification",
    },
    "WindowsCollectionAttempt": {
        "PK_WindowsCollectionAttempt", "DF_WindowsCollectionAttempt_Rectime",
        "DF_WindowsCollectionAttempt_Eligibility", "FK_WindowsCollectionAttempt_DeviceObservation",
        "FK_WindowsCollectionAttempt_ComputerEvidence", "CK_WindowsCollectionAttempt_Eligibility",
        "CK_WindowsCollectionAttempt_Status", "CK_WindowsCollectionAttempt_ClientServer",
        "CK_WindowsCollectionAttempt_RAM", "CK_WindowsCollectionAttempt_Times",
    },
    "ComputerInterfaceObservation": {
        "PK_ComputerInterfaceObservation", "DF_ComputerInterfaceObservation_Rectime",
        "DF_ComputerInterfaceObservation_ObservedAt", "FK_ComputerInterfaceObservation_DeviceObservation",
        "UQ_ComputerInterfaceObservation_AdapterAddress", "CK_ComputerInterfaceObservation_IPv4",
        "CK_ComputerInterfaceObservation_MAC",
    },
}

EXPECTED_INDEXES = {
    "IX_NetworkProfile_ActiveDisplay",
    "IX_ScanSession_StatusStarted",
    "IX_ScanRangeExecution_SessionStatus",
    "IX_ScanRangeExecution_Profile",
    "IX_DeviceObservation_MAC",
    "IX_ObservationRange_Range",
    "IX_DeviceClassificationEvidence_ObservationTime",
    "IX_WindowsCollectionAttempt_ObservationTime",
    "IX_WindowsCollectionAttempt_Status",
    "IX_ComputerInterfaceObservation_IP",
    "IX_ComputerInterfaceObservation_MAC",
}

EXPECTED_FOREIGN_KEYS = {
    "FK_ScanRangeExecution_ScanSession": (
        "ScanRangeExecution", "ScanSession", (("ScanSessionID", "id"),),
    ),
    "FK_ScanRangeExecution_NetworkProfile": (
        "ScanRangeExecution", "NetworkProfile", (("NetworkProfileID", "id"),),
    ),
    "FK_DeviceObservation_ScanSession": (
        "DeviceObservation", "ScanSession", (("ScanSessionID", "id"),),
    ),
    "FK_ObservationRange_DeviceObservation": (
        "ObservationRange", "DeviceObservation",
        (("DeviceObservationID", "id"), ("ScanSessionID", "ScanSessionID")),
    ),
    "FK_ObservationRange_ScanRangeExecution": (
        "ObservationRange", "ScanRangeExecution",
        (("ScanRangeExecutionID", "id"), ("ScanSessionID", "ScanSessionID")),
    ),
    "FK_DeviceClassificationEvidence_DeviceObservation": (
        "DeviceClassificationEvidence", "DeviceObservation", (("DeviceObservationID", "id"),),
    ),
    "FK_WindowsCollectionAttempt_DeviceObservation": (
        "WindowsCollectionAttempt", "DeviceObservation", (("DeviceObservationID", "id"),),
    ),
    "FK_WindowsCollectionAttempt_ComputerEvidence": (
        "WindowsCollectionAttempt", "DeviceClassificationEvidence",
        (("ClassificationEvidenceID", "id"), ("DeviceObservationID", "DeviceObservationID"),
         ("EligibilityClassification", "Classification")),
    ),
    "FK_ComputerInterfaceObservation_DeviceObservation": (
        "ComputerInterfaceObservation", "DeviceObservation",
        (("DeviceObservationID", "id"), ("ScanSessionID", "ScanSessionID")),
    ),
}


class MigrationError(RuntimeError):
    pass


def _rows(cursor) -> list[tuple[Any, ...]]:
    return list(cursor.fetchall())


def validate_initial_schema(
    cursor,
    *,
    require_computer_only_trigger: bool = True,
) -> dict[str, int]:
    cursor.execute(
        "SELECT t.name FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id=t.schema_id "
        "WHERE s.name=N'dbo'"
    )
    tables = {row[0] for row in _rows(cursor)}
    missing_tables = set(EXPECTED_COLUMNS) - tables
    if missing_tables:
        raise MigrationError("Initial schema is incomplete; required tables are missing.")

    for table_name, expected_columns in EXPECTED_COLUMNS.items():
        cursor.execute(
            "SELECT c.name FROM sys.columns AS c WHERE c.object_id=OBJECT_ID(?)",
            f"dbo.{table_name}",
        )
        actual_columns = {row[0] for row in _rows(cursor)}
        permitted_columns = expected_columns | APPROVED_ADDITIVE_COLUMNS.get(table_name, set())
        if not expected_columns.issubset(actual_columns) or not actual_columns.issubset(permitted_columns):
            raise MigrationError(f"Schema mismatch detected in dbo.{table_name} columns.")
        if "ComputerName" in actual_columns:
            cursor.execute(
                """SELECT ty.name, c.max_length, c.is_nullable, c.is_identity
                   FROM sys.columns AS c JOIN sys.types AS ty ON ty.user_type_id=c.user_type_id
                   WHERE c.object_id=OBJECT_ID(?) AND c.name=N'ComputerName'""",
                f"dbo.{table_name}",
            )
            computer_name = cursor.fetchone()
            if computer_name is None or tuple(computer_name) != ("nvarchar", 1024, True, False):
                raise MigrationError("Schema mismatch detected in dbo.WindowsCollectionAttempt.ComputerName.")

        cursor.execute(
            """SELECT ty.name, c.max_length, c.is_nullable, c.is_identity,
                      dc.definition
               FROM sys.columns AS c
               JOIN sys.types AS ty ON ty.user_type_id=c.user_type_id
               LEFT JOIN sys.default_constraints AS dc ON dc.object_id=c.default_object_id
               WHERE c.object_id=OBJECT_ID(?) AND c.name=N'id'""",
            f"dbo.{table_name}",
        )
        id_column = cursor.fetchone()
        if id_column is None or tuple(id_column[:4]) != ("bigint", 8, False, True):
            raise MigrationError(f"Schema mismatch detected in dbo.{table_name}.id.")

        cursor.execute(
            """SELECT ty.name, c.is_nullable, dc.definition
               FROM sys.columns AS c
               JOIN sys.types AS ty ON ty.user_type_id=c.user_type_id
               LEFT JOIN sys.default_constraints AS dc ON dc.object_id=c.default_object_id
               WHERE c.object_id=OBJECT_ID(?) AND c.name=N'Rectime'""",
            f"dbo.{table_name}",
        )
        rectime = cursor.fetchone()
        if (
            rectime is None
            or rectime[0] != "datetime"
            or rectime[1]
            or not rectime[2]
            or "GETDATE" not in rectime[2].upper()
        ):
            raise MigrationError(f"Schema mismatch detected in dbo.{table_name}.Rectime.")

        cursor.execute(
            "SELECT name FROM sys.objects WHERE parent_object_id=OBJECT_ID(?) "
            "AND type IN ('PK', 'UQ', 'F', 'C', 'D')",
            f"dbo.{table_name}",
        )
        actual_constraints = {row[0] for row in _rows(cursor)}
        if not EXPECTED_CONSTRAINTS[table_name].issubset(actual_constraints):
            raise MigrationError(f"Schema mismatch detected in dbo.{table_name} constraints.")

    cursor.execute(
        "SELECT name FROM sys.indexes WHERE object_id IN "
        "(SELECT t.object_id FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id=t.schema_id WHERE s.name=N'dbo')"
    )
    actual_indexes = {row[0] for row in _rows(cursor) if row[0]}
    if not EXPECTED_INDEXES.issubset(actual_indexes):
        raise MigrationError("Initial schema is missing one or more required indexes.")

    cursor.execute(
        """SELECT fk.name, parent_table.name, parent_column.name,
                  referenced_table.name, referenced_column.name, fkc.constraint_column_id,
                  fk.is_disabled, fk.is_not_trusted
           FROM sys.foreign_keys AS fk
           JOIN sys.foreign_key_columns AS fkc ON fkc.constraint_object_id=fk.object_id
           JOIN sys.tables AS parent_table ON parent_table.object_id=fk.parent_object_id
           JOIN sys.columns AS parent_column
             ON parent_column.object_id=parent_table.object_id AND parent_column.column_id=fkc.parent_column_id
           JOIN sys.tables AS referenced_table ON referenced_table.object_id=fk.referenced_object_id
           JOIN sys.columns AS referenced_column
             ON referenced_column.object_id=referenced_table.object_id AND referenced_column.column_id=fkc.referenced_column_id
           WHERE parent_table.schema_id=SCHEMA_ID(N'dbo')
             AND parent_table.name IN (""" + ",".join("?" for _ in EXPECTED_COLUMNS) + ") "
        "ORDER BY fk.name, fkc.constraint_column_id",
        *EXPECTED_COLUMNS,
    )
    actual_foreign_keys: dict[str, tuple[str, str, tuple[tuple[str, str], ...]]] = {}
    foreign_key_states: dict[str, tuple[bool, bool]] = {}
    for name, parent_table, parent_column, referenced_table, referenced_column, _, disabled, untrusted in _rows(cursor):
        existing = actual_foreign_keys.setdefault(name, (parent_table, referenced_table, ()))
        columns = (*existing[2], (parent_column, referenced_column))
        actual_foreign_keys[name] = (existing[0], existing[1], columns)
        foreign_key_states[name] = (disabled, untrusted)
    if actual_foreign_keys != EXPECTED_FOREIGN_KEYS:
        raise MigrationError("Schema mismatch detected in foreign-key column relationships.")
    if any(disabled or untrusted for disabled, untrusted in foreign_key_states.values()):
        raise MigrationError("Schema mismatch detected: foreign keys must be enabled and trusted.")

    cursor.execute(
        "SELECT COUNT(*) FROM sys.check_constraints AS cc "
        "WHERE cc.parent_object_id IN (SELECT t.object_id FROM sys.tables AS t "
        "JOIN sys.schemas AS s ON s.schema_id=t.schema_id "
        "WHERE s.name=N'dbo' AND t.name IN (" + ",".join("?" for _ in EXPECTED_COLUMNS) + ")) "
        "AND (cc.is_disabled=1 OR cc.is_not_trusted=1)",
        *EXPECTED_COLUMNS,
    )
    if cursor.fetchone()[0]:
        raise MigrationError("Schema mismatch detected: CHECK constraints must be enabled and trusted.")

    cursor.execute(
        "SELECT COUNT(*) FROM sys.triggers WHERE parent_id=OBJECT_ID(N'dbo.ScanRangeExecution') "
        "AND name=N'TR_ScanRangeExecution_ImmutableSnapshot' AND is_disabled=0"
    )
    if cursor.fetchone()[0] != 1:
        raise MigrationError("Initial schema is missing the active immutable-snapshot trigger.")

    for table_name in EXPECTED_COLUMNS:
        cursor.execute(
            """SELECT ty.name, c.max_length, c.is_nullable, c.is_identity, dc.definition
               FROM sys.columns AS c
               JOIN sys.types AS ty ON ty.user_type_id=c.user_type_id
               LEFT JOIN sys.default_constraints AS dc ON dc.object_id=c.default_object_id
               WHERE c.object_id=OBJECT_ID(?) AND c.name=N'id'""",
            f"dbo.{table_name}",
        )
        cursor.execute(
            "SELECT COUNT(*), SUM(CASE WHEN c.name=N'id' AND ic.key_ordinal=1 THEN 1 ELSE 0 END) "
            "FROM sys.key_constraints AS kc "
            "JOIN sys.index_columns AS ic ON ic.object_id=kc.parent_object_id AND ic.index_id=kc.unique_index_id "
            "JOIN sys.columns AS c ON c.object_id=ic.object_id AND c.column_id=ic.column_id "
            "WHERE kc.parent_object_id=OBJECT_ID(?) AND kc.type='PK'",
            f"dbo.{table_name}",
        )
        primary_key = cursor.fetchone()
        primary_key_ok = primary_key is not None and tuple(primary_key) == (1, 1)
        if not primary_key_ok:
            raise MigrationError(f"Schema mismatch detected in dbo.{table_name}.id primary key.")

    cursor.execute(
        "SELECT COUNT(*) FROM sys.foreign_keys WHERE delete_referential_action <> 0 "
        "AND parent_object_id IN (SELECT t.object_id FROM sys.tables AS t "
        "JOIN sys.schemas AS s ON s.schema_id=t.schema_id WHERE s.name=N'dbo')"
    )
    if cursor.fetchone()[0]:
        raise MigrationError("Schema mismatch detected: cascading deletes are not permitted.")

    cursor.execute(
        "SELECT name,is_disabled FROM sys.triggers "
        "WHERE parent_id=OBJECT_ID(N'dbo.ScanRangeExecution')"
    )
    triggers = {name: disabled for name, disabled in _rows(cursor)}
    if triggers.get("TR_ScanRangeExecution_ImmutableSnapshot") is not False:
        raise MigrationError("Initial schema is missing the active immutable-snapshot trigger.")
    if require_computer_only_trigger:
        cursor.execute(
            "SELECT name,is_disabled FROM sys.triggers "
            "WHERE parent_id=OBJECT_ID(N'dbo.WindowsCollectionAttempt')"
        )
        windows_triggers = {name: disabled for name, disabled in _rows(cursor)}
        if windows_triggers.get("TR_WindowsCollectionAttempt_ComputerOnly") is not False:
            raise MigrationError("Initial schema is missing the active computer-only collection trigger.")

    return {"table_count": len(EXPECTED_COLUMNS), "index_count": len(EXPECTED_INDEXES)}


def run_initial_schema(settings=None, migration_file: Path = MIGRATION_FILE) -> dict[str, Any]:
    settings = settings or load_settings(PROJECT_ENV_FILE)
    migration_sql = migration_file.read_text(encoding="utf-8")
    with database_connection(settings) as connection:
        cursor = connection.cursor()
        try:
            identity = verify_database_target(connection, settings)
            if identity["instance_name"].casefold() != EXPECTED_INSTANCE.casefold():
                raise DatabaseTargetError("Refusing migration: SQL Server instance must be SQLEXPRESS2025.")
            if identity["tcp_port"] != EXPECTED_PORT:
                raise DatabaseTargetError("Refusing migration: SQL Server TCP port must be 1833.")

            cursor.execute("SELECT 1")
            if cursor.fetchone()[0] != 1:
                raise MigrationError("SQL connectivity check did not return 1.")

            cursor.execute(
                """SELECT HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'CREATE TABLE'),
                          HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER'),
                          HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'SELECT'),
                          HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'INSERT')"""
            )
            permissions = cursor.fetchone()
            if permissions is None or any(value != 1 for value in permissions):
                raise MigrationError("The current database principal lacks a required effective permission.")

            cursor.execute(
                "SELECT t.name FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id=t.schema_id "
                "WHERE s.name=N'dbo' AND t.name IN (" + ",".join("?" for _ in EXPECTED_COLUMNS) + ")",
                *EXPECTED_COLUMNS,
            )
            existing_tables = {row[0] for row in _rows(cursor)}
            if existing_tables and existing_tables != set(EXPECTED_COLUMNS):
                raise MigrationError("Partial IpScan schema detected; migration refused without changes.")
            if existing_tables:
                validate_initial_schema(cursor, require_computer_only_trigger=False)

            cursor.execute(migration_sql)
            connection.commit()
            run_computer_name_migration(settings=settings, connection=connection)
            schema = validate_initial_schema(cursor)
            cursor.execute(
                "SELECT t.name, SUM(p.rows) FROM sys.tables AS t "
                "JOIN sys.schemas AS s ON s.schema_id=t.schema_id "
                "JOIN sys.partitions AS p ON p.object_id=t.object_id AND p.index_id IN (0,1) "
                "WHERE s.name=N'dbo' AND t.name IN (" + ",".join("?" for _ in EXPECTED_COLUMNS) + ") "
                "GROUP BY t.name",
                *EXPECTED_COLUMNS,
            )
            row_counts = {name: int(count) for name, count in _rows(cursor)}
            return {
                "database": identity["database"],
                "server_name": identity["server_name"],
                "instance_name": identity["instance_name"],
                "tcp_port": identity["tcp_port"],
                "table_count": schema["table_count"],
                "index_count": schema["index_count"],
                "row_counts": row_counts,
                "created": not existing_tables,
                "computer_name_migration": "002_verified_computer_name.sql",
            }
        except Exception:
            connection.rollback()
            raise
        finally:
            cursor.close()


def run_computer_name_migration(settings=None, *, connection=None) -> None:
    settings = settings or load_settings(PROJECT_ENV_FILE)
    migration_sql = COMPUTER_NAME_MIGRATION_FILE.read_text(encoding="utf-8")
    if connection is None:
        with database_connection(settings) as guarded_connection:
            identity = verify_database_target(guarded_connection, settings)
            if identity["instance_name"].casefold() != EXPECTED_INSTANCE.casefold():
                raise DatabaseTargetError("Refusing migration: SQL Server instance must be SQLEXPRESS2025.")
            if identity["tcp_port"] != EXPECTED_PORT:
                raise DatabaseTargetError("Refusing migration: SQL Server TCP port must be 1833.")
            cursor = guarded_connection.cursor()
            try:
                validate_initial_schema(cursor)
            finally:
                cursor.close()
            _execute_computer_name_migration(guarded_connection, migration_sql)
            cursor = guarded_connection.cursor()
            try:
                validate_initial_schema(cursor)
            finally:
                cursor.close()
    else:
        _execute_computer_name_migration(connection, migration_sql)


def _execute_computer_name_migration(connection, migration_sql: str) -> None:
    cursor = connection.cursor()
    try:
        cursor.execute(migration_sql)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        cursor.close()


def main() -> None:
    import argparse
    import json

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--computer-name-only",
        action="store_true",
        help="Apply and verify only migration 002_verified_computer_name.sql.",
    )
    args = parser.parse_args()
    if args.computer_name_only:
        run_computer_name_migration()
        print(json.dumps({"migration": "002_verified_computer_name.sql", "status": "verified"}, sort_keys=True))
    else:
        print(json.dumps(run_initial_schema(), sort_keys=True))


if __name__ == "__main__":
    main()