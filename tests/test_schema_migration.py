from __future__ import annotations

import re
from pathlib import Path

from app.db.migrations import (
    APPROVED_ADDITIVE_COLUMNS,
    COMPUTER_NAME_MIGRATION_FILE,
    EXPECTED_COLUMNS,
    EXPECTED_CONSTRAINTS,
    EXPECTED_FOREIGN_KEYS,
    EXPECTED_INDEXES,
    EXPECTED_INSTANCE,
    EXPECTED_PORT,
    MIGRATION_FILE,
)


def test_initial_migration_defines_exactly_the_approved_tables():
    sql = MIGRATION_FILE.read_text(encoding="utf-8")
    created = re.findall(r"CREATE TABLE dbo\.([A-Za-z]+)\s*\(", sql, re.IGNORECASE)

    assert set(created) == set(EXPECTED_COLUMNS)
    assert len(created) == 8


def test_each_table_uses_the_mandatory_id_first_base_columns():
    sql = MIGRATION_FILE.read_text(encoding="utf-8")

    for table_name in EXPECTED_COLUMNS:
        match = re.search(
            rf"CREATE TABLE dbo\.{table_name}\s*\((.*?)\n\s*\);",
            sql,
            re.IGNORECASE | re.DOTALL,
        )
        assert match, table_name
        definition = match.group(1)
        assert re.search(r"\bid\s+bigint\s+IDENTITY\(1,1\)\s+NOT NULL", definition, re.IGNORECASE)
        assert re.search(r"\bRectime\s+datetime\s+NOT NULL", definition, re.IGNORECASE)
        assert re.search(r"DEFAULT\s+\(GETDATE\(\)\)", definition, re.IGNORECASE)
        assert f"PK_{table_name}" in definition


def test_migration_is_targeted_transactional_and_repeatable_without_drops():
    sql = MIGRATION_FILE.read_text(encoding="utf-8").upper()

    assert "DB_NAME() <> N'IPSCAN'" in sql
    assert "SERVERPROPERTY('INSTANCENAME')" in sql
    assert "N'SQLEXPRESS2025'" in sql
    assert "SET XACT_ABORT ON" in sql
    assert "BEGIN TRANSACTION" in sql
    assert "COMMIT TRANSACTION" in sql
    assert "DROP TABLE" not in sql
    assert "ON DELETE CASCADE" not in sql
    assert sql.count("IF OBJECT_ID(N'DBO.") >= 8
    assert "@EXISTINGTABLECOUNT NOT IN (0, @EXPECTEDTABLECOUNT)" in sql
    for index_name in EXPECTED_INDEXES:
        assert index_name.upper() in sql


def test_schema_contract_covers_relationships_and_snapshot_protection():
    sql = MIGRATION_FILE.read_text(encoding="utf-8").upper()
    all_constraints = {
        name.upper()
        for table_constraints in EXPECTED_CONSTRAINTS.values()
        for name in table_constraints
    }

    assert len(EXPECTED_COLUMNS) == 8
    assert len(EXPECTED_FOREIGN_KEYS) == 9
    assert all(
        {column.upper() for column in columns}.issuperset({"ID", "RECTIME"})
        for columns in EXPECTED_COLUMNS.values()
    )
    assert "UQ_DEVICEOBSERVATION_SESSIONIP" in all_constraints
    assert "FK_OBSERVATIONRANGE_DEVICEOBSERVATION" in all_constraints
    assert "FK_OBSERVATIONRANGE_SCANRANGEEXECUTION" in all_constraints
    assert "FK_WINDOWSCOLLECTIONATTEMPT_COMPUTEREVIDENCE" in all_constraints
    assert "ELIGIBILITYCLASSIFICATION = 'COMPUTER'" in sql
    assert "TR_SCANRANGEEXECUTION_IMMUTABLESNAPSHOT" in sql
    assert "TR_WINDOWSCOLLECTIONATTEMPT_COMPUTERONLY" in sql
    assert "OR UPDATE(STARTIPADDRESSSNAPSHOT)" in sql
    assert "WHERE O.DEVICECLASSIFICATION <> ''COMPUTER''" in sql
    assert "ALL_ACTIVE" in sql and "MULTIPLE" in sql and "SINGLE" in sql
    assert "NO_RESPONSE" in sql
    assert "NOT_APPLICABLE" in sql and "ACCESS_DENIED" in sql and "UNREACHABLE" in sql
    assert "172.28.231.1" not in sql
    assert "10.28.255.1" not in sql


def test_migration_file_is_present_in_the_expected_location():
    assert MIGRATION_FILE == Path(__file__).parents[1] / "sql" / "migrations" / "001_initial_schema.sql"
    assert EXPECTED_INSTANCE == "SQLEXPRESS2025"
    assert EXPECTED_PORT == 1833


def test_computer_name_migration_is_additive_guarded_transactional_and_repeatable():
    sql = COMPUTER_NAME_MIGRATION_FILE.read_text(encoding="utf-8").upper()

    assert "DB_NAME() <> N'IPSCAN'" in sql
    assert "N'SQLEXPRESS2025'" in sql
    assert "<> 1833" in sql
    assert "BEGIN TRANSACTION" in sql
    assert "COMMIT TRANSACTION" in sql
    assert "ALTER TABLE DBO.WINDOWSCOLLECTIONATTEMPT" in sql
    assert "COMPUTERNAME NVARCHAR(512) NULL" in sql
    assert "DROP TABLE" not in sql
    assert "DELETE FROM" not in sql
    assert "IF COL_LENGTH" in sql
    assert APPROVED_ADDITIVE_COLUMNS == {"WindowsCollectionAttempt": {"ComputerName"}}


def test_initial_schema_does_not_claim_computer_name_as_part_of_version_001():
    assert "ComputerName" not in EXPECTED_COLUMNS["WindowsCollectionAttempt"]
    assert "ComputerName" not in MIGRATION_FILE.read_text(encoding="utf-8")


def test_computer_name_rollback_refuses_to_delete_verified_historical_values():
    from app.db.migrations import COMPUTER_NAME_ROLLBACK_FILE

    sql = COMPUTER_NAME_ROLLBACK_FILE.read_text(encoding="utf-8").upper()
    assert "DB_NAME() <> N'IPSCAN'" in sql
    assert "N'SQLEXPRESS2025'" in sql
    assert "<> 1833" in sql
    assert "IF EXISTS (SELECT 1 FROM DBO.WINDOWSCOLLECTIONATTEMPT WHERE COMPUTERNAME IS NOT NULL)" in sql
    assert "REFUSING ROLLBACK" in sql
    assert "ALTER TABLE DBO.WINDOWSCOLLECTIONATTEMPT DROP COLUMN COMPUTERNAME" in sql