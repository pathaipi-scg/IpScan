SET NOCOUNT ON;
SET XACT_ABORT ON;

IF DB_NAME() <> N'IpScan'
    THROW 51110, 'Refusing rollback: current database must be IpScan.', 1;

IF COALESCE(CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)), N'') <> N'SQLEXPRESS2025'
    THROW 51111, 'Refusing rollback: SQL Server instance must be SQLEXPRESS2025.', 1;

IF COALESCE(TRY_CONVERT(int, CONNECTIONPROPERTY('local_tcp_port')), -1) <> 1833
    THROW 51112, 'Refusing rollback: SQL Server TCP port must be 1833.', 1;

BEGIN TRANSACTION;

IF COL_LENGTH(N'dbo.WindowsCollectionAttempt', N'ComputerName') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM dbo.WindowsCollectionAttempt WHERE ComputerName IS NOT NULL)
        THROW 51113, 'Refusing rollback: verified computer names exist; preserve historical collection data.', 1;

    ALTER TABLE dbo.WindowsCollectionAttempt DROP COLUMN ComputerName;
END;

COMMIT TRANSACTION;