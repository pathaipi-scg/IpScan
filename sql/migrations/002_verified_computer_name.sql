SET NOCOUNT ON;
SET XACT_ABORT ON;

IF DB_NAME() <> N'IpScan'
    THROW 51100, 'Refusing migration: current database must be IpScan.', 1;

IF COALESCE(CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)), N'') <> N'SQLEXPRESS2025'
    THROW 51101, 'Refusing migration: SQL Server instance must be SQLEXPRESS2025.', 1;

IF COALESCE(TRY_CONVERT(int, CONNECTIONPROPERTY('local_tcp_port')), -1) <> 1833
    THROW 51102, 'Refusing migration: SQL Server TCP port must be 1833.', 1;

BEGIN TRANSACTION;

IF OBJECT_ID(N'dbo.WindowsCollectionAttempt', N'U') IS NULL
    THROW 51103, 'Refusing migration: dbo.WindowsCollectionAttempt is missing.', 1;

IF COL_LENGTH(N'dbo.WindowsCollectionAttempt', N'ComputerName') IS NULL
BEGIN
    ALTER TABLE dbo.WindowsCollectionAttempt
        ADD ComputerName nvarchar(512) NULL;
END
ELSE IF NOT EXISTS (
    SELECT 1
    FROM sys.columns AS c
    JOIN sys.types AS t ON t.user_type_id=c.user_type_id
    WHERE c.object_id=OBJECT_ID(N'dbo.WindowsCollectionAttempt')
      AND c.name=N'ComputerName'
      AND t.name=N'nvarchar'
      AND c.max_length=1024
      AND c.is_nullable=1
      AND c.is_identity=0
)
    THROW 51104, 'Refusing migration: dbo.WindowsCollectionAttempt.ComputerName has an unexpected definition.', 1;

COMMIT TRANSACTION;