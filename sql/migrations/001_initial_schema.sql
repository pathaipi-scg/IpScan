SET NOCOUNT ON;
SET XACT_ABORT ON;

IF DB_NAME() <> N'IpScan'
BEGIN
    THROW 51000, 'Refusing migration: current database must be IpScan.', 1;
END;

IF COALESCE(CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)), N'') <> N'SQLEXPRESS2025'
BEGIN
    THROW 51001, 'Refusing migration: SQL Server instance must be SQLEXPRESS2025.', 1;
END;

BEGIN TRANSACTION;

DECLARE @ExpectedTableCount int = 8;
DECLARE @ExistingTableCount int;

IF EXISTS (
    SELECT 1
    FROM sys.objects
    WHERE schema_id = SCHEMA_ID(N'dbo')
      AND name IN (
          N'NetworkProfile', N'ScanSession', N'ScanRangeExecution',
          N'DeviceObservation', N'ObservationRange',
          N'DeviceClassificationEvidence', N'WindowsCollectionAttempt',
          N'ComputerInterfaceObservation'
      )
      AND type <> N'U'
)
    THROW 51002, 'Refusing migration: an expected dbo object exists with an unexpected object type.', 1;

SELECT @ExistingTableCount = COUNT(*)
FROM sys.tables AS t
WHERE t.schema_id = SCHEMA_ID(N'dbo')
  AND t.name IN (
      N'NetworkProfile', N'ScanSession', N'ScanRangeExecution',
      N'DeviceObservation', N'ObservationRange',
      N'DeviceClassificationEvidence', N'WindowsCollectionAttempt',
      N'ComputerInterfaceObservation'
  );

IF @ExistingTableCount NOT IN (0, @ExpectedTableCount)
BEGIN
    THROW 51003, 'Refusing migration: partial initial schema detected; inspect before proceeding.', 1;
END;

IF OBJECT_ID(N'dbo.NetworkProfile', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.NetworkProfile (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_NetworkProfile PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_NetworkProfile_Rectime DEFAULT (GETDATE()),
        NetworkName nvarchar(200) NOT NULL,
        StartIPAddress varchar(15) NOT NULL,
        EndIPAddress varchar(15) NOT NULL,
        SubnetPrefix tinyint NULL,
        Description nvarchar(1000) NULL,
        IsActive bit NOT NULL CONSTRAINT DF_NetworkProfile_IsActive DEFAULT (1),
        DisplayOrder int NOT NULL CONSTRAINT DF_NetworkProfile_DisplayOrder DEFAULT (0),
        UpdatedAt datetime NOT NULL CONSTRAINT DF_NetworkProfile_UpdatedAt DEFAULT (GETDATE()),
        CONSTRAINT UQ_NetworkProfile_NetworkName UNIQUE (NetworkName),
        CONSTRAINT CK_NetworkProfile_SubnetPrefix CHECK (SubnetPrefix IS NULL OR SubnetPrefix <= 32),
        CONSTRAINT CK_NetworkProfile_StartIPv4 CHECK (
            LEN(StartIPAddress) - LEN(REPLACE(StartIPAddress, '.', '')) = 3 AND
            PARSENAME(StartIPAddress, 4) IS NOT NULL AND
            PARSENAME(StartIPAddress, 3) IS NOT NULL AND
            PARSENAME(StartIPAddress, 2) IS NOT NULL AND
            PARSENAME(StartIPAddress, 1) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 4)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 3)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 2)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 1)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 4)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 3)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 2)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(StartIPAddress, 1)) BETWEEN 0 AND 255
        ),
        CONSTRAINT CK_NetworkProfile_EndIPv4 CHECK (
            LEN(EndIPAddress) - LEN(REPLACE(EndIPAddress, '.', '')) = 3 AND
            PARSENAME(EndIPAddress, 4) IS NOT NULL AND
            PARSENAME(EndIPAddress, 3) IS NOT NULL AND
            PARSENAME(EndIPAddress, 2) IS NOT NULL AND
            PARSENAME(EndIPAddress, 1) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 4)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 3)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 2)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 1)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 4)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 3)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 2)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(EndIPAddress, 1)) BETWEEN 0 AND 255
        ),
        CONSTRAINT CK_NetworkProfile_RangeOrder CHECK (
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(StartIPAddress, 4))) * 16777216 +
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(StartIPAddress, 3))) * 65536 +
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(StartIPAddress, 2))) * 256 +
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(StartIPAddress, 1))) <=
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(EndIPAddress, 4))) * 16777216 +
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(EndIPAddress, 3))) * 65536 +
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(EndIPAddress, 2))) * 256 +
            TRY_CONVERT(bigint, TRY_CONVERT(int, PARSENAME(EndIPAddress, 1)))
        )
    );
END;

IF OBJECT_ID(N'dbo.ScanSession', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ScanSession (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_ScanSession PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_ScanSession_Rectime DEFAULT (GETDATE()),
        SelectionMode varchar(16) NOT NULL,
        Status varchar(16) NOT NULL CONSTRAINT DF_ScanSession_Status DEFAULT ('PENDING'),
        StartedAt datetime NULL,
        CompletedAt datetime NULL,
        RequestedBy nvarchar(256) NULL,
        TargetCount bigint NOT NULL CONSTRAINT DF_ScanSession_TargetCount DEFAULT (0),
        CompletedTargetCount bigint NOT NULL CONSTRAINT DF_ScanSession_CompletedTargetCount DEFAULT (0),
        DiscoveredDeviceCount bigint NOT NULL CONSTRAINT DF_ScanSession_DiscoveredDeviceCount DEFAULT (0),
        ErrorMessage nvarchar(2000) NULL,
        CONSTRAINT CK_ScanSession_SelectionMode CHECK (SelectionMode IN ('SINGLE', 'MULTIPLE', 'ALL_ACTIVE')),
        CONSTRAINT CK_ScanSession_Status CHECK (Status IN ('PENDING', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
        CONSTRAINT CK_ScanSession_Counts CHECK (
            TargetCount >= 0 AND CompletedTargetCount BETWEEN 0 AND TargetCount AND DiscoveredDeviceCount >= 0
        ),
        CONSTRAINT CK_ScanSession_Times CHECK (CompletedAt IS NULL OR StartedAt IS NULL OR CompletedAt >= StartedAt)
    );
END;

IF OBJECT_ID(N'dbo.ScanRangeExecution', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ScanRangeExecution (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_ScanRangeExecution PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_ScanRangeExecution_Rectime DEFAULT (GETDATE()),
        ScanSessionID bigint NOT NULL,
        NetworkProfileID bigint NOT NULL,
        NetworkNameSnapshot nvarchar(200) NOT NULL,
        StartIPAddressSnapshot varchar(15) NOT NULL,
        EndIPAddressSnapshot varchar(15) NOT NULL,
        SubnetPrefixSnapshot tinyint NULL,
        Status varchar(16) NOT NULL CONSTRAINT DF_ScanRangeExecution_Status DEFAULT ('PENDING'),
        StartedAt datetime NULL,
        CompletedAt datetime NULL,
        TargetCount bigint NOT NULL CONSTRAINT DF_ScanRangeExecution_TargetCount DEFAULT (0),
        ProbedCount bigint NOT NULL CONSTRAINT DF_ScanRangeExecution_ProbedCount DEFAULT (0),
        DiscoveredDeviceCount bigint NOT NULL CONSTRAINT DF_ScanRangeExecution_DiscoveredDeviceCount DEFAULT (0),
        ErrorMessage nvarchar(2000) NULL,
        CONSTRAINT FK_ScanRangeExecution_ScanSession FOREIGN KEY (ScanSessionID) REFERENCES dbo.ScanSession(id),
        CONSTRAINT FK_ScanRangeExecution_NetworkProfile FOREIGN KEY (NetworkProfileID) REFERENCES dbo.NetworkProfile(id),
        CONSTRAINT UQ_ScanRangeExecution_SessionProfile UNIQUE (ScanSessionID, NetworkProfileID),
        CONSTRAINT UQ_ScanRangeExecution_IdSession UNIQUE (id, ScanSessionID),
        CONSTRAINT CK_ScanRangeExecution_Status CHECK (Status IN ('PENDING', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
        CONSTRAINT CK_ScanRangeExecution_Counts CHECK (
            TargetCount >= 0 AND ProbedCount BETWEEN 0 AND TargetCount AND DiscoveredDeviceCount >= 0
        ),
        CONSTRAINT CK_ScanRangeExecution_Times CHECK (CompletedAt IS NULL OR StartedAt IS NULL OR CompletedAt >= StartedAt),
        CONSTRAINT CK_ScanRangeExecution_SubnetPrefix CHECK (SubnetPrefixSnapshot IS NULL OR SubnetPrefixSnapshot <= 32)
    );
END;

IF OBJECT_ID(N'dbo.DeviceObservation', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.DeviceObservation (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_DeviceObservation PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_DeviceObservation_Rectime DEFAULT (GETDATE()),
        ScanSessionID bigint NOT NULL,
        IPAddress varchar(15) NOT NULL,
        MACAddress varchar(17) NULL,
        HostName nvarchar(512) NULL,
        ReachabilityStatus varchar(16) NOT NULL,
        PingResponseMs decimal(12,3) NULL,
        OUIManufacturer nvarchar(512) NULL,
        DeviceClassification varchar(16) NOT NULL CONSTRAINT DF_DeviceObservation_Classification DEFAULT ('UNKNOWN'),
        DeviceType nvarchar(256) NULL,
        Evidence nvarchar(max) NULL,
        ErrorMessage nvarchar(2000) NULL,
        ObservedAt datetime NOT NULL CONSTRAINT DF_DeviceObservation_ObservedAt DEFAULT (GETDATE()),
        CONSTRAINT FK_DeviceObservation_ScanSession FOREIGN KEY (ScanSessionID) REFERENCES dbo.ScanSession(id),
        CONSTRAINT UQ_DeviceObservation_SessionIP UNIQUE (ScanSessionID, IPAddress),
        CONSTRAINT UQ_DeviceObservation_IdSession UNIQUE (id, ScanSessionID),
        CONSTRAINT CK_DeviceObservation_Reachability CHECK (ReachabilityStatus IN ('REACHABLE', 'NO_RESPONSE', 'NOT_TESTED', 'ERROR')),
        CONSTRAINT CK_DeviceObservation_Classification CHECK (DeviceClassification IN ('COMPUTER', 'OTHER_DEVICE', 'UNKNOWN')),
        CONSTRAINT CK_DeviceObservation_PingResponse CHECK (PingResponseMs IS NULL OR PingResponseMs >= 0),
        CONSTRAINT CK_DeviceObservation_IPv4 CHECK (
            LEN(IPAddress) - LEN(REPLACE(IPAddress, '.', '')) = 3 AND
            PARSENAME(IPAddress, 4) IS NOT NULL AND
            PARSENAME(IPAddress, 3) IS NOT NULL AND
            PARSENAME(IPAddress, 2) IS NOT NULL AND
            PARSENAME(IPAddress, 1) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 4)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 3)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 2)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 1)) IS NOT NULL AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 4)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 3)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 2)) BETWEEN 0 AND 255 AND
            TRY_CONVERT(int, PARSENAME(IPAddress, 1)) BETWEEN 0 AND 255
        ),
        CONSTRAINT CK_DeviceObservation_MAC CHECK (
            MACAddress IS NULL OR (
                LEN(MACAddress) = 17 AND MACAddress NOT LIKE '%[^0-9A-Fa-f:-]%'
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 6, 1)
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 9, 1)
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 12, 1)
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 15, 1)
                AND SUBSTRING(MACAddress, 3, 1) IN (':', '-')
                AND LEN(REPLACE(REPLACE(MACAddress, ':', ''), '-', '')) = 12
                AND REPLACE(REPLACE(MACAddress, ':', ''), '-', '') NOT LIKE '%[^0-9A-Fa-f]%'
            )
        )
    );
END;

IF OBJECT_ID(N'dbo.ObservationRange', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ObservationRange (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_ObservationRange PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_ObservationRange_Rectime DEFAULT (GETDATE()),
        DeviceObservationID bigint NOT NULL,
        ScanRangeExecutionID bigint NOT NULL,
        ScanSessionID bigint NOT NULL,
        CONSTRAINT FK_ObservationRange_DeviceObservation FOREIGN KEY (DeviceObservationID, ScanSessionID)
            REFERENCES dbo.DeviceObservation(id, ScanSessionID),
        CONSTRAINT FK_ObservationRange_ScanRangeExecution FOREIGN KEY (ScanRangeExecutionID, ScanSessionID)
            REFERENCES dbo.ScanRangeExecution(id, ScanSessionID),
        CONSTRAINT UQ_ObservationRange_ObservationRange UNIQUE (DeviceObservationID, ScanRangeExecutionID)
    );
END;

IF OBJECT_ID(N'dbo.DeviceClassificationEvidence', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.DeviceClassificationEvidence (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_DeviceClassificationEvidence PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_DeviceClassificationEvidence_Rectime DEFAULT (GETDATE()),
        DeviceObservationID bigint NOT NULL,
        Classification varchar(16) NOT NULL,
        EvidenceSource nvarchar(128) NOT NULL,
        Method nvarchar(128) NOT NULL,
        EvidenceDetail nvarchar(2000) NULL,
        EvidencedAt datetime NOT NULL CONSTRAINT DF_DeviceClassificationEvidence_EvidencedAt DEFAULT (GETDATE()),
        CONSTRAINT FK_DeviceClassificationEvidence_DeviceObservation FOREIGN KEY (DeviceObservationID)
            REFERENCES dbo.DeviceObservation(id),
        CONSTRAINT UQ_DeviceClassificationEvidence_IdObservationClassification
            UNIQUE (id, DeviceObservationID, Classification),
        CONSTRAINT CK_DeviceClassificationEvidence_Classification
            CHECK (Classification IN ('COMPUTER', 'OTHER_DEVICE', 'UNKNOWN'))
    );
END;

IF OBJECT_ID(N'dbo.WindowsCollectionAttempt', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.WindowsCollectionAttempt (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_WindowsCollectionAttempt PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_WindowsCollectionAttempt_Rectime DEFAULT (GETDATE()),
        DeviceObservationID bigint NOT NULL,
        ClassificationEvidenceID bigint NOT NULL,
        EligibilityClassification varchar(16) NOT NULL CONSTRAINT DF_WindowsCollectionAttempt_Eligibility DEFAULT ('COMPUTER'),
        CollectionStatus varchar(24) NOT NULL,
        CollectionMethod nvarchar(128) NOT NULL,
        StartedAt datetime NULL,
        CompletedAt datetime NULL,
        WindowsProductName nvarchar(256) NULL,
        Edition nvarchar(256) NULL,
        ReleaseVersion nvarchar(128) NULL,
        BuildNumber nvarchar(64) NULL,
        Architecture nvarchar(64) NULL,
        ClientServerClassification varchar(16) NULL,
        ComputerManufacturer nvarchar(256) NULL,
        ComputerModel nvarchar(256) NULL,
        SerialNumber nvarchar(256) NULL,
        CPU nvarchar(1000) NULL,
        RAMBytes bigint NULL,
        BIOS nvarchar(2000) NULL,
        DomainOrWorkgroup nvarchar(256) NULL,
        InstallationDate datetime NULL,
        LastBootTime datetime NULL,
        ErrorMessage nvarchar(2000) NULL,
        CONSTRAINT FK_WindowsCollectionAttempt_DeviceObservation FOREIGN KEY (DeviceObservationID)
            REFERENCES dbo.DeviceObservation(id),
        CONSTRAINT FK_WindowsCollectionAttempt_ComputerEvidence FOREIGN KEY
            (ClassificationEvidenceID, DeviceObservationID, EligibilityClassification)
            REFERENCES dbo.DeviceClassificationEvidence(id, DeviceObservationID, Classification),
        CONSTRAINT CK_WindowsCollectionAttempt_Eligibility CHECK (EligibilityClassification = 'COMPUTER'),
        CONSTRAINT CK_WindowsCollectionAttempt_Status CHECK (CollectionStatus IN (
            'NOT_APPLICABLE', 'NOT_ATTEMPTED', 'SUCCESS', 'PARTIAL', 'ACCESS_DENIED', 'UNREACHABLE', 'TIMEOUT', 'FAILED'
        )),
        CONSTRAINT CK_WindowsCollectionAttempt_ClientServer CHECK (
            ClientServerClassification IS NULL OR ClientServerClassification IN ('CLIENT', 'SERVER', 'UNKNOWN')
        ),
        CONSTRAINT CK_WindowsCollectionAttempt_RAM CHECK (RAMBytes IS NULL OR RAMBytes >= 0),
        CONSTRAINT CK_WindowsCollectionAttempt_Times CHECK (CompletedAt IS NULL OR StartedAt IS NULL OR CompletedAt >= StartedAt)
    );
END;

IF OBJECT_ID(N'dbo.ComputerInterfaceObservation', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ComputerInterfaceObservation (
        id bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_ComputerInterfaceObservation PRIMARY KEY,
        Rectime datetime NOT NULL CONSTRAINT DF_ComputerInterfaceObservation_Rectime DEFAULT (GETDATE()),
        DeviceObservationID bigint NOT NULL,
        ScanSessionID bigint NOT NULL,
        AdapterName nvarchar(256) NOT NULL,
        InterfaceDescription nvarchar(512) NULL,
        IPAddress varchar(15) NULL,
        MACAddress varchar(17) NULL,
        CollectionMethod nvarchar(128) NOT NULL,
        ObservedAt datetime NOT NULL CONSTRAINT DF_ComputerInterfaceObservation_ObservedAt DEFAULT (GETDATE()),
        Evidence nvarchar(max) NULL,
        CONSTRAINT FK_ComputerInterfaceObservation_DeviceObservation FOREIGN KEY (DeviceObservationID, ScanSessionID)
            REFERENCES dbo.DeviceObservation(id, ScanSessionID),
        CONSTRAINT UQ_ComputerInterfaceObservation_AdapterAddress UNIQUE
            (DeviceObservationID, ScanSessionID, AdapterName, IPAddress, MACAddress),
        CONSTRAINT CK_ComputerInterfaceObservation_IPv4 CHECK (
            IPAddress IS NULL OR (
                LEN(IPAddress) - LEN(REPLACE(IPAddress, '.', '')) = 3 AND
                PARSENAME(IPAddress, 4) IS NOT NULL AND
                PARSENAME(IPAddress, 3) IS NOT NULL AND
                PARSENAME(IPAddress, 2) IS NOT NULL AND
                PARSENAME(IPAddress, 1) IS NOT NULL AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 4)) IS NOT NULL AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 3)) IS NOT NULL AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 2)) IS NOT NULL AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 1)) IS NOT NULL AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 4)) BETWEEN 0 AND 255 AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 3)) BETWEEN 0 AND 255 AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 2)) BETWEEN 0 AND 255 AND
                TRY_CONVERT(int, PARSENAME(IPAddress, 1)) BETWEEN 0 AND 255
            )
        ),
        CONSTRAINT CK_ComputerInterfaceObservation_MAC CHECK (
            MACAddress IS NULL OR (
                LEN(MACAddress) = 17 AND MACAddress NOT LIKE '%[^0-9A-Fa-f:-]%'
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 6, 1)
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 9, 1)
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 12, 1)
                AND SUBSTRING(MACAddress, 3, 1) = SUBSTRING(MACAddress, 15, 1)
                AND SUBSTRING(MACAddress, 3, 1) IN (':', '-')
                AND LEN(REPLACE(REPLACE(MACAddress, ':', ''), '-', '')) = 12
                AND REPLACE(REPLACE(MACAddress, ':', ''), '-', '') NOT LIKE '%[^0-9A-Fa-f]%'
            )
        )
    );
END;

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.NetworkProfile') AND name = N'IX_NetworkProfile_ActiveDisplay')
    CREATE INDEX IX_NetworkProfile_ActiveDisplay ON dbo.NetworkProfile (IsActive, DisplayOrder, NetworkName);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.ScanSession') AND name = N'IX_ScanSession_StatusStarted')
    CREATE INDEX IX_ScanSession_StatusStarted ON dbo.ScanSession (Status, StartedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.ScanRangeExecution') AND name = N'IX_ScanRangeExecution_SessionStatus')
    CREATE INDEX IX_ScanRangeExecution_SessionStatus ON dbo.ScanRangeExecution (ScanSessionID, Status);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.ScanRangeExecution') AND name = N'IX_ScanRangeExecution_Profile')
    CREATE INDEX IX_ScanRangeExecution_Profile ON dbo.ScanRangeExecution (NetworkProfileID, Rectime DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.DeviceObservation') AND name = N'IX_DeviceObservation_MAC')
    CREATE INDEX IX_DeviceObservation_MAC ON dbo.DeviceObservation (MACAddress, ObservedAt DESC) INCLUDE (ScanSessionID, IPAddress, DeviceClassification);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.ObservationRange') AND name = N'IX_ObservationRange_Range')
    CREATE INDEX IX_ObservationRange_Range ON dbo.ObservationRange (ScanRangeExecutionID, DeviceObservationID);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.DeviceClassificationEvidence') AND name = N'IX_DeviceClassificationEvidence_ObservationTime')
    CREATE INDEX IX_DeviceClassificationEvidence_ObservationTime ON dbo.DeviceClassificationEvidence (DeviceObservationID, EvidencedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.WindowsCollectionAttempt') AND name = N'IX_WindowsCollectionAttempt_ObservationTime')
    CREATE INDEX IX_WindowsCollectionAttempt_ObservationTime ON dbo.WindowsCollectionAttempt (DeviceObservationID, StartedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.WindowsCollectionAttempt') AND name = N'IX_WindowsCollectionAttempt_Status')
    CREATE INDEX IX_WindowsCollectionAttempt_Status ON dbo.WindowsCollectionAttempt (CollectionStatus, CompletedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.ComputerInterfaceObservation') AND name = N'IX_ComputerInterfaceObservation_IP')
    CREATE INDEX IX_ComputerInterfaceObservation_IP ON dbo.ComputerInterfaceObservation (IPAddress, ObservedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.ComputerInterfaceObservation') AND name = N'IX_ComputerInterfaceObservation_MAC')
    CREATE INDEX IX_ComputerInterfaceObservation_MAC ON dbo.ComputerInterfaceObservation (MACAddress, ObservedAt DESC);

IF COL_LENGTH(N'dbo.NetworkProfile', N'id') IS NULL OR COL_LENGTH(N'dbo.NetworkProfile', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.ScanSession', N'id') IS NULL OR COL_LENGTH(N'dbo.ScanSession', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.ScanRangeExecution', N'id') IS NULL OR COL_LENGTH(N'dbo.ScanRangeExecution', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.DeviceObservation', N'id') IS NULL OR COL_LENGTH(N'dbo.DeviceObservation', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.ObservationRange', N'id') IS NULL OR COL_LENGTH(N'dbo.ObservationRange', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.DeviceClassificationEvidence', N'id') IS NULL OR COL_LENGTH(N'dbo.DeviceClassificationEvidence', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.WindowsCollectionAttempt', N'id') IS NULL OR COL_LENGTH(N'dbo.WindowsCollectionAttempt', N'Rectime') IS NULL
   OR COL_LENGTH(N'dbo.ComputerInterfaceObservation', N'id') IS NULL OR COL_LENGTH(N'dbo.ComputerInterfaceObservation', N'Rectime') IS NULL
BEGIN
    THROW 51004, 'Initial schema validation failed: required base columns are missing.', 1;
END;

IF OBJECT_ID(N'dbo.TR_ScanRangeExecution_ImmutableSnapshot', N'TR') IS NULL
    EXEC(N'CREATE TRIGGER dbo.TR_ScanRangeExecution_ImmutableSnapshot ON dbo.ScanRangeExecution AFTER UPDATE AS
    BEGIN
        SET NOCOUNT ON;
        IF UPDATE(NetworkProfileID) OR UPDATE(NetworkNameSnapshot) OR UPDATE(StartIPAddressSnapshot)
           OR UPDATE(EndIPAddressSnapshot) OR UPDATE(SubnetPrefixSnapshot)
            THROW 51005, ''Scan range boundary snapshots are immutable.'', 1;
    END;');

IF OBJECT_ID(N'dbo.TR_WindowsCollectionAttempt_ComputerOnly', N'TR') IS NULL
    EXEC(N'CREATE TRIGGER dbo.TR_WindowsCollectionAttempt_ComputerOnly ON dbo.WindowsCollectionAttempt AFTER INSERT AS
    BEGIN
        SET NOCOUNT ON;
        IF EXISTS (
            SELECT 1
            FROM inserted AS i
            JOIN dbo.DeviceObservation AS o ON o.id=i.DeviceObservationID
            WHERE o.DeviceClassification <> ''COMPUTER''
        )
        BEGIN
            THROW 51006, ''Windows collection is restricted to observations currently classified as COMPUTER.'', 1;
        END;
    END;');

COMMIT TRANSACTION;