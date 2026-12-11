/* =============================================================================
   SentinelBank - Platform Cyber Attack
   Migration 02: ops.NotificationLog (Email & Telegram Alert Audit Trail)
   Target  : Microsoft SQL Server (SentinelBankDB)
   Policy  : Idempotent (safe to re-run). Zero raw PII or credentials stored.
   ============================================================================= */
USE SentinelBankDB;
GO

IF OBJECT_ID(N'ops.NotificationLog', N'U') IS NULL
BEGIN
    CREATE TABLE ops.NotificationLog (
        NotificationID  BIGINT IDENTITY(1,1) NOT NULL,
        IncidentID      VARCHAR(50)          NOT NULL,
        DatasetDomain   VARCHAR(20)          NOT NULL,
        Channel         VARCHAR(20)          NOT NULL,
        Recipient       NVARCHAR(200)        NOT NULL,
        Severity        VARCHAR(20)          NOT NULL,
        Status          VARCHAR(30)          NOT NULL,
        Subject         NVARCHAR(220)        NOT NULL,
        MessagePreview  NVARCHAR(MAX)        NULL,
        ErrorDetail     NVARCHAR(400)        NULL,
        SentAtUTC       DATETIME2(0)         NOT NULL CONSTRAINT DF_NotifLog_Time DEFAULT (SYSUTCDATETIME()),

        CONSTRAINT PK_NotificationLog PRIMARY KEY CLUSTERED (NotificationID),
        CONSTRAINT CK_NotifLog_Channel CHECK (Channel IN ('EMAIL', 'TELEGRAM')),
        CONSTRAINT CK_NotifLog_Status  CHECK (Status  IN ('SENT', 'DRY_RUN_LOGGED', 'FAILED'))
    );
    CREATE NONCLUSTERED INDEX IX_NotifLog_Time ON ops.NotificationLog (SentAtUTC DESC, Channel);
END
GO
