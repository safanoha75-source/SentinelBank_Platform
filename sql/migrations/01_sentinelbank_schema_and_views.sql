/* =============================================================================
   SentinelBank — Platform Cyber Attack
   Step 6 Migration: 01_sentinelbank_schema_and_views.sql
   Target  : Microsoft SQL Server (SentinelBankDB)
   Purpose : Create database, isolated domain prediction tables (15-field contract),
             model registry, evaluation metrics, live alerts, action queue, and
             unified reporting views with strict IsDemo = 0 isolation.
   Policy  : Idempotent (safe to re-run). Zero raw PII. Parameterized access only.
   ============================================================================= */

USE master;
GO

IF DB_ID(N'SentinelBankDB') IS NULL
BEGIN
    CREATE DATABASE SentinelBankDB;
END
GO

USE SentinelBankDB;
GO

SET NOCOUNT ON;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

/* -----------------------------------------------------------------------------
   1. Schemas (clean separation of responsibilities)
   ----------------------------------------------------------------------------- */
IF SCHEMA_ID(N'ml')        IS NULL EXEC(N'CREATE SCHEMA ml AUTHORIZATION dbo');
IF SCHEMA_ID(N'sec')       IS NULL EXEC(N'CREATE SCHEMA sec AUTHORIZATION dbo');
IF SCHEMA_ID(N'ops')       IS NULL EXEC(N'CREATE SCHEMA ops AUTHORIZATION dbo');
IF SCHEMA_ID(N'reporting') IS NULL EXEC(N'CREATE SCHEMA reporting AUTHORIZATION dbo');
GO

/* -----------------------------------------------------------------------------
   2. ML Governance Tables: ModelRegistry & EvaluationMetrics
   ----------------------------------------------------------------------------- */
IF OBJECT_ID(N'ml.ModelRegistry', N'U') IS NULL
BEGIN
    CREATE TABLE ml.ModelRegistry (
        RegistryID       INT IDENTITY(1,1) NOT NULL,
        DatasetDomain    VARCHAR(20)       NOT NULL,
        TaskName         VARCHAR(40)       NOT NULL,
        ModelName        VARCHAR(80)       NOT NULL,
        ModelVersion     VARCHAR(40)       NOT NULL,
        ArtifactPath     NVARCHAR(500)     NOT NULL,
        FeatureCount     INT               NOT NULL,
        ScoreType        VARCHAR(40)       NOT NULL,
        FrozenThreshold  FLOAT             NULL,
        AltThreshold     FLOAT             NULL,
        ReloadParity     VARCHAR(20)       NOT NULL,
        RawDatasetSHA256 VARCHAR(64)       NOT NULL,
        IsPrimaryUnified BIT               NOT NULL CONSTRAINT DF_ModelReg_Primary DEFAULT (0),
        IsActive         BIT               NOT NULL CONSTRAINT DF_ModelReg_Active  DEFAULT (1),
        MetadataJSON     NVARCHAR(MAX)     NULL,
        CreatedAtUTC     DATETIME2(0)      NOT NULL CONSTRAINT DF_ModelReg_Created DEFAULT (SYSUTCDATETIME()),

        CONSTRAINT PK_ModelRegistry PRIMARY KEY CLUSTERED (RegistryID),
        CONSTRAINT UQ_ModelRegistry_Key UNIQUE (DatasetDomain, TaskName, ModelName, ModelVersion),
        CONSTRAINT CK_ModelRegistry_Domain CHECK (DatasetDomain IN ('SQLI', 'FRAUD', 'NETWORK'))
    );
END
GO

IF OBJECT_ID(N'ml.EvaluationMetrics', N'U') IS NULL
BEGIN
    CREATE TABLE ml.EvaluationMetrics (
        MetricRowID      INT IDENTITY(1,1) NOT NULL,
        DatasetDomain    VARCHAR(20)       NOT NULL,
        TaskName         VARCHAR(40)       NOT NULL,
        ModelName        VARCHAR(80)       NOT NULL,
        ModelVersion     VARCHAR(40)       NOT NULL,
        EvaluationSplit  VARCHAR(30)       NOT NULL,
        ThresholdUsed    FLOAT             NULL,
        Accuracy         FLOAT             NULL,
        BalancedAccuracy FLOAT             NULL,
        PrecisionScore   FLOAT             NULL,
        RecallScore      FLOAT             NULL,
        Specificity      FLOAT             NULL,
        FPR              FLOAT             NULL,
        F1Score          FLOAT             NULL,
        MacroF1          FLOAT             NULL,
        PRAUC            FLOAT             NULL,
        ROCAUC           FLOAT             NULL,
        TN               BIGINT            NULL,
        FP               BIGINT            NULL,
        FN               BIGINT            NULL,
        TP               BIGINT            NULL,
        DetailsJSON      NVARCHAR(MAX)     NULL,
        EvaluatedAtUTC   DATETIME2(0)      NOT NULL CONSTRAINT DF_EvalMetrics_At DEFAULT (SYSUTCDATETIME()),

        CONSTRAINT PK_EvaluationMetrics PRIMARY KEY CLUSTERED (MetricRowID),
        CONSTRAINT CK_EvalMetrics_Domain CHECK (DatasetDomain IN ('SQLI', 'FRAUD', 'NETWORK'))
    );
END
GO

/* -----------------------------------------------------------------------------
   3. Isolated Domain Prediction Tables (Exact 15-Field Unified Contract + IsDemo)
   ----------------------------------------------------------------------------- */
IF OBJECT_ID(N'sec.SqliPredictions', N'U') IS NULL
BEGIN
    CREATE TABLE sec.SqliPredictions (
        PredictionID          VARCHAR(40)   NOT NULL,
        DatasetDomain         VARCHAR(20)   NOT NULL,
        TaskName              VARCHAR(40)   NOT NULL,
        SourceRecordReference VARCHAR(60)   NOT NULL,
        ActualLabel           VARCHAR(40)   NOT NULL,
        PredictedLabel        VARCHAR(40)   NOT NULL,
        ModelName             VARCHAR(80)   NOT NULL,
        ModelVersion          VARCHAR(40)   NOT NULL,
        ScoreValue            FLOAT         NOT NULL,
        ScoreType             VARCHAR(40)   NOT NULL,
        ThresholdUsed         FLOAT         NULL,
        ResultType            VARCHAR(10)   NOT NULL,
        EvaluationSplit       VARCHAR(30)   NOT NULL,
        ReviewStatus          VARCHAR(20)   NOT NULL CONSTRAINT DF_SqliPred_Rev  DEFAULT ('Pending'),
        CreatedAtUTC          DATETIME2(0)  NOT NULL CONSTRAINT DF_SqliPred_Time DEFAULT (SYSUTCDATETIME()),
        IsDemo                BIT           NOT NULL CONSTRAINT DF_SqliPred_Demo DEFAULT (0),

        CONSTRAINT PK_SqliPredictions PRIMARY KEY CLUSTERED (PredictionID),
        CONSTRAINT CK_SqliPred_Domain CHECK (DatasetDomain = 'SQLI'),
        CONSTRAINT CK_SqliPred_Result CHECK (ResultType IN ('TP', 'FP', 'FN', 'TN'))
    );
    CREATE NONCLUSTERED INDEX IX_SqliPred_Result_Demo ON sec.SqliPredictions (IsDemo, ResultType, ScoreValue DESC);
END
GO

IF OBJECT_ID(N'sec.FraudPredictions', N'U') IS NULL
BEGIN
    CREATE TABLE sec.FraudPredictions (
        PredictionID          VARCHAR(40)   NOT NULL,
        DatasetDomain         VARCHAR(20)   NOT NULL,
        TaskName              VARCHAR(40)   NOT NULL,
        SourceRecordReference VARCHAR(60)   NOT NULL,
        ActualLabel           VARCHAR(40)   NOT NULL,
        PredictedLabel        VARCHAR(40)   NOT NULL,
        ModelName             VARCHAR(80)   NOT NULL,
        ModelVersion          VARCHAR(40)   NOT NULL,
        ScoreValue            FLOAT         NOT NULL,
        ScoreType             VARCHAR(40)   NOT NULL,
        ThresholdUsed         FLOAT         NULL,
        ResultType            VARCHAR(10)   NOT NULL,
        EvaluationSplit       VARCHAR(30)   NOT NULL,
        ReviewStatus          VARCHAR(20)   NOT NULL CONSTRAINT DF_FraudPred_Rev  DEFAULT ('Pending'),
        CreatedAtUTC          DATETIME2(0)  NOT NULL CONSTRAINT DF_FraudPred_Time DEFAULT (SYSUTCDATETIME()),
        IsDemo                BIT           NOT NULL CONSTRAINT DF_FraudPred_Demo DEFAULT (0),

        CONSTRAINT PK_FraudPredictions PRIMARY KEY CLUSTERED (PredictionID),
        CONSTRAINT CK_FraudPred_Domain CHECK (DatasetDomain = 'FRAUD'),
        CONSTRAINT CK_FraudPred_Result CHECK (ResultType IN ('TP', 'FP', 'FN', 'TN'))
    );
    CREATE NONCLUSTERED INDEX IX_FraudPred_Task_Result ON sec.FraudPredictions (IsDemo, TaskName, ResultType, ScoreValue DESC);
END
GO

IF OBJECT_ID(N'sec.NetworkPredictions', N'U') IS NULL
BEGIN
    CREATE TABLE sec.NetworkPredictions (
        PredictionID          VARCHAR(40)   NOT NULL,
        DatasetDomain         VARCHAR(20)   NOT NULL,
        TaskName              VARCHAR(40)   NOT NULL,
        SourceRecordReference VARCHAR(60)   NOT NULL,
        ActualLabel           VARCHAR(60)   NOT NULL,
        PredictedLabel        VARCHAR(60)   NOT NULL,
        ModelName             VARCHAR(80)   NOT NULL,
        ModelVersion          VARCHAR(40)   NOT NULL,
        ScoreValue            FLOAT         NOT NULL,
        ScoreType             VARCHAR(40)   NOT NULL,
        ThresholdUsed         FLOAT         NULL,
        ResultType            VARCHAR(10)   NOT NULL,
        EvaluationSplit       VARCHAR(30)   NOT NULL,
        ReviewStatus          VARCHAR(20)   NOT NULL CONSTRAINT DF_NetPred_Rev  DEFAULT ('Pending'),
        CreatedAtUTC          DATETIME2(0)  NOT NULL CONSTRAINT DF_NetPred_Time DEFAULT (SYSUTCDATETIME()),
        IsDemo                BIT           NOT NULL CONSTRAINT DF_NetPred_Demo DEFAULT (0),

        CONSTRAINT PK_NetworkPredictions PRIMARY KEY CLUSTERED (PredictionID),
        CONSTRAINT CK_NetPred_Domain CHECK (DatasetDomain = 'NETWORK'),
        CONSTRAINT CK_NetPred_Result CHECK (ResultType IN ('TP', 'FP', 'FN', 'TN'))
    );
    CREATE NONCLUSTERED INDEX IX_NetPred_Task_Result ON sec.NetworkPredictions (IsDemo, TaskName, ResultType, ScoreValue DESC);
END
GO

/* -----------------------------------------------------------------------------
   4. Live Operational Predictions & Analyst Action Queue (Separate from Final Test!)
   ----------------------------------------------------------------------------- */
IF OBJECT_ID(N'sec.LivePredictions', N'U') IS NULL
BEGIN
    CREATE TABLE sec.LivePredictions (
        LiveEventID     BIGINT IDENTITY(1,1) NOT NULL,
        DatasetDomain   VARCHAR(20)          NOT NULL,
        TaskName        VARCHAR(40)          NOT NULL,
        ModelName       VARCHAR(80)          NOT NULL,
        ModelVersion    VARCHAR(40)          NOT NULL,
        PredictedLabel  VARCHAR(60)          NOT NULL,
        RiskTier        VARCHAR(20)          NOT NULL,
        RecommendedAct  VARCHAR(60)          NOT NULL,
        ScoreValue      FLOAT                NOT NULL,
        ScoreType       VARCHAR(40)          NOT NULL,
        ThresholdUsed   FLOAT                NULL,
        InputPayload    NVARCHAR(MAX)        NULL,
        ReviewStatus    VARCHAR(20)          NOT NULL CONSTRAINT DF_LivePred_Rev  DEFAULT ('Open'),
        IsDemo          BIT                  NOT NULL CONSTRAINT DF_LivePred_Demo DEFAULT (0),
        CreatedAtUTC    DATETIME2(0)         NOT NULL CONSTRAINT DF_LivePred_Time DEFAULT (SYSUTCDATETIME()),

        CONSTRAINT PK_LivePredictions PRIMARY KEY CLUSTERED (LiveEventID),
        CONSTRAINT CK_LivePred_Domain CHECK (DatasetDomain IN ('SQLI', 'FRAUD', 'NETWORK')),
        CONSTRAINT CK_LivePred_Tier   CHECK (RiskTier IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
    );
END
GO

IF OBJECT_ID(N'ops.ActionQueue', N'U') IS NULL
BEGIN
    CREATE TABLE ops.ActionQueue (
        ActionID        BIGINT IDENTITY(1,1) NOT NULL,
        DatasetDomain   VARCHAR(20)          NOT NULL,
        ReferenceID     VARCHAR(60)          NOT NULL,
        ProposedAction  VARCHAR(80)          NOT NULL,
        Severity        VARCHAR(20)          NOT NULL,
        Status          VARCHAR(20)          NOT NULL CONSTRAINT DF_ActionQ_Status DEFAULT ('Proposed'),
        AnalystNote     NVARCHAR(400)        NULL,
        CreatedAtUTC    DATETIME2(0)         NOT NULL CONSTRAINT DF_ActionQ_Time   DEFAULT (SYSUTCDATETIME()),

        CONSTRAINT PK_ActionQueue PRIMARY KEY CLUSTERED (ActionID),
        CONSTRAINT CK_ActionQ_Status CHECK (Status IN ('Proposed', 'Approved', 'Rejected', 'Executed'))
    );
END
GO

/* -----------------------------------------------------------------------------
   5. Unified Dashboard Views (Strict IsDemo = 0 & Zero Double-Counting Rules)
   ----------------------------------------------------------------------------- */

-- Primary Unified View (15-field contract, exactly 1 primary task per domain record)
CREATE OR ALTER VIEW dbo.vw_UnifiedDashboardResults
AS
SELECT
    PredictionID, DatasetDomain, TaskName, SourceRecordReference,
    ActualLabel, PredictedLabel, ModelName, ModelVersion,
    ScoreValue, ScoreType, ThresholdUsed, ResultType,
    EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM sec.SqliPredictions
WHERE IsDemo = 0 AND TaskName = 'Binary'

UNION ALL

SELECT
    PredictionID, DatasetDomain, TaskName, SourceRecordReference,
    ActualLabel, PredictedLabel, ModelName, ModelVersion,
    ScoreValue, ScoreType, ThresholdUsed, ResultType,
    EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM sec.FraudPredictions
WHERE IsDemo = 0 AND TaskName = 'PostTx_Full11'

UNION ALL

SELECT
    PredictionID, DatasetDomain, TaskName, SourceRecordReference,
    ActualLabel, PredictedLabel, ModelName, ModelVersion,
    ScoreValue, ScoreType, ThresholdUsed, ResultType,
    EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM sec.NetworkPredictions
WHERE IsDemo = 0 AND TaskName = 'Multiclass';
GO

-- Complete Multi-Task View (includes Pre-Tx PaySim & Binary Network for domain deep-dives)
CREATE OR ALTER VIEW dbo.vw_AllDomainPredictions
AS
SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, ActualLabel, PredictedLabel,
       ModelName, ModelVersion, ScoreValue, ScoreType, ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM sec.SqliPredictions WHERE IsDemo = 0
UNION ALL
SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, ActualLabel, PredictedLabel,
       ModelName, ModelVersion, ScoreValue, ScoreType, ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM sec.FraudPredictions WHERE IsDemo = 0
UNION ALL
SELECT PredictionID, DatasetDomain, TaskName, SourceRecordReference, ActualLabel, PredictedLabel,
       ModelName, ModelVersion, ScoreValue, ScoreType, ThresholdUsed, ResultType, EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM sec.NetworkPredictions WHERE IsDemo = 0;
GO

-- Domain Summary View (independent counts per domain — never averages F1 across domains)
CREATE OR ALTER VIEW reporting.vw_DomainSummary
AS
SELECT
    DatasetDomain,
    TaskName,
    ModelName,
    ModelVersion,
    COUNT_BIG(*) AS EvaluatedRecords,
    SUM(CASE WHEN ResultType IN ('TP', 'FN') THEN 1 ELSE 0 END) AS ActualPositives,
    SUM(CASE WHEN ResultType IN ('TP', 'FP') THEN 1 ELSE 0 END) AS PredictedPositives,
    SUM(CASE WHEN ResultType = 'TP' THEN 1 ELSE 0 END) AS TruePositives,
    SUM(CASE WHEN ResultType = 'FP' THEN 1 ELSE 0 END) AS FalsePositives,
    SUM(CASE WHEN ResultType = 'FN' THEN 1 ELSE 0 END) AS FalseNegatives,
    SUM(CASE WHEN ResultType = 'TN' THEN 1 ELSE 0 END) AS TrueNegatives
FROM dbo.vw_UnifiedDashboardResults
GROUP BY DatasetDomain, TaskName, ModelName, ModelVersion;
GO

-- Unified Alert Center View (TP and FP positive alerts only)
CREATE OR ALTER VIEW reporting.vw_UnifiedAlertCenter
AS
SELECT
    PredictionID, DatasetDomain, TaskName, SourceRecordReference,
    ActualLabel, PredictedLabel, ModelName, ModelVersion,
    ScoreValue, ScoreType, ThresholdUsed, ResultType,
    EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM dbo.vw_UnifiedDashboardResults
WHERE ResultType IN ('TP', 'FP');
GO

-- Missed Detection Analysis View (FN only)
CREATE OR ALTER VIEW reporting.vw_MissedDetections
AS
SELECT
    PredictionID, DatasetDomain, TaskName, SourceRecordReference,
    ActualLabel, PredictedLabel, ModelName, ModelVersion,
    ScoreValue, ScoreType, ThresholdUsed, ResultType,
    EvaluationSplit, ReviewStatus, CreatedAtUTC
FROM dbo.vw_UnifiedDashboardResults
WHERE ResultType = 'FN';
GO
