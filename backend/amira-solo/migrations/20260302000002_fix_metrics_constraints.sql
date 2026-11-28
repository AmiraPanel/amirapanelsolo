-- Migration: 20260302000002_fix_metrics_constraints
-- Description: Add UNIQUE constraints on (metric_type, bucket_start) for metrics tables.
-- Without these, the ON CONFLICT upsert in metrics_aggregator.rs fails with:
--   "there is no unique or exclusion constraint matching the ON CONFLICT specification"
-- Product: Amira Solo
-- Created: 2026-03-02

BEGIN;

-- Drop the plain indexes first (they conflict with the unique constraint names)
DROP INDEX IF EXISTS idx_metrics_1m_type_bucket;
DROP INDEX IF EXISTS idx_metrics_5m_type_bucket;

-- Add UNIQUE constraints (which implicitly create unique indexes)
ALTER TABLE server_metrics_1m
    ADD CONSTRAINT uq_metrics_1m_type_bucket UNIQUE (metric_type, bucket_start);

ALTER TABLE server_metrics_5m
    ADD CONSTRAINT uq_metrics_5m_type_bucket UNIQUE (metric_type, bucket_start);

COMMIT;
