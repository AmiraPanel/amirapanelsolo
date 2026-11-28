-- Migration: 20261101002000_workload_metrics
-- Description: Per-workload CPU / memory / network samples (Monitoring → Apps & services)
-- Created: 2026-11-01
--
-- The Solo port of Amira Pro's migration 0140 (same table, same columns, so
-- the two products read and write it the same way). tasks::workload_collector
-- samples every minute what uses the server: each Docker container (cgroup
-- v2: Docker-page apps and Compose services), the owner's PHP-FPM / Node.js /
-- Python / app processes (one pass over /proc, grouped by the owning usr_*
-- user) and the shared services (Nginx, PHP-FPM, MySQL, both PostgreSQL
-- clusters, mail, the panel, Redis, the rest of the system).
--
-- One table with a `resolution` column instead of a raw table plus a rollup
-- table: the API reads one resolution per range with the same query, the
-- hourly rollup is a single INSERT … SELECT into the same table, and pruning
-- is one DELETE per resolution. Volume stays small: ~one row per active
-- workload per minute, kept 48 h (resolution 60), and one per hour kept 30
-- days (resolution 3600).
--
-- account_id deliberately has no foreign key: deleting the account must not
-- cascade through hundreds of thousands of metric rows. Additive only.

CREATE TABLE IF NOT EXISTS workload_metrics (
    recorded_at     TIMESTAMPTZ      NOT NULL,
    -- Seconds a row covers: 60 = one sample, 3600 = hourly average.
    resolution      INTEGER          NOT NULL CHECK (resolution IN (60, 3600)),
    -- docker | php | node | python | account_other | database | web | mail | panel | system
    kind            VARCHAR(16)      NOT NULL,
    account_id      UUID,
    -- App / container / service name ("PHP", "my-api", "MySQL", "stack/web").
    name            VARCHAR(160)     NOT NULL,
    -- Percent of ONE core (200 = two full cores); averages for hourly rows.
    cpu_pct         REAL             NOT NULL,
    -- Resident memory (containers: cgroup usage minus inactive file cache).
    mem_bytes       BIGINT           NOT NULL,
    -- Container memory limit (cgroup memory.max), NULL = unlimited / not a container.
    mem_limit_bytes BIGINT,
    -- Container network throughput; NULL for processes.
    net_rx_bps      DOUBLE PRECISION,
    net_tx_bps      DOUBLE PRECISION,
    -- Peaks inside an hourly row (equal to cpu_pct / mem_bytes for samples).
    cpu_peak_pct    REAL             NOT NULL,
    mem_peak_bytes  BIGINT           NOT NULL
);

-- One row per workload per sample; also what the rollup's ON CONFLICT needs
-- and the range scans of the API use (resolution, recorded_at prefix).
CREATE UNIQUE INDEX IF NOT EXISTS uq_workload_metrics_sample
    ON workload_metrics (resolution, recorded_at, kind, account_id, name) NULLS NOT DISTINCT;

-- Drill-down: one workload's series.
CREATE INDEX IF NOT EXISTS idx_workload_metrics_workload
    ON workload_metrics (kind, name, account_id, resolution, recorded_at);
