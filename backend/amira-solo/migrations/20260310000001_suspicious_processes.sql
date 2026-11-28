-- Add suspicious_processes table for process monitor service.
CREATE TABLE IF NOT EXISTS suspicious_processes (
    id          BIGSERIAL PRIMARY KEY,
    pid         INTEGER NOT NULL,
    user_name   TEXT,
    account_id  UUID REFERENCES accounts(id) ON DELETE SET NULL,
    command     TEXT NOT NULL,
    cpu_pct     REAL,
    mem_pct     REAL,
    reason      TEXT NOT NULL,
    action_taken TEXT,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_suspicious_processes_detected_at ON suspicious_processes (detected_at DESC);
CREATE INDEX idx_suspicious_processes_account_id ON suspicious_processes (account_id);
