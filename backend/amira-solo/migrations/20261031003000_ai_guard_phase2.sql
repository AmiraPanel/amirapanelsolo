-- AI Security Guard Phase 2 on Amira Solo Full (docs/AI_SECURITY_GUARD.md
-- §16 "Solo Full — Phase 2 as built"; the Solo equivalent of Pro 0155):
-- switches for the new sensors (PB-13 content injection, PB-14 backup
-- health, PB-15 DNS/SSL hijack, PB-16 exposed secrets), the one setting for
-- lookups that send domain names to outside services, the per-model "Let
-- the AI act on Tier A" switch and the weekly digest. Additive only; the
-- sensors keep their state in guard_baselines / guard_seen
-- (20261031002000_ai_guard_phase1.sql).

ALTER TABLE guard_settings
    -- PB-16: list secret files in web roots (as the site user) and confirm
    -- them with the panel's own local request (127.0.0.1). No outside requests.
    ADD COLUMN IF NOT EXISTS exposure_sensor  boolean NOT NULL DEFAULT TRUE,
    -- PB-13: fetch each site's home page locally (127.0.0.1) as a desktop
    -- browser, Googlebot and a phone. No outside requests.
    ADD COLUMN IF NOT EXISTS content_sensor   boolean NOT NULL DEFAULT TRUE,
    -- PB-14: backup schedules, records and files (local only).
    ADD COLUMN IF NOT EXISTS backup_sensor    boolean NOT NULL DEFAULT TRUE,
    -- PB-15 local part: the certificate nginx serves on 127.0.0.1:443 vs the
    -- panel's certificate file, and its expiry.
    ADD COLUMN IF NOT EXISTS domain_sensor    boolean NOT NULL DEFAULT TRUE,
    -- PB-15 outside part: public DNS (1.1.1.1 / 8.8.8.8), Certificate
    -- Transparency (crt.sh) and RDAP. These services learn the domain
    -- names, so it is OFF until the owner switches it on.
    ADD COLUMN IF NOT EXISTS outside_lookups  boolean NOT NULL DEFAULT FALSE,
    -- §11 Phase 2: the AI may request Tier A actions that the gate runs
    -- (act mode only). Off by default; can be switched on only for the
    -- provider+model that passed "Test this model" (stored here as
    -- "provider|model"); another model switches it off in effect.
    ADD COLUMN IF NOT EXISTS ai_tier_a        boolean NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS ai_tier_a_model  text,
    -- Weekly digest to the owner's own critical-alert channels.
    ADD COLUMN IF NOT EXISTS weekly_digest    boolean NOT NULL DEFAULT TRUE;

-- Weekly digest / sensor lookups read actions per week and per type.
CREATE INDEX IF NOT EXISTS idx_guard_actions_created ON guard_actions (created_at);
