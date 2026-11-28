BEGIN;

CREATE TABLE IF NOT EXISTS email_marketing_campaign_usage (
    campaign_id UUID PRIMARY KEY,
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    quota_month DATE NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eml_campaign_usage_account_month
    ON email_marketing_campaign_usage(account_id, quota_month);

INSERT INTO email_marketing_campaign_usage (campaign_id, account_id, quota_month)
SELECT id, account_id,
       date_trunc('month', COALESCE(started_at, scheduled_at, created_at))::DATE
FROM email_marketing_campaigns
WHERE status <> 'draft'
ON CONFLICT (campaign_id) DO NOTHING;

WITH duplicates AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY campaign_id, subscriber_id
               ORDER BY created_at, id
           ) AS row_number
    FROM email_marketing_sends
)
DELETE FROM email_marketing_sends send
USING duplicates duplicate
WHERE send.id = duplicate.id AND duplicate.row_number > 1;

CREATE UNIQUE INDEX IF NOT EXISTS idx_eml_sends_campaign_subscriber
    ON email_marketing_sends(campaign_id, subscriber_id);

UPDATE email_marketing_campaigns campaign
SET total_sends = (
    SELECT COUNT(*)::INTEGER
    FROM email_marketing_sends send
    WHERE send.campaign_id = campaign.id
);

ALTER TABLE email_marketing_sends
    DROP CONSTRAINT IF EXISTS email_marketing_sends_status_check;
ALTER TABLE email_marketing_sends
    ADD CONSTRAINT email_marketing_sends_status_check
    CHECK (status IN ('pending','processing','sent','failed','skipped'));
ALTER TABLE email_marketing_sends
    ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE email_marketing_sends
    DROP CONSTRAINT IF EXISTS email_marketing_sends_attempt_count_check;
ALTER TABLE email_marketing_sends
    ADD CONSTRAINT email_marketing_sends_attempt_count_check
    CHECK (attempt_count >= 0);

CREATE INDEX IF NOT EXISTS idx_eml_sends_processing_lease
    ON email_marketing_sends(claimed_at)
    WHERE status = 'processing';

COMMIT;
