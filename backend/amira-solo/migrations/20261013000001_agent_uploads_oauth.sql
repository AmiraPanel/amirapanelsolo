-- Agent uploads opened over an OAuth connection (claude.ai / Claude Desktop
-- connectors) have no API key: the session belongs to the account only.
ALTER TABLE agent_uploads ALTER COLUMN api_key_id DROP NOT NULL;
