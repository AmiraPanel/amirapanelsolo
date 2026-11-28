-- AI assistant providers: Anthropic (direct), Xiaomi MiMo, the Z.ai general
-- endpoint and a custom OpenAI-compatible endpoint (same as Pro 0151).

-- Custom (OpenAI-compatible) provider settings. The endpoint itself uses the
-- existing custom_api_url column.
ALTER TABLE ai_settings ADD COLUMN IF NOT EXISTS custom_display_name TEXT;
ALTER TABLE ai_settings ADD COLUMN IF NOT EXISTS custom_auth_header TEXT;
ALTER TABLE ai_settings ADD COLUMN IF NOT EXISTS custom_auth_format TEXT;
-- Plain http:// (and private/loopback addresses) only when the admin opts in.
ALTER TABLE ai_settings ADD COLUMN IF NOT EXISTS allow_private_http BOOLEAN NOT NULL DEFAULT FALSE;

-- "zai" used to mean the GLM Coding Plan endpoint; it now means the general
-- API. Existing setups keep the endpoint they were using.
UPDATE ai_settings SET provider = 'zai_coding' WHERE provider = 'zai';

-- Retired model ids → the model they now run as.
UPDATE ai_settings SET model = 'deepseek-flash'
 WHERE provider = 'deepseek'
   AND model IN ('deepseek-chat', 'deepseek-reasoner', 'deepseek-v4-flash', 'deepseek-v4-flash-vision-exp');
UPDATE ai_settings SET model = 'gemini-3.8-flash'
 WHERE provider = 'google' AND model IN ('gemini-2.0-flash', 'gemini-2.5-flash-preview-05-20');
UPDATE ai_settings SET model = 'gemini-3.5-flash-lite'
 WHERE provider = 'google' AND model = 'gemini-2.0-flash-lite';
UPDATE ai_settings SET model = 'gemini-4-argon'
 WHERE provider = 'google' AND model IN ('gemini-2.5-pro-preview-05-06', 'gemini-3-pro-preview');
