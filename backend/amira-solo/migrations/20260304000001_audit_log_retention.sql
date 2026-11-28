INSERT INTO panel_settings (key, value, category)
VALUES ('audit_log_retention_days', '90', 'security')
ON CONFLICT (key) DO NOTHING;
