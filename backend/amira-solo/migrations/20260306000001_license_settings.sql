-- License-related panel settings
INSERT INTO panel_settings (key, value, category) VALUES
    ('license_key', '', 'license'),
    ('license_status', 'free', 'license'),
    ('license_product', '', 'license'),
    ('license_expires_at', '', 'license'),
    ('license_last_validated', '', 'license'),
    ('license_limits', '{}', 'license'),
    ('license_grace_until', '', 'license'),
    ('license_signature', '', 'license'),
    ('license_updates_until', '', 'license')
ON CONFLICT (key) DO NOTHING;
