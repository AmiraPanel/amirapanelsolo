-- ed25519 (v2) license-signature panel settings.
-- These cache the server-signed asymmetric signature and its bound fields so the
-- panel can re-verify the license offline with the embedded PUBLIC key. The
-- legacy HMAC signature is retired (Phase 4); v2 is the only accepted signature.
INSERT INTO panel_settings (key, value, category) VALUES
    ('license_signature_v2', '', 'license'),
    ('license_server_ip', '', 'license'),
    ('license_issued_at', '', 'license'),
    ('license_grace_until_v2', '', 'license'),
    ('license_key_id', '', 'license'),
    ('license_nonce', '', 'license')
ON CONFLICT (key) DO NOTHING;
