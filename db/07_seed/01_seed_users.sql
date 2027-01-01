-- Run with psql before attaching trg_admin_audit. Set the psql variable admin_hash
-- to a libsodium-compatible Argon2id password hash, never a plaintext password.
-- Let the identity sequence allocate the ID, even on an existing installation.
INSERT INTO centinel.users (username, password_hash, role)
SELECT 'admin', :'admin_hash', 'admin'
WHERE NOT EXISTS (SELECT 1 FROM centinel.users WHERE role = 'admin')
ON CONFLICT (username) DO NOTHING;

-- Never promote an analyst or reactivate a disabled account automatically.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM centinel.users WHERE role = 'admin' AND is_active) THEN
        RAISE EXCEPTION 'No active admin. Check for a disabled admin or an existing analyst named admin.';
    END IF;
END;
$$;
