-- Permanent loopback exceptions. Preserve any existing operator decisions.
INSERT INTO centinel.ip_registry (cidr, list_type, reason, expires_at)
VALUES
    ('127.0.0.0/8', 'allow', 'IPv4 loopback', NULL),
    ('::1/128',     'allow', 'IPv6 loopback', NULL)
ON CONFLICT (cidr) DO NOTHING;
