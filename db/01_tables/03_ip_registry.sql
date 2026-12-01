create table if not exists centinel.ip_registry (
    cidr cidr primary key,
    list_type text not null check (list_type in ('allow', 'block')),
    reason text not null check (btrim(reason) <> ''),
    expires_at timestamptz null,
    created_at timestamptz not null default clock_timestamp()
);

create index if not exists idx_ip_registry_cidr_gist
    on centinel.ip_registry
    using gist (cidr inet_ops);

create index if not exists idx_ip_registry_expires_at
    on centinel.ip_registry (expires_at)
    where expires_at is not null;