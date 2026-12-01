create table if not exists centinel.detection_bucket (
    rule_id bigint not null references centinel.correlation_rules(rule_id),
    entity_type text not null check (entity_type in ('ip', 'user', 'service')),
    entity_value text not null check (btrim(entity_value) <> ''),
    hit_times timestamptz[] not null default '{}',
    last_event_at timestamptz not null,
    primary key (rule_id, entity_type, entity_value)
);

create index if not exists idx_detection_bucket_last_event_at
    on centinel.detection_bucket (last_event_at);