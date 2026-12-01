create table if not exists centinel.alert_ai_reports (
    alert_id bigint primary key references centinel.security_alerts(alert_id) on delete cascade,
    summary text not null check (btrim(summary) <> ''),
    risk_score smallint not null check (risk_score between 1 and 10),
    recommended_action text not null check (btrim(recommended_action) <> ''),
    model_name text not null check (btrim(model_name) <> ''),
    created_at timestamptz not null default clock_timestamp()
);