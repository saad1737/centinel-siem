-- =============================================================================
-- 03_procedures/sp_process_log_batch.sql
-- Centinel SIEM · PostgreSQL 16+ · schema: centinel
--
-- Searchable edit tags:
--   [BATCH CAP]       - max rows per batch (c_max_batch)
--   [PROTECTED USERS] - accounts never locked by SOAR (c_protected_users)
--   [ENTITY RULES]    - how culprit (entity_type, entity_value) is resolved
--   [FIRE CONDITION]  - when a bucket triggers an alert
--   [ALERT TIMES]     - created_at vs last_seen timestamps on security_alerts
--   [SOAR RULES]      - automated IP ban and user lock eligibility
--   [TIMEOUT]         - set at role level: ALTER ROLE cweb_ingest SET statement_timeout = '5s';
-- =============================================================================

create or replace procedure centinel.sp_process_log_batch(
    in  p_event_times     timestamptz[],
    in  p_source_ips      text[],
    in  p_actor_users     text[],
    in  p_services        text[],
    in  p_raw_logs        text[],
    in  p_source_files    text[],
    in  p_ingestion_time  timestamptz,
    out out_received      int,
    out out_discarded     int,
    out out_suspicious    int,
    out out_alerts_fired  int,
    out out_soar_actions  int
)
language plpgsql
security definer
set search_path = centinel, pg_catalog, pg_temp
as $$
declare
    -- [BATCH CAP]
    c_max_batch       constant int    := 5000;
    -- [PROTECTED USERS] (always lowercase)
    c_protected_users constant text[] := array[
        'root', 'nobody', 'postgres', 'daemon', 'sshd',
        'systemd-network', 'systemd-resolve'
    ];

    v_len_times   int;
    v_len_ips     int;
    v_len_users   int;
    v_len_svcs    int;
    v_len_logs    int;
    v_len_files   int;
    v_clean_count int;
    v_hit_count   int;
    v_fired_count int;
    v_ingest_ts   timestamptz;
    v_tbl         text;
begin
    -- [TIMEOUT] Enforced on role cweb_ingest, not via SET inside CALL.

    -- -------------------------------------------------------------------------
    -- STAGE 1: Guardrails
    -- -------------------------------------------------------------------------
    out_received     := 0;
    out_discarded    := 0;
    out_suspicious   := 0;
    out_alerts_fired := 0;
    out_soar_actions := 0;

    v_len_times := coalesce(cardinality(p_event_times), 0);
    v_len_ips   := coalesce(cardinality(p_source_ips), 0);
    v_len_users := coalesce(cardinality(p_actor_users), 0);
    v_len_svcs  := coalesce(cardinality(p_services), 0);
    v_len_logs  := coalesce(cardinality(p_raw_logs), 0);
    v_len_files := coalesce(cardinality(p_source_files), 0);

    -- N2: all six input arrays must have identical length
    if v_len_times <> v_len_ips
       or v_len_times <> v_len_users
       or v_len_times <> v_len_svcs
       or v_len_times <> v_len_logs
       or v_len_times <> v_len_files
    then
        raise exception
            using errcode = '22023',
                  message = format(
                      'input array length mismatch (times=%s, ips=%s, users=%s, svcs=%s, logs=%s, files=%s)',
                      v_len_times, v_len_ips, v_len_users, v_len_svcs, v_len_logs, v_len_files
                  );
    end if;

    out_received := v_len_logs;

    if out_received = 0 then
        return;
    end if;

    if out_received > c_max_batch then
        raise exception
            using errcode = '54000',
                  message = format('batch too large: %s rows exceeds limit of %s', out_received, c_max_batch);
    end if;

    -- N5: fallback if caller passes explicit NULL
    v_ingest_ts := coalesce(p_ingestion_time, clock_timestamp());

    -- N4: serialize batch correlation to prevent lost updates on detection_bucket
    perform pg_advisory_xact_lock(hashtextextended('centinel.sp_process_log_batch', 0));

    -- N8: clean up temp tables if multiple CALLs run in the same transaction
    foreach v_tbl in array array['tmp_clean', 'tmp_hits', 'tmp_fired', 'tmp_new_alerts'] loop
        if to_regclass('pg_temp.' || v_tbl) is not null then
            execute format('drop table pg_temp.%I', v_tbl);
        end if;
    end loop;

    -- -------------------------------------------------------------------------
    -- STAGE 2: Unnest, validate, clean
    -- -------------------------------------------------------------------------
    create temp table tmp_clean (
        idx          int primary key,
        event_time   timestamptz not null,
        source_ip    inet null,
        actor_user   text null,
        service_name text not null,
        raw_log      text not null,
        source_file  text not null
    ) on commit drop;

    insert into tmp_clean (
        idx, event_time, source_ip, actor_user, service_name, raw_log, source_file
    )
    select
        u.idx,
        u.ev_time,
        -- N9: guarded ::inet cast
        case
            when nullif(btrim(u.src_ip), '') is not null
                 and centinel.fn_is_valid_ip(btrim(u.src_ip))
            then btrim(u.src_ip)::inet
            else null
        end,
        nullif(btrim(u.act_user), ''),
        coalesce(nullif(btrim(u.svc), ''), 'unknown'),
        -- N3: byte-safe 2048 cut
        case
            when octet_length(left(u.raw, 2048)) <= 2048 then left(u.raw, 2048)
            else left(u.raw, 512)
        end,
        coalesce(nullif(btrim(u.sfile), ''), 'unknown')
    from unnest(
        p_event_times,
        p_source_ips,
        p_actor_users,
        p_services,
        p_raw_logs,
        p_source_files
    ) with ordinality as u(ev_time, src_ip, act_user, svc, raw, sfile, idx)
    where u.ev_time is not null
      -- N10: blank raw logs are discarded
      and nullif(btrim(u.raw), '') is not null
      and (
          nullif(btrim(u.src_ip), '') is null
          or centinel.fn_is_valid_ip(btrim(u.src_ip))
      );

    get diagnostics v_clean_count = row_count;
    out_discarded := out_received - v_clean_count;

    if v_clean_count = 0 then
        return;
    end if;

    -- -------------------------------------------------------------------------
    -- STAGE 3: Rule matching and entity resolution
    -- -------------------------------------------------------------------------
    create temp table tmp_hits (
        idx          int not null,
        rule_id      bigint not null,
        entity_type  text not null,
        entity_value text not null,
        event_time   timestamptz not null
    ) on commit drop;

    insert into tmp_hits (idx, rule_id, entity_type, entity_value, event_time)
    select
        c.idx,
        r.rule_id,
        resolved.entity_type,
        resolved.entity_value,
        c.event_time
    from tmp_clean c
    cross join centinel.correlation_rules r
    -- [ENTITY RULES] plain entity_type + plain entity_value (no prefixes)
    cross join lateral (
        select
            case r.subject_type
                when 'ip'      then 'ip'
                when 'user'    then 'user'
                when 'service' then 'service'
                else
                    case
                        when c.source_ip is not null  then 'ip'
                        when c.actor_user is not null then 'user'
                        else 'service'
                    end
            end as entity_type,
            case r.subject_type
                when 'ip'      then host(c.source_ip)
                when 'user'    then c.actor_user
                when 'service' then c.service_name
                else coalesce(host(c.source_ip), c.actor_user, c.service_name)
            end as entity_value
    ) resolved
    where r.is_enabled = true
      and resolved.entity_value is not null
      and centinel.fn_rule_matches(r, c.service_name, c.raw_log);

    get diagnostics v_hit_count = row_count;
    if v_hit_count = 0 then
        return;
    end if;

    -- -------------------------------------------------------------------------
    -- STAGE 4: Evidence (one row per matched log line)
    -- -------------------------------------------------------------------------
    with grouped as (
        select
            idx,
            array_agg(distinct rule_id order by rule_id) as matched_rule_ids
        from tmp_hits
        group by idx
    )
    insert into centinel.suspicious_logs (
        event_time, ingestion_time, source_ip, actor_user,
        service_name, raw_log, source_file, matched_rule_ids
    )
    select
        c.event_time,
        v_ingest_ts,
        c.source_ip,
        c.actor_user,
        c.service_name,
        c.raw_log,
        c.source_file,
        g.matched_rule_ids
    from grouped g
    join tmp_clean c on c.idx = g.idx
    order by c.idx;

    get diagnostics out_suspicious = row_count;

    -- -------------------------------------------------------------------------
    -- STAGE 5: Bounded sliding-window correlation
    -- -------------------------------------------------------------------------
    create temp table tmp_fired (
        rule_id         bigint not null,
        rule_name       text not null,
        entity_type     text not null,
        entity_value    text not null,
        batch_hits      int not null,
        newest_event    timestamptz not null,
        response_action text not null,
        ip_policy       text not null
    ) on commit drop;

    with batch as (
        select
            rule_id,
            entity_type,
            entity_value,
            array_agg(event_time order by event_time desc) as new_times,
            count(*)::int as batch_hits,
            max(event_time) as max_event_time
        from tmp_hits
        group by rule_id, entity_type, entity_value
    ),
    calc as (
        select
            b.rule_id,
            r.rule_name,
            b.entity_type,
            b.entity_value,
            b.new_times,
            b.batch_hits,
            r.windows_seconds,
            r.threshold_count,
            r.response_action,
            case
                when b.entity_type = 'ip' then centinel.fn_ip_policy(b.entity_value::inet)
                else 'none'
            end as ip_policy,
            greatest(coalesce(db.last_event_at, '-infinity'::timestamptz), b.max_event_time) as newest_event,
            coalesce(db.hit_times, '{}'::timestamptz[]) as old_times
        from batch b
        join centinel.correlation_rules r on r.rule_id = b.rule_id
        left join centinel.detection_bucket db
          on db.rule_id = b.rule_id
         and db.entity_type = b.entity_type
         and db.entity_value = b.entity_value
    ),
    trimmed as (
        select
            c.*,
            array(
                select t
                from unnest(c.old_times || c.new_times) as t
                where t >= c.newest_event - make_interval(secs => c.windows_seconds)
                order by t desc
                limit c.threshold_count
            ) as new_hit_times
        from calc c
    ),
    upsert as (
        insert into centinel.detection_bucket (
            rule_id, entity_type, entity_value, hit_times, last_event_at
        )
        select
            rule_id, entity_type, entity_value, new_hit_times, newest_event
        from trimmed
        on conflict (rule_id, entity_type, entity_value) do update
        set hit_times     = excluded.hit_times,
            last_event_at = excluded.last_event_at
    )
    insert into tmp_fired (
        rule_id, rule_name, entity_type, entity_value,
        batch_hits, newest_event, response_action, ip_policy
    )
    select
        t.rule_id,
        t.rule_name,
        t.entity_type,
        t.entity_value,
        t.batch_hits,
        t.newest_event,
        t.response_action,
        t.ip_policy
    from trimmed t
    -- [FIRE CONDITION]
    where cardinality(t.new_hit_times) >= t.threshold_count
       or (t.entity_type = 'ip' and t.ip_policy = 'block');

    get diagnostics v_fired_count = row_count;
    if v_fired_count = 0 then
        return;
    end if;

    -- -------------------------------------------------------------------------
    -- STAGE 6: Alerts (create new or grow active)
    -- -------------------------------------------------------------------------
    create temp table tmp_new_alerts (
        alert_id        bigint not null,
        rule_name       text not null,
        source_ip       inet null,
        actor_user      text null,
        response_action text not null,
        ip_policy       text not null
    ) on commit drop;

    with upserted as (
        insert into centinel.security_alerts (
            rule_id, entity_type, entity_value, source_ip, actor_user,
            hit_count, created_at, last_seen, alert_status
        )
        select
            f.rule_id,
            f.entity_type,
            f.entity_value,
            -- N1: culprit comes strictly from the rule's counted entity
            case when f.entity_type = 'ip'   then f.entity_value::inet else null end,
            case when f.entity_type = 'user' then f.entity_value       else null end,
            f.batch_hits,
            -- [ALERT TIMES] created_at = ingestion time, last_seen = newest event time
            v_ingest_ts,
            f.newest_event,
            'open'
        from tmp_fired f
        on conflict (rule_id, entity_type, entity_value)
        where alert_status in ('open', 'investigating')
        do update set
            hit_count = centinel.security_alerts.hit_count + excluded.hit_count,
            last_seen = greatest(centinel.security_alerts.last_seen, excluded.last_seen)
        -- Note: xmax = 0 detects fresh INSERT vs ON CONFLICT UPDATE.
        -- Fallback if a future PG version changes this: pre-check active alerts before INSERT.
        returning
            alert_id,
            rule_id,
            entity_type,
            entity_value,
            source_ip,
            actor_user,
            (xmax = 0) as is_new
    )
    insert into tmp_new_alerts (
        alert_id, rule_name, source_ip, actor_user, response_action, ip_policy
    )
    select
        u.alert_id,
        f.rule_name,
        u.source_ip,
        u.actor_user,
        f.response_action,
        f.ip_policy
    from upserted u
    join tmp_fired f
      on f.rule_id      = u.rule_id
     and f.entity_type  = u.entity_type
     and f.entity_value = u.entity_value
    where u.is_new = true;

    get diagnostics out_alerts_fired = row_count;
    if out_alerts_fired = 0 then
        return;
    end if;

    -- -------------------------------------------------------------------------
    -- STAGE 7: Automatic SOAR (brand-new alerts only)
    -- [SOAR RULES]
    -- -------------------------------------------------------------------------
    with ip_bans as (
        select distinct on (na.source_ip)
            na.source_ip as target_ip,
            na.alert_id,
            -- N7: informative ledger reason
            case
                when na.ip_policy = 'block'
                    then 'IP is on the ip_registry blocklist (rule: ' || na.rule_name || ')'
                else 'automatic ban by rule: ' || na.rule_name
            end as reason
        from tmp_new_alerts na
        where na.source_ip is not null
          and na.ip_policy <> 'allow'
          and (na.response_action = 'ban_ip' or na.ip_policy = 'block')
          and coalesce((
              select l.decision
              from centinel.soar_remediation_ledger l
              where l.target_type = 'ip'
                and l.target_ip = na.source_ip
              order by l.created_at desc, l.ledger_id desc
              limit 1
          ), 'unban') <> 'ban'
        order by na.source_ip, na.alert_id
    ),
    user_locks as (
        select distinct on (na.actor_user)
            na.actor_user as target_user,
            na.alert_id,
            'automatic account lock by rule: ' || na.rule_name as reason
        from tmp_new_alerts na
        where na.actor_user is not null
          and na.response_action = 'lock_user'
          -- N6: case-insensitive protected user list + Centinel users table
          and lower(na.actor_user) <> all (c_protected_users)
          and not exists (
              select 1
              from centinel.users u
              where lower(u.username) = lower(na.actor_user)
          )
          and coalesce((
              select l.decision
              from centinel.soar_remediation_ledger l
              where l.target_type = 'user'
                and l.target_user = na.actor_user
              order by l.created_at desc, l.ledger_id desc
              limit 1
          ), 'unlock') <> 'lock'
        order by na.actor_user, na.alert_id
    )
    insert into centinel.soar_remediation_ledger (
        target_type, target_ip, target_user, alert_id, decision, reason
    )
    select 'ip', target_ip, null, alert_id, 'ban', reason
    from ip_bans
    union all
    select 'user', null, target_user, alert_id, 'lock', reason
    from user_locks;

    get diagnostics out_soar_actions = row_count;
end;
$$;

