--fn_get_alert_context : it retrieves a security alert along with its detection rule, mitre attack classification and supporting log evidence
--joins security_alerts, correlation_rules, mitre_attack and suspicious_logs
--instead of the llm connecting multiple tables and running multiple queries, it can run 1 query and get the result

create or replace function fn_get_alert_context(p_alert_id bigint)
returns table (alert_id bigint,
               rule_id bigint,
               rule_name text,
               severity smallint,
               entity_type text,
               entity_value text,
               source_ip inet,
               actor_user text,
               hit_count bigint,
               alert_status text,
               response_action text,
               created_at timestamptz,
               last_seen timestamptz,
               windows_seconds integer,
               threshold_count integer,
               technique_id text,
               technique_name text,
               tactic_name text,
               evidence jsonb)
language plpgsql
stable
as $$
declare
    v_alert security_alerts%rowtype;
    v_rule correlation_rules%rowtype;
    v_evidence jsonb;
begin
    select a.* into v_alert         --select all columns from the sec_alert table
    from centinel.security_alerts as a
    where a.alert_id = p_alert_id;

    if not found then               --if the requested alert could not be found, terminate the function
        return;
    end if;

    select r.* into v_rule          --select all columns from the correlation_rules table
    from correlation_rules as r
    where r.rule_id = v_alert.rule_id;

    select jsonb_agg(                   --converts the log into json format
        to_jsonb(l)
        order by l.event_time desc,
                 l.ingestion_time desc,
                 l.log_id desc
    )
    into v_evidence
    from (
        select s.*
        from centinel.suspicious_logs as s
        where s.matched_rule_ids @> array[v_alert.rule_id]     --the system stores IDs once and records all the matching rule IDs
          and s.event_time >=                                  --checks whether an event is within a certain time frame which can trigger an alert
              v_alert.last_seen - make_interval(               --creates a time interval
                  secs => v_rule.windows_seconds
              )
          and s.event_time <= v_alert.last_seen
          and case
              when v_rule.subject_type in ('service', 'any')
              then v_alert.entity_value = coalesce('ip:' || host(s.source_ip),  --generate an alert based on ip/user/service name
                                                   'user:' || s.actor_user,
                                                   'svc:' || s.service_name)

              when v_alert.entity_type = 'ip'               --ip based detection
              then host(s.source_ip) = v_alert.entity_value

              when v_alert.entity_type = 'user'             --user based detection
              then s.actor_user = v_alert.entity_value

              when v_alert.entity_type = 'service'          --service name based detection
              then s.service_name = v_alert.entity_value

              else false
          end

        order by s.event_time desc, s.ingestion_time desc, s.log_id desc --selecting the latest 100 logs
        limit 100) as l;

    if v_evidence is null then      --if the evidence query finds no matching rows, jsonb_agg() returns empty jsonb array
        v_evidence := '[]'::jsonb;
    end if;

    return query
    select v_alert.alert_id,
           v_alert.rule_id,
           v_rule.rule_name,
           v_rule.severity,
           v_alert.entity_type,
           v_alert.entity_value,
           v_alert.source_ip,
           v_alert.actor_user,
           v_alert.hit_count,
           v_alert.alert_status,
           v_rule.response_action,
           v_alert.created_at,
           v_alert.last_seen,
           v_rule.windows_seconds,
           v_rule.threshold_count,
           m.technique_id,
           m.technique_name,
           m.tactic_name,
           v_evidence
    from centinel.correlation_rules as r
    left join centinel.mitre_attack as m
        on m.mitre_id = r.mitre_id
    where r.rule_id = v_alert.rule_id;
end;
$$;