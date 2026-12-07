--fn_get_active_remediations : determines which ip should currently be banned

create or replace function fn_get_active_remediations()
returns table (target_type text,
               target_ip inet,
               target_user text,
               alert_id bigint,
               created_at timestamptz)
language plpgsql
stable                  --function reads the ledger but does not modify it
as $$
begin
    return query
    select latest.target_type, latest.target_ip, latest.target_user, latest.alert_id, latest.created_at
    from (
        select distinct on (            --selects the first row from each group of rows sharing the specified values
            l.target_type,
            --soar remidiation ledger only supports 2 different types of target
            --ip remediation has an ip address but no username, has username but no ip address
            --coalesce() gives us a single expression that identifies the target, regardless of its type
            coalesce(                   --returns the first non-null value
                     host(l.target_ip), --host is a built-in functions that extracts the ip address from inet to text 
                     l.target_user))
            l.target_type, l.target_ip, l.target_user, l.alert_id, l.created_at, l.decision
        from centinel.soar_remediation_ledger as l
        order by
            l.target_type,                                  --group ip and user targets
            coalesce(host(l.target_ip), l.target_user),     --group identical targets together
            l.created_at desc,                              --newest decision first
            l.ledger_id desc) as latest
    where latest.decision in ('ban', 'lock');               --we only want currently banned IP addresses and currently locked users
end;
$$;