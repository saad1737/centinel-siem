--fn_ip_policy : checks if an ip falls under an active allowlist or blocklist cidr range in ip_registry
--returns 'allow', 'block', or 'none' if no active rule matches
create or replace function centinel.fn_ip_policy(p_ip inet)
returns text
language plpgsql
stable          --reads ip_registry, so it cannot be immutable, and does not modify the db
parallel safe
as $$
declare
    v_policy text;
begin
    if p_ip is null then                         --if no ip is provided, there is no policy to apply
        return 'none';
    end if;

    select r.list_type into v_policy
    from centinel.ip_registry r
    where r.cidr >>= p_ip                         --checks if the registry cidr network contains or equals p_ip
      and (r.expires_at is null                   --permanent entry, or temporary entry that has not expired yet
           or r.expires_at > clock_timestamp())
    order by masklen(r.cidr) desc                 --longest-prefix match: most specific subnet (e.g. /32) overrides broader range (e.g. /24)
    limit 1;

    return coalesce(v_policy, 'none');            --if no matching active cidr was found, default to 'none'
end;
$$;