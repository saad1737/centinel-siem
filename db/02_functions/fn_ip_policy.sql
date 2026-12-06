--fn_ip_policy : determines whether an ip is in the blocklist or in the allowed list
--this function relies on the extisting ip_registry table to determine it

create or replace function fn_ip_policy(p_ip inet)
returns text
language plpgsql
stable          --same input produces same output within a statement
as $$
declare
    policy text;
begin
    select list_type into policy
    from ip_registry
    where  cidr >>= p_ip        --we want to know whether the ip is within the ip_registry table or not
        and (expires_at is null                         -- we want to consider only active policies
             or expires_at > statement_timestamp())     -- only consider the policies which have no expiration time or the expiration time has not come yet
    order by masklen(cidr) desc             --we extract the length of the network
    limit 1;

    if policy is null then                  --return none if there is no active policy
        return 'none';
    else
        return policy;
    end if;
end;
$$;