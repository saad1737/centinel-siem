--fn_is_valid_ip : this function checks if the ip is valid or not. return true if valid, else false
--takes ip as text and later on converts into ipnet because every ip  must be ipnet format
create or replace function centinel.fn_is_valid_ip(p_ip text)
returns boolean
language plpgsql
immutable       --we dont want this function to modify the db
parallel safe
as $$
begin
    if p_ip is null or p_ip = '' then       --we dont want ip as null
        return false;
    end if;

    if p_ip <> btrim(p_ip) then             --checks if there are any spaces around the ip or not, if there are, it is invalid
        return false;                       --if there are spaces around the ip then there is a possibility there would be multiple instances of the same ip in the db
    end if;

    if position('/' in p_ip)>0 then         --we only want ip, not range. for example if the ip is 10.0.0.0/8, it will not be valid because it is a range
        return false;
    end if;

    return pg_input_is_valid(p_ip, 'inet'); --c-level check for valid inet without throwing exceptions
end;
$$;