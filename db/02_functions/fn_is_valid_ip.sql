--fn_is_valid_ip : checks whether an ip is valid or not before the text is converted into inet

create of replace function fn_is_valid_ip(p_ip text)
returns boolean
language plpgsql
immutable           --function always returns the same output for the same input
as $$
begin
    select 
        if p_ip is null then                    --rejects null
            return false;
        end if;

        if p_ip = '' then                       --rejects empty string
            return false;
        end if;

        if p_ip <> btrim(p_ip) then             --rejects spaces around the ip
            return false;
        end if;

        if strpos(p_ip, '/') > 0 then           --rejects network mask
            return false;
        end if;

        return pg_input_is_valid(p_ip, 'inet'); --built in potgres function to check whether an ip(text) can be converted into inet format
end;
$$;