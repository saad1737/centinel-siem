--fn_rule_matches : determines whether an incoming log matches a threat detection rule or not

create or replace function fn_rule_matches(p_rule correlation_rules,    --we take the entire correlation_rule table
                                           p_service text,              --service that generated the log
                                           p_raw text)                  --the raw log
returns boolean
language plpgsql
immutable           --function always returns the same output for the same input
as $$
begin
    if p_rule.is_enabled is not true then           --need to make sure that the rule is actually enabled
        return false;
    end if;

    if p_raw is null or p_service is null then      --if either the raw log or the service name is missing, we reject it
        return false;
    end if;

    if p_rule.service_name_match is not null then       --make sure the rule sevice is not null
        if p_rule.service_name_match <> p_service then  --make sure the rule service name and incoming service matches
            return false;
        end if;
    end if;

    --the database supports two matching methods
    --substring : search for a particular piece of text
    --regex : search for a pattern of characters 
    if p_rule.match_type = 'substring' then
        if p_rule.is_case_sensitive then    --we search the db to find a sus phrase
            return strpos(p_raw, p_rule.match_pattern) > 0; --returns the starting position of the first occurrence of the substring or 0 if it cannot find it
        else
            return strpos(lower(p_raw), lower(p_rule.match_pattern)) > 0;
        end if;
    elsif p_rule.match_type = 'regex' then  --helps to look for patterns instead of fixed string
        if p_rule.is_case_sensitive then    --case sensitive regex matching
            return p_raw ~ p_rule.match_pattern;
        else
            return p_raw ~* p_rule.match_pattern;   --case insensitive expression matching
        end if;
    end if;

    return false;
end;
$$;