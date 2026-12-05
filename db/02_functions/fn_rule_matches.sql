--fn_rule_matches : this fucntion checks whether a log line matches a certain rule or not. return true if mathces, else false
--takes correlation_rules row and then matches with the log line that was provided
create or replace function centinel.fn_rule_matches(p_rule       centinel.correlation_rules, --takes one row from the correlation_rules table
                                                    p_service    text,                       --service name from the log line
                                                    p_raw        text                        --raw log
                                                    )
returns boolean
language plpgsql
immutable       --we dont want this function to modify the db
parallel safe
as $$
begin
    return coalesce(
        p_rule.is_enabled                               --the rule must be enabled first, disabled rule doesnt match anything
        and (p_rule.service_name_match is null          --wildcard: empty/null service matches any service, otherwise service must match
            or p_rule.service_name_match = ''
            or p_rule.service_name_match = p_service)
        and case p_rule.match_type                                           --looks for rules pattern inside log line
            when 'substring' then
                case when p_rule.is_case_sensitive
                    then position(p_rule.match_pattern in p_raw) > 0         --it returns where the rule first matches
                    else position(lower(p_rule.match_pattern) in lower(p_raw)) > 0
                end
            when 'regex' then
                case when p_rule.is_case_sensitive
                    then p_raw ~ p_rule.match_pattern                        --regex used for postgresql pattern matching
                    else p_raw ~* p_rule.match_pattern                       --case-insensitive regex match
                end
            else false                                                       --unknown match type
        end,
    false);     --if there is null then it means no match
end;
$$;