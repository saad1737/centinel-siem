-- Install after 03_seed_mitre_attack.sql. Counts are events per subject per window.
INSERT INTO centinel.correlation_rules (
    rule_name, service_name_match, match_type,
    match_pattern, is_case_sensitive,
    subject_type, severity, windows_seconds, threshold_count, response_action,
    mitre_id, is_enabled
)
VALUES
    -- SSH authentication
    -- Repeated failures from one client, shared NAT can combine unrelated mistakes.
    ('R01_ssh_bruteforce', 'sshd', 'regex',
     $re$Failed password for (invalid user )?[^ ]+ from $re$, false,
     'ip', 3, 60, 5, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1110'), true),

    -- Count standalone unknown-user messages, excluding duplicate password lines. Check stale scripts.
    ('R02_ssh_invalid_user', 'sshd', 'regex',
     $re$(^|: )Invalid user [^ ]+ from $re$, false,
     'ip', 2, 120, 5, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1110'), true),

    -- Lower threshold for root. Check outdated automation. R01 can also match.
    ('R03_ssh_root_failures', 'sshd', 'regex',
     $re$Failed password for root from $re$, false,
     'ip', 3, 60, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1110'), true),

    -- Needs PAM forwarding and a remote address. Avoid double counting SSH failures.
    ('R04_ssh_pam_failures', 'sshd', 'regex',
     $re$pam_unix\(sshd:auth\): authentication failure;.*rhost=[^ ]+$re$, false,
     'ip', 2, 120, 6, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1110'), false),

    -- Needs the target login as actor_user. Check expired saved credentials.
    ('R05_ssh_account_failures', 'sshd', 'regex',
     $re$Failed password for [^ ]+ from $re$, false,
     'user', 3, 300, 10, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1110'), false),

    -- Web requests. Encoded-only indicators may be discarded by the CWEB filter.
    -- SQL tokens in access logs can occur in tutorials. Encoded requests may be filtered upstream.
    ('R06_web_sql_injection', 'nginx', 'regex',
     $re$^([^"]*")?(GET|POST|HEAD|PUT|PATCH|DELETE) [^? "]+\?[^ "]*=([^ "]*([+('=,]|%20|%27))?(union(\+|%20)+select|drop(\+|%20)+table|or(\+|%20)+(1=1|%271%27=%271)|sleep\([0-9]+(\.[0-9]+)?\)|benchmark\([0-9]+,)[^ "]* HTTP/$re$, false,
     'ip', 3, 60, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1190'), true),

    -- Script markers suggest a probe, not execution. Check submitted code examples.
    ('R07_web_xss', 'nginx', 'regex',
     $re$(<|%3c)script(>|%3e|[[:space:]]|%20)|javascript(:|%3a)$re$, false,
     'ip', 3, 60, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1190'), true),
    
    ('R08_web_path_traversal', 'nginx', 'regex',
     $re$(\.|%2e){2}(/|%2f)$re$, false,
     'ip', 3, 60, 2, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1190'), true),
    -- Bash function marker in a logged header. Authorized assessments can trigger this too.
    ('R09_web_shellshock', 'nginx', 'regex',
     $re$\(\)[[:space:]]*\{[[:space:]]*:;[[:space:]]*\};$re$, false,
     'ip', 4, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1190'), true),
    -- Limit matches to the request, not the user agent. Verify intentional exposure tests.
    ('R10_web_sensitive_file', 'nginx', 'regex',
     $re$"(GET|POST|HEAD) [^ "]*((/etc/(passwd|shadow))|/\.env|/\.git/config)([? ]|$)$re$, false,
     'ip', 3, 120, 2, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1190'), true),
    -- Scanner signatures may be spoofed or from approved scans.
    ('R11_web_scanner', 'nginx', 'regex',
     $re$\m(sqlmap|nikto)/[0-9]$re$, false,
     'ip', 2, 120, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1595'), true),
    -- Command-like request parameters may be legitimate in admin consoles.
    ('R12_web_command_injection', 'nginx', 'regex',
     $re$[?&](cmd|exec|command)=(cat|id|whoami|/bin/(ba)?sh)(%20|[+ &]|$)$re$, false,
     'ip', 4, 60, 2, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1190'), true),

    -- Firewall events. Requires UFW forwarding. These counts cannot establish a port scan.
    -- High deny volume is a proxy only. Retries and misconfiguration also cause bursts.
    ('R13_ufw_repeated_blocks', 'kernel', 'regex',
     $re$\[UFW BLOCK\].* SRC=$re$, false,
     'ip', 2, 60, 40, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1046'), false),
    -- Counts blocked SYNs, not distinct ports. Check retransmissions.
    ('R14_ufw_tcp_syn_burst', 'kernel', 'regex',
     $re$\[UFW BLOCK\].* PROTO=TCP .* DPT=[0-9]+ .*\mSYN\M$re$, false,
     'ip', 2, 30, 20, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1046'), false),
    -- Repeated UDP blocks can reflect broken DNS clients. Verify destination diversity.
    ('R15_ufw_udp_burst', 'kernel', 'regex',
     $re$\[UFW BLOCK\].* PROTO=UDP .* DPT=[0-9]+$re$, false,
     'ip', 2, 30, 30, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1046'), false),
    -- SSH port retries may be a misconfigured client. No authentication is implied.
    ('R16_ufw_ssh_blocks', 'kernel', 'regex',
     $re$\[UFW BLOCK\].* PROTO=TCP .* DPT=22\M$re$, false,
     'ip', 2, 60, 10, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1046'), false),

    -- Privilege changes. Requires actor_user for the initiating account, not USER=root.
    -- Policy denial. Check recently changed permissions.
    ('R17_sudo_unauthorized', 'sudo', 'regex',
     $re$(not in sudoers|command not allowed)$re$, false,
     'user', 3, 120, 2, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1548'), false),
    -- Counts log lines, not password prompts. Check typing errors.
    ('R18_sudo_auth_failures', 'sudo', 'regex',
     $re$(authentication failure|incorrect password attempt)$re$, false,
     'user', 2, 180, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1548'), false),
    -- Privileged shell request. Verify administrative maintenance and whether access succeeded.
    ('R19_sudo_root_shell', 'sudo', 'regex',
     $re$USER=root ; COMMAND=(/usr)?/bin/(ba)?sh([[:space:]]|$)$re$, false,
     'user', 3, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1548'), false),
    -- Repeated switch-user failures can be accidental. Use the invoking user.
    ('R20_su_failures', 'su', 'regex',
     $re$(FAILED SU|pam_unix\(su(-l)?:auth\): authentication failure)$re$, false,
     'user', 3, 120, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1548'), false),

    -- Account management. Requires service forwarding and an attributed actor.
    -- New accounts need provisioning context. Package installs create service users.
    ('R21_local_account_creation', 'useradd', 'regex',
     $re$new user: name=$re$, false,
     'user', 2, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1136'), false),
    -- Review privilege grants against approved onboarding tickets.
    ('R22_privileged_group_change', 'usermod', 'regex',
     $re$add .* to (shadow )?group .?(sudo|wheel|adm)\M$re$, false,
     'user', 3, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1098'), false),
    -- UID changes may be part of account migrations.
    ('R23_account_uid_change', 'usermod', 'regex',
     $re$change user .* (UID|user ID) from $re$, false,
     'user', 3, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1098'), false),

    -- Scheduling. Requires file audit or crontab records with an attributed actor.
    -- Requires enriched audit events. Package managers install scheduled jobs.
    ('R24_cron_job_creation', 'auditd', 'regex',
     $re$name="/etc/cron\.d/[^"]+".*nametype=CREATE$re$, false,
     'user', 2, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1053'), false),
    -- Review replaced schedules against approved edits.
    ('R25_crontab_replacement', 'crontab', 'regex',
     $re$\mREPLACE \([^)]+\)$re$, false,
     'user', 2, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1053'), false),
    -- New timer units also occur during deployment. Verify the owner.
    ('R26_systemd_timer_creation', 'auditd', 'regex',
     $re$name="/etc/systemd/system/[^"]+\.timer".*nametype=CREATE$re$, false,
     'user', 3, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1053'), false),

    -- Execution. Requires normalized process records with actor_user and decoded arguments.
    -- Burst of shell launches in normalized execution records. CI can be noisy.
    ('R27_shell_execution', 'auditd', 'regex',
     $re$comm="(ba|da|z)?sh".*exe="(/usr)?/bin/(ba|da|z)?sh"$re$, false,
     'user', 2, 60, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1059'), false),
    -- Encoded PowerShell arguments. Review authorized management scripts.
    ('R28_encoded_command', 'auditd', 'regex',
     $re$\m(pwsh|powershell)(\.exe)?\M.* -(enc|encodedcommand)\M$re$, false,
     'user', 3, 60, 1, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1027'), false),
    -- Inline interpreter commands require decoded arguments. Check automation.
    ('R29_script_interpreter', 'auditd', 'regex',
     $re$\m(python[23]? -c|perl -e|ruby -e) $re$, false,
     'user', 2, 60, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1059'), false),
    -- Simple remote commands in decoded process logs. Deployment tools are common sources.
    ('R30_remote_command', 'auditd', 'regex',
     $re$\mssh [[:alnum:]_.-]+@[[:alnum:]_.-]+ [^ -]$re$, false,
     'user', 2, 120, 3, 'alert_only',
     (SELECT mitre_id FROM centinel.mitre_attack WHERE technique_id = 'T1021'), false)
ON CONFLICT (rule_name) DO NOTHING;
