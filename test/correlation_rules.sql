-- Use a disposable database only. Everything rolls back, including schema creation.
\set ON_ERROR_STOP on
BEGIN;
CREATE SCHEMA centinel;
SET LOCAL search_path TO centinel, public;
\ir ../db/01_tables/01_mitre_attack.sql
\ir ../db/01_tables/02_correlation_rules.sql
\ir ../db/01_tables/03_ip_registry.sql
\ir ../db/01_tables/04_suspicious_logs.sql
\ir ../db/01_tables/05_detection_bucket.sql
\ir ../db/01_tables/06_security_alerts.sql
\ir ../db/01_tables/07_soar_remediation_ledger.sql
\ir ../db/01_tables/09_users.sql
\ir ../db/02_functions/01_fn_is_valid_ip.sql
\ir ../db/02_functions/02_fn_ip_policy.sql
\ir ../db/02_functions/03_fn_rule_matches.sql
\ir ../db/03_procedures/01_sp_process_log_batch.sql
\ir ../db/07_seed/03_seed_mitre_attack.sql
\ir ../db/07_seed/04_seed_correlation_rules.sql
\ir ../db/07_seed/03_seed_mitre_attack.sql
\ir ../db/07_seed/04_seed_correlation_rules.sql

DO $test$
DECLARE
    sample record;
    rule centinel.correlation_rules;
    tested int := 0;
BEGIN
    IF (SELECT count(*) FROM correlation_rules) <> 30
       OR (SELECT count(*) FROM correlation_rules WHERE is_enabled) <> 10
       OR EXISTS (SELECT FROM correlation_rules WHERE mitre_id IS NULL OR response_action <> 'alert_only')
    THEN RAISE EXCEPTION 'Unexpected seed counts, mapping or response'; END IF;

    FOR sample IN SELECT * FROM (VALUES
        ('R01_ssh_bruteforce', 'sshd',
         $log$Failed password for invalid user sam from 192.0.2.1$log$,
         $log$Accepted publickey for sam from 192.0.2.1$log$),
        ('R02_ssh_invalid_user', 'sshd',
         $log$sshd[1]: Invalid user sam from 192.0.2.1$log$,
         $log$Failed password for invalid user sam from 192.0.2.1$log$),
        ('R03_ssh_root_failures', 'sshd',
         $log$Failed password for root from 192.0.2.2$log$,
         $log$Failed password for rootless from 192.0.2.2$log$),
        ('R04_ssh_pam_failures', 'sshd',
         $log$pam_unix(sshd:auth): authentication failure; rhost=192.0.2.1$log$,
         $log$pam_unix(sshd:auth): authentication failure; rhost= user=sam$log$),
        ('R05_ssh_account_failures', 'sshd',
         $log$Failed password for alice from 192.0.2.1$log$,
         $log$Failed password for invalid user alice from 192.0.2.1$log$),
        ('R06_web_sql_injection', 'nginx',
         $log$GET /?id=1%20UNION%20SELECT%20 HTTP/1.1$log$,
         $log$GET /union-health HTTP/1.1$log$),
        ('R07_web_xss', 'nginx',
         $log$GET /?q=%3Cscript%3E HTTP/1.1$log$,
         $log$GET /scripts/app.js HTTP/1.1$log$),
        ('R08_web_path_traversal', 'nginx',
         $log$GET /cgi-bin/..%2fbin/ HTTP/1.1$log$,
         $log$GET /...css HTTP/1.1$log$),
        ('R09_web_shellshock', 'nginx',
         $log$nginx: "GET /cgi-bin/test.cgi HTTP/1.1" 403 "() { :;}; /etc/passwd"$log$,
         $log$nginx: "GET /cgi-bin/test.cgi HTTP/1.1" 200 "Mozilla"$log$),
        ('R10_web_sensitive_file', 'nginx',
         $log$"GET /.env HTTP/1.1"$log$,
         $log$ "GET /.env.example HTTP/1.1"$log$),
        ('R11_web_scanner', 'nginx',
         $log$"Mozilla (Nikto/2.1.6)"$log$,
         $log$"Mozilla/5.0"$log$),
        ('R12_web_command_injection', 'nginx',
         $log$GET /admin.php?cmd=cat%20/etc/passwd HTTP/1.1$log$,
         $log$GET /?cmd=catalog HTTP/1.1$log$),
        ('R13_ufw_repeated_blocks', 'kernel',
         $log$[UFW BLOCK] IN=eth0 SRC=192.0.2.1$log$,
         $log$[UFW ALLOW] IN=eth0 SRC=192.0.2.1$log$),
        ('R14_ufw_tcp_syn_burst', 'kernel',
         $log$[UFW BLOCK] PROTO=TCP SPT=123 DPT=443 SYN$log$,
         $log$[UFW BLOCK] PROTO=TCP SPT=123 DPT=443 ACK$log$),
        ('R15_ufw_udp_burst', 'kernel',
         $log$[UFW BLOCK] PROTO=UDP SPT=123 DPT=53$log$,
         $log$[UFW BLOCK] PROTO=TCP SPT=123 DPT=53$log$),
        ('R16_ufw_ssh_blocks', 'kernel',
         $log$[UFW BLOCK] PROTO=TCP SPT=123 DPT=22 SYN$log$,
         $log$[UFW BLOCK] PROTO=TCP SPT=123 DPT=2222 SYN$log$),
        ('R17_sudo_unauthorized', 'sudo',
         $log$alice : user NOT in sudoers ; TTY=pts/1$log$,
         $log$alice : TTY=pts/1 ; COMMAND=/bin/ls$log$),
        ('R18_sudo_auth_failures', 'sudo',
         $log$alice : 3 incorrect password attempts$log$,
         $log$alice : session opened$log$),
        ('R19_sudo_root_shell', 'sudo',
         $log$alice : USER=root ; COMMAND=/bin/bash$log$,
         $log$alice : USER=root ; COMMAND=/bin/ls$log$),
        ('R20_su_failures', 'su',
         $log$pam_unix(su:auth): authentication failure$log$,
         $log$pam_unix(su:session): session opened$log$),
        ('R21_local_account_creation', 'useradd',
         $log$new user: name=sample, UID=1001$log$,
         $log$new group: name=sample$log$),
        ('R22_privileged_group_change', 'usermod',
         $log$add 'alice' to group 'sudo'$log$,
         $log$add 'alice' to group 'developers'$log$),
        ('R23_account_uid_change', 'usermod',
         $log$change user 'alice' UID from '1001' to '1002'$log$,
         $log$change user 'alice' shell from '/bin/sh'$log$),
        ('R24_cron_job_creation', 'auditd',
         $log$name="/etc/cron.d/example" nametype=CREATE$log$,
         $log$name="/etc/cron.d/example" nametype=NORMAL$log$),
        ('R25_crontab_replacement', 'crontab',
         $log$(alice) REPLACE (alice)$log$,
         $log$(alice) LIST (alice)$log$),
        ('R26_systemd_timer_creation', 'auditd',
         $log$name="/etc/systemd/system/demo.timer" nametype=CREATE$log$,
         $log$name="/etc/systemd/system/demo.socket" nametype=CREATE$log$),
        ('R27_shell_execution', 'auditd',
         $log$comm="bash" exe="/bin/bash"$log$,
         $log$exe="/bin/ls" comm="ls"$log$),
        ('R28_encoded_command', 'auditd',
         $log$pwsh -EncodedCommand SAMPLE$log$,
         $log$pwsh -File report.ps1$log$),
        ('R29_script_interpreter', 'auditd',
         $log$python3 -c SAMPLE$log$,
         $log$python3 report.py$log$),
        ('R30_remote_command', 'auditd',
         $log$ssh alice@host.example status$log$,
         $log$ssh alice@host.example$log$)
    ) AS cases(name, service, positive, negative)
    LOOP
        SELECT * INTO STRICT rule FROM correlation_rules WHERE rule_name = sample.name;
        -- Toggle the local copy only. Never enable pending rules in the database.
        rule.is_enabled := true;
        IF fn_rule_matches(rule, sample.service, sample.positive) IS NOT TRUE
           OR fn_rule_matches(rule, sample.service, sample.negative) IS NOT FALSE
           OR fn_rule_matches(rule, 'unrelated', sample.positive) IS NOT FALSE
        THEN RAISE EXCEPTION 'Matching failed for %', sample.name; END IF;
        rule.is_enabled := false;
        IF fn_rule_matches(rule, sample.service, sample.positive) IS NOT FALSE
        THEN RAISE EXCEPTION 'Disabled rule matched for %', sample.name; END IF;
        tested := tested + 1;
    END LOOP;
    IF tested <> 30 THEN RAISE EXCEPTION 'Incomplete fixture set'; END IF;
END;
$test$;

-- Four hits for one IP and a fifth from another must not combine.
CALL sp_process_log_batch(
    array_fill(now(), ARRAY[5]),
    ARRAY['192.0.2.1','192.0.2.1','192.0.2.1','192.0.2.1','192.0.2.2'],
    array_fill(NULL::text, ARRAY[5]), array_fill('sshd'::text, ARRAY[5]),
    array_fill('Failed password for sam from client'::text, ARRAY[5]),
    array_fill('auth.log'::text, ARRAY[5]), now(), NULL,NULL,NULL,NULL,NULL);
DO $$ BEGIN
    IF EXISTS (SELECT FROM security_alerts) THEN RAISE EXCEPTION 'Premature alert'; END IF;
END $$;

-- Five hits exactly spanning 60 seconds qualify. A sixth updates the same alert.
CALL sp_process_log_batch(
    ARRAY[now()+interval '60 seconds'], ARRAY['192.0.2.1'], ARRAY[NULL::text],
    ARRAY['sshd'], ARRAY['Failed password for sam from client'], ARRAY['auth.log'],
    now()+interval '60 seconds', NULL,NULL,NULL,NULL,NULL);
DO $$ BEGIN
    IF (SELECT count(*) FROM security_alerts WHERE entity_value='192.0.2.1') <> 1
    THEN RAISE EXCEPTION 'Missing threshold alert'; END IF;
END $$;
CALL sp_process_log_batch(
    ARRAY[now()+interval '60 seconds'], ARRAY['192.0.2.1'], ARRAY[NULL::text],
    ARRAY['sshd'], ARRAY['Failed password for sam from client'], ARRAY['auth.log'],
    now()+interval '60 seconds', NULL,NULL,NULL,NULL,NULL);
DO $$ BEGIN
    IF (SELECT count(*) FROM security_alerts) <> 1 OR EXISTS (SELECT FROM soar_remediation_ledger)
    THEN RAISE EXCEPTION 'Duplicate alert or unexpected remediation'; END IF;
END $$;

-- The first hit for 192.0.2.2 is now too old to count toward the threshold.
CALL sp_process_log_batch(
    array_fill(now()+interval '61 seconds', ARRAY[4]),
    array_fill('192.0.2.2'::text, ARRAY[4]),
    array_fill(NULL::text, ARRAY[4]), array_fill('sshd'::text, ARRAY[4]),
    array_fill('Failed password for sam from client'::text, ARRAY[4]),
    array_fill('auth.log'::text, ARRAY[4]), now()+interval '61 seconds', NULL,NULL,NULL,NULL,NULL);
DO $$ BEGIN
    IF EXISTS (SELECT FROM security_alerts WHERE entity_value='192.0.2.2')
    THEN RAISE EXCEPTION 'Expired event counted'; END IF;
END $$;

UPDATE correlation_rules SET is_enabled=false WHERE rule_name='R01_ssh_bruteforce';
\ir ../db/07_seed/03_seed_mitre_attack.sql
\ir ../db/07_seed/04_seed_correlation_rules.sql
DO $$ BEGIN
    IF EXISTS (SELECT FROM correlation_rules WHERE rule_name='R01_ssh_bruteforce' AND is_enabled)
    THEN RAISE EXCEPTION 'Overwrote local settings'; END IF;
END $$;
ROLLBACK;
