-- https://attack.mitre.org/techniques/ (append the technique ID).
-- The schema allows one tactic per technique. Use Initial Access for T1078.
INSERT INTO centinel.mitre_attack (technique_id, technique_name, tactic_name)
VALUES
    ('T1110', 'Brute Force',                       'Credential Access'),
    ('T1190', 'Exploit Public-Facing Application', 'Initial Access'),
    ('T1059', 'Command and Scripting Interpreter', 'Execution'),
    ('T1548', 'Abuse Elevation Control Mechanism', 'Privilege Escalation'),
    ('T1078', 'Valid Accounts',                    'Initial Access'),
    ('T1046', 'Network Service Discovery',         'Discovery'),
    ('T1136', 'Create Account',                    'Persistence'),
    ('T1098', 'Account Manipulation',              'Persistence'),
    ('T1053', 'Scheduled Task/Job',                'Persistence'),
    ('T1027', 'Obfuscated Files or Information',   'Stealth'),
    ('T1021', 'Remote Services',                   'Lateral Movement'),
    ('T1595', 'Active Scanning',                   'Reconnaissance')
ON CONFLICT (technique_id) DO NOTHING;
