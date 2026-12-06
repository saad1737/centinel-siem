# Centinel SIEM — UI Demo Guide

This guide contains setup and execution instructions for both shell environments:

1. Bash / Zsh
2. Fish

Both configurations use PostgreSQL 16 on port **5432**.

---

# Part 1 — Bash / Zsh

## 0. Test DB Setup

```bash
# 0. Compile binaries
make -C cweb_engine
make -C log_follower
make -C log_generator
make -C bridge

# 1. Set PostgreSQL port
export PGPORT=5432

# 2. Verify PostgreSQL 16
if ! psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/postgres" -tAc "SELECT version();" 2>/dev/null | grep -q "PostgreSQL 16"; then
    echo "ERROR: PostgreSQL 16 not found on port 5432 (check pg_lsclusters)"
    exit 1
fi

echo "PostgreSQL 16 found on port $PGPORT"

# 3. Create the database
psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/postgres" \
    -c "DROP DATABASE IF EXISTS centinel_test WITH (FORCE);" \
    -c "CREATE DATABASE centinel_test;"

# 4. Load schema, functions, procedures, and rule seeds
psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/centinel_test" \
    -f db/00_init/01_schema_and_extensions.sql \
    -f db/00_init/02_types.sql \
    -f db/01_tables/01_mitre_attack.sql \
    -f db/01_tables/02_correlation_rules.sql \
    -f db/01_tables/03_ip_registry.sql \
    -f db/01_tables/04_suspicious_logs.sql \
    -f db/01_tables/05_detection_bucket.sql \
    -f db/01_tables/06_security_alerts.sql \
    -f db/01_tables/07_soar_remediation_ledger.sql \
    -f db/01_tables/08_alert_ai_reports.sql \
    -f db/01_tables/09_users.sql \
    -f db/01_tables/10_user_history.sql \
    -f db/02_functions/fn_is_valid_ip.sql \
    -f db/02_functions/fn_rule_matches.sql \
    -f db/02_functions/fn_ip_policy.sql \
    -f db/02_functions/fn_get_alert_context.sql \
    -f db/02_functions/fn_get_active_remediations.sql \
    -f db/03_procedures/01_sp_process_log_batch.sql \
    -f db/07_seed/seed.sql
```

## 1. Reset Database

```bash
psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/centinel_test" \
    -c "TRUNCATE centinel.suspicious_logs, centinel.security_alerts, centinel.soar_remediation_ledger, centinel.detection_bucket RESTART IDENTITY CASCADE;"
```

## 2. Terminal 1 — Engine + Bridge

```bash
sudo ./cweb_engine/centinel-engine -p 8765 -b 4 | \
    DATABASE_URL="postgresql://postgres:postgres@127.0.0.1:$PGPORT/centinel_test" \
    ./bridge/centinel-bridge 8766
```

## 3. Terminal 2 — Log Follower

```bash
rm -f /tmp/test.log /tmp/ckpt.db && : > /tmp/test.log

./log_follower/centinel_log_fol \
    -s 127.0.0.1 \
    -p 8765 \
    -u /ws/ingest \
    -c /tmp/ckpt.db \
    /tmp/test.log
```

## 4. Terminal 3 — Log Generator

```bash
./log_generator/centinel_log_gen \
    -o /tmp/test.log \
    -e 40 \
    -d 20 \
    --benign 10 \
    --ssh-bf 50 \
    --web-attack 30 \
    --sudo-abuse 10 \
    --ip-pool 5
```

## 5. Open UI

Open `frontend/index.html` in your browser and confirm **Live Monitoring** is active.

---

# Part 2 — Fish Shell

## 0. Test DB Setup

```fish
# 0. Compile binaries
make -C cweb_engine
make -C log_follower
make -C log_generator
make -C bridge

# 1. Set PostgreSQL port
set -gx PGPORT 5432

# 2. Verify PostgreSQL 16
if not psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/postgres" -tAc "SELECT version();" 2>/dev/null | string match -q '*PostgreSQL 16*'
    echo "ERROR: PostgreSQL 16 not found on port 5432 (check pg_lsclusters)"
    exit 1
end

echo "PostgreSQL 16 found on port $PGPORT"

# 3. Create the database
psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/postgres" \
    -c "DROP DATABASE IF EXISTS centinel_test WITH (FORCE);" \
    -c "CREATE DATABASE centinel_test;"

# 4. Load schema, functions, procedures, and rule seeds
psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/centinel_test" \
    -f db/00_init/01_schema_and_extensions.sql \
    -f db/00_init/02_types.sql \
    -f db/01_tables/01_mitre_attack.sql \
    -f db/01_tables/02_correlation_rules.sql \
    -f db/01_tables/03_ip_registry.sql \
    -f db/01_tables/04_suspicious_logs.sql \
    -f db/01_tables/05_detection_bucket.sql \
    -f db/01_tables/06_security_alerts.sql \
    -f db/01_tables/07_soar_remediation_ledger.sql \
    -f db/01_tables/08_alert_ai_reports.sql \
    -f db/01_tables/09_users.sql \
    -f db/01_tables/10_user_history.sql \
    -f db/02_functions/fn_is_valid_ip.sql \
    -f db/02_functions/fn_rule_matches.sql \
    -f db/02_functions/fn_ip_policy.sql \
    -f db/02_functions/fn_get_alert_context.sql \
    -f db/02_functions/fn_get_active_remediations.sql \
    -f db/03_procedures/01_sp_process_log_batch.sql \
    -f db/07_seed/seed.sql
```

## 1. Reset Database

```fish
psql "postgresql://postgres:postgres@127.0.0.1:$PGPORT/centinel_test" \
    -c "TRUNCATE centinel.suspicious_logs, centinel.security_alerts, centinel.soar_remediation_ledger, centinel.detection_bucket RESTART IDENTITY CASCADE;"
```

## 2. Terminal 1 — Engine + Bridge

```fish
sudo ./cweb_engine/centinel-engine -p 8765 -b 4 | \
    env DATABASE_URL="postgresql://postgres:postgres@127.0.0.1:$PGPORT/centinel_test" \
    ./bridge/centinel-bridge 8766
```

## 3. Terminal 2 — Log Follower

```fish
rm -f /tmp/test.log /tmp/ckpt.db
touch /tmp/test.log

./log_follower/centinel_log_fol \
    -s 127.0.0.1 \
    -p 8765 \
    -u /ws/ingest \
    -c /tmp/ckpt.db \
    /tmp/test.log
```

## 4. Terminal 3 — Log Generator

```fish
./log_generator/centinel_log_gen \
    -o /tmp/test.log \
    -e 40 \
    -d 20 \
    --benign 10 \
    --ssh-bf 50 \
    --web-attack 30 \
    --sudo-abuse 10 \
    --ip-pool 5
```

## 5. Open UI

Open `frontend/index.html` in your browser and confirm **Live Monitoring** is active.

---

**Important notes:**

- Both shell versions use PostgreSQL 16 on port `5432`.
- Both versions verify the PostgreSQL version before proceeding.
- The database setup drops and recreates `centinel_test`. Do not run it against a database containing data you need.
- The Fish version uses `set -gx` for exported variables and `env` for the bridge's environment variable.
- In Terminal 1, `DATABASE_URL` is assigned to the bridge process, preserving the original pipeline behavior.