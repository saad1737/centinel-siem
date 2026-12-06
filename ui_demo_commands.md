# Centinel SIEM — UI Demo

## 0. Test DB Setup

```bash
# 0. Compile binaries
make -C cweb_engine
make -C log_follower
make -C log_generator
make -C bridge

# 1. Check which port is running PostgreSQL 16 (checks 5433 first, then 5432)
export PGPORT=""
for p in 5433 5432; do
  if psql "postgresql://postgres:postgres@127.0.0.1:$p/postgres" -tAc "SELECT version();" 2>/dev/null | grep -q "PostgreSQL 16"; then
    export PGPORT=$p
    echo "PostgreSQL 16 found on port $PGPORT"
    break
  fi
done
if [ -z "$PGPORT" ]; then
  echo "ERROR: PostgreSQL 16 not found on 5433 or 5432 (check pg_lsclusters)"
  exit 1
fi

# 2. Create the database
psql "postgresql://postgres:postgres@127.0.0.1:${PGPORT:-5433}/postgres" \
  -c "DROP DATABASE IF EXISTS centinel_test WITH (FORCE);" \
  -c "CREATE DATABASE centinel_test;"

# 3. Load schema, functions, procedures, and rule seeds
psql "postgresql://postgres:postgres@127.0.0.1:${PGPORT:-5433}/centinel_test" \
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
psql "postgresql://postgres:postgres@127.0.0.1:${PGPORT:-5433}/centinel_test" \
  -c "TRUNCATE centinel.suspicious_logs, centinel.security_alerts, centinel.soar_remediation_ledger, centinel.detection_bucket RESTART IDENTITY CASCADE;"
```

## 2. Terminal 1 — Engine + Bridge

```bash
sudo ./cweb_engine/centinel-engine -p 8765 -b 4 | \
  DATABASE_URL="postgresql://postgres:postgres@127.0.0.1:${PGPORT:-5433}/centinel_test" \
  ./bridge/centinel-bridge 8766
```

## 3. Terminal 2 — Log Follower

```bash
rm -f /tmp/test.log /tmp/ckpt.db && : > /tmp/test.log
./log_follower/centinel_log_fol -s 127.0.0.1 -p 8765 -u /ws/ingest -c /tmp/ckpt.db /tmp/test.log
```

## 4. Terminal 3 — Log Generator

```bash
./log_generator/centinel_log_gen \
  -o /tmp/test.log -e 40 -d 20 \
  --benign 10 --ssh-bf 50 --web-attack 30 --sudo-abuse 10 --ip-pool 5
```

## 5. Open UI

Open `frontend/index.html` in your browser and confirm **Live Monitoring** is active.