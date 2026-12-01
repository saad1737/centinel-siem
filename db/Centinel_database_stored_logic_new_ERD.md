# Centinel SIEM — Locked-In Database Architecture & Detection Engine Spec (v2.0)

*Design specification only — no raw SQL code here. Targeted at **PostgreSQL 16 / 17 / 18 (stable)** inside schema `centinel`.*

This document locks in the complete ERD, threat detection mechanics, per-file modular folder layout under `sentinel_siem/db/`, and execution order before writing individual `.sql` files.

---

## 1. Architectural Decisions Locked In

| Area | Old Draft (`v1`) | Locked-In Design (`v2`, PG 16–18) | Why We Pivoted |
| :--- | :--- | :--- | :--- |
| **PostgreSQL Target** | Unspecified | **PostgreSQL 16 / 17 / 18** | Unlocks C-level `pg_input_is_valid(text, 'inet')` (zero PL/pgSQL `EXCEPTION` subtransaction bottleneck inside 3,000-row batches) and modern partitioning ergonomics. |
| **Correlation Window** | Leaky bucket (`current_fill` continuous decay) | **Bounded Sliding Window (`hit_times timestamptz[]`)** | Eliminates burst-pause-burst evasion beneath leaky decay rates. Implements exact *"N hits within W seconds"* while capping stored timestamps at `threshold_count`. |
| **Non-IP Attack Vectors** | Dropped (`source_ip inet NOT NULL`) | **Dual Culprit (`source_ip inet NULL`, `actor_user text NULL`, `entity_type`/`entity_value`)** | Captures host/post-exploitation attacks (`sudo` abuse, `useradd`, `cron`, failed `su`) alongside network attacks. UI & SOAR can either **block an IP** (`iptables`/`nftables`) OR **lock a compromised local user** (`usermod -L` / session kill). |
| **Allowlist & Blocklist** | Missing from ERD | **Restored `ip_registry` (`allow` / `block` CIDR) + Protected Users Guard** | Prevents Centinel from locking out admin/office IPs (`allow` never auto-bans) or `root`/system accounts, while instantly banning known-bad threat intel (`block`). |
| **AI Forensic Storage** | Missing / misnamed `"cache"` | **`alert_ai_reports` (1 permanent report per `alert_id`) + `v_alerts_pending_ai`** | Cross-alert raw prompts rarely cache-hit (`~0%`) because IPs/commands differ; this table persists the LLM's forensic report *per alert* so the UI reads it in `<1 ms` without re-invoking the LLM. |
| **Alert & Evidence Model** | Static alerts; evidence rebuilt via regex re-scan | **`hit_count`, `last_seen` on `security_alerts`; `matched_rule_ids bigint[]` on `suspicious_logs`** | Instant dashboard sorting by severity/volume/recency, and evidence remains exact even if an admin edits or disables the rule later. |
| **Audit & Ledger Safety** | Rules protected from `DELETE`; history unprotected | **Append-only immutability trigger (`T4`) on `user_history` & `soar_remediation_ledger`** | Prevents tampering with forensic audit trails or remediation decisions. |

---

## 2. Database Schema & Entity-Relationship Design (`centinel` schema)

All objects live in schema **`centinel`**, never `public`.

### Table Inventory (10 Tables)

| # | Table | Columns & Key Constraints | Indexes / Partitioning |
| :- | :--- | :--- | :--- |
| 1 | `mitre_attack` | `mitre_id` (PK, bigserial), `technique_id` (text, unique, not null — e.g. `T1110`), `technique_name` (text, not null), `tactic_name` (text, not null) | Unique index on `technique_id` |
| 2 | `correlation_rules` | `rule_id` (PK, bigserial), `rule_name` (text, unique, not null), `service_name_match` (text, NULL = any), `match_type` (`'substring' \| 'regex'`), `match_pattern` (text, not null), `is_case_sensitive` (bool, default `false`), `subject_type` (`'ip' \| 'user' \| 'service' \| 'any'`, default `'ip'`), `severity` (smallint `1..4`), `windows_seconds` (int `> 0`), `threshold_count` (int `> 0`), `response_action` (`'alert_only' \| 'ban_ip' \| 'lock_user'`), `mitre_id` (FK $\rightarrow$ `mitre_attack`), `is_enabled` (bool, default `true`) | Partial index on `(is_enabled, service_name_match)` where `is_enabled = true` |
| 3 | `ip_registry` | `cidr` (PK, cidr), `list_type` (`'allow' \| 'block'`), `reason` (text, not null), `expires_at` (timestamptz, NULL = permanent), `created_at` (timestamptz) | GiST/inet ops on `cidr` for longest-prefix `>>=` match; partial index on `expires_at` |
| 4 | `suspicious_logs` | `log_id` (bigserial), `event_time` (timestamptz, not null), `ingestion_time` (timestamptz, not null), `source_ip` (inet, **nullable**), `actor_user` (text, **nullable**), `service_name` (text, not null), `raw_log` (text, not null, `<= 2048` bytes), `source_file` (text, not null), `matched_rule_ids` (bigint[], not null), **PK (`event_time`, `log_id`)** | `PARTITION BY RANGE (event_time)` with current month partition + `_default` child partition; B-tree `(source_ip, event_time DESC)`, `(actor_user, event_time DESC)`, `(ingestion_time)`, and `GIN (matched_rule_ids)` |
| 5 | `detection_bucket` | `rule_id` (FK $\rightarrow$ `correlation_rules`), `entity_type` (`'ip' \| 'user' \| 'service'`), `entity_value` (text), `hit_times` (timestamptz[], default `'{}'`), `last_event_at` (timestamptz, not null), **PK (`rule_id`, `entity_type`, `entity_value`)** | Index on `last_event_at` for fast idle-bucket cleanup |
| 6 | `security_alerts` | `alert_id` (PK, bigserial), `rule_id` (FK $\rightarrow$ `correlation_rules`, not null), `entity_type` (`'ip' \| 'user' \| 'service'`), `entity_value` (text, not null), `source_ip` (inet, nullable), `actor_user` (text, nullable), `hit_count` (bigint, default `1`), `created_at` (timestamptz), `last_seen` (timestamptz), `alert_status` (`'open' \| 'investigating' \| 'resolved' \| 'false_positive'`, default `'open'`) | Partial unique index `idx_unique_active_alert` on `(rule_id, entity_type, entity_value)` `WHERE alert_status IN ('open', 'investigating')`; index on `(alert_status, last_seen DESC)` |
| 7 | `soar_remediation_ledger` | `ledger_id` (PK, bigserial), `target_type` (`'ip' \| 'user'`), `target_ip` (inet, nullable), `target_user` (text, nullable), `alert_id` (FK $\rightarrow$ `security_alerts`, nullable), `decision` (`'ban' \| 'unban' \| 'lock' \| 'unlock'`), `reason` (text), `created_at` (timestamptz) + `CHECK` enforcing IP rows carry only `target_ip` (`ban`/`unban`) and User rows carry only `target_user` (`lock`/`unlock`) | Indexes on `(target_type, target_ip, created_at DESC, ledger_id DESC)` and `(target_type, target_user, created_at DESC, ledger_id DESC)` |
| 8 | `alert_ai_reports` | `alert_id` (PK & FK $\rightarrow$ `security_alerts`), `summary` (text, not null), `risk_score` (smallint `1..10`), `recommended_action` (text, not null), `model_name` (text, not null), `created_at` (timestamptz) | Primary key on `alert_id` |
| 9 | `users` | `user_id` (PK, bigserial), `username` (text, unique, not null), `password_hash` (text, not null), `role` (`'admin' \| 'analyst'`), `is_active` (bool, default `true`), `created_at` (timestamptz) | Unique index on `username` |
| 10 | `user_history` | `history_id` (PK, bigserial), `ip` (inet, not null), `action` (text, not null), `user_id` (FK $\rightarrow$ `users`, not null), `created_at` (timestamptz) | Index on `(user_id, created_at DESC)` |

---

## 3. Threat Detection Engine Architecture (Core Pipeline)

### A. Entity Resolution (`ip` vs `user` vs `service`)
Every rule specifies `subject_type`:
- **`'ip'` rules** (SSH brute force, Web SQLi/XSS/Path Traversal/Shellshock, UFW scans): correlate by `entity_type = 'ip'`, `entity_value = host(source_ip)`. Lines where `source_ip IS NULL` do not enter IP-keyed buckets.
- **`'user'` rules** (sudo privilege escalation, `sudoers` edits, `useradd`, multiple failed logins for a specific account): correlate by `entity_type = 'user'`, `entity_value = actor_user` (extracted by CWEB from `sudo: <user> : ...`, `USER=`, `user=`, or SSH target user). Lines where `actor_user IS NULL` skip user-keyed rules.
- **`'service'` / `'any'` rules** (catch-all telemetry): correlate by `COALESCE('ip:' || host(source_ip), 'user:' || actor_user, 'svc:' || service_name)`.

### B. Exact Sliding-Window Correlation Math (`detection_bucket`)
For each `(rule_id, entity_type, entity_value)` hit in an ingested batch:
1. Find `v_newest = GREATEST(COALESCE(bucket.last_event_at, '-infinity'), MAX(batch_hits.event_time))`.
2. Merge existing `bucket.hit_times` with the new batch timestamps for that `(rule, entity)`.
3. Keep only timestamps `t >= v_newest - make_interval(secs => rule.windows_seconds)`.
4. Sort descending and cap array length to `rule.threshold_count` (prevents unbounded array bloat during 100k-line floods while preserving exact recent window density).
5. Upsert `hit_times` and `last_event_at = v_newest` via `INSERT ... ON CONFLICT DO UPDATE`.
6. **Fire Condition:** `cardinality(new_hit_times) >= rule.threshold_count` (or immediately on **1 hit** if `entity_type = 'ip'` has policy `'block'` in `ip_registry`!).

### C. Alert Deduplication & Growth (`security_alerts`)
- Fired `(rule_id, entity_type, entity_value)` groups execute `INSERT INTO security_alerts (...) ON CONFLICT (rule_id, entity_type, entity_value) WHERE alert_status IN ('open', 'investigating') DO UPDATE SET hit_count = security_alerts.hit_count + EXCLUDED.hit_count, last_seen = GREATEST(security_alerts.last_seen, EXCLUDED.last_seen)`.
- Returning `(xmax = 0) AS is_new_alert` cleanly separates **brand-new alerts** (triggers `T3` AI notification + Stage 7 SOAR automation) from **ongoing alert updates** (increments `hit_count` and `last_seen` silently without spamming SOAR or re-running the LLM).
- When an analyst resolves or marks an alert `'false_positive'` via `P3`, the corresponding `detection_bucket` row is cleared so any renewed attack starts a fresh count.

### D. Unified Automated & Manual Remediation (`SOAR`)
- **Automated (`P1` Stage 7):** Only **newly created** alerts trigger automated ledger inserts:
  - If `response_action = 'ban_ip'` and `source_ip IS NOT NULL`: skip if `fn_ip_policy(source_ip) = 'allow'`; skip if latest ledger decision for that IP is already `'ban'`; otherwise insert `('ip', source_ip, NULL, alert_id, 'ban')`. (Known-bad IPs with `fn_ip_policy = 'block'` also force a `'ban'` even on `alert_only` rules!)
  - If `response_action = 'lock_user'` and `actor_user IS NOT NULL`: skip protected system accounts (`'root'`, `'nobody'`, `'postgres'`, or active `users.username` safeguard if desired); skip if latest ledger decision for that user is already `'lock'`; otherwise insert `('user', NULL, actor_user, alert_id, 'lock')`.
- **Manual UI Actions (`P2`, `P8`):** Admin clicks **Block IP / Unblock IP** or **Lock User / Unlock User** in the dashboard; procedures append a counter-entry to `soar_remediation_ledger`, firing `T2` (`pg_notify`) and `T5` (admin audit trail).

---

## 4. Separation of Responsibilities: CWEB Engine vs PostgreSQL

| Stage | **CWEB Engine (`sentinel_siem/cweb_engine`)** | **PostgreSQL Engine (`sentinel_siem/db`)** |
| :--- | :--- | :--- |
| **1. Collection & Framing** | Receives NDJSON WebSocket chunks from `centinel_log_fol`, splits lines, unescapes strings, validates lengths. | Receives whole batches (`2,000–4,096` rows) in one async `CALL centinel.sp_process_log_batch(...)` using array `UNNEST`. |
| **2. Normalization** | Extracts `event_time`, `ingestion_time`, `service_name`, `source_ip` (`NULL` if none), and `actor_user` (`NULL` if none). | Validates IPs (`fn_is_valid_ip`), sanitizes text (`<= 2048` bytes), discards unparseable lines with counts. |
| **3. Triage vs Detection** | Optional fast pre-filter to drop ~70–95% obvious benign noise (zero false negatives) before network/DB transit. | Authoritative rule matching (`correlation_rules`), sliding-window aggregation (`detection_bucket`), alert lifecycle, and SOAR ledger writes. |

---

## 5. Modular SQL Object Breakdown (One Object Per File)

### A. Types (`00_init/`)
- `01_schema_and_extensions.sql`: Creates schema `centinel`, sets `search_path = centinel, public`.
- `02_types.sql`: Defines `batch_ingest_summary` composite return type (or `OUT` parameters contract for `P1`).

### B. Functions (`02_functions/` — Read-Only Questions, Zero Side Effects)

| ID | File | Signature Concept | Purpose & Key Logic |
| :- | :--- | :--- | :--- |
| **F1** | `fn_is_valid_ip.sql` | `(p_ip text) -> boolean` | `LANGUAGE SQL IMMUTABLE`. Checks non-null, `btrim` exactness, no `'/'` CIDR mask, and `pg_input_is_valid(p_ip, 'inet')`. Zero subtransaction overhead. |
| **F2** | `fn_ip_policy.sql` | `(p_ip inet) -> text` | `LANGUAGE SQL STABLE`. Queries `ip_registry` for active entries (`expires_at IS NULL OR expires_at > clock_timestamp()`) matching `cidr >>= p_ip`, ordered by `masklen(cidr) DESC LIMIT 1`. Returns `'allow'`, `'block'`, or `'none'`. |
| **F3** | `fn_rule_matches.sql` | `(p_rule correlation_rules, p_service text, p_raw text) -> boolean` | `LANGUAGE SQL IMMUTABLE`. Checks `is_enabled`, service filter (`NULL` = any), case sensitivity (`is_case_sensitive`), and `substring` (`position`/`strpos`) or `regex` (`~` / `~*`). |
| **F4** | `fn_get_active_remediations.sql` | `() -> TABLE(target_type text, target_ip inet, target_user text, alert_id bigint, created_at timestamptz)` | `LANGUAGE SQL STABLE`. Uses `DISTINCT ON (target_type, COALESCE(host(target_ip), target_user))` ordered by `(created_at DESC, ledger_id DESC)` and returns targets whose newest ledger decision is `'ban'` or `'lock'`. Polled by SOAR on startup, doorbell, and 10–30s sync timer. |
| **F5** | `fn_get_alert_context.sql` | `(p_alert_id bigint) -> TABLE(...)` | `LANGUAGE SQL STABLE`. Joins `security_alerts` + `correlation_rules` + `LEFT JOIN mitre_attack` + newest 100 matching rows from `suspicious_logs` (using `rule_id = ANY(matched_rule_ids)` and matching entity/window). Single-call context for LLM worker & UI. |

### C. Procedures (`03_procedures/` — State-Mutating Workloads)

| ID | File | Inputs | Purpose & Stages |
| :- | :--- | :--- | :--- |
| **P1** | `sp_process_log_batch.sql` | Parallel arrays (`event_times`, `source_ips`, `actor_users`, `services`, `raw_logs`, `source_files`), `ingestion_time`, `OUT` metrics | Runs inside `SET statement_timeout = '5s'`: (1) validate batch cap `<= 5000`; (2) `UNNEST` validate/clean rows into a temp table (`ON COMMIT DROP`); (3) match rules (`F3`); (4) deduplicate and `INSERT` matched rows once into `suspicious_logs` with `matched_rule_ids[]`; (5) compute sliding-window `hit_times[]` updates on `detection_bucket`; (6) `INSERT/UPDATE` `security_alerts` (`is_new_alert`); (7) check `ip_registry` (`F2`) & protected users, insert `ban`/`lock` rows in `soar_remediation_ledger`; (8) populate `OUT` counters. |
| **P2** | `sp_release_remediation.sql` | `(p_target_type, p_target_value, p_user_id, p_admin_ip, p_reason)` | Calls `P4` (`admin`), verifies target's newest ledger decision is currently `'ban'` or `'lock'`, inserts matching `'unban'` or `'unlock'` row. Fires `T2` and `T5`. *(Handles both manual IP unblock and manual user unlock uniformly.)* |
| **P3** | `sp_set_alert_status.sql` | `(p_alert_id, p_status, p_user_id, p_admin_ip)` | Calls `P4` (`admin` or `analyst`), validates status enum, updates `security_alerts` (fires `T5`), and clears `detection_bucket` row if status becomes `'resolved'` or `'false_positive'`. |
| **P4** | `sp_begin_admin_action.sql` | `(p_user_id, p_admin_ip, p_required_role)` | Verifies active `users` row and role permissions (`admin` vs `analyst`), validates `p_admin_ip`, stores `centinel.acting_user_id` and `centinel.acting_ip` in transaction-local GUCs (`is_local = true`). |
| **P5** | `sp_record_user_access.sql` | `(p_user_id, p_ip, p_action)` | Validates active/existing user and action (`'login'`, `'failed_login'`, `'logout'`), appends row to `user_history`. |
| **P6** | `sp_save_ai_report.sql` | `(p_alert_id, p_summary, p_risk_score, p_recommended_action, p_model_name)` | Verifies `alert_id` exists, upserts AI forensic output into `alert_ai_reports` (`ON CONFLICT (alert_id) DO UPDATE`). Only callable by `llm_worker`. |
| **P7** | `sp_housekeeping.sql` | `(p_evidence_retention_days default 30)` | (1) Creates next month's `suspicious_logs` partition proactively if missing; (2) removes idle `detection_bucket` rows older than their rule's `windows_seconds`; (3) deletes aged `suspicious_logs` older than retention unless linked to an `'open'`/`'investigating'` alert's `(entity_type, entity_value)` (or drops fully expired historical partitions). |

### D. Triggers (`04_triggers/` — 5 Separate Files, Each With Trigger Function + `CREATE TRIGGER`)

| ID | File | Attached Table(s) & Timing | Behavior |
| :- | :--- | :--- | :--- |
| **T1** | `trg_rule_guard.sql` | `BEFORE INSERT OR UPDATE OR DELETE ON correlation_rules` | Blocks `DELETE` unconditionally ("disable with `is_enabled = false`"); validates pattern length (`<= 512`), normalizes blank `service_name_match` to `NULL`, rejects unsafe/invalid regex patterns (compiles test match + blocks obvious nested-quantifier ReDoS patterns). |
| **T2** | `trg_notify_soar.sql` | `AFTER INSERT ON soar_remediation_ledger` | Emits lightweight `pg_notify('centinel_soar', json_payload)` containing `ledger_id`, `target_type`, target value, and `decision`. Delivered only after commit. |
| **T3** | `trg_notify_new_alert.sql` | `AFTER INSERT ON security_alerts` | Emits `pg_notify('centinel_alert', alert_id::text)` so `llm_worker` wakes after commit and calls `F5` + `P6`. |
| **T4** | `trg_audit_immutable.sql` | `BEFORE UPDATE OR DELETE ON user_history` and `soar_remediation_ledger` | Raises exception rejecting any mutation or deletion — guarantees strict append-only forensic/SOAR history. |
| **T5** | `trg_admin_audit.sql` | `AFTER` on 5 tables: `correlation_rules`, `security_alerts` (`WHEN status changed`), `soar_remediation_ledger`, `users`, `ip_registry` | Reads `P4` transaction GUCs (`acting_user_id`, `acting_ip`). Refuses anonymous mutations on rules/alerts/users/`ip_registry`; skips system-generated automated inserts on `soar_remediation_ledger` when no acting user is present; appends clean audit description to `user_history`. |

### E. Views (`05_views/`)
- `v_alerts_pending_ai.sql`: Lists `'open'` / `'investigating'` alerts having no matching row in `alert_ai_reports` yet (`llm_worker` recovery queue).
- `v_dashboard_alerts.sql`: Clean read-only join of `security_alerts` + `correlation_rules` + `mitre_attack` + `LEFT JOIN alert_ai_reports` for instant UI rendering.

---

## 6. Flows Mapped End-to-End

1. **Ingestion $\rightarrow$ Detection $\rightarrow$ SOAR (`P1`):**
   `CWEB` $\rightarrow$ `P1` $\rightarrow$ (`F1` + `F3`) $\rightarrow$ `suspicious_logs` $\rightarrow$ `detection_bucket` (`hit_times[]` sliding window) $\rightarrow$ `security_alerts` (`T3` notify LLM) $\rightarrow$ (`F2` allow/block check + root guard) $\rightarrow$ `soar_remediation_ledger` (`T2` notify SOAR).
2. **SOAR Sync (`F4` + `T2`):**
   `T2` doorbell OR 10–30s timer $\rightarrow$ SOAR calls `F4` $\rightarrow$ reconciles OS firewall (`ban_ip` via `nftables`/`iptables`) AND compromised local accounts (`lock_user` via `usermod -L` + session kill).
3. **LLM Forensics (`T3` + `F5` + `P6`):**
   `T3` doorbell (or startup poll on `v_alerts_pending_ai`) $\rightarrow$ LLM worker calls `F5` (`fn_get_alert_context`) $\rightarrow$ summarizes outside Postgres $\rightarrow$ persists via `P6` (`sp_save_ai_report`).
4. **Admin Actions & Audit (`P2`, `P3`, `P4`, `P5` + `T4`, `T5`):**
   Dashboard authenticates (`P5`), sets `P4` before editing rules/`ip_registry`/`users` or invokes `P2`/`P3` $\rightarrow$ `T5` logs every manual edit into immutable `user_history` (`T4` blocks tampering).

---

## 7. Security & Role Matrix (`06_security/roles_and_grants.sql`)

| DB Role | Allowed Operations | Blocked Operations |
| :--- | :--- | :--- |
| **`cweb_ingest`** | `EXECUTE` on `sp_process_log_batch` only (runs `SECURITY DEFINER` with `statement_timeout = '5s'`). | Direct `SELECT`/`INSERT`/`UPDATE`/`DELETE` on any table. |
| **`soar_agent`** | `EXECUTE` on `fn_get_active_remediations`; `LISTEN centinel_soar`. | Writing alerts/ledger/logs or reading `users`. |
| **`llm_worker`** | `EXECUTE` on `fn_get_alert_context`, `sp_save_ai_report`; `SELECT` on `v_alerts_pending_ai`; `LISTEN centinel_alert`. | Editing alerts, rules, bans, or `users`. |
| **`dashboard_app`** | `SELECT` on `v_dashboard_alerts`, `soar_remediation_ledger`, `user_history`, `correlation_rules`, `mitre_attack`, `ip_registry`; `EXECUTE` on `P2`, `P3`, `P4`, `P5` (and direct rule/user/`ip_registry` writes strictly inside `P4` transaction!). | Exposing `users.password_hash`; mutating `user_history` or `soar_remediation_ledger` (`T4` blocks); setting `alert_status` arbitrarily without `P4`. |

---

## 8. Modular Directory Structure & Mother Script (`install.sql`)

Every SQL unit lives in its own file inside `sentinel_siem/db/`, orchestrated in strict PostgreSQL dependency order by `install.sql` using `\set ON_ERROR_STOP on` and relative `\ir` includes (so `psql -f sentinel_siem/db/install.sql` works from any directory):

```text
sentinel_siem/db/
├── Centinel_database_stored_logic_new_ERD.md
├── install.sql                              <-- Mother script (strict execution order)
├── 00_init/
│   ├── 01_schema_and_extensions.sql
│   └── 02_types.sql
├── 01_tables/
│   ├── 01_mitre_attack.sql
│   ├── 02_correlation_rules.sql
│   ├── 03_ip_registry.sql
│   ├── 04_suspicious_logs.sql
│   ├── 05_detection_bucket.sql
│   ├── 06_security_alerts.sql
│   ├── 07_soar_remediation_ledger.sql
│   ├── 08_alert_ai_reports.sql
│   ├── 09_users.sql
│   └── 10_user_history.sql
├── 02_functions/
│   ├── fn_is_valid_ip.sql
│   ├── fn_ip_policy.sql
│   ├── fn_rule_matches.sql
│   ├── fn_get_active_remediations.sql
│   └── fn_get_alert_context.sql
├── 03_procedures/
│   ├── sp_begin_admin_action.sql
│   ├── sp_process_log_batch.sql
│   ├── sp_release_remediation.sql
│   ├── sp_set_alert_status.sql
│   ├── sp_record_user_access.sql
│   ├── sp_save_ai_report.sql
│   └── sp_housekeeping.sql
├── 04_triggers/
│   ├── trg_rule_guard.sql
│   ├── trg_notify_soar.sql
│   ├── trg_notify_new_alert.sql
│   ├── trg_audit_immutable.sql
│   └── trg_admin_audit.sql
├── 05_views/
│   ├── v_alerts_pending_ai.sql
│   └── v_dashboard_alerts.sql
├── 06_security/
│   └── roles_and_grants.sql
└── 07_seed/
    ├── 01_seed_users.sql                    <-- Bootstrap system admin (runs cleanly in install order)
    ├── 02_seed_ip_registry.sql              <-- Safe loopback allowlist (127.0.0.0/8, ::1/128)
    ├── 03_seed_mitre_attack.sql             <-- Core techniques (T1110, T1190, T1059, T1548, T1078)
    └── 04_seed_correlation_rules.sql        <-- Starter SSH BF, Web SQLi/XSS/Traversal/Shellshock, UFW & Sudo rules
```

### Seed Bootstrap Order Rule (`install.sql`)
Because **`trg_admin_audit` (`T5`) rejects anonymous changes** to `users`, `ip_registry`, and `correlation_rules`, `install.sql` must handle the chicken-and-egg bootstrap cleanly in one of two ways:
1. Run `07_seed/` inside an explicit transaction block where `01_seed_users.sql` inserts the initial bootstrap admin (`user_id = 1`) **just before** `trg_admin_audit.sql` attaches—or have `02..04` wrap their inserts in `BEGIN; CALL centinel.sp_begin_admin_action(1, '127.0.0.1'::inet, 'admin'); ... COMMIT;` right *after* `01_seed_users`! Running `sp_begin_admin_action` during seed even leaves a clean genesis audit entry in `user_history`!

---

## 9. Step-by-Step Build Plan (One Layer at a Time)

1. **DB Phase 1 — Schema, Types & Tables (`00_init/` + `01_tables/`)** *(12 small files)*
2. **DB Phase 2 — Read-Only Functions (`02_functions/`)** *(5 separate files)*
3. **DB Phase 3 — Procedures (`03_procedures/`)** *(7 separate files, culminating in `sp_process_log_batch.sql`)*
4. **DB Phase 4 — Triggers & Views (`04_triggers/` + `05_views/`)** *(5 trigger files + 2 view files)*
5. **DB Phase 5 — Security, Seed Data & Mother Script (`06_security/` + `07_seed/` + `install.sql`)**
