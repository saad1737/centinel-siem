-- =====================================================================
-- T4  04_trg_audit_immutable.sql                  (folder: 04_triggers/)
-- =====================================================================
-- target : PostgreSQL 16 / 17 / 18          schema : centinel
-- tables : centinel.user_history             (who did what in the dashboard)
--          centinel.soar_remediation_ledger  (every ban/lock/unban/unlock)
--
-- what this file does (big picture)
--   Makes these two tables APPEND-ONLY, like a paper logbook:
--     * insert   -> allowed (new entries can always be added)
--     * update   -> rejected (no editing of old entries)
--     * delete   -> rejected (no removing old entries)
--     * truncate -> rejected (no wiping the whole table)
--
--   Why: user_history is the audit trail and the ledger is the record of
--   every remediation decision. If either could be edited, an attacker (or
--   a mistake) could hide what happened.
--
--   "Undoing" a ban is NOT done by editing the old row. Instead a NEW row
--   with decision 'unban' / 'unlock' is appended (sp_release_remediation).
--   The newest row for a target is what counts.
--
-- what is created
--   * function  centinel.trg_audit_immutable_fn()      (one shared function)
--   * on EACH of the two tables:
--       trg_audit_immutable            before update or delete, per row
--       trg_audit_immutable_truncate   before truncate, per statement
--   * all four triggers are set to enable always (see "hardening" below)
--
-- things to know before changing the database design
--   * Do NOT give foreign keys that point INTO these tables, or FROM
--     them, a cascade / set null action. Those actions would try to update
--     or delete rows here and this trigger would (correctly) stop them.
--     Use the default no action / restrict. Example: users are never
--     deleted, they are deactivated (users.is_active = false).
--   * Any NEW procedure that wants to "fix" a ledger/history row must
--     append a correcting row instead of updating.
--   * A table OWNER or superuser can still disable triggers with alter
--     table ... disable trigger. That is a deliberate, visible DBA action
--     (it shows up in the logs if log_statement includes 'ddl'). Normal
--     application roles must NOT own these tables.
--
-- hardening: enable always
--   By default a trigger is skipped when a superuser sets
--   session_replication_role = replica (used by some restore/replication
--   tools). enable always makes these triggers fire even then, so the
--   "append-only" promise cannot be bypassed with that setting.
--
-- safe to run more than once.
-- =====================================================================


create or replace function centinel.trg_audit_immutable_fn()
returns trigger
language plpgsql
-- Only built-in functions are used, so pin the search_path to the system
-- schema (pg_temp last so a fake temp object can never win).
set search_path = pg_catalog, pg_temp
as $$
declare
    v_row_id text;   -- id of the row someone tried to change (for the message)
    v_hint   text;   -- what to do instead (depends on the table)
begin
    -- What should the person do instead? Different advice per table.
    v_hint := case TG_TABLE_NAME
        when 'soar_remediation_ledger'
            then 'To undo a ban/lock, append a counter-entry (decision unban/unlock), e.g. with sp_release_remediation.'
        when 'user_history'
            then 'Audit history is permanent. Only new rows can be added.'
        else 'This table is append-only: only insert is allowed.'
    end;

    ------------------------------------------------------------------
    -- truncate (statement-level trigger: there is no OLD / NEW row)
    -- A row-level trigger does NOT fire for truncate, so this separate
    -- branch is needed, otherwise one truncate would erase the whole log.
    ------------------------------------------------------------------
    if TG_OP = 'TRUNCATE' then
        raise exception '%.%: table is append-only, truncate is not allowed',
                        TG_TABLxE_SCHEMA, TG_TABLE_NAME
            using ERRCODE = 'restrict_violation',
                  HINT    = v_hint;
    end if;

    ------------------------------------------------------------------
    -- update / delete (row-level trigger: OLD is the existing row)
    ------------------------------------------------------------------
    if TG_OP in ('UPDATE', 'DELETE') then
        -- One shared function serves both tables, so look up the id column
        -- generically: the ledger has ledger_id, the history has history_id.
        -- (to_jsonb(OLD) turns the row into JSON; this only runs when we are
        --  about to raise an error, so speed does not matter.)
        v_row_id := coalesce(to_jsonb(OLD) ->> 'ledger_id',
                             to_jsonb(OLD) ->> 'history_id',
                             '?');

        raise exception '%.%: table is append-only, % is not allowed (row id %)',
                        TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP, v_row_id
            using ERRCODE = 'restrict_violation',
                  HINT    = v_hint;
    end if;

    -- Safety net: if this function is ever attached to insert by mistake,
    -- let the insert through (append-only means inserts are always fine).
    return NEW;
end;
$$;

comment on function centinel.trg_audit_immutable_fn() is
    'T4: rejects update, delete and truncate on append-only tables (user_history, soar_remediation_ledger).';


-- =====================================================================
-- triggers on centinel.user_history
-- =====================================================================
-- Row-level: fires once for every row an update/delete would touch.
-- (A statement that touches zero rows changes nothing, so nothing is
--  blocked and nothing is lost.)
create or replace trigger trg_audit_immutable
    before update or delete on centinel.user_history
    for each row
    execute function centinel.trg_audit_immutable_fn();

-- Statement-level: truncate has no rows, so it needs its own trigger.
create or replace trigger trg_audit_immutable_truncate
    before truncate on centinel.user_history
    for each statement
    execute function centinel.trg_audit_immutable_fn();

-- =====================================================================
-- triggers on centinel.soar_remediation_ledger
-- =====================================================================
create or replace trigger trg_audit_immutable
    before update or delete on centinel.soar_remediation_ledger
    for each row
    execute function centinel.trg_audit_immutable_fn();

create or replace trigger trg_audit_immutable_truncate
    before truncate on centinel.soar_remediation_ledger
    for each statement
    execute function centinel.trg_audit_immutable_fn();

-- =====================================================================
-- hardening: fire even when session_replication_role = replica.
-- (Run AFTER the create trigger statements above: re-creating a trigger resets it
--  to the normal mode.)
-- =====================================================================
alter table centinel.user_history             enable always trigger trg_audit_immutable;
alter table centinel.user_history             enable always trigger trg_audit_immutable_truncate;
alter table centinel.soar_remediation_ledger  enable always trigger trg_audit_immutable;
alter table centinel.soar_remediation_ledger  enable always trigger trg_audit_immutable_truncate;

-- Documentation visible in psql (\d+ table) for future collaborators.
comment on trigger trg_audit_immutable on centinel.user_history is
    'T4: append-only. Rejects update and delete.';
comment on trigger trg_audit_immutable_truncate on centinel.user_history is
    'T4: append-only. Rejects truncate.';
comment on trigger trg_audit_immutable on centinel.soar_remediation_ledger is
    'T4: append-only. Rejects update and delete. Undo a ban/lock by appending unban/unlock.';
comment on trigger trg_audit_immutable_truncate on centinel.soar_remediation_ledger is
    'T4: append-only. Rejects truncate.';

-- Quick check that all four are in "always" mode (tgenabled = 'A'):
--   select c.relname, t.tgname, t.tgenabled
--   from pg_trigger t join pg_class c on c.oid = t.tgrelid
--   where t.tgname like 'trg_audit_immutable%' and not t.tgisinternal
--   order by 1, 2;