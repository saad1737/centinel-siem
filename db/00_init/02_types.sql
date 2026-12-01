do $$
begin
    if not exists (
        select 1
        from pg_type t
        join pg_namespace n on n.oid = t.typnamespace
        where n.nspname = 'centinel'
          and t.typname = 'batch_ingest_summary'
    ) then
        create type centinel.batch_ingest_summary as (
            received_count int,
            rejected_count int,
            inserted_logs int,
            alerts_created int,
            alerts_updated int,
            soar_actions int
        );
    end if;
end
$$;