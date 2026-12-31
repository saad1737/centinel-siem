#include "context.h"
#include <json-c/json.h>
#include <libpq-fe.h>

// Return only counts and allow-listed categories. Source aliases are local to this snapshot.
json_object *database_context(const char *db_url, struct json_object **sources) {
    if (!db_url || !*db_url) return NULL;
    const char *keys[] = {"dbname", "connect_timeout", "options", NULL};
    const char *values[] = {db_url, "3", "-c default_transaction_read_only=on -c statement_timeout=2000", NULL};
    PGconn *db = PQconnectdbParams(keys, values, 1);
    json_object *summary = NULL;
    if (PQstatus(db) == CONNECTION_OK) {
        PGresult *result = PQexec(db,
            "WITH sample AS ("
            " SELECT ingestion_time, source_ip, matched_rule_ids[1] AS flags,"
            " CASE WHEN service_name IN ('sshd','ssh','nginx','sudo','apache','apache2')"
            " THEN service_name ELSE 'other' END AS service"
            " FROM centinel.suspicious_logs WHERE ingestion_time >= now()-interval '1 hour'"
            " ORDER BY ingestion_time DESC, log_id DESC LIMIT 1000"
            "), sources AS ("
            " SELECT source_ip, count(*) AS hits FROM sample WHERE source_ip IS NOT NULL"
            " GROUP BY source_ip ORDER BY hits DESC, source_ip LIMIT 5"
            "), ranked AS ("
            " SELECT row_number() OVER (ORDER BY hits DESC, source_ip) AS id, * FROM sources"
            ") SELECT json_build_object("
            " 'latest_1000_last_hour',count(*),"
            " 'within_5_min',count(*) FILTER (WHERE ingestion_time >= now()-interval '5 min'),"
            " 'services',(SELECT json_object_agg(service,n) FROM"
            " (SELECT service,count(*) n FROM sample GROUP BY service) t),"
            " 'top_sources',(SELECT json_object_agg('source-'||id,hits) FROM ranked),"
            " 'latest_flags',(SELECT json_agg(t) FROM ("
            " SELECT ingestion_time,service,flags, 'source-'||id AS source"
            " FROM sample LEFT JOIN ranked USING(source_ip) ORDER BY ingestion_time DESC LIMIT 10) t)"
            "), (SELECT json_object_agg('source-'||id,host(source_ip)) FROM ranked) FROM sample");
        if (PQresultStatus(result) == PGRES_TUPLES_OK && PQntuples(result) == 1) {
            summary = json_tokener_parse(PQgetvalue(result, 0, 0));
            *sources = json_tokener_parse(PQgetvalue(result, 0, 1));
        }
        PQclear(result);
    }
    PQfinish(db);
    if (!summary) fprintf(stderr, "AI database summary unavailable\n");
    return summary;
}
