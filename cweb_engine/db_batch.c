#include "engine.h"

#define DEFAULT_CAP 64

// Strbuf functions
int sb_init(StrBuf* sb, size_t initial_cap) {
    if (!sb) return -1;
    if (initial_cap == 0) initial_cap = DEFAULT_CAP; // default

    sb->data = malloc(initial_cap * sizeof(char));
    if (!sb->data) {
        sb->data = NULL;
        sb->len = 0;
        sb->cap = 0;
        return -1;
    }

    sb->data[0] = '\0';
    sb->len = 0;
    sb->cap = initial_cap;
    return 0;
} // returns 0 on success, -1 on error

void sb_reset(StrBuf* sb) {
    // no free here
    if (!sb) return;

    sb->len = 0;
    if (sb->data) sb->data[0] = '\0';
}

void sb_free(StrBuf* sb) {
    if (!sb) return;

    if (sb->data) free(sb->data);
    sb->len = 0;
    sb->cap = 0;
    sb->data = NULL;
}

int sb_ensure(StrBuf* sb, size_t extra_bytes) {
    if (!sb || extra_bytes > SIZE_MAX - sb->len - 1) return -1; // invalid arguments

    size_t needed = sb->len + extra_bytes + 1; // +1 is for the null terminator
    if (needed <= sb->cap) return 0; // no realloc needed

    size_t new_cap = sb->cap ? sb->cap : DEFAULT_CAP;
    while (new_cap < needed) new_cap *= 2; // double the new_cap until it is equal or greater than needed

    char* tmp = realloc(sb->data, new_cap);
    if (!tmp) return -1;

    sb->data = tmp;
    sb->cap = new_cap;
    
    return 0;
}

int sb_append_char(StrBuf* sb, char ch) {
    if (!sb || sb_ensure(sb, 1)) return -1;

    sb->data[sb->len++] = ch;
    sb->data[sb->len] = '\0';
    return 0;
}

int sb_append_str(StrBuf* sb, const char* str) {
    if (!sb || !str) return -1;

    size_t n = strlen(str);
    if (sb_ensure(sb, n)) return -1;

    memcpy(sb->data + sb->len, str, n); 
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

// helpers
static int sb_append_pg_int64_elem(StrBuf* sb, int64_t val, bool is_first) {
    int res = 0;
    if (!is_first) res = sb_append_char(sb, ',');
    if (res) return -1;

    char num[32];
    snprintf(num, sizeof(num), "%lld", (long long)val);

    res = sb_append_str(sb, num);
    if (res) return -1;

    return 0;
}

static int sb_append_pg_text_elem(StrBuf* sb, const char* str, bool is_first) {
    int res = 0;
    if (!is_first) res = sb_append_char(sb, ',');
    if (res) return -1;

    if (str == NULL) { // SQL NULL case
        res = sb_append_str(sb, "NULL");
        if (res) return -1;
        return 0;
    }

    res = sb_append_char(sb, '"'); // append opening quotes
    if (res) return -1;

    size_t i = 0;
    while (str[i]) {
        unsigned char uc = (unsigned char)str[i];
        
        if (uc == '\\' || uc == '"') { // escaping inside quotes and backslashes
            res = sb_append_char(sb, '\\');
            if (res) return -1;

            res = sb_append_char(sb, (char)uc);
        }
        else if (uc < 0x20 || uc == 0x7F) { // turn \n, \r, \t type control characters into spaces
            res = sb_append_char(sb, ' ');
        }
        else if (uc >= 0x80) { // turn non UTF bytes (hostile payloads) into ?
            res = sb_append_char(sb, '?');
        }
        else { // normally append the character
            res = sb_append_char(sb, (char)uc);
        }

        if (res) return -1;
        i++;
    }

    res = sb_append_char(sb, '"'); // append closing quotes
    if (res) return -1;
    
    return 0;
}

// BatchSQLBuffers functions
int db_batch_buffers_init(BatchSqlBuffers* buf) {
    if (!buf) return -1;

    memset(buf, 0, sizeof(*buf)); // safe-cleanup

    if (sb_init(&buf->event_times, 32768) ||
        sb_init(&buf->raw_logs, 262144) ||
        sb_init(&buf->flags, 16384) ||
        sb_init(&buf->services, 32768) ||
        sb_init(&buf->source_files, 65536) ||
        sb_init(&buf->source_ips, 32768)) 
    {
        db_batch_buffers_free(buf);
        return -1;
    }

    return 0;
}

void db_batch_buffers_free(BatchSqlBuffers* buf) {
    if (!buf) return;

    sb_free(&buf->event_times);
    sb_free(&buf->flags);
    sb_free(&buf->raw_logs);
    sb_free(&buf->services);
    sb_free(&buf->source_files);
    sb_free(&buf->source_ips);

    memset(buf->ingestion_time_str, 0, sizeof(buf->ingestion_time_str));
    memset(buf->params, 0, sizeof(buf->params));
}

int db_batch_serialize(const LogBatch* batch, time_t batch_ingest_ts, BatchSqlBuffers* buf) {
    if (!batch || !buf || batch->count == 0) return -1; // invalid arguments

    // reset all StrBufs
    sb_reset(&buf->event_times);
    sb_reset(&buf->flags);
    sb_reset(&buf->raw_logs);
    sb_reset(&buf->services);
    sb_reset(&buf->source_files);
    sb_reset(&buf->source_ips);

    // start every StrBuf with {
    if (sb_append_char(&buf->event_times, '{') ||
        sb_append_char(&buf->raw_logs, '{') ||
        sb_append_char(&buf->flags, '{') ||
        sb_append_char(&buf->services, '{') ||
        sb_append_char(&buf->source_files, '{') ||
        sb_append_char(&buf->source_ips, '{')) return -1;

    snprintf(buf->ingestion_time_str, sizeof(buf->ingestion_time_str), "%lld", (long long)batch_ingest_ts);

    for (size_t i = 0; i < batch->count; i++) {
        bool first = (i == 0);
        const LogRecord* r = &batch->records[i];

        if (sb_append_pg_int64_elem(&buf->event_times, (int64_t)r->event_time, first) ||
            sb_append_pg_text_elem(&buf->services, r->service_name, first) ||
            sb_append_pg_text_elem(&buf->raw_logs, r->raw_log, first) ||
            sb_append_pg_text_elem(&buf->source_files, r->source_file, first) ||
            sb_append_pg_int64_elem(&buf->flags, (int64_t)r->flags, first)) return -1;

        const char* ip = (r->source_ip[0] == '\0' || strcmp(r->source_ip, "N/A") == 0) ? NULL : r->source_ip;
        if (sb_append_pg_text_elem(&buf->source_ips, ip, first)) {
            return -1;
        }
    }

    // end every StrBuf with }
    if (sb_append_char(&buf->event_times, '}') ||
        sb_append_char(&buf->raw_logs, '}') ||
        sb_append_char(&buf->flags, '}') ||
        sb_append_char(&buf->services, '}') ||
        sb_append_char(&buf->source_files, '}') ||
        sb_append_char(&buf->source_ips, '}')) return -1;

    // fill params
    buf->params[0] = buf->event_times.data;
    buf->params[1] = buf->ingestion_time_str;
    buf->params[2] = buf->source_ips.data;
    buf->params[3] = buf->services.data;
    buf->params[4] = buf->raw_logs.data;
    buf->params[5] = buf->source_files.data;
    buf->params[6] = buf->flags.data;

    return 0;
} // returns 0 on success, -1 on error/OOM

const char* db_batch_insert_sql(void) {
    static const char* const sql =
        /* 1. Target columns (omit log_id so Postgres identity generates it) */
        "INSERT INTO centinel.suspicious_logs ("
            "event_time, ingestion_time, source_ip, actor_user, "
            "service_name, raw_log, source_file, matched_rule_ids"
        ") "
        /* 2. SELECT expressions guarded against CHECK constraints */
        "SELECT "
            "to_timestamp(u.event_ts), "
            "to_timestamp($2::bigint), "
            "CASE WHEN u.src_ip IS NOT NULL "
                 "AND position('/' IN u.src_ip) = 0 "
                 "AND pg_input_is_valid(u.src_ip, 'inet') "
                 "THEN u.src_ip::inet ELSE NULL END, "
            "NULL, "
            "COALESCE(NULLIF(btrim(u.svc), ''), 'unknown'), "
            "left(u.raw, 2048), "
            "COALESCE(NULLIF(btrim(u.src_file), ''), 'unknown'), "
            "CASE WHEN u.flag_bits > 0 "
                 "THEN ARRAY[u.flag_bits] ELSE '{}'::bigint[] END "
        /* 3. Lockstep UNNEST ($2 skipped because it is the scalar ingestion_time) */
        "FROM unnest("
            "$1::bigint[], $3::text[], $4::text[], "
            "$5::text[], $6::text[], $7::bigint[]"
        ") AS u(event_ts, src_ip, svc, raw, src_file, flag_bits)";

    return sql;
}

#ifdef TEST_DB_BATCH

static int g_passed = 0;
static int g_failed = 0;

static void check_str(const char* name, const char* got, const char* expected) {
    if (got && expected && strcmp(got, expected) == 0) {
        printf("[PASS] %s\n", name);
        g_passed++;
    } else {
        printf("[FAIL] %s\n"
               "  got:      %s\n"
               "  expected: %s\n",
               name,
               got ? got : "(null)",
               expected ? expected : "(null)");
        g_failed++;
    }
}

int main(void) {
    static LogBatch batch;
    BatchSqlBuffers buf;

    if (db_batch_buffers_init(&buf) != 0) {
        fprintf(stderr, "[FAIL] db_batch_buffers_init failed\n");
        return 1;
    }

    /* 1. Empty batch guard */
    batch.count = 0;
    if (db_batch_serialize(&batch, 1700000100, &buf) == -1) {
        printf("[PASS] empty batch returns -1\n");
        g_passed++;
    } else {
        printf("[FAIL] empty batch did not return -1\n");
        g_failed++;
    }

    /* 2. 3-row edge-case batch */
    memset(&batch, 0, sizeof(batch));
    batch.count = 3;

    /* Row 0: normal SSH */
    batch.records[0].event_time = 1700000001;
    snprintf(batch.records[0].source_ip, sizeof(batch.records[0].source_ip),
             "%s", "192.168.1.50");
    snprintf(batch.records[0].service_name, sizeof(batch.records[0].service_name),
             "%s", "sshd");
    snprintf(batch.records[0].source_file, sizeof(batch.records[0].source_file),
             "%s", "/var/log/auth.log");
    snprintf(batch.records[0].raw_log, sizeof(batch.records[0].raw_log),
             "%s", "Failed password for root");
    batch.records[0].flags = FLAG_SSH_BF;

    /* Row 1: "N/A" IP + quotes + backslashes + control chars */
    batch.records[1].event_time = 1700000002;
    snprintf(batch.records[1].source_ip, sizeof(batch.records[1].source_ip),
             "%s", "N/A");
    snprintf(batch.records[1].service_name, sizeof(batch.records[1].service_name),
             "%s", "sudo");
    snprintf(batch.records[1].source_file, sizeof(batch.records[1].source_file),
             "%s", "/var/log/auth.log");
    snprintf(batch.records[1].raw_log, sizeof(batch.records[1].raw_log),
             "%s", "user=\"bob\" path=C:\\bin\\sh\t\r\n");
    batch.records[1].flags = FLAG_SUDO_ABUSE;

    /* Row 2: empty IP + invalid 0xFF byte */
    batch.records[2].event_time = 1700000003;
    snprintf(batch.records[2].source_ip, sizeof(batch.records[2].source_ip),
             "%s", "");
    snprintf(batch.records[2].service_name, sizeof(batch.records[2].service_name),
             "%s", "nginx");
    snprintf(batch.records[2].source_file, sizeof(batch.records[2].source_file),
             "%s", "/var/log/nginx/access.log");
    snprintf(batch.records[2].raw_log, sizeof(batch.records[2].raw_log),
             "%s", "GET /bad\xff" "probe");
    batch.records[2].flags = FLAG_WEB_ATTACK;

    if (db_batch_serialize(&batch, 1700000010, &buf) == 0) {
        printf("[PASS] 3-row serialize returns 0\n");
        g_passed++;

        check_str("params[0] (event_times)", buf.params[0],
                  "{1700000001,1700000002,1700000003}");
        check_str("params[1] (ingestion_time)", buf.params[1],
                  "1700000010");
        check_str("params[2] (source_ips)", buf.params[2],
                  "{\"192.168.1.50\",NULL,NULL}");
        check_str("params[3] (services)", buf.params[3],
                  "{\"sshd\",\"sudo\",\"nginx\"}");
        check_str("params[4] (raw_logs)", buf.params[4],
                  "{\"Failed password for root\","
                  "\"user=\\\"bob\\\" path=C:\\\\bin\\\\sh   \","
                  "\"GET /bad?probe\"}");
        check_str("params[5] (source_files)", buf.params[5],
                  "{\"/var/log/auth.log\","
                  "\"/var/log/auth.log\","
                  "\"/var/log/nginx/access.log\"}");
        check_str("params[6] (flags)", buf.params[6],
                  "{1,4,2}");
    } else {
        printf("[FAIL] 3-row serialize returned -1\n");
        g_failed++;
    }

    /* 3. Buffer reuse check (sb_reset clears prior 3-row data) */
    batch.count = 1;
    if (db_batch_serialize(&batch, 1700000099, &buf) == 0) {
        printf("[PASS] reuse serialize returns 0\n");
        g_passed++;

        check_str("reuse params[0] (event_times)", buf.params[0],
                  "{1700000001}");
        check_str("reuse params[1] (ingestion_time)", buf.params[1],
                  "1700000099");
    } else {
        printf("[FAIL] reuse serialize returned -1\n");
        g_failed++;
    }

    /* 4. Cleanup */
    db_batch_buffers_free(&buf);

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}

#endif
