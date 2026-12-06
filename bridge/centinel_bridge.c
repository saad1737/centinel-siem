#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <libpq-fe.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_BATCH 1024
#define LINE_CAP  8192
#define REQ_CAP   8192

typedef struct {
    char event_time[64];
    char source_ip[64];
    char actor_user[64];
    char service_name[64];
    char source_file[256];
    char raw_log[4096];
} ParsedRow;

static const char* g_db_url = NULL;
static int g_http_port = 8766;

/* ---------- Growable string buffer for PG array literals ---------- */
typedef struct {
    char* data;
    size_t len;
    size_t cap;
    bool oom;
} StrBuf;

static bool sb_init(StrBuf* sb, size_t cap) {
    memset(sb, 0, sizeof(*sb));
    if (cap == 0) cap = 64;
    sb->data = malloc(cap);
    if (!sb->data) {
        sb->oom = true;
        return false;
    }
    sb->data[0] = '\0';
    sb->cap = cap;
    return true;
}

static bool sb_grow(StrBuf* sb, size_t extra) {
    if (sb->oom) return false;
    if (extra > SIZE_MAX - sb->len - 1) {
        sb->oom = true;
        return false;
    }
    size_t needed = sb->len + extra + 1;
    if (needed <= sb->cap) return true;

    size_t ncap = sb->cap ? sb->cap : 64;
    while (ncap < needed) {
        if (ncap > SIZE_MAX / 2) {
            ncap = needed;
            break;
        }
        ncap *= 2;
    }
    char* p = realloc(sb->data, ncap);
    if (!p) {
        sb->oom = true;
        return false;
    }
    sb->data = p;
    sb->cap = ncap;
    return true;
}

static bool sb_putc(StrBuf* sb, char c) {
    if (!sb_grow(sb, 1)) return false;
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_puts(StrBuf* sb, const char* s) {
    if (!s) return false;
    size_t n = strlen(s);
    if (!sb_grow(sb, n)) return false;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_pg_elem(StrBuf* sb, const char* val, bool first) {
    if (!first && !sb_putc(sb, ',')) return false;
    if (!val || val[0] == '\0' || strcmp(val, "-") == 0) {
        return sb_puts(sb, "NULL");
    }
    if (!sb_putc(sb, '"')) return false;
    for (size_t i = 0; val[i] != '\0'; i++) {
        if ((val[i] == '\\' || val[i] == '"') && !sb_putc(sb, '\\')) {
            return false;
        }
        if (!sb_putc(sb, val[i])) return false;
    }
    return sb_putc(sb, '"');
}

static void sb_free(StrBuf* sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

/* ---------- PostgreSQL connection helper ---------- */
static PGconn* ensure_conn(PGconn** conn) {
    if (*conn && PQstatus(*conn) == CONNECTION_OK) {
        return *conn;
    }
    if (*conn) {
        PQfinish(*conn);
        *conn = NULL;
    }
    *conn = PQconnectdb(g_db_url);
    if (!*conn || PQstatus(*conn) != CONNECTION_OK) {
        fprintf(stderr, "[bridge] PG connect error: %s",
                *conn ? PQerrorMessage(*conn) : "out of memory\n");
        if (*conn) {
            PQfinish(*conn);
            *conn = NULL;
        }
    }
    return *conn;
}

static PGresult* exec_params_resilient(PGconn** conn, const char* sql,
                                        int nparams, const char* const* params) {
    PGconn* db = ensure_conn(conn);
    if (!db) return NULL;

    PGresult* res = PQexecParams(db, sql, nparams, NULL, params, NULL, NULL, 0);
    if (!res || (PQresultStatus(res) != PGRES_TUPLES_OK &&
                 PQresultStatus(res) != PGRES_COMMAND_OK)) {
        ConnStatusType st = PQstatus(db);
        if (st == CONNECTION_BAD) {
            if (res) PQclear(res);
            PQfinish(db);
            *conn = NULL;
            db = ensure_conn(conn);
            if (db) {
                res = PQexecParams(db, sql, nparams, NULL, params, NULL, NULL, 0);
            }
        }
    }
    return res;
}

/* ---------- Flush parsed batch to sp_process_log_batch ---------- */
static bool build_pg_array(StrBuf* sb, const ParsedRow* rows, size_t n,
                           const char* (*pick)(const ParsedRow*)) {
    if (!sb_init(sb, n * 24 + 16)) return false;
    if (!sb_putc(sb, '{')) { sb_free(sb); return false; }
    for (size_t i = 0; i < n; i++) {
        if (!sb_pg_elem(sb, pick(&rows[i]), i == 0)) {
            sb_free(sb);
            return false;
        }
    }
    if (!sb_putc(sb, '}')) { sb_free(sb); return false; }
    return true;
}

static const char* pick_time(const ParsedRow* r)    { return r->event_time; }
static const char* pick_ip(const ParsedRow* r)      { return r->source_ip; }
static const char* pick_user(const ParsedRow* r)    { return r->actor_user; }
static const char* pick_service(const ParsedRow* r) { return r->service_name; }
static const char* pick_raw(const ParsedRow* r)     { return r->raw_log; }
static const char* pick_file(const ParsedRow* r)    { return r->source_file; }

static void flush_to_db(PGconn** conn, const ParsedRow* rows, size_t n) {
    if (n == 0) return;

    StrBuf ev, ip, usr, svc, raw, sfile;
    if (!build_pg_array(&ev,    rows, n, pick_time))    return;
    if (!build_pg_array(&ip,    rows, n, pick_ip))      { sb_free(&ev); return; }
    if (!build_pg_array(&usr,   rows, n, pick_user))    { sb_free(&ev); sb_free(&ip); return; }
    if (!build_pg_array(&svc,   rows, n, pick_service)) { sb_free(&ev); sb_free(&ip); sb_free(&usr); return; }
    if (!build_pg_array(&raw,   rows, n, pick_raw))     { sb_free(&ev); sb_free(&ip); sb_free(&usr); sb_free(&svc); return; }
    if (!build_pg_array(&sfile, rows, n, pick_file))    { sb_free(&ev); sb_free(&ip); sb_free(&usr); sb_free(&svc); sb_free(&raw); return; }

    const char* params[6] = { ev.data, ip.data, usr.data, svc.data, raw.data, sfile.data };
    const char* sql =
        "call centinel.sp_process_log_batch("
        "  $1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[],"
        "  null, null, null, null, null, null"
        ")";

    PGresult* res = exec_params_resilient(conn, sql, 6, params);
    if (res && PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1) {
        fprintf(stderr,
                "[bridge -> DB] received=%s discarded=%s suspicious=%s alerts=%s soar=%s\n",
                PQgetvalue(res, 0, 0), PQgetvalue(res, 0, 1), PQgetvalue(res, 0, 2),
                PQgetvalue(res, 0, 3), PQgetvalue(res, 0, 4));
    } else {
        fprintf(stderr, "[bridge -> DB] CALL failed: %s",
                *conn ? PQerrorMessage(*conn) : "no connection\n");
    }

    if (res) PQclear(res);
    sb_free(&ev);
    sb_free(&ip);
    sb_free(&usr);
    sb_free(&svc);
    sb_free(&raw);
    sb_free(&sfile);
}

/* ---------- Trim helper & actor_user extractor ---------- */
static void trim_copy(char* dst, size_t cap, const char* src, size_t len) {
    if (cap == 0) return;
    while (len > 0 && isspace((unsigned char)*src)) {
        src++;
        len--;
    }
    while (len > 0 && isspace((unsigned char)src[len - 1])) {
        len--;
    }
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void extract_actor_user(const char* raw, char* out, size_t cap) {
    if (cap == 0) return;
    out[0] = '\0';
    if (!raw || raw[0] == '\0') return;

    const char* p = NULL;
    if ((p = strstr(raw, "Failed password for invalid user "))) {
        p += strlen("Failed password for invalid user ");
    } else if ((p = strstr(raw, "Failed password for user "))) {
        p += strlen("Failed password for user ");
    } else if ((p = strstr(raw, "Failed password for "))) {
        p += strlen("Failed password for ");
    } else if ((p = strstr(raw, "Invalid user "))) {
        p += strlen("Invalid user ");
    } else if ((p = strstr(raw, "USER="))) {
        p += strlen("USER=");
    }
    if (!p) return;

    size_t i = 0;
    while (p[i] != '\0' && !isspace((unsigned char)p[i]) &&
           p[i] != ';' && i + 1 < cap) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
}

/* Parse a data row from cweb_engine's batch_flush() table */
static bool parse_batch_row(const char* line, ParsedRow* row) {
    if (!line || !isdigit((unsigned char)line[0])) return false;

    const char* cols[7];
    size_t lens[7];
    const char* cur = line;
    for (int i = 0; i < 6; i++) {
        const char* bar = strchr(cur, '|');
        if (!bar) return false;
        cols[i] = cur;
        lens[i] = (size_t)(bar - cur);
        cur = bar + 1;
    }
    cols[6] = cur;
    lens[6] = strlen(cur);

    memset(row, 0, sizeof(*row));
    trim_copy(row->event_time,   sizeof(row->event_time),   cols[1], lens[1]);
    trim_copy(row->source_ip,    sizeof(row->source_ip),    cols[3], lens[3]);
    trim_copy(row->service_name, sizeof(row->service_name), cols[4], lens[4]);
    trim_copy(row->source_file,  sizeof(row->source_file),  cols[5], lens[5]);
    trim_copy(row->raw_log,      sizeof(row->raw_log),      cols[6], lens[6]);
    extract_actor_user(row->raw_log, row->actor_user, sizeof(row->actor_user));
    return row->raw_log[0] != '\0';
}

/* ---------- HTTP helpers (PostgreSQL -> frontend) ---------- */
static bool write_all(int fd, const char* buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        off += (size_t)w;
    }
    return true;
}

static void send_http(int fd, int code, const char* status, const char* body) {
    size_t blen = body ? strlen(body) : 0;
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: application/json\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        code, status, blen);
    if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) return;
    if (!write_all(fd, hdr, (size_t)hlen)) return;
    if (blen > 0) (void)write_all(fd, body, blen);
}

static bool is_valid_alert_status(const char* s) {
    return strcmp(s, "open") == 0 ||
           strcmp(s, "investigating") == 0 ||
           strcmp(s, "resolved") == 0 ||
           strcmp(s, "dismissed") == 0;
}

static void url_decode_inplace(char* s) {
    size_t r = 0, w = 0;
    while (s[r] != '\0') {
        if (s[r] == '%' && isxdigit((unsigned char)s[r + 1]) &&
            isxdigit((unsigned char)s[r + 2])) {
            char hex[3] = { s[r + 1], s[r + 2], '\0' };
            s[w++] = (char)strtol(hex, NULL, 16);
            r += 3;
        } else if (s[r] == '+') {
            s[w++] = ' ';
            r++;
        } else {
            s[w++] = s[r++];
        }
    }
    s[w] = '\0';
}

static void send_json_query(int fd, PGconn** conn, const char* sql,
                            int nparams, const char* const* params) {
    PGresult* res = exec_params_resilient(conn, sql, nparams, params);
    if (res && PQresultStatus(res) == PGRES_TUPLES_OK &&
        PQntuples(res) > 0 && !PQgetisnull(res, 0, 0)) {
        send_http(fd, 200, "OK", PQgetvalue(res, 0, 0));
    } else {
        fprintf(stderr, "[bridge API] query error: %s",
                *conn ? PQerrorMessage(*conn) : "db_down\n");
        send_http(fd, 500, "Internal Server Error", "{\"error\":\"query_failed\"}");
    }
    if (res) PQclear(res);
}

static void handle_client(int fd, PGconn** conn) {
    char req[REQ_CAP];
    size_t total = 0;

    while (total + 1 < sizeof(req)) {
        ssize_t n = read(fd, req + total, sizeof(req) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (n == 0) break;
        total += (size_t)n;
        req[total] = '\0';
        if (strstr(req, "\r\n\r\n") || strstr(req, "\n\n")) break;
    }
    if (total == 0) return;

    char method[16] = {0}, target[1024] = {0};
    if (sscanf(req, "%15s %1023s", method, target) != 2) {
        send_http(fd, 400, "Bad Request", "{\"error\":\"bad_request\"}");
        return;
    }

    if (strcmp(method, "OPTIONS") == 0) {
        send_http(fd, 204, "No Content", "");
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/api/stats") == 0) {
        const char* sql =
            "select json_build_object("
            "  'suspicious_logs', (select count(*) from centinel.suspicious_logs),"
            "  'active_alerts',   (select count(*) from centinel.security_alerts where alert_status in ('open','investigating')),"
            "  'total_alerts',    (select count(*) from centinel.security_alerts),"
            "  'active_bans',     (select count(*) from centinel.soar_remediation_ledger where decision = 'ban'),"
            "  'active_locks',    (select count(*) from centinel.soar_remediation_ledger where decision = 'lock')"
            ")::text";
        send_json_query(fd, conn, sql, 0, NULL);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/api/alerts") == 0) {
        const char* sql =
            "select coalesce(json_agg(row_to_json(t)), '[]'::json)::text from ("
            "  select a.alert_id, a.rule_id, r.rule_name, r.severity, a.entity_type,"
            "         a.entity_value, a.hit_count, a.alert_status, a.created_at, a.last_seen,"
            "         case when a.entity_type = 'ip' then a.entity_value else null end as source_ip,"
            "         case when a.entity_type = 'user' then a.entity_value else null end as actor_user"
            "  from centinel.security_alerts a"
            "  join centinel.correlation_rules r on r.rule_id = a.rule_id"
            "  order by a.alert_id desc limit 100"
            ") t";
        send_json_query(fd, conn, sql, 0, NULL);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/api/soar") == 0) {
        const char* sql =
            "select coalesce(json_agg(row_to_json(t)), '[]'::json)::text from ("
            "  select ledger_id, alert_id, target_type, coalesce(host(target_ip), target_user) as target, host(target_ip) as target_ip,"
            "         target_user, decision, reason, created_at"
            "  from centinel.soar_remediation_ledger"
            "  order by ledger_id desc limit 100"
            ") t";
        send_json_query(fd, conn, sql, 0, NULL);
        return;
    }

    long long alert_id = 0;
    int consumed = 0;
    if (strcmp(method, "GET") == 0 &&
        sscanf(target, "/api/alerts/%lld/logs%n", &alert_id, &consumed) == 1 &&
        alert_id > 0 && target[consumed] == '\0') {
        char id_str[32];
        snprintf(id_str, sizeof(id_str), "%lld", alert_id);
        const char* p[1] = { id_str };
        const char* sql =
            "select coalesce(json_agg(row_to_json(t)), '[]'::json)::text from ("
            "  select l.event_time, l.service_name, host(l.source_ip) as source_ip,"
            "         l.actor_user, l.raw_log"
            "  from centinel.suspicious_logs l"
            "  join centinel.security_alerts a on a.alert_id = $1::bigint"
            "  where coalesce(a.rule_id = any(l.matched_rule_ids), false)"
            "    and ((a.entity_type = 'ip' and host(l.source_ip) = a.entity_value)"
            "      or (a.entity_type = 'user' and l.actor_user = a.entity_value)"
            "      or (a.entity_type = 'service' and l.service_name = a.entity_value))"
            "  order by l.event_time desc limit 50"
            ") t";
        send_json_query(fd, conn, sql, 1, p);
        return;
    }

    char status_val[32] = {0};
    if (strcmp(method, "POST") == 0 &&
        sscanf(target, "/api/alerts/%lld/status?s=%31[^& ]", &alert_id, status_val) == 2 &&
        alert_id > 0) {
        url_decode_inplace(status_val);
        if (!is_valid_alert_status(status_val)) {
            send_http(fd, 400, "Bad Request", "{\"error\":\"invalid_status\"}");
            return;
        }
        char id_str[32];
        snprintf(id_str, sizeof(id_str), "%lld", alert_id);
        const char* p[2] = { status_val, id_str };
        const char* sql =
            "with u as ("
            "  update centinel.security_alerts set alert_status = $1 where alert_id = $2::bigint returning alert_id"
            ") select json_build_object('ok', exists(select 1 from u))::text";
        send_json_query(fd, conn, sql, 2, p);
        return;
    }

    send_http(fd, 404, "Not Found", "{\"error\":\"not_found\"}");
}

static void* http_thread_main(void* arg) {
    (void)arg;
    PGconn* api_conn = NULL;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("[bridge] HTTP socket failed");
        return NULL;
    }

    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)g_http_port);

    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(srv, 32) < 0) {
        perror("[bridge] HTTP bind/listen failed");
        close(srv);
        return NULL;
    }
    fprintf(stderr, "[bridge] API listening on http://127.0.0.1:%d\n", g_http_port);

    for (;;) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            continue;
        }
        handle_client(cfd, &api_conn);
        close(cfd);
    }
    if (api_conn) PQfinish(api_conn);
    close(srv);
    return NULL;
}

/* ---------- Main: read cweb_engine stdout & flush batches to PG ---------- */
int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 2 && argv[1][0] != '\0') {
        int p = atoi(argv[1]);
        if (p > 0 && p <= 65535) g_http_port = p;
    }

    g_db_url = getenv("DATABASE_URL");
    if (!g_db_url || !g_db_url[0]) {
        g_db_url = "postgresql://postgres:postgres@127.0.0.1:5433/centinel_test";
    }

    pthread_t tid;
    if (pthread_create(&tid, NULL, http_thread_main, NULL) != 0) {
        perror("[bridge] pthread_create failed");
        return 1;
    }
    pthread_detach(tid);

    PGconn* ingest_conn = NULL;
    ParsedRow batch[MAX_BATCH];
    size_t count = 0, expected = 0;

    char line[LINE_CAP];
    while (fgets(line, sizeof(line), stdin)) {
        fputs(line, stdout);
        fflush(stdout);

        if (strstr(line, "=== Suspicious_logs Batch")) {
            if (count > 0) {
                flush_to_db(&ingest_conn, batch, count);
                count = 0;
            }
            const char* c = strstr(line, "Count:");
            expected = c ? (size_t)strtoul(c + 6, NULL, 10) : 0;
            continue;
        }

        if (expected > 0 && count < MAX_BATCH && parse_batch_row(line, &batch[count])) {
            count++;
            if (count >= expected) {
                flush_to_db(&ingest_conn, batch, count);
                count = 0;
                expected = 0;
            }
        }
    }

    if (count > 0) {
        flush_to_db(&ingest_conn, batch, count);
    }
    if (ingest_conn) PQfinish(ingest_conn);
    return 0;
}