#include "engine.h"
#include "auth.h"
#include "live_logs.h"
#include "../centinel_ai/context.h"

static EngineConfig config = {
    .port = ENGINE_DEFAULT_PORT,
    .batch_threshold = DEFAULT_BATCH_THRESHOLD,
    .keywords_path = DEFAULT_KEYWORDS_PATH,      //location of keywords file
    .db_url = NULL,
    .db_conns = DEFAULT_DB_CONNS_PER_CORE,
    .debug = false
};

static LogBatch worker_batch;
static BatchSqlBuffers worker_sql_buf;

// server health check
HandlerState get_health_handler(CwebContext* ctx) {
    send_json(ctx, 200, "{\"status\":\"ok\"}");
    return DB_DONE;
}

static void on_parsed_record(const LogRecord* rec, void* user_data) {
    uint32_t flag = flag_evaluate_record(rec);
    if (flag == FLAG_NONE) {
        return;
    }

    LogRecord flagged = *rec;
    flagged.flags = flag;
    live_flag(rec, flag);

    if (config.debug) {
        printf("[FLAGGED] %s\n", rec->raw_log);
        fflush(stdout);
    }

    if (batch_push((LogBatch*) user_data, &flagged) == -1) fprintf(stderr, "Batch push failed for %s\n", rec->raw_log);
}

// log ingestion handler
HandlerState ws_ingest_handler(CwebContext* ctx) { // main batch flushing happens here now
    // websockets check
    if (!ctx->is_websocket) { // upgrade from HTTP to WS first
        upgrade_to_websocket(ctx);
        if (ctx->is_websocket) live_event(LIVE_CONNECTED, 0);
        if (ctx->is_websocket)
            printf("[Worker %d] WebSocket client upgraded\n", getpid());
        fflush(stdout);
        ctx->handler_step = 0;
        return DB_DONE;
    }

    // handle websocket communication when it is 100% ensured that the connection is properly upgraded
    if (ctx->is_websocket) {
        switch (ctx->handler_step) {
            case 0: {
                bool force_flush = false;
                bool is_control = false;

                if ((!ctx->ws_payload || ctx->ws_payload_len == 0) || (strcmp(ctx->ws_payload, "HEARTBEAT") == 0)) is_control = true;
                else if (strcmp(ctx->ws_payload, "FLUSH") == 0) { is_control = true; force_flush = true; }

                // data-frame headroom guard
                if (!is_control && worker_batch.flush_in_progress && worker_batch.count > MAX_BATCH_CAPACITY - MAX_FRAME_RECORDS) {
                    ctx->handler_step = 0;
                    send_ws_text(ctx, "BUSY"); 
                    return DB_DONE;
                }

                // in-flight FLUSH guard
                if (force_flush && worker_batch.flush_in_progress) {
                    ctx->handler_step = 0;
                    send_ws_text(ctx, "BUSY"); 
                    return DB_DONE;
                }

                if (!is_control) { // parse NDJSON if the frame is not a control frame
                    // parse the frame into LogRecord then show on screen
                    uint32_t parsed_log_count = parse_ndjson_frame(ctx->ws_payload, ctx->ws_payload_len, on_parsed_record, &worker_batch);
                    live_event(LIVE_INGEST, parsed_log_count);
                    if (config.debug) {
                        printf("%u logs parsed\n", parsed_log_count);
                        fflush(stdout);
                    }
                }

                // check whether to flush
                time_t now = time(NULL);
                if (!worker_batch.flush_in_progress && batch_should_flush(&worker_batch, now, force_flush)) {
                    live_event(LIVE_BATCH, worker_batch.count);
                    if (!config.db_url) { // no database fallback
                        live_event(LIVE_DISCARD, worker_batch.count);
                        if (config.debug)
                            batch_flush(&worker_batch);
                        else
                            batch_reset(&worker_batch);

                        send_ws_text(ctx, "ACK");
                        return DB_DONE;
                    }

                    if (db_batch_serialize(&worker_batch, now, &worker_sql_buf)) {
                        live_event(LIVE_DB_ERROR, worker_batch.count);
                        fprintf(stderr, "Database batch serialization error\n");
                        send_ws_text(ctx, "ACK");
                        return DB_DONE;
                    }
    
                    worker_batch.flushed_count = worker_batch.count; 
                    worker_batch.flush_in_progress = true;
    
                    // INSERT
                    if (db_query(ctx, db_batch_insert_sql(), 7, worker_sql_buf.params)) {
                        if (queue_db_request(ctx)) {
                            live_event(LIVE_DB_ERROR, worker_batch.flushed_count);
                            fprintf(stderr, "Database queue full\n");
                            worker_batch.flush_in_progress = false; 
                            worker_batch.flushed_count = 0;
                            send_ws_text(ctx, "ACK"); 
                            return DB_DONE;
                        }
                        else {
                            ctx->handler_step = 2; // to retry the db insert without any serialization and parsing
                            return DB_QUEUED;
                        }
                    }
    
                    ctx->handler_step = 1;
                    return DB_WAIT;
                }

                // no flushing needed
                ctx->handler_step = 0;
                send_ws_text(ctx, "ACK");
                return DB_DONE;
            }
            case 1: { // postgres responded
                if (ctx->db_result && PQresultStatus(ctx->db_result) == PGRES_COMMAND_OK) {
                    live_event(LIVE_FLUSH, strtoull(PQcmdTuples(ctx->db_result), NULL, 10));
                    if (config.debug) {
                        printf("[Worker %d] DB flushed seq=%llu rows=%s\n", getpid(), (unsigned long long)(worker_batch.batch_seq + 1), PQcmdTuples(ctx->db_result));
                        fflush(stdout);
                    }
                }
                else {
                    live_event(LIVE_DB_ERROR, worker_batch.flushed_count);
                    fprintf(stderr, "[Worker %d] DB batch insert failed: %s\n", getpid(), ctx->db_result ? PQresultErrorMessage(ctx->db_result) : "NULL result");
                }

                batch_consume_flushed(&worker_batch);
                ctx->handler_step = 0; // critical reset
                send_ws_text(ctx, "ACK");
                return DB_DONE;
            }
            case 2: {
                // INSERT
                if (db_query(ctx, db_batch_insert_sql(), 7, worker_sql_buf.params)) { // retrying the db insert
                    if (queue_db_request(ctx)) {
                        live_event(LIVE_DB_ERROR, worker_batch.flushed_count);
                        fprintf(stderr, "Database queue full\n");
                        worker_batch.flush_in_progress = false; 
                        worker_batch.flushed_count = 0;
                        ctx->handler_step = 0; // critical
                        send_ws_text(ctx, "ACK"); 
                        return DB_DONE;
                    }
                    else {
                        ctx->handler_step = 2; // to retry the db insert without any serialization and parsing
                        return DB_QUEUED;
                    }
                }

                ctx->handler_step = 1;
                return DB_WAIT;
            }
        }
    }

    return DB_DONE; // just so LSP shuts up about it
}

void print_usage(const char *prog_name) {
    printf("Centinel SIEM Engine\n");
    printf("Usage: %s [OPTIONS]\n\n", prog_name);
    printf("Options:\n");
    printf("  -p, --port <port>         SIEM server port (default: 8765)\n");
    printf("  -b, --batch <batchSize>   Batch size for ingestion\n");
    printf("  -k, --keywords <path>     Keywords file path (default: keywords.txt)\n");
    printf("  -d, --db <conninfo>       PostgreSQL connection string (or CENTINEL_DB_URL env)\n");
    printf("  -c, --db-conns <n>        PostgreSQL connections per CPU core (default: 4)\n");
    printf("  -a, --ai                  Enable the local Gemini assistant\n");
    printf("  -t, --debug-true          Turns debug mode on printing information on the terminal\n");
    printf("  -h, --help                Display this manual\n\n");
}

int main(int argc, char** argv) {
    bool ai_enabled = false;
    // options for cli parsing
    static struct option long_options[] = {
        {"port", 1, 0, 'p'},
        {"batch", 1, 0, 'b'},
        {"keywords", 1, 0, 'k'},
        {"db", 1, 0, 'd'},
        {"db-conns", 1, 0, 'c'},
        {"help", 0, 0, 'h'},
        {"ai", 0, 0, 'a'},
        {"debug-true", 0, 0, 't'},
        {0, 0, 0, 0}
    };

    int opt;
    char end;
    char* endptr = &end;
    *endptr = '\0';
    while ((opt = getopt_long(argc, argv, "p:b:k:d:c:hta", long_options, NULL)) != -1) {
        switch (opt) {
            case 'p': {
                if (!optarg || optarg[0] == '\0' || optarg[0] == '-') {
                    fprintf(stderr, "Error: Invalid value for options\n");
                    return EXIT_FAILURE;
                }
                
                unsigned long p = strtoul(optarg, &endptr, 10);
                if (*endptr != '\0') {
                    fprintf(stderr, "Error: Invalid value for options\n");
                    return EXIT_FAILURE;
                }
                if (p == 0 || p > 65535) {
                    fprintf(stderr, "Error: Invalid port number: %s\n", optarg);
                    return EXIT_FAILURE;
                }
                config.port = (int)p;
                break;
            }
            case 'b': {
                if (!optarg || optarg[0] == '\0' || optarg[0] == '-') {
                    fprintf(stderr, "Error: Invalid value for options\n");
                    return EXIT_FAILURE;
                }
                
                size_t b = (size_t)strtoul(optarg, &endptr, 10);
                if (*endptr != '\0') {
                    fprintf(stderr, "Error: Invalid value for options\n");
                    return EXIT_FAILURE;
                }
                if (b >= 1 && b <= MAX_BATCH_CAPACITY - MAX_FRAME_RECORDS) {
                    config.batch_threshold = b;
                }
                else {
                    fprintf(stderr, "Error: Invalid batch size number: %s\n", optarg);
                    return EXIT_FAILURE;
                }
                break;
            }

            //for keywords
            case 'k': {
                if (!optarg || optarg[0] == '\0' || optarg[0] == '-') {
                    fprintf(stderr, "Error: Invalid keywords file path\n");
                    return EXIT_FAILURE;
                }
                config.keywords_path = optarg;
                break;
            }
            case 'd': {
                if (!optarg || optarg[0] == '\0') {
                    fprintf(stderr, "Error: Invalid database connection string\n");
                    return EXIT_FAILURE;
                }
                config.db_url = optarg;
                break;
            }
            case 'c': {
                if (!optarg || optarg[0] == '\0' || optarg[0] == '-') {
                    fprintf(stderr, "Error: Invalid db-conns value\n");
                    return EXIT_FAILURE;
                }
                unsigned long c = strtoul(optarg, &endptr, 10);
                if (*endptr != '\0' || c == 0 || c > 128) {
                    fprintf(stderr, "Error: Invalid db-conns number: %s\n", optarg);
                    return EXIT_FAILURE;
                }
                config.db_conns = (int)c;
                break;
            }
            case 'h': 
                print_usage(argv[0]);
                return EXIT_SUCCESS;
            case 'a': ai_enabled = true; break;
            case 't':
                config.debug = true;
                break;
            default:
                fprintf(stderr, "Error parsing the cmd line\n");
                return EXIT_FAILURE;
        }
    }

    if (!config.db_url) {
        const char* env_db = getenv("CENTINEL_DB_URL");
        if (env_db && env_db[0] != '\0') {
            config.db_url = env_db;
        }
    }

    // initialize libsodium before workers fork/chroot/seccomp
    if (sodium_init() < 0) {
        fprintf(stderr, "Error: libsodium initialization failed\n");
        return EXIT_FAILURE;
    }

    // initialize the worker_batch
    batch_init(&worker_batch, config.batch_threshold);
    // initialize the worker sql buffer
    if (db_batch_buffers_init(&worker_sql_buf) != 0) {
        fprintf(stderr, "Error: SQL buffer batch initialization failed\n");
        return EXIT_FAILURE;
    }

    // load keywords hash table & compile PCRE2 JIT rules before forking/sandboxing
    if (flag_engine_init(config.keywords_path) != 0) {
        return EXIT_FAILURE;
    }

    if (live_logs_init() != 0) return EXIT_FAILURE;

    // insert auth middleware
    insert_middleware(GET, "/api/logs", auth_middleware);
    insert_middleware(GET, "/api/stats", auth_middleware);
    insert_middleware(POST, "/auth", auth_middleware);
    
    // insert all endpoints with their handlers
    insert_route(GET, "/health", get_health_handler);
    insert_route(GET, "/api/logs", live_logs_handler);
    insert_route(GET, "/api/stats", live_stats_handler);
    insert_route(GET, "/ws/ingest", ws_ingest_handler);

    // insert frontend
    insert_route(GET, "/", serve_index_handler);
    insert_route(GET, "/login", serve_login_handler);
    insert_route(GET, "/register", serve_register_handler);

    // insert login and registration endpoints
    insert_route(POST, "/login", login_handler);
    insert_route(POST, "/register", register_handler);

    tzset(); // ensures workers keep the local timezone when formatting timestamps inside the chroot jail
    int db_conns = config.db_url ? config.db_conns : 0;
    pid_t ai = ai_enabled ? ai_start(config.port, config.db_url) : -1;
    int ret = cweb_run_server(config.port, config.db_url, db_conns);
    if (ai > 0) ai_stop(ai);
    flag_engine_destroy();
    db_batch_buffers_free(&worker_sql_buf);
    return ret;
}