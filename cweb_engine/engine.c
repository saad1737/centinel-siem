#include "engine.h"
#include "auth.h"
#include <cweb.h>

static EngineConfig config = {
    .port = ENGINE_DEFAULT_PORT,
    .batch_threshold = DEFAULT_BATCH_THRESHOLD,
    .keywords_path = DEFAULT_KEYWORDS_PATH,      //location of keywords file
    .db_url = NULL,
    .db_conns = DEFAULT_DB_CONNS_PER_CORE
};

static LogBatch worker_batch;

// server health check
HandlerState get_health_handler(CwebContext* ctx) {
    send_json(ctx, 200, "{\"status\":\"ok\"}");
    return DB_DONE;
}

// test
// static void on_parsed_record(const LogRecord* rec, void* user_data) {
//     //only pushing if its flagged

//     uint32_t flag = flag_evaluate_record(rec);
//     if(flag == FLAG_NONE)
//     {
//         return;
//     }

//     batch_push((LogBatch*)user_data, rec);
// }


//for test printing. Prints out the flagged log

static void on_parsed_record(const LogRecord* rec, void* user_data) {
    uint32_t flag = flag_evaluate_record(rec);
    if (flag == FLAG_NONE) {
        return;
    }

    printf("[FLAGGED] %s\n", rec->raw_log);
    fflush(stdout);

    batch_push((LogBatch*)user_data, rec);
}

// log ingestion handler
HandlerState ws_ingest_handler(CwebContext* ctx) {
    // websockets check
    if (!ctx->is_websocket) { // upgrade from HTTP to WS first
        upgrade_to_websocket(ctx);
        if (ctx->is_websocket)
            printf("[Worker %d] WebSocket client upgraded\n", getpid());
        fflush(stdout);
        return DB_DONE;
    }

    // handle websocket communication when it is 100% ensured that the connection is properly upgraded
    if (ctx->is_websocket) {
        // error guard
        if (!ctx->ws_payload || ctx->ws_payload_len == 0) { // no frame received
            send_ws_text(ctx, "ACK");
            return DB_DONE;
        }
    
        // parse the frame into LogRecord then show on screen
        uint32_t parsed_log_count = parse_ndjson_frame(ctx->ws_payload, ctx->ws_payload_len, on_parsed_record, &worker_batch);
        batch_check_age(&worker_batch, time(NULL)); // 5 sec flush heartbeat preventing slow ingestion
        printf("%u logs parsed\n", parsed_log_count);
        fflush(stdout);
    
        send_ws_text(ctx, "ACK"); // sending acknowledgement of the received frame (prevent a 0 byte send from CWEB)
        return DB_DONE;
    }

    return 0; // just so LSP shuts up about it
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
    printf("  -h, --help                Display this manual\n\n");
}

int main(int argc, char** argv) {
    // options for cli parsing
    static struct option long_options[] = {
        {"port", 1, 0, 'p'},
        {"batch", 1, 0, 'b'},
        {"keywords", 1, 0, 'k'},
        {"db", 1, 0, 'd'},
        {"db-conns", 1, 0, 'c'},
        {"help", 0, 0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    char end;
    char* endptr = &end;
    *endptr = '\0';
    while ((opt = getopt_long(argc, argv, "p:b:k:d:c:h", long_options, NULL)) != -1) {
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
                if (b >= 1 && b <= MAX_BATCH_CAPACITY) {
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

    // load keywords hash table & compile PCRE2 JIT rules before forking/sandboxing
    if (flag_engine_init(config.keywords_path) != 0) {
        return EXIT_FAILURE;
    }

    // insert auth middleware
    insert_middleware(POST, "/auth", auth_middleware);
    
    // insert all endpoints with their handlers
    insert_route(GET, "/health", get_health_handler);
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
    int ret = cweb_run_server(config.port, config.db_url, db_conns);
    flag_engine_destroy();
    return ret;
}