#ifndef ENGINE_H
#define ENGINE_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <getopt.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/param.h>
#include <cweb.h>

#define ENGINE_DEFAULT_PORT 8765
#define MAX_BATCH_CAPACITY 4096 // a batch can only have maximum of 4096 logs
#define DEFAULT_BATCH_THRESHOLD 2048
#define MAX_FRAME_RECORDS 256
#define MAX_IP_LEN 64
#define MAX_SERVICE_LEN 64
#define MAX_FILE_NAME_LEN 128
#define MAX_RAW_LOG_LEN 1024
#define MAX_AGE_SEC 5
#define DEFAULT_KEYWORDS_PATH "keywords.txt"
#define DEFAULT_DB_CONNS_PER_CORE 4

typedef struct {
    int port;
    size_t batch_threshold;
    const char* keywords_path;
    const char* db_url;
    int db_conns;
    bool debug; // debug mode
} EngineConfig; // for command line parsing

typedef struct {
    time_t event_time; // time of the event
    time_t ingestion_time; // time of ingestion into db
    char source_ip[MAX_IP_LEN]; // potential ip of the attacker
    char service_name[MAX_SERVICE_LEN]; // E.g: ssh, nginx etc
    char source_file[MAX_FILE_NAME_LEN]; // name of the log file the log taken from
    char raw_log[MAX_RAW_LOG_LEN]; // the raw log test as it is
    uint32_t flags; // to serialize matched_rule_ids
} LogRecord; // data structure directly insertable into the database table suspicious_logs

typedef struct {
    LogRecord records[MAX_BATCH_CAPACITY];
    size_t count;
    size_t threshold;
    time_t first_added_at;
    uint64_t batch_seq;
    bool flush_in_progress;
    size_t flushed_count;
    time_t flush_started_at;
} LogBatch;

typedef enum{
    FLAG_NONE = 0,
    FLAG_SSH_BF = 1 << 0,       //brute force of ssh
    FLAG_WEB_ATTACK = 1 << 1,   //self explanatory
    FLAG_SUDO_ABUSE = 1 << 2,   //priviledge escalation attempts and other sudo abuse like rm rf etc
    FLAG_GENERIC    = 1 << 3,   //others that we might not define rn
    FLAG_KEYWORD_HIT = 1 << 4
} LogFlag;

typedef struct { char* data; size_t len; size_t cap; } StrBuf; // growable reusable buffer for DB ingestion

typedef struct {
    StrBuf event_times;
    StrBuf source_ips;
    StrBuf services;
    StrBuf raw_logs;
    StrBuf source_files;
    StrBuf flags;

    char ingestion_time_str[32];
    const char* params[7];
} BatchSqlBuffers;

// for log_parser.c
int parse_ndjson_line(const char* line, time_t ingestion_time, LogRecord* out_record);
typedef void (*LogRecordCallback)(const LogRecord* rec, void* user_data); // batch intake function
uint32_t parse_ndjson_frame(char* payload, size_t payload_len, LogRecordCallback on_record, void* user_data);

// extraction_helpers.c
int extract_service_name(const char* raw_log, const char* source_file, char* out_service, size_t out_cap);
int extract_source_ip(const char* raw_log, char* out_ip, size_t out_cap);

// for batch.c
void batch_init(LogBatch* b, size_t threshold);
int batch_push(LogBatch* b, const LogRecord* rec); // o = pushed -1 = full/error
void batch_flush(LogBatch* b);
// void batch_check_age(LogBatch* b, time_t now);
void batch_reset(LogBatch* b);
bool batch_should_flush(const LogBatch* b, time_t now, bool force);
void batch_consume_flushed(LogBatch* b);

// for flag_engine.c
int flag_engine_init(const char* keywords_path);
uint32_t flag_evaluate_record(const LogRecord* rec);
void flag_engine_destroy();

// for serve_ui.c
HandlerState serve_index_handler(CwebContext* ctx);
HandlerState serve_login_handler(CwebContext* ctx);
HandlerState serve_register_handler(CwebContext* ctx);

// for db_batch.c
// Strbuf functions
int sb_init(StrBuf* sb, size_t initial_cap); // returns 0 on success, -1 on error
void sb_reset(StrBuf* sb);
void sb_free(StrBuf* sb);
int sb_ensure(StrBuf* sb, size_t extra_bytes);
int sb_append_char(StrBuf* sb, char ch);
int sb_append_str(StrBuf* sb, const char* str);

// BatchSQLBuffers functions
int db_batch_buffers_init(BatchSqlBuffers* buf);
void db_batch_buffers_free(BatchSqlBuffers* buf);
int db_batch_serialize(const LogBatch* batch, time_t batch_ingest_ts, BatchSqlBuffers* buf); // returns 0 on success, -1 on error/OOM
const char* db_batch_insert_sql(void);

#endif
