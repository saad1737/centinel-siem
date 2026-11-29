#include "engine.h"

int parse_ndjson_line(const char* line, time_t ingestion_time, LogRecord* out_record) {
    if (!line || !out_record) return -1; // invalid arguments

    // zero out the log record
    memset(out_record, 0, sizeof(LogRecord));

    // extract timestamp
    long long ts;
    if (json_extract_int(line, "ts", &ts) == -1 || ts < 0) {
        fprintf(stderr, "NDJSON timestamp extraction failed\n");
        return -1;
    }

    // extract file name
    if (json_extract_str(line, "file", out_record->source_file, sizeof(out_record->source_file)) == -1) {
        fprintf(stderr, "NDJSON file name extraction failed\n");
        return -1;
    }

    // extract the raw log
    if (json_extract_str(line, "msg", out_record->raw_log, sizeof(out_record->raw_log)) == -1) {
        fprintf(stderr, "NDJSON raw log extraction failed\n");
        return -1;
    }

    // unescape the strings for safety
    json_unescape_string(out_record->source_file);
    json_unescape_string(out_record->raw_log);

    // assign the times
    out_record->event_time = (time_t)ts;
    out_record->ingestion_time = ingestion_time;

    // extract source_ip and service name
    extract_source_ip(out_record->raw_log, out_record->source_ip, sizeof(out_record->source_ip));
    extract_service_name(out_record->raw_log, out_record->source_file, out_record->service_name, sizeof(out_record->service_name));

    return 0;
}

uint32_t parse_ndjson_frame(char* payload, size_t payload_len, LogRecordCallback on_record, void* user_data) {
    if (!payload || !on_record || payload_len == 0) return 0; // invalid arguments

    // take the ingestion time
    time_t now = time(NULL); // calling once per frame instead of per chunk

    // iterate and parse the log lines
    uint32_t parsed_count = 0;
    char* head = payload;
    const char* end = payload + payload_len; // the end of the payload
    while (head < end) {
        // increment the head to the actual starting of the log (skip whitespaces, empty newlines, carriage returns and tabs)
        while (head < end && (*head == ' ' || *head == '\r' || *head == '\n' || *head == '\t')) head++;
        if (head >= end) break;

        // compute remaining bytes to scan
        size_t remaining = (size_t)(end - head);
        // scan for newlinw (complete log)
        char* nl = memchr(head, '\n', remaining);
        char* line_end = nl ? nl : (char*)end;
        char* next_head = nl ? (nl + 1) : (char*)end;
        // strip optional carriage return
        if (line_end > head && line_end[-1] == '\r') line_end[-1] = '\0';
        // replace \n with \0 (helps in string operations)
        if (nl) *nl = '\0'; // CWEB auto null terminates at payload[payload_len]

        // parse it
        LogRecord out_record;
        if (*head != '\0') {
            int res = parse_ndjson_line(head, now, &out_record);
            if (res == -1) {
                // skip the bad line
                head = next_head;
                continue;
            }

            on_record(&out_record, user_data);
            parsed_count++;
        }

        head = next_head;
    }

    return parsed_count;
}