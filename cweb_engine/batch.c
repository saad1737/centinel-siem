#include "engine.h"

void batch_init(LogBatch* b, size_t threshold) {
    if (!b || (threshold < 1 || threshold > MAX_BATCH_CAPACITY - MAX_FRAME_RECORDS)) return; // invalid arguments

    b->count = 0;
    b->threshold = threshold;
    b->first_added_at = 0;
    b->batch_seq = 0;
    b->flush_in_progress = false;
    b->flushed_count = 0;
    b->flush_started_at = 0;
}

int batch_push(LogBatch* b, const LogRecord* rec) {
    if (!b || !rec) return -1; // invalid arguments

    if (b->count >= MAX_BATCH_CAPACITY) return -1; // ws_ingest_handler handles flushing now
    if (b->count == 0) {
        b->first_added_at = rec->ingestion_time;
        if (b->first_added_at == 0) b->first_added_at = time(NULL); // fallback
    }
    b->records[b->count++] = *rec;
    return 0;
}

static void format_timestamp_local(time_t ts, char* buf, size_t cap) {
    if (!buf || cap == 0) return;
    struct tm tm_local;
    if (localtime_r(&ts, &tm_local) != NULL &&
        strftime(buf, cap, "%Y-%m-%d %H:%M:%S", &tm_local) > 0) {
        return;
    }
    snprintf(buf, cap, "%s", "1970-01-01 00:00:00");
}

static void sanitize_raw_log_preview(const char* raw_log, char* out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    if (!raw_log) {
        out[0] = '\0';
        return;
    }

    const size_t max_preview = 96;
    size_t limit = out_cap - 1;
    if (limit > max_preview) limit = max_preview;

    size_t j = 0;
    bool truncated = false;
    for (size_t i = 0; raw_log[i] != '\0'; i++) {
        if (j >= limit) {
            truncated = true;
            break;
        }
        unsigned char uc = (unsigned char)raw_log[i];
        if (iscntrl(uc)) {
            out[j++] = ' ';
        } 
        else {
            out[j++] = (char)uc;
        }
    }

    if (truncated && out_cap >= 4) {
        size_t suffix_len = 3;
        size_t pos = (j > suffix_len) ? (j - suffix_len) : 0;
        if (pos + suffix_len < out_cap) {
            memcpy(&out[pos], "...", suffix_len);
            j = pos + suffix_len;
        }
    }

    out[j] = '\0';
}

static void batch_print_debug(LogBatch* b) { // only for testing
    printf("\n=== Suspicious_logs Batch | Worker PID: %ld | Seq: %llu | Count: %zu | Threshold: %zu ===\n",
           (long)getpid(), (unsigned long long)b->batch_seq, b->count, b->threshold);
    printf("%-4s | %-19s | %-19s | %-15s | %-14s | %-28s | %s\n",
           "#", "event_time", "ingestion_time", "source_ip", "service_name", "source_file", "raw_log");
    printf("-----+---------------------+---------------------+-----------------+----------------+------------------------------+---------\n");

    for (size_t i = 0; i < b->count; i++) {
        const LogRecord* e = &b->records[i];
        char ev_buf[32];
        char ing_buf[32];
        char log_preview[128];

        format_timestamp_local(e->event_time, ev_buf, sizeof(ev_buf));
        format_timestamp_local(e->ingestion_time, ing_buf, sizeof(ing_buf));
        sanitize_raw_log_preview(e->raw_log, log_preview, sizeof(log_preview));

        printf("%-4zu | %-19s | %-19s | %-15s | %-14s | %-28s | %s\n",
               i + 1,
               ev_buf,
               ing_buf,
               e->source_ip,
               e->service_name,
               e->source_file,
               log_preview);
    }
}

void batch_flush(LogBatch* b) {
    if (!b || b->count == 0) return;

    b->batch_seq++;

    batch_print_debug(b); // shall be comented out later
    
    b->count = 0;
    b->first_added_at = 0;
    fflush(stdout);
}

// void batch_check_age(LogBatch* b, time_t now) {
//     if (!b) return; // invalid arguments
// 
//     if (b && b->count > 0 && b->first_added_at > 0 && (now - b->first_added_at >= MAX_AGE_SEC)) batch_flush(b);
// }

void batch_reset(LogBatch* b) { // called only after a successful flush
    if (!b) return;// invalid arguments

    b->count = 0;
    b->first_added_at = 0;
    b->flush_in_progress = false;
    b->batch_seq++;
    b->flushed_count = 0;
    b->flush_started_at = 0;
}

bool batch_should_flush(const LogBatch* b, time_t now, bool force) {
    if (!b || !b->count) return false;

    if (force || (b->count >= b->threshold) || (b->count >= MAX_BATCH_CAPACITY) || (b->first_added_at > 0 && now >= b->first_added_at && (now - b->first_added_at) >= MAX_AGE_SEC)) return true;
    
    return false;
}

void batch_consume_flushed(LogBatch* b) {
    if (!b) return;

    if (b->flushed_count > b->count) b->flushed_count = b->count; // clamp

    size_t remaining = b->count - b->flushed_count;
    if (remaining) {
        memmove(&b->records[0], &b->records[b->flushed_count], remaining * sizeof(LogRecord));
        b->count = remaining;
        b->first_added_at = b->records[0].ingestion_time ? b->records[0].ingestion_time : time(NULL);
    }
    else {
        b->count = 0;
        b->first_added_at = 0;
    }

    // reset
    b->flushed_count = 0;
    b->flush_in_progress = false;
    b->flush_started_at = 0;
    b->batch_seq++;
}