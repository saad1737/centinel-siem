#ifndef LIVE_LOGS_H
#define LIVE_LOGS_H

#include "engine.h"

typedef enum {
    LIVE_CONNECTED, LIVE_INGEST, LIVE_BATCH, LIVE_FLUSH, LIVE_DB_ERROR, LIVE_DISCARD
} LiveEvent;

int live_logs_init(void);
void live_flag(const LogRecord *record, uint32_t flags);
void live_event(LiveEvent event, size_t count);
HandlerState live_logs_handler(CwebContext *ctx);
HandlerState live_stats_handler(CwebContext *ctx);

#endif
