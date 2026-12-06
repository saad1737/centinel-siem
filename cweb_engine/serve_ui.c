#include "engine.h"

HandlerState serve_index_handler(CwebContext* ctx) {
    // non database handlers dont need the switch case style implementation
    send_file(ctx, 200, "frontend/index.html", "text/html");

    return DB_DONE;
}