#include "engine.h"
#include <cweb.h>

HandlerState serve_index_handler(CwebContext* ctx) {
    // non database handlers dont need the switch case style implementation
    send_file(ctx, 200, "frontend/index.html", "text/html");

    return DB_DONE;
}

HandlerState serve_login_handler(CwebContext* ctx) {
    send_file(ctx, 200, "frontend/login.html", "text/html");

    return DB_DONE;
}

HandlerState serve_register_handler(CwebContext *ctx) {
    send_file(ctx, 200, "frontend/register.html", "text/html");

    return DB_DONE;
}