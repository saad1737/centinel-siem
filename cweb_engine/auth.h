#ifndef AUTH_H
#define AUTH_H

#include <cweb.h>
#include <sodium.h>
#include <jwt.h>
#include <string.h>

char* extract_user_id(const char* token);
char* extract_role(const char* token);

HandlerState register_handler(CwebContext* ctx);
HandlerState login_handler(CwebContext* ctx);
HandlerState auth_middleware(CwebContext* ctx);

#endif
