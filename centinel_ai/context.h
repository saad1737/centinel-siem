#ifndef CENTINEL_AI_H
#define CENTINEL_AI_H

#include <sys/types.h>

pid_t ai_start(int engine_port, const char *db_url);
void ai_stop(pid_t child);

struct json_object;
struct json_object *database_context(const char *db_url, struct json_object **sources);

#endif
