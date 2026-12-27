#include "auth.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define MAX_USERNAME_LEN 64
#define MIN_PASSWORD_LEN 8

typedef enum {
    JWT_VALID,
    JWT_INVALID_OR_MALFORMED,
    JWT_EXPIRED
} jwt_status_t;

// Context struct to pass to the verification callback
typedef struct {
    const char *target_claim;
    char *extracted_value;
} claim_extractor_ctx_t;

static int trim_whitespace(const char *src, char *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap == 0) return -1;

    while (*src && isspace((unsigned char)*src)) {
        src++;
    }

    size_t len = strlen(src);
    while (len > 0 && isspace((unsigned char)src[len - 1])) {
        len--;
    }

    if (len >= dst_cap) return -1;

    memcpy(dst, src, len);
    dst[len] = '\0';
    return (int)len;
}

// Callback that executes during jwt_checker_verify
static int extract_claim_cb(jwt_t *jwt, jwt_config_t *config) {
    claim_extractor_ctx_t *ctx = (claim_extractor_ctx_t *)config->ctx;

    jwt_value_t jval;
    jwt_set_GET_STR(&jval, ctx->target_claim);

    if (jwt_claim_get(jwt, &jval) == 0 && jval.str_val) {
        ctx->extracted_value = strdup(jval.str_val);
    }

    return 0;
}

static char* extract_jwt_claim(const char *token, const char *claim_name) {
    if (!token || !claim_name) return NULL;

    jwt_checker_t *checker = jwt_checker_new();
    if (!checker) return NULL;

    const char *jwk_json = "{\"kty\":\"oct\",\"k\":\"Q1dFQi1CbG9nLVN1cGVyLVNlY3JldC1LZXktMTIzNDU\"}";
    jwk_set_t *keys = jwks_create_strn(jwk_json, strlen(jwk_json));

    if (!keys) {
        jwt_checker_free(checker);
        return NULL;
    }

    const jwk_item_t *key = jwks_item_get(keys, 0);
    jwt_checker_setkey(checker, JWT_ALG_HS256, key);

    claim_extractor_ctx_t ctx = { .target_claim = claim_name, .extracted_value = NULL };
    jwt_checker_setcb(checker, extract_claim_cb, &ctx);

    if (jwt_checker_verify(checker, token) != 0) {
        if (ctx.extracted_value) {
            free(ctx.extracted_value);
            ctx.extracted_value = NULL;
        }
    }

    jwks_free(keys);
    jwt_checker_free(checker);

    return ctx.extracted_value;
}

/*
 * Extracts the user_id from a token.
 * The caller is responsible for calling free() on the returned string.
 */
char* extract_user_id(const char *token) {
    return extract_jwt_claim(token, "user_id");
}

/*
 * Extracts the role from a token.
 * The caller is responsible for calling free() on the returned string.
 */
char* extract_role(const char *token) {
    return extract_jwt_claim(token, "role");
}

HandlerState register_handler(CwebContext* ctx) {
    switch (ctx->handler_step) {
        case 0: {
            char* json = ctx->request.body;
            if (!json) {
                send_error(ctx, 400, "No JSON body found");
                return DB_DONE;
            }

            char raw_username[256];
            char username[MAX_USERNAME_LEN + 1];
            char password[256];

            if (json_extract_str(json, "username", raw_username, sizeof(raw_username)) == -1 ||
                json_extract_str(json, "password", password, sizeof(password)) == -1) {
                send_error(ctx, 400, "Invalid JSON or missing username/password");
                return DB_DONE;
            }

            json_unescape_string(raw_username);
            json_unescape_string(password);

            int clean_len = trim_whitespace(raw_username, username, sizeof(username));
            if (clean_len <= 0) {
                sodium_memzero(password, sizeof(password));
                send_error(ctx, 400, clean_len == 0
                    ? "Username cannot be empty"
                    : "Username must be 64 characters or fewer");
                return DB_DONE;
            }

            size_t pass_len = strlen(password);
            if (pass_len < MIN_PASSWORD_LEN) {
                sodium_memzero(password, sizeof(password));
                send_error(ctx, 400, "Password must be at least 8 characters");
                return DB_DONE;
            }

            // Hash password using Argon2id
            char hashed_password[crypto_pwhash_STRBYTES];
            if (crypto_pwhash_str(hashed_password, password, pass_len,
                                  crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                  crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
                sodium_memzero(password, sizeof(password));
                send_error(ctx, 500, "Password hashing failed");
                return DB_DONE;
            }
            sodium_memzero(password, sizeof(password));

            // Insert into centinel.users (matches 09_users.sql)
            const char* params[3] = { username, hashed_password, "analyst" };
            if (db_query(ctx,
                         "INSERT INTO centinel.users (username, password_hash, role) "
                         "VALUES ($1, $2, $3) "
                         "RETURNING user_id, username, role",
                         3, params) == -1) {
                if (queue_db_request(ctx) == -1) {
                    send_error(ctx, 503, "Database unavailable");
                    return DB_DONE;
                }
                return DB_QUEUED;
            }

            ctx->handler_step = 1;
            return DB_WAIT;
        }
        case 1: {
            if (!ctx->db_result) {
                send_error(ctx, 500, "Database error");
                return DB_DONE;
            }

            if (PQresultStatus(ctx->db_result) != PGRES_TUPLES_OK) {
                const char* sqlstate = PQresultErrorField(ctx->db_result, PG_DIAG_SQLSTATE);
                if (sqlstate && strcmp(sqlstate, "23505") == 0) {
                    send_error(ctx, 409, "Username already exists");
                } else if (sqlstate && strcmp(sqlstate, "23514") == 0) {
                    send_error(ctx, 400, "Invalid registration data");
                } else {
                    send_error(ctx, 500, "Database error");
                }
                return DB_DONE;
            }

            if (PQntuples(ctx->db_result) != 1) {
                send_error(ctx, 500, "Unexpected database response");
                return DB_DONE;
            }

            int col_id = PQfnumber(ctx->db_result, "user_id");
            int col_user = PQfnumber(ctx->db_result, "username");
            int col_role = PQfnumber(ctx->db_result, "role");
            if (col_id == -1 || col_user == -1 || col_role == -1) {
                send_error(ctx, 500, "Internal server error");
                return DB_DONE;
            }

            const char* user_id = PQgetvalue(ctx->db_result, 0, col_id);
            const char* db_username = PQgetvalue(ctx->db_result, 0, col_user);
            const char* role = PQgetvalue(ctx->db_result, 0, col_role);

            char escaped_user[256];
            char escaped_role[64];
            json_escape_string(db_username, escaped_user, sizeof(escaped_user));
            json_escape_string(role, escaped_role, sizeof(escaped_role));

            JsonBuilder jb;
            char response[512];
            if (json_begin(&jb, response, sizeof(response)) == -1 ||
                json_add_str(&jb, "message", "User registered successfully") == -1 ||
                json_add_str(&jb, "user_id", user_id) == -1 ||
                json_add_str(&jb, "username", escaped_user) == -1 ||
                json_add_str(&jb, "role", escaped_role) == -1 ||
                json_end(&jb) == -1) {
                send_error(ctx, 500, "Response JSON build failed");
                return DB_DONE;
            }

            send_json(ctx, 201, response);
            return DB_DONE;
        }
    }
    return DB_DONE;
}

// JWT generator helper
static char* generate_user_jwt(const char *user_id, const char *username, const char *role) {
    jwt_builder_t *builder = jwt_builder_new();
    if (!builder) {
        fprintf(stderr, "Error: Failed to create JWT builder.\n");
        return NULL;
    }

    const char *jwk_json = "{\"kty\":\"oct\",\"k\":\"Q1dFQi1CbG9nLVN1cGVyLVNlY3JldC1LZXktMTIzNDU\"}";
    jwk_set_t *keys = jwks_create_strn(jwk_json, strlen(jwk_json));
    if (!keys) {
        fprintf(stderr, "Error: Failed to parse JWK string.\n");
        jwt_builder_free(builder);
        return NULL;
    }

    const jwk_item_t *key = jwks_item_get(keys, 0);
    jwt_builder_setkey(builder, JWT_ALG_HS256, key);

    jwt_value_t jval;

    jwt_set_SET_STR(&jval, "user_id", user_id);
    jwt_builder_claim_set(builder, &jval);

    jwt_set_SET_STR(&jval, "username", username);
    jwt_builder_claim_set(builder, &jval);

    jwt_set_SET_STR(&jval, "role", role);
    jwt_builder_claim_set(builder, &jval);

    time_t now = time(NULL);
    jwt_set_SET_INT(&jval, "iat", now);
    jwt_builder_claim_set(builder, &jval);

    jwt_set_SET_INT(&jval, "exp", now + 172800); // Expires in 2 days
    jwt_builder_claim_set(builder, &jval);

    char *out_token = jwt_builder_generate(builder);
    if (!out_token) {
        fprintf(stderr, "Error generating JWT: %s\n", jwt_builder_error_msg(builder));
    }

    jwks_free(keys);
    jwt_builder_free(builder);

    return out_token;
}

HandlerState login_handler(CwebContext* ctx) {
    switch (ctx->handler_step) {
        case 0: {
            char* json = ctx->request.body;
            if (!json) {
                send_error(ctx, 400, "No JSON body found");
                return DB_DONE;
            }

            char raw_username[256];
            char username[MAX_USERNAME_LEN + 1];
            char password[256];

            if (json_extract_str(json, "username", raw_username, sizeof(raw_username)) == -1 ||
                json_extract_str(json, "password", password, sizeof(password)) == -1) {
                send_error(ctx, 400, "Invalid JSON or missing username/password");
                return DB_DONE;
            }

            json_unescape_string(raw_username);
            json_unescape_string(password);

            int clean_len = trim_whitespace(raw_username, username, sizeof(username));
            bool empty_password = (password[0] == '\0');
            sodium_memzero(password, sizeof(password));

            if (clean_len <= 0 || empty_password) {
                send_error(ctx, 400, "Invalid JSON or missing username/password");
                return DB_DONE;
            }

            // Lookup user in centinel.users (matches 09_users.sql)
            const char* params[1] = { username };
            if (db_query(ctx,
                         "SELECT user_id, username, password_hash, role, is_active "
                         "FROM centinel.users "
                         "WHERE username = $1",
                         1, params) == -1) {
                if (queue_db_request(ctx) == -1) {
                    send_error(ctx, 503, "Database unavailable");
                    return DB_DONE;
                }
                return DB_QUEUED;
            }

            ctx->handler_step = 1;
            return DB_WAIT;
        }
        case 1: {
            if (!ctx->db_result || PQresultStatus(ctx->db_result) != PGRES_TUPLES_OK) {
                send_error(ctx, 500, "Database error");
                return DB_DONE;
            }

            if (PQntuples(ctx->db_result) != 1) {
                send_error(ctx, 401, "Invalid username or password");
                return DB_DONE;
            }

            int col_id = PQfnumber(ctx->db_result, "user_id");
            int col_user = PQfnumber(ctx->db_result, "username");
            int col_hash = PQfnumber(ctx->db_result, "password_hash");
            int col_role = PQfnumber(ctx->db_result, "role");
            int col_active = PQfnumber(ctx->db_result, "is_active");

            if (col_id == -1 || col_user == -1 || col_hash == -1 || col_role == -1 || col_active == -1) {
                fprintf(stderr, "Error: Missing required columns in centinel.users result set.\n");
                send_error(ctx, 500, "Internal server error");
                return DB_DONE;
            }

            const char* user_id = PQgetvalue(ctx->db_result, 0, col_id);
            const char* db_username = PQgetvalue(ctx->db_result, 0, col_user);
            const char* password_hash = PQgetvalue(ctx->db_result, 0, col_hash);
            const char* role = PQgetvalue(ctx->db_result, 0, col_role);
            const char* is_active_str = PQgetvalue(ctx->db_result, 0, col_active);

            char* json = ctx->request.body;
            char password[256];
            if (!json || json_extract_str(json, "password", password, sizeof(password)) == -1) {
                send_error(ctx, 400, "Invalid JSON or missing username/password");
                return DB_DONE;
            }
            json_unescape_string(password);

            int verify_rc = crypto_pwhash_str_verify(password_hash, password, strlen(password));
            sodium_memzero(password, sizeof(password));
            if (verify_rc != 0) {
                send_error(ctx, 401, "Invalid username or password");
                return DB_DONE;
            }

            if (!is_active_str || is_active_str[0] != 't') {
                send_error(ctx, 403, "Account is disabled");
                return DB_DONE;
            }

            char* jwt = generate_user_jwt(user_id, db_username, role);
            if (!jwt) {
                send_error(ctx, 500, "JWT generation failed");
                return DB_DONE;
            }

            char escaped_user[256];
            char escaped_role[64];
            json_escape_string(db_username, escaped_user, sizeof(escaped_user));
            json_escape_string(role, escaped_role, sizeof(escaped_role));

            JsonBuilder jb;
            char response[1024];
            if (json_begin(&jb, response, sizeof(response)) == -1 ||
                json_add_str(&jb, "token", jwt) == -1 ||
                json_add_str(&jb, "user_id", user_id) == -1 ||
                json_add_str(&jb, "username", escaped_user) == -1 ||
                json_add_str(&jb, "role", escaped_role) == -1 ||
                json_end(&jb) == -1) {
                send_error(ctx, 500, "Response JSON build failed");
                free(jwt);
                return DB_DONE;
            }

            send_json(ctx, 200, response);
            free(jwt);
            return DB_DONE;
        }
    }
    return DB_DONE;
}

// JWT verifier helper
static jwt_status_t verify_jwt(const char *token) {
    jwt_checker_t *checker = jwt_checker_new();
    if (!checker) return JWT_INVALID_OR_MALFORMED;

    const char *jwk_json = "{\"kty\":\"oct\",\"k\":\"Q1dFQi1CbG9nLVN1cGVyLVNlY3JldC1LZXktMTIzNDU\"}";
    jwk_set_t *keys = jwks_create_strn(jwk_json, strlen(jwk_json));
    if (!keys) {
        jwt_checker_free(checker);
        return JWT_INVALID_OR_MALFORMED;
    }

    const jwk_item_t *key = jwks_item_get(keys, 0);
    jwt_checker_setkey(checker, JWT_ALG_HS256, key);
    jwt_checker_time_leeway(checker, JWT_CLAIM_EXP, 0);

    jwt_status_t status = JWT_VALID;

    if (jwt_checker_verify(checker, token) != 0) {
        const char *err_msg = jwt_checker_error_msg(checker);
        if (err_msg && strstr(err_msg, "expired")) {
            status = JWT_EXPIRED;
        } else {
            status = JWT_INVALID_OR_MALFORMED;
        }
    }

    jwks_free(keys);
    jwt_checker_free(checker);

    return status;
}

HandlerState auth_middleware(CwebContext* ctx) {
    char* token = get_header(ctx, "Authorization");
    if (!token) {
        send_error(ctx, 401, "Authorization header needed");
        return MW_ABORT;
    }

    if (strncmp(token, "Bearer ", 7) != 0) {
        send_error(ctx, 401, "Token must be Bearer <JWT>. One space only");
        return MW_ABORT;
    }

    char* jwt = token + 7;
    if (jwt[0] == '\0' || strpbrk(jwt, " \t\r\n")) {
        send_error(ctx, 401, "Missing or malformed token");
        return MW_ABORT;
    }

    if (verify_jwt(jwt) != JWT_VALID) {
        send_error(ctx, 401, "Unauthorized");
        return MW_ABORT;
    }

    return MW_NEXT;
}
