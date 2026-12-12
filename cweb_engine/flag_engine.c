#define _GNU_SOURCE
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include "engine.h"

//portion 1, the necessary hash table. Seperate chaining is used. KW means keyword if that wasnt clear

#define KW_HASH_BUCKETS 1024
#define KW_MAX_TOKEN_LEN 64

typedef struct KwNode {
    char* word;
    size_t len;
    struct KwNode* next;
} KwNode;

static KwNode* kw_buckets[KW_HASH_BUCKETS] = {0};
static size_t kw_count = 0;

//non cryptographic hash function. distributes relatively evenly.

static uint32_t fnv1a_hash(const char* str, size_t len) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint8_t)str[i];
        hash *= 16777619u;
    }
    return hash;
}

//checks for match

static bool kw_table_contains(const char* token, size_t len) {
    uint32_t idx = fnv1a_hash(token, len) & (KW_HASH_BUCKETS - 1);  //the & (KW_HASH_BUCKETS - 1) is basically %1024, but done using bitshift for speed
    for (KwNode* cur = kw_buckets[idx]; cur != NULL; cur = cur->next) {
        if (cur->len == len && memcmp(cur->word, token, len) == 0) {
            return true;
        }
    }
    return false;
}

//ignores empty and oversized tokens. Then inserts given word in table

static int kw_table_insert(const char* word, size_t len) {
    if (len == 0 || len >= KW_MAX_TOKEN_LEN) {
        return 0;
    }
    if (kw_table_contains(word, len)) {
        return 0; // already present
    }

    KwNode* node = malloc(sizeof(KwNode));
    if (!node) return -1;

    node->word = malloc(len + 1);
    if (!node->word) {
        free(node);
        return -1;
    }

    memcpy(node->word, word, len);
    node->word[len] = '\0';
    node->len = len;

    uint32_t idx = fnv1a_hash(word, len) & (KW_HASH_BUCKETS - 1);
    node->next = kw_buckets[idx];
    kw_buckets[idx] = node;
    kw_count++;
    return 0;
}

//loads the table before fork()andchroot() sanboxing

static int kw_table_load(const char* path) {
    if (!path || path[0] == '\0') {
        return 0;
    }

    FILE* fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "[FlagEngine] Warning: could not open keywords file '%s' (continuing with regex rules only)\n", path);
        return 0;
    }

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        // Strip leading whitespace
        char* p = line;
        while (*p && isspace((unsigned char)*p)) p++;

        // Skip empty lines and comments
        if (*p == '\0' || *p == '#') continue;

        // Strip trailing whitespace/newline and lowercase in place
        char* start = p;
        size_t len = 0;
        while (p[len] && !isspace((unsigned char)p[len]) && p[len] != '#') {
            p[len] = (char)tolower((unsigned char)p[len]);
            len++;
        }

        if (kw_table_insert(start, len) != 0) {
            fclose(fp);
            return -1;
        }
    }

    fclose(fp);
    printf("[FlagEngine] Loaded %zu keywords from '%s'\n", kw_count, path);
    return 0;
}

//frees table from memory

static void kw_table_destroy(void) {
    for (size_t i = 0; i < KW_HASH_BUCKETS; i++) {
        KwNode* cur = kw_buckets[i];
        while (cur) {
            KwNode* next = cur->next;
            free(cur->word);
            free(cur);
            cur = next;
        }
        kw_buckets[i] = NULL;
    }
    kw_count = 0;
}

// Tokenizes raw_log on the fly and checks each token against the hash table
//checks each word of the log for a match of keyword in hash table
static bool kw_table_scan(const char* raw_log) {
    if (kw_count == 0) return false;

    char tok[KW_MAX_TOKEN_LEN];
    size_t tok_len = 0;

    for (const unsigned char* p = (const unsigned char*)raw_log; ; p++) {
        unsigned char c = *p;
        bool is_word_char = (isalnum(c) || c == '_' || c == '-');

        if (is_word_char) {
            if (tok_len < KW_MAX_TOKEN_LEN - 1) {
                tok[tok_len++] = (char)tolower(c);
            }
        } else {
            if (tok_len > 0) {
                if (kw_table_contains(tok, tok_len)) {
                    return true;
                }
                tok_len = 0;
            }
            if (c == '\0') break;
        }
    }
    return false;
}

typedef struct {
    const char* name;
    const char* service_filter; // NULL = match any service. For a specific daemon
    const char* keyword_hint;   // NULL = always run regex; else fast strcasestr pre-check
    const char* pattern;        // PCRE2 pattern. The regex
    LogFlag flag;               // indicates if pattern is hit
    pcre2_code* compiled;
    bool jit_enabled;
} FlagRule;

static FlagRule rules[] = {
    // 1. SSH Brute Force / Invalid Auth
    {
        .name = "ssh_failed_password",
        .service_filter = "ssh",
        .keyword_hint = "failed password",
        .pattern = "failed password for (?:invalid user )?\\S+ from [0-9a-f.:]+",
        .flag = FLAG_SSH_BF
    },
    {
        .name = "ssh_invalid_user",
        .service_filter = "ssh",
        .keyword_hint = "invalid user",
        .pattern = "invalid user \\S+ from [0-9a-f.:]+",
        .flag = FLAG_SSH_BF
    },

    // 2. Web Attacks (SQLi, Path Traversal, XSS)
    {
        .name = "web_sqli",
        .service_filter = NULL,
        .keyword_hint = NULL,
        .pattern = "(?:union\\s+select|or\\s+1=1|drop\\s+table|benchmark\\(|sleep\\()",
        .flag = FLAG_WEB_ATTACK
    },
    {
        .name = "web_traversal_xss",
        .service_filter = NULL,
        .keyword_hint = NULL,
        .pattern = "(?:\\.\\./|%2e%2e%2f|/etc/passwd|<script|javascript:)",
        .flag = FLAG_WEB_ATTACK
    },

    // 3. Sudo / Privilege Escalation Abuse
    {
        .name = "sudo_auth_fail",
        .service_filter = "sudo",
        .keyword_hint = "sudo",
        .pattern = "(?:authentication failure|not in sudoers|incorrect password attempts)",
        .flag = FLAG_SUDO_ABUSE
    },
    {
        .name = "sudo_dangerous_cmd",
        .service_filter = "sudo",
        .keyword_hint = "command=",
        .pattern = "command=.*(?:/bin/(?:ba)?sh|chmod\\s+777|chown|useradd|passwd)",
        .flag = FLAG_SUDO_ABUSE
    }
};

static const size_t NUM_RULES = sizeof(rules) / sizeof(rules[0]);
static pcre2_match_data* shared_match_data = NULL;

//checks if keywords are present, binds it, coverts text pattern int JIT executable code

int flag_engine_init(const char* keywords_path) {
    if (kw_table_load(keywords_path) != 0) {
        fprintf(stderr, "[FlagEngine] Failed to load keywords\n");
        flag_engine_destroy();
        return -1;
    }

    shared_match_data = pcre2_match_data_create(1, NULL);
    if (!shared_match_data) {
        fprintf(stderr, "[FlagEngine] Failed to allocate PCRE2 match_data\n");
        flag_engine_destroy();
        return -1;
    }

    int jit_count = 0;
    for (size_t i = 0; i < NUM_RULES; i++) {
        int errnum = 0;
        PCRE2_SIZE erroffset = 0;
        uint32_t opts = PCRE2_CASELESS | PCRE2_NO_AUTO_CAPTURE;

        rules[i].compiled = pcre2_compile(
            (PCRE2_SPTR)rules[i].pattern,
            PCRE2_ZERO_TERMINATED,
            opts,
            &errnum,
            &erroffset,
            NULL
        );

        if (!rules[i].compiled) {
            PCRE2_UCHAR errbuf[256];
            pcre2_get_error_message(errnum, errbuf, sizeof(errbuf));
            fprintf(stderr, "[FlagEngine] Compile error in '%s' at offset %zu: %s\n",
                    rules[i].name, erroffset, errbuf);
            flag_engine_destroy();
            return -1;
        }

        if (pcre2_jit_compile(rules[i].compiled, PCRE2_JIT_COMPLETE) == 0) {
            rules[i].jit_enabled = true;
            jit_count++;
        } else {
            rules[i].jit_enabled = false;
        }
    }

    printf("[FlagEngine] Compiled %zu PCRE2 rules (%d JIT-accelerated)\n",
           NUM_RULES, jit_count);
    return 0;
}

uint32_t flag_evaluate_record(const LogRecord* rec) {
    if (!rec || rec->raw_log[0] == '\0') {
        return FLAG_NONE;
    }

    // Stage 1: O(L) Hash Table Keyword Scan
    if (kw_table_scan(rec->raw_log)) {
        return FLAG_KEYWORD_HIT;
    }

    // Stage 2: PCRE2 JIT Regex Pattern Matching
    size_t log_len = strlen(rec->raw_log);
    PCRE2_SPTR subject = (PCRE2_SPTR)rec->raw_log;

    for (size_t i = 0; i < NUM_RULES; i++) {
        const FlagRule* r = &rules[i];

        if (r->service_filter && rec->service_name[0] != '\0') {
            if (strcasestr(rec->service_name, r->service_filter) == NULL) {
                continue;
            }
        }

        if (r->keyword_hint && strcasestr(rec->raw_log, r->keyword_hint) == NULL) {
            continue;
        }

        int rc;
        if (r->jit_enabled) {
            rc = pcre2_jit_match(r->compiled, subject, log_len, 0, 0,
                                 shared_match_data, NULL);
        } else {
            rc = pcre2_match(r->compiled, subject, log_len, 0, 0,
                             shared_match_data, NULL);
        }

        if (rc >= 0) {
            return r->flag;
        }
    }

    return FLAG_NONE;
}

//should be self explanatory

void flag_engine_destroy(void) {
    kw_table_destroy();

    for (size_t i = 0; i < NUM_RULES; i++) {
        if (rules[i].compiled) {
            pcre2_code_free(rules[i].compiled);
            rules[i].compiled = NULL;
            rules[i].jit_enabled = false;
        }
    }
    if (shared_match_data) {
        pcre2_match_data_free(shared_match_data);
        shared_match_data = NULL;
    }
}