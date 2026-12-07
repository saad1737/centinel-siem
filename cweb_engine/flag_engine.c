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