#ifdef TEST_EXTRACT
#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#else
#include "engine.h"
#endif

// Standard Syslog + PID: Nov 26 20:38:01 centinel-srv sshd[4121]: Failed password... -> sshd
// Syslog + Single-Digit Day (2 spaces!): Dec  4 04:05:06 centinel-srv nginx[812]: 103.21.4.9... -> nginx
// Syslog No PID: Nov 26 20:38:05 centinel-srv sudo: alice : ... / ... kernel: [UFW BLOCK]... -> sudo / kernel
// Syslog + PAM Subcomponent: Jun 14 15:16:01 combo sshd(pam_unix)[19939]: ... -> sshd
// ISO 8601 Syslog (modern Ubuntu/Debian): 2026-11-28T20:31:24.123456+06:00 vps sshd[99]: ... -> sshd

// Return a pointer right after the timestamp if valid, or NULL if raw_log does not begin with a syslog timestamp
static const char* skip_syslog_timestamp(const char* p) {
    if (!p) return NULL;

    // BSD syslog
    // check whether log starts with the first 3 letters of the month name followed by a ' '
    const char* months[12] = {"Jan ", "Feb ", "Mar ", "Apr ", "May ", "Jun ", "Jul ", "Aug ", "Sep ", "Oct ", "Nov ", "Dec "};
    bool syslog_bsd = false;
    for (int i = 0; i < 12; i++) {
        if (!strncmp(p, months[i], 4)) {
            syslog_bsd = true;
            break;
        }
    }

    if (syslog_bsd) { // valid BSD syslog format
        const char* cur = &p[4]; // skipping month + space
        while (*cur == ' ') cur++; // skipping spaces

        int digits = 0;
        while (isdigit((unsigned char)*cur)) {
            cur++; // skip date number
            digits++;
        }
        if (digits < 1 || digits > 2) return NULL;

        if (*cur != ' ') return NULL; // require at least one space
        while (*cur == ' ') cur++; // skipping spaces

        // skip timestamp + ' '
        if (isdigit((unsigned char)cur[0]) && isdigit((unsigned char)cur[1])) cur += 2;
        else return NULL; // invalid syslog

        if (*cur == ':') cur++;
        else return NULL; // invalid syslog

        if (isdigit((unsigned char)cur[0]) && isdigit((unsigned char)cur[1])) cur += 2;
        else return NULL; // invalid syslog

        if (*cur == ':') cur++;
        else return NULL; // invalid syslog

        if (isdigit((unsigned char)cur[0]) && isdigit((unsigned char)cur[1])) cur += 2;
        else return NULL; // invalid syslog

        if (*cur == ' ' || *cur == '\t') {
            while (*cur == ' ' || *cur == '\t') cur++;
            return cur;
        }
        return NULL;
    }

    // ISO 8601 syslog YYYY-MM-DD[T ]HH:MM:SS...
    if (strnlen(p, 21) >= 20) {
        bool syslog_iso = true;
        // separator verification
        if (p[4] != '-' || p[7] != '-' || (p[10] != ' ' && p[10] != 'T') || p[13] != ':' || p[16] != ':') {
            syslog_iso = false;
        }
        for (int i = 0; i < 19 && syslog_iso; i++) {
            if (i == 4 || i == 7 || i == 10 || i == 13 || i == 16) continue;
            if (!isdigit((unsigned char)p[i])) {
                syslog_iso = false;
            }
        }

        if (syslog_iso) {
            const char* cur = &p[19];
            while (*cur && *cur != ' ' && *cur != '\t') cur++; // scan past fractional seconds / timezone offset
            if (*cur != ' ' && *cur != '\t') return NULL;      // verify at least one space or tab follows
            while (*cur == ' ' || *cur == '\t') cur++;         // skip whitespace
            return cur;
        }
    }

    return NULL;
}

static void infer_service_from_file(const char* source_file, char* out_service, size_t out_cap) {
    if (!out_service || out_cap == 0) return;

    if (!source_file || source_file[0] == '\0') {
        snprintf(out_service, out_cap, "%s", "unknown");
        return;
    }

    static const struct {
        const char* keyword;
        const char* service;
    } mappings[] = {
        {"auth",     "sshd"},
        {"secure",   "sshd"},
        {"ssh",      "sshd"},
        {"nginx",    "nginx"},
        {"apache",   "apache"},
        {"httpd",    "apache"},
        {"ufw",      "kernel"},
        {"kern",     "kernel"},
        {"sudo",     "sudo"},
        {"syslog",   "syslog"},
        {"messages", "syslog"},
    };

    for (size_t i = 0; i < sizeof(mappings) / sizeof(mappings[0]); i++) {
        if (strcasestr(source_file, mappings[i].keyword) != NULL) {
            snprintf(out_service, out_cap, "%s", mappings[i].service);
            return;
        }
    }

    snprintf(out_service, out_cap, "%s", "unknown");
}

// this helper extracts the service name from the log and puts it in out_service
int extract_service_name(const char* raw_log, const char* source_file, char* out_service, size_t out_cap) {
    if (!raw_log || !out_service || out_cap == 0) return -1; // invalid arguments

    // skip the timestamp
    const char* p = skip_syslog_timestamp(raw_log); // p now points to the start of <hostname>
    if (!p) {
        infer_service_from_file(source_file, out_service, out_cap);
        return 0;
    }

    while (*p && *p != ' ' && *p != '\t') p++; // advance past hostname
    while (*p == ' ' || *p == '\t') p++;       // skip whitespace

    if (*p == '\0') {
        infer_service_from_file(source_file, out_service, out_cap);
        return 0;
    }

    const char* tag_start = p;
    const char* tok_end = tag_start;
    while (*tok_end && *tok_end != ' ' && *tok_end != '\t') tok_end++;

    if (tok_end <= tag_start || tok_end[-1] != ':') {
        infer_service_from_file(source_file, out_service, out_cap);
        return 0;
    }

    const char* tag_end = tok_end - 1;
    const char* name_end = tag_end;
    for (const char* ptr = tag_start; ptr < tag_end; ptr++) {
        if (*ptr == '(' || *ptr == '[') {
            name_end = ptr;
            break;
        }
    }

    if (name_end == tag_start) {
        infer_service_from_file(source_file, out_service, out_cap);
        return 0;
    }

    size_t name_len = (size_t)(name_end - tag_start);
    size_t copy_len = MIN(name_len, out_cap - 1);
    memcpy(out_service, tag_start, copy_len);
    out_service[copy_len] = '\0';

    return 0;
}

static bool is_ip_boundary_char(char c) {
    unsigned char uc = (unsigned char)c;
    return !isalnum(uc) && c != '.' && c != '_' && c != '-';
}

static bool parse_ipv4_at(const char* s, char* out, size_t cap) {
    if (!s || !out || cap == 0) return false;

    const char* cur = s;
    for (int octet = 0; octet < 4; octet++) {
        if (!isdigit((unsigned char)*cur)) return false;
        if (*cur == '0' && isdigit((unsigned char)cur[1])) return false;

        int val = 0;
        int digits = 0;
        while (isdigit((unsigned char)*cur)) {
            if (digits >= 3) return false;
            val = val * 10 + (*cur - '0');
            cur++;
            digits++;
        }
        if (val < 0 || val > 255) return false;

        if (octet < 3) {
            if (*cur != '.') return false;
            cur++;
        }
    }

    if (!is_ip_boundary_char(*cur)) return false;

    size_t ip_len = (size_t)(cur - s);
    if (ip_len >= cap) return false;

    memcpy(out, s, ip_len);
    out[ip_len] = '\0';
    return true;
}

static const char* find_message_start(const char* raw_log) {
    if (!raw_log) return NULL;

    const char* p = skip_syslog_timestamp(raw_log);
    if (!p) return raw_log;

    while (*p && *p != ' ' && *p != '\t') p++; // skip <hostname>
    while (*p == ' ' || *p == '\t') p++;       // skip whitespace after <hostname>
    if (*p == '\0') return p;

    const char* tag_start = p;
    const char* tok_end = tag_start;
    while (*tok_end && *tok_end != ' ' && *tok_end != '\t') tok_end++;

    if (tok_end <= tag_start || tok_end[-1] != ':') {
        return tag_start;
    }

    const char* msg = tok_end;
    while (*msg == ' ' || *msg == '\t') msg++;
    return msg;
}

int extract_source_ip(const char* raw_log, char* out_ip, size_t out_cap) {
    if (!raw_log || !out_ip || out_cap == 0) return -1;

    const char* msg = find_message_start(raw_log);
    if (!msg || *msg == '\0') {
        snprintf(out_ip, out_cap, "%s", "N/A");
        return 0;
    }

    // Stage 1: Leading Access-Log IP
    if (parse_ipv4_at(msg, out_ip, out_cap)) {
        return 0;
    }

    // Stage 2: Trusted Key-Value Markers
    static const char* const markers[] = {"SRC=", "rhost=", "client ", "from "};
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        const char* marker = markers[i];
        size_t mlen = strlen(marker);
        const char* cursor = msg;

        while ((cursor = strstr(cursor, marker)) != NULL) {
            const char* candidate = cursor + mlen;
            while (*candidate == ' ' || *candidate == '\t') candidate++;

            bool left_ok = (cursor == msg) || is_ip_boundary_char(cursor[-1]);
            if (left_ok && parse_ipv4_at(candidate, out_ip, out_cap)) {
                return 0;
            }
            cursor += mlen;
        }
    }

    // Stage 3: Fallback Body Scan
    for (const char* p = msg; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) continue;

        bool left_ok = (p == msg) || is_ip_boundary_char(p[-1]);
        if (!left_ok) continue;

        if ((size_t)(p - msg) >= 4 && strncmp(p - 4, "DST=", 4) == 0) {
            continue;
        }

        if (parse_ipv4_at(p, out_ip, out_cap)) {
            return 0;
        }
    }

    // Stage 4: Default
    snprintf(out_ip, out_cap, "%s", "N/A");
    return 0;
}

#ifdef TEST_EXTRACT
int main(void) {
    struct ServiceTestCase {
        const char* raw_log;
        const char* source_file;
        const char* expected;
        const char* desc;
    } service_tests[] = {
        {
            "Nov 26 20:38:01 centinel-srv sshd[4121]: Failed password for invalid user admin from 103.21.4.9 port 51234 ssh2",
            "auth.log",
            "sshd",
            "Standard BSD syslog + [PID]"
        },
        {
            "Dec  4 04:05:06 centinel-srv nginx[812]: 103.21.4.9 - - \"GET /.env HTTP/1.1\" 403 512",
            "syslog",
            "nginx",
            "Single-digit day (Dec  4, 2 spaces)"
        },
        {
            "Nov 26 20:38:05 centinel-srv sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash",
            "auth.log",
            "sudo",
            "Syslog tag without [PID]"
        },
        {
            "Nov 26 20:38:01 centinel-srv kernel: [UFW BLOCK] IN=eth0 SRC=103.21.4.9 DST=10.0.0.1",
            "kern.log",
            "kernel",
            "Kernel UFW log without [PID]"
        },
        {
            "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; rhost=218.188.2.4",
            "messages",
            "sshd",
            "PAM subcomponent prog(sub)[pid]:"
        },
        {
            "2026-11-28T20:31:24.123456+06:00 vps-prod sshd[99]: Accepted key",
            "auth.log",
            "sshd",
            "ISO 8601 + microseconds + TZ offset"
        },
        {
            "2026-11-28 20:31:24Z vps-prod cron: (root) CMD (/bin/true)",
            "syslog",
            "cron",
            "ISO 8601 with space + Z + no PID"
        },
        {
            "103.21.4.9 - - [28/Nov/2026:20:31:24 +0600] \"GET /admin HTTP/1.1\" 404 153",
            "nginx_access.log",
            "nginx",
            "Raw web log fallback (not fooled by : in date)"
        },
        {
            "[Sun Dec 04 04:47:44 2005] [error] mod_jk child workerEnv",
            "/var/log/apache2/error.log",
            "apache",
            "Raw Apache error log fallback"
        },
        {
            "Nov 28 20:00:00 host user logged in at 12:30",
            "syslog",
            "syslog",
            "Colon inside message body (12:30), no tag colon"
        },
        {
            "short",
            "",
            "unknown",
            "Short string < 19 bytes (no OOB read)"
        },
        {
            "",
            NULL,
            "unknown",
            "Empty log + NULL source_file (no crash)"
        }
    };

    struct IpTestCase {
        const char* raw_log;
        const char* expected;
        const char* desc;
    } ip_tests[] = {
        {
            "Nov 26 20:38:01 centinel-srv sshd[4121]: Failed password for invalid user admin from 103.21.4.9 port 51234 ssh2",
            "103.21.4.9",
            "Standard SSH \"from \""
        },
        {
            "Nov 26 20:38:01 centinel-srv sshd[4121]: Connection closed by authenticating user root 45.33.32.156 port 51234 [preauth]",
            "45.33.32.156",
            "SSH fallback without \"from \""
        },
        {
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.example.com [173.234.31.186] failed",
            "173.234.31.186",
            "Bracketed [IP]"
        },
        {
            "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 ruser= rhost=218.188.2.4",
            "218.188.2.4",
            "PAM rhost= marker"
        },
        {
            "Nov 26 20:38:01 centinel-srv kernel: [UFW BLOCK] IN=eth0 OUT= DST=10.0.0.1 SRC=103.21.4.9 LEN=60 PROTO=TCP",
            "103.21.4.9",
            "SRC= beats DST= even if DST= comes first"
        },
        {
            "Nov 26 20:38:01 centinel-srv kernel: [UFW BLOCK] IN=eth0 OUT= DST=10.0.0.1 LEN=60",
            "N/A",
            "DST= alone must NOT be returned"
        },
        {
            "Nov 26 20:38:01 centinel-srv nginx[812]: 198.51.100.22 - - \"GET /search?from=8.8.8.8 HTTP/1.1\" 403 512 \"-\" \"curl/8.4.0\"",
            "198.51.100.22",
            "Leading access-log IP beats spoofed ?from=8.8.8.8"
        },
        {
            "203.0.113.42 - - [28/Nov/2026:20:31:24 +0600] \"GET /.env HTTP/1.1\" 404 153",
            "203.0.113.42",
            "Raw non-syslog web access log"
        },
        {
            "Nov 26 20:38:05 centinel-srv sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
            "N/A",
            "Sudo log with no IP"
        },
        {
            "Nov 26 20:38:01 centinel-srv app[12]: bad octets 999.1.2.3 and 01.2.3.4 and 1.2.3.4.5 and v1.2.3.4 end",
            "N/A",
            "Rejects overflow, leading zero, 5-part, v-prefixed"
        },
        {
            "Nov 26 20:38:01 centinel-srv sshd[4121]: Invalid user bob from bad.host.com from 192.0.2.55 port 22",
            "192.0.2.55",
            "Multiple \"from \" tokens (skips hostname, grabs IP)"
        },
        {
            "",
            "N/A",
            "Empty string guard"
        }
    };

    int passed = 0;
    int svc_total = (int)(sizeof(service_tests) / sizeof(service_tests[0]));
    int ip_total = (int)(sizeof(ip_tests) / sizeof(ip_tests[0]));
    int total = svc_total + ip_total;

    printf("=== Service Name Tests ===\n");
    for (int i = 0; i < svc_total; i++) {
        char out[64];
        int rc = extract_service_name(service_tests[i].raw_log, service_tests[i].source_file, out, sizeof(out));
        bool ok = (rc == 0 && strcmp(out, service_tests[i].expected) == 0);
        if (ok) passed++;
        printf("[%s] SVC #%2d (%s): got=\"%s\" expected=\"%s\"\n",
               ok ? "PASS" : "FAIL", i + 1, service_tests[i].desc, out, service_tests[i].expected);
    }

    printf("\n=== Source IP Tests ===\n");
    for (int i = 0; i < ip_total; i++) {
        char out[64];
        int rc = extract_source_ip(ip_tests[i].raw_log, out, sizeof(out));
        bool ok = (rc == 0 && strcmp(out, ip_tests[i].expected) == 0);
        if (ok) passed++;
        printf("[%s]  IP #%2d (%s): got=\"%s\" expected=\"%s\"\n",
               ok ? "PASS" : "FAIL", i + 1, ip_tests[i].desc, out, ip_tests[i].expected);
    }

    printf("\nSummary: %d/%d tests passed.\n", passed, total);
    return (passed == total) ? 0 : 1;
}
#endif