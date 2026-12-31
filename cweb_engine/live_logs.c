#include "live_logs.h"
#include <sched.h>
#include <stdatomic.h>
#include <sys/mman.h>

#define CAPACITY 512
#define CATEGORIES 5
typedef unsigned long long Counter;

typedef struct {
    Counter sequence, count;
    time_t timestamp;
    uint32_t flags;
    LiveEvent type;
    char ip[MAX_IP_LEN], service[MAX_SERVICE_LEN], message[224];
} Event;

typedef struct {
    atomic_bool busy;
    Event event;
} Slot;

typedef struct {
    _Alignas(64) _Atomic Counter head, version, parsed, flagged, categories[CATEGORIES], dropped;
    Slot slots[CAPACITY];
} Worker;

static struct {
    _Atomic unsigned used;
    Worker workers[];
} *shared;
static unsigned capacity;
static Counter generation;
static Worker *local;

int live_logs_init(void) {
    // Match CWEB's worker count before it forks and enters the sandbox.
    cpu_set_t cpus;
    long n = sched_getaffinity(0, sizeof cpus, &cpus) == 0 ? CPU_COUNT(&cpus) : 0;
    if (n <= 0) n = sysconf(_SC_NPROCESSORS_ONLN);
    capacity = n > 0 ? n : 1;
    shared = mmap(NULL, sizeof *shared + capacity * sizeof(Worker),
                  PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        perror("live logs mmap");
        return -1;
    }
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    generation = (Counter)now.tv_sec * 1000000000 + now.tv_nsec;
    return 0;
}

// CWEB processes one callback at a time per child. Claim a writer index only once.
static Worker *writer(void) {
    if (!local) {
        unsigned i = atomic_fetch_add(&shared->used, 1);
        if (i >= capacity) return NULL;
        local = &shared->workers[i];
    }
    return local;
}

static void publish(Worker *w, LiveEvent type, size_t count, const LogRecord *r, uint32_t flags) {
    Counter head = atomic_load_explicit(&w->head, memory_order_relaxed);
    Slot *s = &w->slots[head % CAPACITY];
    // Never wait for a reader at wraparound. Counters still include dropped events.
    if (atomic_exchange_explicit(&s->busy, true, memory_order_acquire)) {
        atomic_fetch_add(&w->dropped, 1);
        return;
    }
    Event *e = &s->event;
    e->sequence = head + 1;
    e->timestamp = time(NULL);
    e->type = type;
    e->count = count;
    e->flags = flags;
    if (r) {
        memcpy(e->ip, r->source_ip, sizeof e->ip);
        memcpy(e->service, r->service_name, sizeof e->service);
        memcpy(e->message, r->raw_log, sizeof e->message - 1);
        e->message[sizeof e->message - 1] = 0;
    } else {
        e->ip[0] = e->service[0] = e->message[0] = 0;
    }
    atomic_store_explicit(&s->busy, false, memory_order_release);
    atomic_store_explicit(&w->head, head + 1, memory_order_release);
}

// Accumulate locally until the frame ends so the hot path avoids shared counter updates.
static Counter parsed, flagged, categories[CATEGORIES];

void live_flag(const LogRecord *r, uint32_t flags) {
    Worker *w = writer();
    if (!w) return;
    flagged++;
    for (unsigned j = 0; j < CATEGORIES; j++) categories[j] += (flags >> j) & 1;
    publish(w, LIVE_INGEST, 1, r, flags);
}

void live_event(LiveEvent type, size_t count) {
    Worker *w = writer();
    if (!w) return;
    if (type == LIVE_INGEST) {
        // A reader retries if a frame starts or finishes during its snapshot.
        Counter version = atomic_load_explicit(&w->version, memory_order_relaxed);
        atomic_store_explicit(&w->version, version + 1, memory_order_relaxed);
        atomic_thread_fence(memory_order_release);
        parsed += count;
        atomic_store_explicit(&w->parsed, parsed, memory_order_relaxed);
        atomic_store_explicit(&w->flagged, flagged, memory_order_relaxed);
        for (unsigned j = 0; j < CATEGORIES; j++)
            atomic_store_explicit(&w->categories[j], categories[j], memory_order_relaxed);
        atomic_store_explicit(&w->version, version + 2, memory_order_release);
    }
    publish(w, type, count, NULL, 0);
}

HandlerState live_stats_handler(CwebContext *ctx) {
    Counter total = 0, hits = 0, lost = 0, c[CATEGORIES] = {0};
    unsigned n = MIN(atomic_load(&shared->used), capacity);
    for (unsigned i = 0; i < n; i++) {
        Worker *w = &shared->workers[i];
        Counter before, records, matches, counts[CATEGORIES];
        for (unsigned attempt = 0; ; attempt++) {
            if (attempt == 64) {
                send_error(ctx, 503, "Telemetry snapshot busy");
                return DB_DONE;
            }
            before = atomic_load_explicit(&w->version, memory_order_acquire);
            if (before & 1) continue;
            matches = atomic_load_explicit(&w->flagged, memory_order_relaxed);
            records = atomic_load_explicit(&w->parsed, memory_order_relaxed);
            for (unsigned j = 0; j < CATEGORIES; j++)
                counts[j] = atomic_load_explicit(&w->categories[j], memory_order_relaxed);
            atomic_thread_fence(memory_order_acquire);
            if (before == atomic_load_explicit(&w->version, memory_order_relaxed)) break;
        }
        hits += matches;
        total += records;
        lost += atomic_load(&w->dropped);
        for (unsigned j = 0; j < CATEGORIES; j++) c[j] += counts[j];
    }
    char body[512];
    snprintf(body, sizeof body,
        "{\"run\":\"%llu\",\"parsed\":%llu,\"flagged\":%llu,\"dropped\":%llu,"
        "\"categories\":[%llu,%llu,%llu,%llu,%llu]}",
        generation, total, hits, lost, c[0], c[1], c[2], c[3], c[4]);
    add_header(ctx, "Cache-Control", "no-store");
    send_json(ctx, 200, body);
    return DB_DONE;
}

static int format_event(char *dst, size_t room, const Event *e, unsigned worker, Counter skipped) {
    static const char *names[] = {"CONNECTED","INGEST","BATCH","DATABASE","DB_ERROR","NO_DB"};
    char ip[2*MAX_IP_LEN], service[2*MAX_SERVICE_LEN], message[2*sizeof e->message];
    json_escape_string(e->ip, ip, sizeof ip);
    json_escape_string(e->service, service, sizeof service);
    json_escape_string(e->message, message, sizeof message);
    return snprintf(dst, room,
        "{\"worker\":%u,\"seq\":%llu,\"skipped\":%llu,\"time\":%lld,\"type\":\"%s\","
        "\"count\":%llu,\"flags\":%u,\"ip\":\"%s\",\"service\":\"%s\",\"message\":\"%s\"}",
        worker, e->sequence, skipped, (long long)e->timestamp,
        e->flags ? "FLAGGED" : names[e->type], e->count, e->flags, ip, service, message);
}

HandlerState live_logs_handler(CwebContext *ctx) {
    // One cursor per active producer. Round-robin pages keep busy workers from starving peers.
    unsigned n = MIN(atomic_load(&shared->used), capacity);
    Counter after[n + 1], end[n + 1];
    char *p = ctx->request.query_string;
    if (p && !strncmp(p, "after=", 6)) p += 6;
    else p = NULL;
    for (unsigned i = 0; i < n; i++) {
        end[i] = atomic_load(&shared->workers[i].head);
        after[i] = p ? strtoull(p, &p, 10) : 0;
        if (after[i] > end[i]) after[i] = 0;
        if (p && *p == ',') p++;
        else p = NULL;
    }
    char body[MAX_BUFFER_SIZE - 1024];
    size_t len = snprintf(body, sizeof body, "{\"run\":\"%llu\",\"logs\":[", generation);
    bool any = false, more = false, progress;
    unsigned first = 0;
    if (p && !strncmp(p, "&first=", 7) && n) first = strtoul(p + 7, NULL, 10) % n;
    do {
        progress = false;
        for (unsigned k = 0; k < n; k++) {
            unsigned i = (first + k) % n;
            if (after[i] >= end[i]) continue;
            if (sizeof body - len < 1200) {
                first = i;
                more = true;
                goto done;
            }
            Counter skipped = end[i] - after[i] > CAPACITY ? end[i] - after[i] - CAPACITY : 0;
            Slot *slot = &shared->workers[i].slots[(after[i] + skipped) % CAPACITY];
            if (atomic_exchange_explicit(&slot->busy, true, memory_order_acquire)) continue;
            Event e = slot->event;
            atomic_store_explicit(&slot->busy, false, memory_order_release);
            if (e.sequence != after[i] + skipped + 1) continue; // overwritten during this page
            if (any) body[len++] = ',';
            int written = format_event(body + len, sizeof body - len, &e, i, skipped);
            if (written < 0 || (size_t)written + 64 >= sizeof body - len) {
                send_error(ctx, 500, "Telemetry event too large");
                return DB_DONE;
            }
            len += written;
            after[i] = e.sequence;
            any = progress = true;
        }
    } while (progress);
done:
    snprintf(body + len, sizeof body - len, "],\"more\":%s,\"first\":%u}", more ? "true" : "false", first);
    add_header(ctx, "Cache-Control", "no-store");
    send_json(ctx, 200, body);
    return DB_DONE;
}
