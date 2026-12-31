# Centinel SIEM — Live Pipeline Demo Commands

End-to-end live flow:
**`centinel_log_gen` $\rightarrow$ `/tmp/test.log` $\rightarrow$ `centinel_log_fol` (inotify + WebSocket) $\rightarrow$ `centinel-engine` (CWEB `io_uring`) $\rightarrow$ Terminal**

---

## Step 0: Compile All Components

Run once (or after editing any source file) from the repository root directory:

```bash
cd "$(git rev-parse --show-toplevel)"

# Clean & build all three binaries
make -C cweb_engine clean && make -C cweb_engine
make -C log_follower clean && make -C log_follower
make -C log_generator clean && make -C log_generator
```

Expected executables:
- `./cweb_engine/centinel-engine`
- `./log_follower/centinel_log_fol`
- `./log_generator/centinel_log_gen`

---

## Step 1 (Terminal 1): Start the CWEB SIEM Engine

`cweb_engine` binds port `8765`, forks one worker per CPU core, drops privileges to `nobody`, and sandboxes via `chroot`/`seccomp`, so it must be launched with `sudo`:

```bash
cd "$(git rev-parse --show-toplevel)"
cd cweb_engine

sudo ./centinel-engine -p 8765 -b 16 -d "host=127.0.0.1 port=5432 dbname=centinel_test user=fossil" -c 5 -t -a
# -a for ai enable
# -t for debug mode
# turn off debug for increase throughput

# Optional AI demo instead of the command above. Configure .env as in cweb_engine/README.md.
# Keep your existing PostgreSQL 16 connection in CENTINEL_DB_URL.
sudo --preserve-env=CENTINEL_DB_URL ./centinel-engine -p 8765 -b 16 -a
```

**Expected output:**
```text
Server started with <N> Workers on Port 8765...
```

*(Optional)* Verify the HTTP health endpoint from another terminal:
```bash
curl -i http://127.0.0.1:8765/health
# Expected: HTTP/1.1 200 OK -> {"status":"ok"}
```

---

## Step 2 (Terminal 2): Reset State & Start the Log Follower

Reset `/tmp/test.log` and `/tmp/ckpt.db` before launching the follower so tracking starts cleanly from byte offset `0`:

```bash
cd "$(git rev-parse --show-toplevel)"
rm -f /tmp/test.log /tmp/ckpt.db
: > /tmp/test.log

./log_follower/centinel_log_fol \
  -s 127.0.0.1 \
  -p 8765 \
  -u /ws/ingest \
  -c /tmp/ckpt.db \
  /tmp/test.log
```

**Expected output:**
- **Terminal 2 (`centinel_log_fol`):** `[WS] Connected to CWEB SIEM at ws://127.0.0.1:8765/ws/ingest`
- **Terminal 1 (`centinel-engine`):** `[Worker <pid>] WebSocket client upgraded`

---

## Step 3 (Terminal 3): Generate Logs & Watch Live Transfers

Run **one** of the following scenarios in Terminal 3 while watching NDJSON frames stream live onto **Terminal 1 (`centinel-engine`)**:

### A. Slow Readable Demo (10 logs/sec for 15s = 150 logs)
Best for visually comparing lines generated in Terminal 3 with WebSocket NDJSON batches printed in Terminal 1:
```bash
cd "$(git rev-parse --show-toplevel)"
./log_generator/centinel_log_gen -o /tmp/test.log -e 10 -d 15
```

### B. Standard Continuous Stream (~2,000 logs at 100 EPS)
```bash
cd "$(git rev-parse --show-toplevel)"
./log_generator/centinel_log_gen -o /tmp/test.log -e 100 -d 20
```

### C. Pause / Keep-Alive Demo (50 logs/10s window, 5s idle pauses for 40s)
Demonstrates `centinel_log_fol` sending WebSocket `PING` frames during quiet windows so CWEB keeps the tunnel open past its 5-second Slowloris timeout:
```bash
cd "$(git rev-parse --show-toplevel)"
./log_generator/centinel_log_gen -o /tmp/test.log -n 50 -w 10 -P 5 -d 40
```

### D. Unthrottled Flood & Backpressure Demo (5,000 logs, quiet generator)
Uses `-q` to avoid stdout bottlenecking, flooding `/tmp/test.log` fast enough to trigger the 48-chunk high watermark pause and 16-chunk low watermark resume in Terminal 2:
```bash
cd "$(git rev-parse --show-toplevel)"
./log_generator/centinel_log_gen -o /tmp/test.log -m bench -n 5000 -b 256 -q
```

### E. Attack-Heavy Traffic Mix (90% Attacks / 10% Benign)
```bash
cd "$(git rev-parse --show-toplevel)"
./log_generator/centinel_log_gen \
  -o /tmp/test.log -e 50 -d 10 \
  --benign 10 --ssh-bf 50 --web-attack 30 --sudo-abuse 10 --ip-pool 5
```

---

## Step 4: Live File Rotation / Truncation & Clean Teardown

### Test In-Place Truncation (`copytruncate`) While Running
Wait for any active generator in Terminal 3 to exit, truncate `/tmp/test.log` in place, and stream again:
```bash
: > /tmp/test.log
./log_generator/centinel_log_gen -o /tmp/test.log -e 20 -d 5
```

### Test Delete & Recreate (`logrotate`) While Running
Wait for any active generator to exit (so no open descriptor stays on the unlinked inode), remove and recreate the file, then stream again:
```bash
rm -f /tmp/test.log && : > /tmp/test.log
./log_generator/centinel_log_gen -o /tmp/test.log -e 20 -d 5
```

### Graceful Shutdown Order
Press **`Ctrl+C`** in reverse startup order:
1. **Terminal 3** (`centinel_log_gen`, if still running)
2. **Terminal 2** (`centinel_log_fol` $\rightarrow$ `fsync`s `/tmp/ckpt.db` and prints `Stopped monitoring.`)
3. **Terminal 1** (`centinel-engine` $\rightarrow$ cleanly exits worker processes)

---

## CLI Parameter Quick Reference (`centinel_log_gen`)

```bash
# Rate-based continuous mode
./log_generator/centinel_log_gen -o /tmp/test.log -e <eps> -d <duration_seconds>

# Windowed burst + pause mode
./log_generator/centinel_log_gen \
  -o /tmp/test.log \
  -n <logs_per_window> \
  -w <write_window_seconds> \
  -P <pause_seconds> \
  -d <total_duration_seconds>
```

---

## Auth & Registration Testing (Test DB + Manual + k6 Load Tests)

Tests `GET /`, `GET /login`, `GET /register`, `POST /register`, `POST /login`, and `GET /health` against a minimal PostgreSQL test database containing only `centinel.users` ([09_users.sql](db/01_tables/09_users.sql)).

### 1. Set Up Minimal Test Database (`centinel.users` Only)

Create a standalone test database and apply only the schema init and `09_users.sql`:

```bash
cd "$(git rev-parse --show-toplevel)"

# Create the test database (adjust -U / host / port for your local PostgreSQL setup)
createdb -U postgres centinel_test

# Create schema 'centinel' and table 'centinel.users'
psql -U postgres -d centinel_test -v ON_ERROR_STOP=1 \
  -f db/00_init/01_schema_and_extensions.sql \
  -f db/01_tables/09_users.sql

# Verify table definition
psql -U postgres -d centinel_test -c "\d centinel.users"
```

### 2. Rebuild & Start `centinel-engine` Connected to the Test Database

> **Important:** Start `centinel-engine` from `cweb_engine/` so `keywords.txt` and `frontend/*.html` resolve inside the worker `chroot(".")` jail.

```bash
cd "$(git rev-parse --show-toplevel)/cweb_engine"
make clean && make

# Replace credentials/host if needed (also supports CENTINEL_DB_URL env var)
sudo ./centinel-engine \
  -p 8765 \
  -d "postgres://postgres:postgres@127.0.0.1:5432/centinel_test" \
  -c 4
```

### 3. Manual Browser & `curl` Sanity Checks

Open in your browser:
- Register: `http://127.0.0.1:8765/register`
- Sign in: `http://127.0.0.1:8765/login`
- Dashboard: `http://127.0.0.1:8765/` *(redirects to `/login` when unauthenticated; shows operator username/role + Sign out once logged in)*

Or verify via `curl`:

```bash
# 1. Health check -> 200 {"status":"ok"}
curl -i http://127.0.0.1:8765/health

# 2. Register a new analyst account -> 201 Created
curl -i -X POST http://127.0.0.1:8765/register \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","password":"StrongPassword123!"}'

# 3. Duplicate username -> 409 Conflict
curl -i -X POST http://127.0.0.1:8765/register \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","password":"StrongPassword123!"}'

# 4. Login with valid credentials -> 200 OK (returns JWT + user_id + username + role)
curl -i -X POST http://127.0.0.1:8765/login \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","password":"StrongPassword123!"}'

# 5. Login with wrong password -> 401 Unauthorized
curl -i -X POST http://127.0.0.1:8765/login \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","password":"WrongPassword!"}'

# 6. (Optional) Test disabled user guard -> 403 Forbidden
psql -U postgres -d centinel_test -c "UPDATE centinel.users SET is_active = false WHERE username = 'analyst1';"
curl -i -X POST http://127.0.0.1:8765/login \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","password":"StrongPassword123!"}'
psql -U postgres -d centinel_test -c "UPDATE centinel.users SET is_active = true WHERE username = 'analyst1';"
```

### 4. Run k6 Load Tests (`test/auth_load_test.js`)

The k6 suite tests concurrent registration + immediate login with JWT claim decoding, pre-seeded login load, duplicate `409` / invalid `401` / malformed `400` negative cases, and live UI/health responsiveness:

```bash
cd "$(git rev-parse --show-toplevel)"

# A. Fast smoke check (~10-15s, verifies all happy + negative paths)
PROFILE=smoke k6 run test/auth_load_test.js

# B. Standard multi-scenario load test (~1m 20s, default profile)
k6 run test/auth_load_test.js

# C. High-concurrency stress test (probes Argon2id CPU + DB pool queueing)
PROFILE=stress k6 run test/auth_load_test.js

# D. 5-minute soak test (checks stability / memory / DB pool drift)
PROFILE=soak k6 run test/auth_load_test.js

# Custom target URL / preload size override example
BASE_URL=http://127.0.0.1:8765 PROFILE=load PRELOAD_USERS=50 k6 run test/auth_load_test.js
```

### 5. Inspect & Clean Up Generated k6 Test Users

```bash
# Check how many k6 users were created
psql -U postgres -d centinel_test -c "SELECT role, count(*) FROM centinel.users GROUP BY role;"

# Clean up k6 users between runs (keeps manually created users intact)
psql -U postgres -d centinel_test -c "DELETE FROM centinel.users WHERE username LIKE 'k6_%';"
```
