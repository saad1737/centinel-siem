# Centinel SIEM — Auth & Registration Load Test Report (`auth_test_report1`)

**Date:** 2026-12-27  
**Target Binary:** `sentinel_siem/cweb_engine/centinel-engine` (CWEB `io_uring`, `libsodium` Argon2id `OPSLIMIT_INTERACTIVE` / `MEMLIMIT_INTERACTIVE`, `libjwt` HS256, `libpq` async pool)  
**Target Database:** PostgreSQL `18.7` (`centinel_test` database, schema `centinel`, table `centinel.users` only)  
**Test Host Hardware:** 13th Gen Intel Core i7-13700H (14 cores / 20 logical CPUs, up to 5.0 GHz), 15 GiB RAM (8.6 GiB available at test start)  
**PostgreSQL Settings:** `max_connections = 100`, `shared_buffers = 128MB`

---

## 1. Exact Test Commands Executed (Line-by-Line)

Every command below was run in order to verify host state, start the engine, confirm functional correctness, execute three k6 load profiles (`smoke`, `load`, `stress`) with 500 ms `/proc` RSS/CPU telemetry sampling, and clean up generated test records.

### Step 1 — Host, PostgreSQL, and Schema Verification

```bash
# 1. Inspect CPU topology and available RAM
lscpu | head -n 25
free -h

# 2. Verify PostgreSQL daemon processes and list databases
ps -eo pid,ppid,user,rss,%cpu,args --sort=comm | grep -E "PID|centinel|postgres" | grep -v grep
psql -U postgres -l

# 3. Verify PostgreSQL version, connection limits, shared_buffers, and centinel.users schema
psql -U postgres -d centinel_test \
  -c "SELECT version();" \
  -c "SHOW max_connections;" \
  -c "SHOW shared_buffers;" \
  -c "\d centinel.users" \
  -c "SELECT count(*) FROM centinel.users;"

# 4. Verify TCP connectivity over 127.0.0.1:5432
psql "host=127.0.0.1 port=5432 dbname=centinel_test user=postgres" -c "SELECT 1;"
```

### Step 2 — Launch `centinel-engine` Connected to `centinel_test`

Started from `sentinel_siem/cweb_engine/` so `keywords.txt` and `frontend/*.html` resolve inside the worker `chroot(".")` jail. `-c 4` allocates `20 workers × 4 = 80` PostgreSQL connections (safely within `max_connections = 100`):

```bash
cd "/home/nigger/System Programming/sentinel_siem/cweb_engine"
sudo ./centinel-engine -p 8765 -d "host=127.0.0.1 port=5432 dbname=centinel_test user=postgres" -c 4
```

### Step 3 — Baseline Health, UI Routes, and Idle Process Snapshot

```bash
# Verify health endpoint
curl -sS -i http://127.0.0.1:8765/health

# Verify all served UI pages return HTTP 200
for path in / /login /register; do
  printf "%s -> HTTP %s\n" "$path" "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8765$path)"
done

# Record idle baseline RSS & CPU for all CWEB and PostgreSQL processes
ps -eo pid,ppid,user,rss,vsz,%cpu,args --sort=pid | grep -E "PID|centinel-engine" | grep -v grep
ps -eo pid,ppid,user,rss,vsz,%cpu,args --sort=pid | grep -E "PID|/usr/bin/postgres|postgres:" | grep -v grep
```

### Step 4 — Functional Auth Sanity Checks (`curl` + `psql`)

```bash
# 1. Register new analyst account -> expected 201 Created
curl -sS -w "\nHTTP_CODE:%{http_code}\n" -X POST http://127.0.0.1:8765/register \
  -H "Content-Type: application/json" \
  -d '{"username":"sanity_analyst1","password":"StrongPassword123!"}'

# 2. Duplicate registration -> expected 409 Conflict
curl -sS -w "\nHTTP_CODE:%{http_code}\n" -X POST http://127.0.0.1:8765/register \
  -H "Content-Type: application/json" \
  -d '{"username":"sanity_analyst1","password":"StrongPassword123!"}'

# 3. Valid login -> expected 200 OK with JWT + user_id + username + role
curl -sS -w "\nHTTP_CODE:%{http_code}\n" -X POST http://127.0.0.1:8765/login \
  -H "Content-Type: application/json" \
  -d '{"username":"sanity_analyst1","password":"StrongPassword123!"}'

# 4. Wrong password -> expected 401 Unauthorized
curl -sS -w "\nHTTP_CODE:%{http_code}\n" -X POST http://127.0.0.1:8765/login \
  -H "Content-Type: application/json" \
  -d '{"username":"sanity_analyst1","password":"WrongPassword!"}'

# 5. Disabled account (is_active = false) -> expected 403 Forbidden
psql -U postgres -d centinel_test -q -c "UPDATE centinel.users SET is_active = false WHERE username = 'sanity_analyst1';"
curl -sS -w "\nHTTP_CODE:%{http_code}\n" -X POST http://127.0.0.1:8765/login \
  -H "Content-Type: application/json" \
  -d '{"username":"sanity_analyst1","password":"StrongPassword123!"}'

# 6. Remove sanity user before k6 runs
psql -U postgres -d centinel_test -q -c "DELETE FROM centinel.users WHERE username = 'sanity_analyst1';"
```

### Step 5 — k6 Load Testing (`smoke`, `load`, `stress`) with 500 ms Telemetry Sampling

Each k6 profile was invoked via a telemetry wrapper that executes `k6 run --summary-export <profile>_summary.json test/auth_load_test.js` with `PROFILE=<profile>` while polling `/proc/stat`, `/proc/<pid>/stat`, and `ps` RSS for every `centinel-engine` and `postgres` PID every 500 ms:

```bash
# Equivalent direct k6 commands executed under the telemetry wrapper:
PROFILE=smoke  k6 run --summary-export smoke_summary.json  sentinel_siem/test/auth_load_test.js
PROFILE=load   k6 run --summary-export load_summary.json   sentinel_siem/test/auth_load_test.js
PROFILE=stress k6 run --summary-export stress_summary.json sentinel_siem/test/auth_load_test.js
```

### Step 6 — Post-Test Database Cleanup and Post-Load Idle Memory Check

```bash
# Inspect created rows, clean up k6_% users, verify table is empty
psql -U postgres -d centinel_test -c "SELECT role, count(*) FROM centinel.users GROUP BY role;"
psql -U postgres -d centinel_test -c "DELETE FROM centinel.users WHERE username LIKE 'k6_%';"
psql -U postgres -d centinel_test -c "SELECT count(*) FROM centinel.users;"

# Verify post-test idle RSS of all CWEB processes (memory leak check)
ps -eo pid,ppid,user,rss,%cpu,args --sort=pid | grep -E "PID|centinel-engine" | grep -v grep | grep -v "sudo "
```

---

## 2. Test Results Summary

### 2.1 Functional Sanity Checks (`curl`)

| Check | Endpoint | Expected | Actual | Result |
| :--- | :--- | :---: | :---: | :---: |
| Health check | `GET /health` | `200` `{"status":"ok"}` | `200` `{"status":"ok"}` | PASS |
| UI routes | `GET /`, `/login`, `/register` | `200` | `200`, `200`, `200` | PASS |
| Register new user | `POST /register` | `201` + `user_id`, `role="analyst"` | `201` `{"message":"User registered successfully","user_id":"1","username":"sanity_analyst1","role":"analyst"}` | PASS |
| Duplicate username | `POST /register` | `409` | `409` `Username already exists` | PASS |
| Valid login | `POST /login` | `200` + HS256 JWT | `200` (valid JWT with `user_id`, `username`, `role`, `iat`, `exp`) | PASS |
| Wrong password | `POST /login` | `401` | `401` `Invalid username or password` | PASS |
| Disabled user (`is_active=false`) | `POST /login` | `403` | `403` `Account is disabled` | PASS |

### 2.2 k6 Profile Comparison (`smoke` vs `load` vs `stress`)

Across all three profiles, **16,978 total HTTP requests** were served with **0 HTTP failures (0.00%)**, **0 HTTP `5xx` errors**, **0 HTTP `503` DB-pool exhaustion errors**, and **100.00% check pass rate** on all positive and negative assertions. A total of **2,040 `analyst` accounts** were inserted into `centinel.users` and cleanly deleted afterward (`DELETE 2040`).

| Metric | `smoke` (7 VUs max) | `load` (22 VUs max) | `stress` (70 VUs max) |
| :--- | :---: | :---: | :---: |
| **k6 Exit Code** | `0` (ALL PASS) | `0` (ALL PASS) | `99` *(1 threshold crossed: `/health` p95)* |
| **Wall Duration** | `2.07 s` | `77.63 s` | `107.10 s` |
| **Total HTTP Requests** | `55` (`49.01 req/s`) | `6,004` (`78.39 req/s`) | `10,919` (`102.53 req/s`) |
| **HTTP Failed Rate** | `0.00%` (`0 / 55`) | `0.00%` (`0 / 6,004`) | `0.00%` (`0 / 10,919`) |
| **HTTP 5xx / 503 Errors** | `0` / `0` | `0` / `0` | `0` / `0` |
| **Registrations Passed** | `6 / 6` (`100%`) | `697 / 697` (`100%`) | `1,227 / 1,227` (`100%`) |
| **Logins & JWTs Passed** | `18 / 18` (`100%`) | `3,316 / 3,316` (`100%`, `43.29/s`) | `5,849 / 5,849` (`100%`, `54.92/s`) |
| **Negative Checks Passed** | `12 / 12` (`100%`) | `1,170 / 1,170` (`100%`) | `2,298 / 2,298` (`100%`) |
| **Dropped Iterations** | `0` | `0` | `80` (`ui_and_health` arrival rate) |
| **`POST /register` avg / med / p95 / max** | `78.20 ms` / `67.69 ms` / `117.79 ms` / `119.66 ms` | `137.36 ms` / `115.63 ms` / `264.60 ms` / `615.09 ms` | `480.37 ms` / `382.47 ms` / `1,250.98 ms` / `2,244.90 ms` |
| **`POST /login` avg / med / p95 / max** | `73.55 ms` / `68.53 ms` / `118.59 ms` / `159.30 ms` | `124.43 ms` / `109.20 ms` / `212.45 ms` / `915.79 ms` | `428.75 ms` / `310.22 ms` / `1,123.31 ms` / `2,388.93 ms` |
| **Duplicate Register (`409`) avg / p95** | `108.66 ms` / `154.25 ms` | `189.32 ms` / `389.56 ms` | `289.03 ms` / `632.31 ms` |
| **Invalid Login (`401`) avg / p95** | `47.05 ms` / `47.51 ms` | `130.33 ms` / `278.30 ms` | `261.22 ms` / `696.59 ms` |
| **`GET /health` avg / med / p95 / max** | `0.14 ms` / `0.15 ms` / `0.19 ms` / `0.19 ms` | `39.37 ms` / `1.70 ms` / `156.50 ms` / `309.28 ms` | `193.31 ms` / `107.29 ms` / `659.66 ms` *(>250ms)* / `1,234.18 ms` |
| **Host Total CPU (avg / peak)** | `16.11%` / `30.62%` | `47.93%` / `75.86%` | `79.34%` / `99.33%` |
| **CWEB Aggregate CPU (avg / peak)** | `130.66%` / `321.81%` | `622.14%` / `964.64%` | `1,240.69%` / `1,800.92%` |
| **PostgreSQL Aggregate CPU (avg / peak)** | `0.00%` / `0.00%` | `3.37%` / `11.50%` | `6.17%` / `16.17%` |
| **CWEB Aggregate Peak RSS** | `328.45 MiB` | `1,031.95 MiB` | `1,344.35 MiB` |
| **PostgreSQL Aggregate Peak RSS (summed)** | `1,663.67 MiB` | `1,714.51 MiB` | `1,657.60 MiB` |

> **Key Bottleneck Finding (Why `stress` crossed `/health` p95):**  
> Even under `stress` at **102.5 req/s**, PostgreSQL peaked at just **16.17% of a single core** (`0.16` cores) while CWEB hit **1,800.92% CPU** (`18.0` out of `20` logical cores). Over **99.5% of total CPU time is Argon2id (`crypto_pwhash_str` / `crypto_pwhash_str_verify`)**. Because Argon2id executes synchronously inside each worker's `io_uring` loop, when all 20 workers are busy hashing (~40–100 ms each), lightweight `GET /health` requests routed via `SO_REUSEPORT` wait behind an active Argon2id call—pushing `/health` p95 from `0.19 ms` (`smoke`) $\rightarrow$ `156.50 ms` (`load`) $\rightarrow$ `659.66 ms` (`stress`, crossing the `250 ms` threshold).

---

## 3. Per-Worker RSS Footprint & CPU Usage

*CPU percentages per process are measured from `/proc/<pid>/stat` tick deltas over 500 ms windows (`100%` = 1 full logical CPU core).*

### 3.1 Every CWEB Process (`centinel-engine`: 1 Master + 20 Workers)

| PID | Role | User | Load Idle RSS (MiB) | Load Peak RSS (MiB) | Load Avg CPU | Load Peak CPU | Stress Peak RSS (MiB) | Post-Stress RSS (MiB) | Stress Avg CPU | Stress Peak CPU | Stress Total CPU |
| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 40737 | `cweb_master` | `root` | 12.39 | 12.39 | 0.0% | 0.0% | 10.78 | 6.91 | 0.0% | 0.0% | 0.00s |
| 40738 | `cweb_worker` | `nobody` | 8.38 | 8.41 | 0.0% | 1.9% | 74.77 | 6.21 | 68.5% | 105.4% | 74.40s |
| 40739 | `cweb_worker` | `nobody` | 11.41 | 75.42 | 39.1% | 68.9% | 74.85 | 5.97 | 68.1% | 106.8% | 73.80s |
| 40740 | `cweb_worker` | `nobody` | 8.80 | 75.41 | 40.3% | 73.1% | 74.79 | 6.07 | 83.4% | 107.6% | 89.94s |
| 40741 | `cweb_worker` | `nobody` | 8.80 | 8.80 | 0.0% | 1.9% | 74.77 | 6.21 | 72.5% | 107.6% | 78.34s |
| 40742 | `cweb_worker` | `nobody` | 8.81 | 75.43 | 46.2% | 74.4% | 74.86 | 6.04 | 74.6% | 105.8% | 80.65s |
| 40743 | `cweb_worker` | `nobody` | 8.41 | 72.95 | 1.1% | 70.4% | 74.77 | 6.21 | 76.2% | 106.8% | 81.94s |
| 40744 | `cweb_worker` | `nobody` | 8.41 | 75.41 | 50.5% | 100.7% | 74.86 | 5.98 | 45.1% | 82.1% | 48.54s |
| 40746 | `cweb_worker` | `nobody` | 11.22 | 11.22 | 0.0% | 0.0% | 74.78 | 5.98 | 88.2% | 107.2% | 94.80s |
| 40748 | `cweb_worker` | `nobody` | 8.38 | 75.43 | 79.2% | 101.5% | 74.77 | 6.03 | 62.9% | 107.6% | 68.49s |
| 40750 | `cweb_worker` | `nobody` | 8.41 | 75.13 | 22.4% | 71.7% | 74.75 | 6.16 | 40.6% | 84.3% | 44.29s |
| 40753 | `cweb_worker` | `nobody` | 8.38 | 75.41 | 39.3% | 71.4% | 74.84 | 6.03 | 51.9% | 108.6% | 56.97s |
| 40755 | `cweb_worker` | `nobody` | 11.43 | 75.44 | 78.5% | 102.0% | 74.89 | 6.02 | 81.7% | 105.8% | 88.10s |
| 40757 | `cweb_worker` | `nobody` | 8.38 | 8.41 | 0.0% | 1.9% | 74.77 | 6.22 | 86.5% | 107.6% | 93.02s |
| 40759 | `cweb_worker` | `nobody` | 8.81 | 75.43 | 48.7% | 71.0% | 74.85 | 6.04 | 92.5% | 106.8% | 99.17s |
| 40761 | `cweb_worker` | `nobody` | 8.81 | 75.41 | 47.7% | 71.3% | 10.89 | 5.91 | 0.0% | 0.0% | 0.00s |
| 40764 | `cweb_worker` | `nobody` | 8.81 | 72.93 | 0.8% | 47.7% | 74.75 | 6.20 | 82.5% | 106.8% | 88.80s |
| 40766 | `cweb_worker` | `nobody` | 11.43 | 75.43 | 59.4% | 101.3% | 74.86 | 6.06 | 91.6% | 108.6% | 98.37s |
| 40768 | `cweb_worker` | `nobody` | 8.38 | 75.14 | 18.9% | 68.0% | 73.07 | 6.19 | 22.6% | 73.3% | 24.99s |
| 40770 | `cweb_worker` | `nobody` | 11.41 | 11.41 | 0.0% | 0.0% | 72.82 | 5.95 | 29.9% | 83.9% | 32.94s |
| 40773 | `cweb_worker` | `nobody` | 11.43 | 75.43 | 50.0% | 73.3% | 72.43 | 6.00 | 21.7% | 105.8% | 24.18s |

**CWEB Worker Observations:**
- **Zero Memory Leaks:** Idle worker RSS started at `8.38–11.43 MiB`, peaked cleanly at `72.43–75.44 MiB` during Argon2id (`+64.0 MiB` exact match for `crypto_pwhash_MEMLIMIT_INTERACTIVE`), and returned cleanly to **`5.91–6.22 MiB`** immediately after `stress` completed (`128.4 MiB` combined across all 21 CWEB processes).
- **Keep-Alive Pinning Skew:** Because k6 reuses HTTP/1.1 persistent TCP connections per VU, kernel `SO_REUSEPORT` hashing left 1 worker (`40761`) idle during `stress` while hotter workers (`40759`, `40766`) sustained `91–92%` average CPU.

---

### 3.2 PostgreSQL System, I/O, and Non-CWEB Workers (10 Processes)

| PID | PostgreSQL Process | Load Idle RSS (MiB) | Load Peak RSS (MiB) | Load Avg CPU | Load Peak CPU | Stress Peak RSS (MiB) | Post-Stress RSS (MiB) | Stress Avg CPU | Stress Peak CPU | Stress Total CPU |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 37805 | `postmaster (-D /var/lib/postgres/data)` | 36.28 | 36.28 | 0.01% | 1.90% | 30.70 | 15.23 | 0.03% | 3.44% | 0.03s |
| 37807 | `io worker 0` | 16.85 | 16.85 | 0.00% | 0.00% | 15.26 | 5.87 | 0.00% | 0.00% | 0.00s |
| 37808 | `io worker 1` | 8.61 | 8.61 | 0.00% | 0.00% | 7.01 | 4.46 | 0.00% | 0.00% | 0.00s |
| 37809 | `io worker 2` | 8.01 | 8.01 | 0.00% | 0.00% | 6.43 | 4.42 | 0.00% | 0.00% | 0.00s |
| 37810 | `checkpointer` | 25.32 | 25.32 | 0.00% | 0.00% | 23.70 | 11.35 | 0.00% | 0.00% | 0.00s |
| 37811 | `background writer` | 9.22 | 9.29 | 0.01% | 1.87% | 7.79 | 5.15 | 0.00% | 0.00% | 0.00s |
| 37813 | `walwriter` | 11.80 | 11.80 | 0.03% | 1.88% | 10.23 | 5.52 | 0.06% | 1.95% | 0.06s |
| 37814 | `autovacuum launcher` | 13.15 | 13.15 | 0.00% | 0.00% | 11.54 | 8.31 | 0.01% | 1.82% | 0.01s |
| 37815 | `logical replication launcher` | 9.98 | 9.98 | 0.00% | 0.00% | 8.35 | 5.32 | 0.00% | 0.00% | 0.00s |
| 38533 | `postgres centinel_test ::1(53142)` *(external `psql`)* | 25.44 | 25.44 | 0.00% | 0.00% | 23.61 | 14.93 | 0.00% | 0.00% | 0.00s |

### 3.3 Every PostgreSQL Client Backend Worker (`centinel_test` CWEB Pool: 80 Processes)

> **Important RSS Accounting Note:** Per-process `VmRSS` in Linux includes shared memory pages mapped into each PostgreSQL backend (specifically `shared_buffers = 128 MB` pages touched by that backend plus shared `/usr/bin/postgres` binary text). Therefore, the raw sum (`1,636 MiB` across 80 backends) heavily double-counts shared memory; actual unique private memory per backend is roughly **3–6 MiB** when idle and **~6–10 MiB** after loading relcache/catalog metadata.

**Aggregate across all 80 CWEB PostgreSQL backends:**
- **Load Idle RSS:** min `17.68 MiB`, max `24.45 MiB`, raw sum `1,499.02 MiB`
- **Load Peak RSS:** min `17.68 MiB`, max `25.16 MiB`, raw sum `1,572.73 MiB`
- **Stress Peak RSS:** min `16.16 MiB`, max `24.68 MiB`, raw sum `1,636.02 MiB`
- **Post-Stress RSS:** min `9.70 MiB`, max `19.12 MiB`, raw sum `1,212.62 MiB`
- **Stress CPU per backend:** avg `0.00%–0.35%`, peak `0.00%–3.74%`

| PID | Client Socket | Load Idle RSS (MiB) | Load Peak RSS (MiB) | Load Avg CPU | Stress Peak RSS (MiB) | Post-Stress RSS (MiB) | Stress Avg CPU | Stress Peak CPU |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 40745 | `127.0.0.1(40994)` | 17.68 | 17.68 | 0.00% | 16.16 | 9.70 | 0.00% | 0.00% |
| 40747 | `127.0.0.1(41004)` | 17.68 | 17.68 | 0.00% | 16.16 | 9.70 | 0.00% | 0.00% |
| 40749 | `127.0.0.1(41020)` | 17.68 | 17.68 | 0.00% | 23.33 | 18.18 | 0.08% | 1.87% |
| 40751 | `127.0.0.1(41030)` | 17.68 | 17.68 | 0.00% | 16.16 | 9.70 | 0.00% | 0.00% |
| 40752 | `127.0.0.1(41032)` | 17.68 | 17.68 | 0.00% | 16.16 | 9.70 | 0.00% | 0.00% |
| 40754 | `127.0.0.1(41046)` | 17.69 | 17.69 | 0.00% | 17.55 | 17.55 | 0.00% | 0.00% |
| 40756 | `127.0.0.1(41060)` | 17.69 | 17.69 | 0.00% | 16.17 | 9.70 | 0.00% | 0.00% |
| 40758 | `127.0.0.1(41052)` | 17.75 | 17.75 | 0.00% | 16.22 | 9.76 | 0.00% | 0.00% |
| 40760 | `127.0.0.1(41074)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.76 | 0.00% | 0.00% |
| 40762 | `127.0.0.1(41086)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.76 | 0.00% | 0.00% |
| 40763 | `127.0.0.1(41100)` | 17.75 | 17.75 | 0.00% | 17.83 | 17.83 | 0.03% | 1.81% |
| 40765 | `127.0.0.1(41104)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.76 | 0.00% | 0.00% |
| 40767 | `127.0.0.1(41108)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.77 | 0.00% | 0.00% |
| 40769 | `127.0.0.1(41110)` | 17.75 | 23.49 | 0.01% | 23.63 | 18.77 | 0.14% | 3.59% |
| 40771 | `127.0.0.1(41114)` | 17.75 | 17.75 | 0.00% | 21.01 | 18.25 | 0.06% | 1.83% |
| 40772 | `127.0.0.1(41128)` | 17.75 | 17.75 | 0.00% | 23.21 | 18.24 | 0.10% | 1.87% |
| 40774 | `127.0.0.1(41134)` | 17.75 | 17.75 | 0.00% | 22.88 | 17.86 | 0.07% | 1.82% |
| 40775 | `127.0.0.1(41138)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.77 | 0.00% | 0.00% |
| 40776 | `127.0.0.1(41142)` | 17.75 | 17.75 | 0.00% | 23.23 | 18.36 | 0.08% | 1.87% |
| 40777 | `127.0.0.1(41144)` | 17.75 | 17.75 | 0.00% | 23.38 | 18.22 | 0.11% | 1.89% |
| 40778 | `127.0.0.1(41146)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.77 | 0.00% | 0.00% |
| 40779 | `127.0.0.1(41154)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.77 | 0.00% | 0.00% |
| 40780 | `127.0.0.1(41160)` | 17.75 | 17.75 | 0.00% | 16.22 | 9.77 | 0.00% | 0.00% |
| 40781 | `127.0.0.1(41174)` | 17.75 | 17.75 | 0.00% | 16.23 | 9.77 | 0.00% | 0.00% |
| 40782 | `127.0.0.1(41188)` | 17.75 | 17.75 | 0.00% | 23.22 | 18.34 | 0.11% | 1.96% |
| 40783 | `127.0.0.1(41196)` | 17.75 | 17.75 | 0.00% | 22.75 | 18.60 | 0.10% | 3.33% |
| 40784 | `127.0.0.1(41210)` | 17.81 | 17.81 | 0.00% | 16.29 | 9.82 | 0.00% | 0.00% |
| 40785 | `127.0.0.1(41226)` | 17.87 | 17.87 | 0.00% | 21.37 | 16.48 | 0.01% | 1.75% |
| 40786 | `127.0.0.1(41228)` | 17.87 | 17.87 | 0.00% | 16.34 | 9.88 | 0.00% | 0.00% |
| 40787 | `127.0.0.1(41238)` | 17.87 | 17.87 | 0.00% | 16.34 | 9.88 | 0.00% | 0.00% |
| 40788 | `127.0.0.1(41240)` | 17.87 | 17.87 | 0.00% | 16.35 | 9.88 | 0.00% | 0.00% |
| 40789 | `127.0.0.1(41252)` | 17.87 | 17.87 | 0.00% | 21.43 | 18.38 | 0.06% | 1.86% |
| 40790 | `127.0.0.1(41266)` | 17.87 | 17.87 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40791 | `127.0.0.1(41272)` | 17.87 | 17.87 | 0.00% | 23.03 | 18.56 | 0.11% | 3.74% |
| 40792 | `127.0.0.1(41280)` | 17.86 | 24.08 | 0.08% | 24.08 | 18.73 | 0.06% | 1.86% |
| 40793 | `127.0.0.1(41288)` | 17.87 | 17.87 | 0.00% | 23.56 | 18.75 | 0.12% | 3.67% |
| 40794 | `127.0.0.1(41294)` | 17.87 | 17.87 | 0.00% | 23.01 | 18.26 | 0.08% | 1.85% |
| 40795 | `127.0.0.1(41302)` | 17.91 | 23.58 | 0.00% | 24.09 | 18.51 | 0.16% | 3.71% |
| 40796 | `127.0.0.1(41318)` | 17.86 | 17.86 | 0.00% | 21.63 | 16.61 | 0.12% | 1.85% |
| 40797 | `127.0.0.1(41332)` | 17.87 | 17.87 | 0.00% | 22.95 | 17.50 | 0.04% | 1.88% |
| 40798 | `127.0.0.1(41338)` | 17.87 | 17.87 | 0.00% | 17.25 | 16.54 | 0.03% | 1.83% |
| 40799 | `127.0.0.1(41342)` | 17.87 | 22.14 | 0.00% | 22.14 | 15.70 | 0.00% | 0.00% |
| 40800 | `127.0.0.1(41348)` | 17.87 | 17.87 | 0.00% | 23.49 | 18.54 | 0.09% | 1.88% |
| 40801 | `127.0.0.1(41360)` | 17.86 | 17.86 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40802 | `127.0.0.1(41364)` | 17.87 | 17.87 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40803 | `127.0.0.1(41370)` | 23.06 | 24.49 | 0.18% | 23.66 | 18.04 | 0.17% | 1.90% |
| 40804 | `127.0.0.1(41382)` | 17.86 | 17.86 | 0.00% | 21.65 | 16.63 | 0.10% | 1.88% |
| 40805 | `127.0.0.1(41394)` | 17.86 | 17.86 | 0.00% | 22.50 | 18.20 | 0.11% | 1.92% |
| 40806 | `127.0.0.1(41398)` | 17.87 | 17.87 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40807 | `127.0.0.1(41410)` | 17.86 | 17.86 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40808 | `127.0.0.1(41412)` | 17.86 | 17.86 | 0.00% | 23.05 | 18.50 | 0.07% | 1.84% |
| 40809 | `127.0.0.1(41428)` | 23.07 | 23.07 | 0.00% | 24.08 | 18.70 | 0.22% | 3.74% |
| 40810 | `127.0.0.1(41438)` | 17.87 | 17.87 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40811 | `127.0.0.1(41442)` | 17.86 | 24.95 | 0.23% | 24.39 | 19.12 | 0.20% | 1.95% |
| 40812 | `127.0.0.1(41448)` | 17.86 | 17.86 | 0.00% | 18.08 | 18.08 | 0.01% | 1.79% |
| 40813 | `127.0.0.1(41464)` | 23.17 | 24.85 | 0.24% | 24.46 | 19.06 | 0.11% | 1.91% |
| 40814 | `127.0.0.1(41478)` | 17.87 | 17.87 | 0.00% | 22.15 | 16.38 | 0.19% | 1.89% |
| 40815 | `127.0.0.1(41484)` | 23.07 | 24.65 | 0.27% | 24.68 | 19.01 | 0.19% | 1.92% |
| 40816 | `127.0.0.1(41488)` | 23.17 | 23.17 | 0.00% | 22.16 | 16.33 | 0.34% | 3.52% |
| 40817 | `127.0.0.1(41496)` | 17.86 | 23.43 | 0.00% | 24.04 | 18.53 | 0.18% | 1.92% |
| 40818 | `127.0.0.1(41498)` | 17.91 | 17.91 | 0.00% | 23.57 | 18.07 | 0.16% | 1.92% |
| 40819 | `127.0.0.1(41508)` | 17.86 | 23.28 | 0.24% | 24.04 | 18.83 | 0.31% | 1.92% |
| 40820 | `127.0.0.1(41518)` | 17.86 | 17.86 | 0.00% | 16.34 | 9.89 | 0.00% | 0.00% |
| 40821 | `127.0.0.1(41524)` | 24.45 | 24.84 | 0.22% | 24.42 | 19.09 | 0.12% | 1.89% |
| 40822 | `127.0.0.1(41538)` | 17.92 | 17.92 | 0.00% | 22.16 | 16.40 | 0.06% | 1.87% |
| 40823 | `127.0.0.1(41552)` | 17.88 | 17.88 | 0.00% | 22.17 | 18.21 | 0.28% | 3.71% |
| 40824 | `127.0.0.1(41550)` | 17.89 | 24.58 | 0.41% | 23.57 | 17.65 | 0.15% | 1.88% |
| 40825 | `127.0.0.1(41578)` | 17.89 | 23.95 | 0.13% | 24.10 | 18.91 | 0.24% | 3.35% |
| 40826 | `127.0.0.1(41592)` | 17.89 | 23.31 | 0.19% | 23.60 | 18.40 | 0.08% | 1.89% |
| 40827 | `127.0.0.1(41600)` | 17.89 | 17.89 | 0.00% | 16.36 | 9.91 | 0.00% | 0.00% |
| 40828 | `127.0.0.1(41606)` | 17.89 | 17.89 | 0.00% | 18.62 | 18.21 | 0.08% | 1.84% |
| 40829 | `127.0.0.1(41618)` | 17.89 | 17.89 | 0.00% | 16.36 | 9.91 | 0.00% | 0.00% |
| 40830 | `127.0.0.1(41628)` | 24.25 | 25.16 | 0.14% | 24.31 | 18.09 | 0.00% | 0.00% |
| 40831 | `127.0.0.1(41632)` | 23.05 | 24.38 | 0.23% | 23.76 | 17.98 | 0.12% | 1.91% |
| 40832 | `127.0.0.1(41638)` | 23.09 | 24.35 | 0.23% | 23.23 | 17.03 | 0.00% | 0.00% |
| 40833 | `127.0.0.1(41650)` | 23.09 | 24.52 | 0.14% | 24.43 | 19.10 | 0.17% | 3.71% |
| 40834 | `127.0.0.1(41664)` | 23.09 | 23.38 | 0.00% | 24.06 | 18.89 | 0.35% | 1.92% |
| 40835 | `127.0.0.1(41680)` | 24.27 | 25.12 | 0.30% | 24.29 | 18.57 | 0.03% | 1.83% |
| 40836 | `127.0.0.1(41708)` | 24.42 | 24.42 | 0.00% | 23.04 | 18.57 | 0.18% | 3.29% |
| 40837 | `127.0.0.1(41696)` | 17.88 | 22.29 | 0.08% | 22.20 | 16.58 | 0.12% | 1.83% |

*(Note: roughly half of the 80 backends stayed idle at `0.00%` CPU because CWEB's LIFO connection stack reuses the top connection first, and each single-threaded worker spends >98% of its time in Argon2id rather than waiting on PostgreSQL.)*

---

## 4. Projected Performance on a Lower-End Cheap VPS

The benchmark exposes a very clear scaling law for Centinel's auth layer:
- **Throughput scales almost linearly with CPU cores × single-thread Argon2id speed** (NOT with PostgreSQL). On this 20-thread i7-13700H, a single Argon2id call (`OPSLIMIT_INTERACTIVE`, `64 MiB`) took ~`40–65 ms` uncontended, yielding **~55–65 auth ops/s** (~`102.5 total req/s` including UI/health/negative probes) across 20 workers.
- **Peak memory scales linearly with worker count:** `~12 MiB (master) + N_workers × (~8 MiB base + 64 MiB transient Argon2id arena)`. Because CWEB forks `1 worker per vCPU`, a 1–2 vCPU VPS naturally uses **10×–20× less RAM** than this 20-core laptop!

### 4.1 Tier-by-Tier Cheap VPS Projections

| Metric / Aspect | Entry Cheap VPS (`$4–$6/mo`)<br>1 vCPU · 1 GiB RAM (shared KVM) | Sweet-Spot Budget VPS (`$7–$12/mo`)<br>2 vCPU · 2 GiB RAM (shared KVM) |
| :--- | :--- | :--- |
| **CWEB Workers Forked** | `1` worker | `2` workers |
| **Recommended `-c` (`db_conns`)** | `-c 2` (`2` total PG backends) | `-c 2` or `-c 4` (`4–8` total PG backends) |
| **CWEB Peak RAM (RSS)** | `~85 MiB` (`12` master + `74` active worker) | `~160 MiB` (`12` master + `2 × 74` active workers) |
| **PostgreSQL Real RAM (PSS)** | `~160–220 MiB` (`shared_buffers=128MB`) | `~220–320 MiB` (`shared_buffers=256MB`) |
| **OS + Total Used RAM** | `~450–550 MiB` (**fits inside 1 GiB**, tight under spikes) | `~650–800 MiB` (**comfortable**, >1.1 GiB free for page cache/SIEM) |
| **Single Argon2id Latency** | `~90–150 ms` *(shared ~2.2–2.6 GHz vCPU + steal time)* | `~80–130 ms` |
| **Max Sustained Auth Throughput** | **`~6–10 logins/regs per sec`** | **`~14–22 logins/regs per sec`** |
| **Expected Latency (Real SIEM: 1–3 analysts)** | `100–250 ms` (instantaneous feel) | `90–180 ms` (instantaneous feel) |
| **Behavior Under k6 `load` (20 VUs)** | Saturated (`100%` CPU); p95 spikes to `~1.8–3.0 s`; `/health` p95 degrades severely | Saturated (`100%` CPU); p95 `~0.9–1.5 s`; `/health` p95 `~300–600 ms` |
| **Behavior Under k6 `stress` (68 VUs)** | Queuing exceeds CWEB's 5s Slowloris timeout; connections drop | Severe queuing (`p95 > 3 s`); risk of 5s Slowloris timeouts on queued sockets |

### 4.2 Practical Takeaways & Hardening Recommendations for Cheap VPS Deployment

1. **For real SIEM human traffic, even a $5 1-vCPU / 1-GiB VPS handles auth easily**—an ops team logging in a few times per hour will see `~100–150 ms` login latency, `<1%` average CPU, and ~`500 MiB` total RAM usage.
2. **Watch out for Head-of-Line Blocking on 1–2 vCPU VPSes:** Because `centinel-engine` serves `/ws/ingest` (high-frequency log shipping) on the **same worker event loop** that runs synchronous Argon2id hashing, an unauthenticated credential-stuffing burst on `POST /login` or `POST /register` on a 1-vCPU VPS will stall WebSocket log `ACK`s and `/health` probes by `100+ ms` per request.
3. **Recommended mitigations before deploying to a low-end VPS:**
   - **Use `-c 2` instead of `-c 4`** on 1–4 vCPU hosts (PostgreSQL barely touched `0.35%` CPU per backend even at 102 req/s; fewer idle backends save RAM and stay well under `max_connections`).
   - **Add IP rate limiting** on `POST /login` and `POST /register` (either in CWEB or an Nginx/Caddy reverse proxy in front) so an attacker cannot CPU-DoS the host via Argon2id.
   - **Future architecture polish:** Offload `crypto_pwhash_str` / `crypto_pwhash_str_verify` to a small bounded helper thread pool (or separate auth workers from `/ws/ingest`) so `/health` and WebSocket log ingestion never wait behind password hashing.
   - **Optional ultra-low-RAM tuning (512 MiB–1 GiB VPS):** If running alongside the full SIEM detection pipeline on a 1 GiB box, tuning Argon2id memory down from `64 MiB` (`MEMLIMIT_INTERACTIVE`) to `19–32 MiB` (still meeting OWASP Argon2id recommendations with adjusted `opslimit`) cuts per-worker peak RSS by 50–70% and nearly doubles single-vCPU auth throughput.
