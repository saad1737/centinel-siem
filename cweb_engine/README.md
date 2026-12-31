# Centinel SIEM — CWEB Engine

High-performance `io_uring` WebSocket ingestion engine with a two-stage log flagging pipeline (FNV-1a keyword hash table + PCRE2 JIT regex matching).

## Dependencies

Install the required C build tools and shared libraries (`libpcre2-8`, `libsodium`, `libjwt`, `libpq`) before compiling:

### Arch Linux / CachyOS
```bash
sudo pacman -S base-devel pcre2 libsodium libjwt postgresql-libs
```

### Ubuntu 22.04+ / Debian 12+
```bash
sudo apt update && sudo apt install -y build-essential libpcre2-dev libsodium-dev libjwt-dev libpq-dev
```

### RHEL 9 / Fedora
```bash
sudo dnf install -y gcc make pcre2-devel libsodium-devel libjwt-devel libpq-devel
```

*(Note: `libcweb` must also be built and installed on the system.)*

## Build & Run

```bash
cd "$(git rev-parse --show-toplevel)/cweb_engine"
make clean && make
sudo ./centinel-engine -p 8765 -b 16 -k ./keywords.txt
```

## Optional Gemini assistant

Install the additional build dependencies once, then use the same engine command with `-a`. Run these commands from anywhere inside the checkout.

```bash
# Ubuntu / Debian
sudo apt install pkg-config libevent-dev libcurl4-openssl-dev libjson-c-dev
# Arch / CachyOS
# sudo pacman -S pkgconf libevent curl json-c
# RHEL / Fedora
# sudo dnf install pkgconf-pkg-config libevent-devel libcurl-devel json-c-devel

cd "$(git rev-parse --show-toplevel)"
test -e .env || install -m 600 .env.example .env
${EDITOR:-vi} .env  # Set GEMINI_API_KEY and confirm GEMINI_MODEL
cd cweb_engine
make
# Set CENTINEL_DB_URL in your shell to your existing PostgreSQL 16 connection string.
sudo --preserve-env=CENTINEL_DB_URL ./centinel-engine -p 8765 -b 16 -a
```

Open `http://localhost:8765`, sign in and select **Assistant**. Each AI question sends the question, live counters and an optional database summary to Gemini. The summary uses source aliases and excludes raw log text. Omit `-a` for benchmarks.

## CLI Options
- `-a, --ai` Start the local Gemini assistant (default off).
- `-p, --port <port>`: Port to bind (default: `8765`)
- `-b, --batch <size>`: Batch flush threshold (default: `2048`)
- `-k, --keywords <file>`: Path to newline-separated keywords file (default: `keywords.txt`)
- `-h, --help`: Display help menu