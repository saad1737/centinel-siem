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
make clean && make
sudo ./centinel-engine -p 8765 -b 16 -k ./keywords.txt
```

## CLI Options
- `-p, --port <port>`: Port to bind (default: `8765`)
- `-b, --batch <size>`: Batch flush threshold (default: `2048`)
- `-k, --keywords <file>`: Path to newline-separated keywords file (default: `keywords.txt`)
- `-h, --help`: Display help menu