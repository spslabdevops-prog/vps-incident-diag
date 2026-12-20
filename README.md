# vps-incident-diag

Lightweight, **strictly read-only** Linux diagnostic tool built for VPS, Hosting, and Cloud Infrastructure Support teams (Tier 2/3 & SysAdmin) to accelerate initial incident triage and reduce Mean Time to Diagnose (MTTD).

## Why This Exists

In production hosting environments (Ubuntu/Debian, aaPanel, Nginx/Apache, PHP-FPM, MariaDB/MySQL, Docker), recurring outages often follow predictable failure chains:

- **Cascading OOM-Kills** on VPS instances without Swap (`0 B` Swap + oversized `pm.max_children`), causing `systemd` (`OOMPolicy=stop`) to shut down PHP-FPM and trigger widespread `HTTP 503/504`.
- **Disk & Inode Exhaustion** from unrotated web/database logs (e.g. >100 MB `mysql-slow.log`) or cache/session buildup.
- **Database Table Locks & 5xx Spikes** triggered by uncached 404 bot scans hitting default VirtualHosts.
- **Container Crash Loops** on Docker Compose hosts.

`vps-incident-diag` packages the standard first-5-minute read-only checks into a single threshold-aware script so engineers can isolate root causes safely without modifying production state.

## Safety Guarantees

- **100% Read-Only against services & configuration**: Never restarts services, edits configs, or deletes files.
- **Zero external dependencies**: Pure Bash (`health_check.sh`) and 100% Python 3 stdlib (`diag.py`) using standard Linux coreutils (`df`, `du`, `free`, `ps`, `systemctl`, `grep`, `awk`).
- **Predictable exit codes**: Returns `0` when healthy and `1` when one or more `[ALERT]` thresholds are breached.

## Quick Start

### 1. Bash Triage Script (`health_check.sh`)

```bash
chmod +x health_check.sh
./health_check.sh
```

Custom thresholds and output path:

```bash
./health_check.sh --disk-warn 80 --mem-warn 80 --inode-warn 80 --output /tmp/triage.txt
```

Reports are printed to `stdout` and archived to `/tmp/health_report_<host>_<timestamp>.txt`.

### 2. Python 3 Diagnostic CLI (`diag.py` v1.1.0 — Zero Dependencies)

```bash
chmod +x diag.py
# Paste-ready Markdown for incident tickets (with IP/hostname masking)
python3 diag.py --format markdown --redact

# Structured JSON for automation / CI integration
python3 diag.py --format json --log-lines 2000 --output /tmp/diag.json
```

Run unit tests locally (pure Python stdlib `unittest`):

```bash
python3 -m unittest discover -s tests -v
```

## What It Checks

1. **CPU & Load Average**: Compares 1m/5m/15m load against vCPU count.
2. **Memory, Swap & OOM-Killer**: Checks available RAM, flags `0 B` Swap configurations, and scans `kern.log` / `syslog` / `journalctl` for recent kernel OOM kills.
3. **Disk & Inode Pressure**: Evaluates all mounted filesystems; when over threshold, automatically lists top directories and log files `>100 MB`.
4. **Top Resource Consumers**: Top 5 processes by CPU and RSS memory.
5. **Systemd & Web/DB Stack**: Lists failed units and checks `nginx`, `apache2`/`httpd`, `mariadb`/`mysql`, `docker`, `caddy`, and all `php*fpm*` units.
6. **Docker Health**: Detects `unhealthy`, `restarting`, or non-zero `exited` containers.
7. **Web / PHP-FPM / DB Log Signals**: Checks slow-query log growth, PHP-FPM `max_children`/`SIGKILL` saturation markers, and recent `5xx` spikes.
8. **Apache / Nginx `:443` Default VirtualHost Audit (`diag.py`)**: Inspects `apachectl -S` / `httpd -S` / `nginx -T` to flag missing `:443` catch-all blocks that leak bare-IP bot scans into the first alphabetical tenant.
9. **PHP-FPM Systemd `OOMPolicy` & `Restart` Audit (`diag.py`)**: Detects `OOMPolicy=stop` or `Restart=no` across `php*fpm*.service` units.
10. **Top 404/5xx Offending IPs & Read-Only Hygiene (`diag.py`)**: Ranks Top 5 `404`/`5xx` client IPs from recent access logs (with optional `--redact` masking) and checks shell profiles for suspicious `NODE_OPTIONS` hooks or `0-byte` `index.php` / `wp-config.php` files.

## Roadmap

- [x] **v1.0**: Read-only Bash triage script (`health_check.sh`) covering OOM-kill, Swap, Disk/Inode, systemd, Docker, and Web/DB log signals.
- [x] **v1.1**: Zero-dependency Python 3 diagnostic CLI (`diag.py`) with `text`/`markdown`/`json` output, `--redact`, Apache/Nginx `:443` default vhost audit, PHP-FPM `OOMPolicy` checks, Top 404/5xx IP ranking, and `unittest` suite.
- [ ] **v1.2**: Prometheus + Node Exporter + cAdvisor + Grafana alert rules (`predict_linear` disk alerts, OOM & container restart alerts).
- [ ] **v2.0**: Ansible role for multi-node rollout and DR verification.
