#!/usr/bin/env bash
# ==============================================================================
# vps-incident-diag: Read-Only Linux VPS Triage & Root-Cause Diagnostic Script
# ==============================================================================
# Purpose : Rapid, zero-risk initial triage for recurring VPS/Hosting incidents:
#           OOM-Kill, Swap absence, Disk/Inode exhaustion, PHP-FPM 503/504,
#           MySQL/MariaDB slow-query locks, failed systemd units, and Docker
#           container health anomalies.
# Safety  : Strictly READ-ONLY against system state & services. Only writes the
#           diagnostic report file to /tmp (or user-specified --output path).
# ==============================================================================

set -uo pipefail

VERSION="1.0.0"
DISK_WARN=85
INODE_WARN=85
MEM_WARN=85
LOAD_MULTIPLIER=1.5
REPORT_FILE="/tmp/health_report_$(hostname -s 2>/dev/null || echo host)_$(date +%Y%m%d_%H%M%S).txt"
ALERT_COUNT=0
WARN_COUNT=0

usage() {
  cat <<'EOF'
Usage: health_check.sh [OPTIONS]

Read-only Linux VPS incident triage script.

Options:
  --disk-warn <pct>    Disk usage alert threshold % (default: 85)
  --inode-warn <pct>   Inode usage alert threshold % (default: 85)
  --mem-warn <pct>     Memory usage alert threshold % (default: 85)
  --output <path>      Custom report output path (default: /tmp/health_report_*.txt)
  -h, --help           Show this help message
  -v, --version        Show script version

Exit codes:
  0  No critical alerts detected
  1  One or more [ALERT] conditions detected
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --disk-warn)  DISK_WARN="${2:?Missing value for --disk-warn}"; shift 2 ;;
    --inode-warn) INODE_WARN="${2:?Missing value for --inode-warn}"; shift 2 ;;
    --mem-warn)   MEM_WARN="${2:?Missing value for --mem-warn}"; shift 2 ;;
    --output)     REPORT_FILE="${2:?Missing value for --output}"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    -v|--version) echo "vps-incident-diag v${VERSION}"; exit 0 ;;
    *)            echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

alert() {
  ALERT_COUNT=$((ALERT_COUNT + 1))
  printf '[ALERT] %s\n' "$1"
}

warn() {
  WARN_COUNT=$((WARN_COUNT + 1))
  printf '[WARN]  %s\n' "$1"
}

ok() {
  printf '[OK]    %s\n' "$1"
}

section() {
  printf '\n=== %s ===\n' "$1"
}

run_report() {
  local host_name os_pretty cpus load_1m load_5m load_15m
  host_name="$(hostname 2>/dev/null || echo unknown)"
  os_pretty="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null || uname -srm)"
  cpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"

  printf '======================================================================\n'
  printf 'VPS INCIDENT TRIAGE REPORT (vps-incident-diag v%s)\n' "$VERSION"
  printf 'Host      : %s\n' "$host_name"
  printf 'OS        : %s\n' "$os_pretty"
  printf 'Timestamp : %s\n' "$(date -Is 2>/dev/null || date)"
  printf 'Thresholds: Disk>=%s%% | Inode>=%s%% | Mem>=%s%% | vCPU=%s\n' "$DISK_WARN" "$INODE_WARN" "$MEM_WARN" "$cpus"
  printf '======================================================================\n'

  # 1. CPU & Load Average
  section "1. CPU & LOAD AVERAGE"
  uptime 2>/dev/null || true
  if [[ -r /proc/loadavg ]]; then
    read -r load_1m load_5m load_15m _ < /proc/loadavg
    local load_high
    load_high="$(awk -v l="$load_1m" -v c="$cpus" -v m="$LOAD_MULTIPLIER" 'BEGIN{print (l >= c*m) ? 1 : 0}')"
    if [[ "$load_high" -eq 1 ]]; then
      alert "High 1m load average: ${load_1m} (vCPUs: ${cpus}, 5m: ${load_5m}, 15m: ${load_15m})"
    else
      ok "Load average within normal range (${load_1m}, ${load_5m}, ${load_15m} across ${cpus} vCPU)"
    fi
  fi

  # 2. Memory, Swap & OOM-Kill Signals
  section "2. MEMORY, SWAP & OOM-KILLER"
  if command -v free >/dev/null 2>&1; then
    free -h
    local mem_pct swap_total
    mem_pct="$(free | awk '/^Mem:/ {if ($2>0) printf "%.0f", (($2-$7)/$2)*100; else print 0}')"
    swap_total="$(free -b | awk '/^Swap:/ {print $2}')"

    if [[ -n "$mem_pct" && "$mem_pct" -ge "$MEM_WARN" ]]; then
      alert "Memory usage at ${mem_pct}% (threshold: ${MEM_WARN}%)"
    else
      ok "Memory usage at ${mem_pct:-N/A}%"
    fi

    if [[ "${swap_total:-0}" -eq 0 ]]; then
      warn "Swap is 0 B — high risk of cascading OOM-Kill on mariadbd/php-fpm under traffic spikes"
    else
      ok "Swap configured ($(free -h | awk '/^Swap:/ {print $2}'))"
    fi
  else
    warn "'free' command not available (non-Linux host?)"
  fi

  local oom_hits=""
  if [[ -r /var/log/kern.log ]]; then
    oom_hits="$(grep -E "Out of memory: Killed process|oom-kill" /var/log/kern.log 2>/dev/null | tail -n 10 || true)"
  elif [[ -r /var/log/syslog ]]; then
    oom_hits="$(grep -E "Out of memory: Killed process|oom-kill" /var/log/syslog 2>/dev/null | tail -n 10 || true)"
  elif command -v journalctl >/dev/null 2>&1; then
    oom_hits="$(journalctl -k -n 500 --no-pager 2>/dev/null | grep -E "Out of memory: Killed process|oom-kill" | tail -n 10 || true)"
  fi

  if [[ -n "$oom_hits" ]]; then
    alert "Recent kernel OOM-Killer events detected:"
    printf '%s\n' "$oom_hits"
  else
    ok "No recent OOM-Killer events found in readable kernel logs"
  fi

  # 3. Disk & Inode Pressure
  section "3. DISK & INODE USAGE"
  local disk_alerts=0
  while read -r fs type size used avail pct mnt; do
    local pnum="${pct%%%}"
    if [[ "$pnum" =~ ^[0-9]+$ && "$pnum" -ge "$DISK_WARN" ]]; then
      alert "Disk ${mnt} (${fs}, ${type}) at ${pct} (${used}/${size}, avail ${avail})"
      disk_alerts=1
    fi
  done < <(df -hPT -x tmpfs -x devtmpfs -x overlay 2>/dev/null | awk 'NR>1')

  if [[ "$disk_alerts" -eq 0 ]]; then
    ok "All mounted filesystems below ${DISK_WARN}% disk threshold"
  else
    printf '\nTop directories under /var, /home, /www, /opt (read-only scan):\n'
    du -xh --max-depth=2 /var /home /www /opt 2>/dev/null | sort -hr | head -n 10 || true
    printf '\nLog files larger than 100MB:\n'
    find /var/log /www/wwwlogs /www/server/data -type f -size +100M -ls 2>/dev/null | head -n 10 || true
  fi

  local inode_alerts=0
  while read -r fs itotal iused iavail ipct mnt; do
    local inum="${ipct%%%}"
    if [[ "$inum" =~ ^[0-9]+$ && "$inum" -ge "$INODE_WARN" ]]; then
      alert "Inode usage on ${mnt} (${fs}) at ${ipct} (${iused}/${itotal})"
      inode_alerts=1
    fi
  done < <(df -Pi -x tmpfs -x devtmpfs -x overlay 2>/dev/null | awk 'NR>1')

  [[ "$inode_alerts" -eq 0 ]] && ok "All filesystems below ${INODE_WARN}% inode threshold"

  # 4. Top Resource Consumers
  section "4. TOP PROCESSES (CPU & RSS MEMORY)"
  printf -- '-- Top 5 by CPU --\n'
  ps aux --sort=-%cpu 2>/dev/null | awk 'NR<=6 {printf "%-10s %-7s %5s%% %5s%% %s\n", $1, $2, $3, $4, $11}' || ps aux | head -n 6
  printf -- '-- Top 5 by Memory --\n'
  ps aux --sort=-%mem 2>/dev/null | awk 'NR<=6 {printf "%-10s %-7s %5s%% %5s%% %s\n", $1, $2, $3, $4, $11}' || true

  # 5. Systemd Services & Web/DB Stack Health
  section "5. SYSTEMD & CORE SERVICES"
  if command -v systemctl >/dev/null 2>&1; then
    local failed_units
    failed_units="$(systemctl --failed --no-legend --no-pager 2>/dev/null || true)"
    if [[ -n "$failed_units" ]]; then
      alert "Failed systemd units detected:"
      printf '%s\n' "$failed_units"
    else
      ok "No failed systemd units"
    fi

    # Check common web/DB/PHP services if installed
    local svc state
    for svc in nginx apache2 httpd mariadb mysql docker caddy; do
      if systemctl list-unit-files "${svc}.service" 2>/dev/null | grep -q "^${svc}\.service"; then
        state="$(systemctl is-active "${svc}.service" 2>/dev/null || true)"
        if [[ "$state" != "active" ]]; then
          alert "Service ${svc}.service is ${state}"
        else
          ok "Service ${svc}.service is active"
        fi
      fi
    done

    # Check all php-fpm units (including aaPanel php-fpm-74 / php-fpm-83)
    while read -r unit _; do
      [[ -z "$unit" ]] && continue
      state="$(systemctl is-active "$unit" 2>/dev/null || true)"
      if [[ "$state" != "active" ]]; then
        alert "PHP-FPM unit ${unit} is ${state} (check OOMPolicy / Restart settings)"
      else
        ok "PHP-FPM unit ${unit} is active"
      fi
    done < <(systemctl list-unit-files 'php*fpm*.service' --no-legend 2>/dev/null || true)
  else
    warn "systemctl not available on this host"
  fi

  # 6. Docker Container Health (if installed)
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    section "6. DOCKER CONTAINERS"
    local bad_containers
    bad_containers="$(docker ps -a --format '{{.Names}}\t{{.Status}}' 2>/dev/null | grep -Ei 'unhealthy|restarting|exited \([1-9]' || true)"
    if [[ -n "$bad_containers" ]]; then
      alert "Unhealthy / restarting / failed Docker containers:"
      printf '%s\n' "$bad_containers"
    else
      local total_c
      total_c="$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')"
      ok "All ${total_c} running Docker containers look healthy"
    fi
  fi

  # 7. Web/PHP/MySQL Incident Signals (Read-Only)
  section "7. WEB / PHP-FPM / DATABASE LOG SIGNALS"
  local slow_found=0
  for f in /www/server/data/mysql-slow.log /var/log/mysql/mysql-slow.log /var/log/mariadb/mariadb-slow.log; do
    if [[ -r "$f" ]]; then
      slow_found=1
      local sz_mb
      sz_mb="$(du -m "$f" 2>/dev/null | awk '{print $1}')"
      if [[ "${sz_mb:-0}" -ge 50 ]]; then
        warn "Large MySQL/MariaDB slow log: ${f} (${sz_mb} MB) — inspect table locks / unindexed 404 logs"
      else
        ok "MySQL/MariaDB slow log: ${f} (${sz_mb} MB)"
      fi
    fi
  done

  for f in /www/server/php/*/var/log/php-fpm.log /var/log/php*-fpm.log; do
    [[ -r "$f" ]] || continue
    slow_found=1
    local mc_hits
    mc_hits="$(grep -cE "max_children|SIGKILL|server reached" "$f" 2>/dev/null || true)"
    if [[ "${mc_hits:-0}" -gt 0 ]]; then
      warn "PHP-FPM saturation/kill signals in ${f}: ${mc_hits} matches"
    fi
  done

  # Quick check for recent 5xx errors in aaPanel/Nginx/Apache access logs
  local log_5xx=0
  for logdir in /www/wwwlogs /var/log/nginx /var/log/apache2; do
    [[ -d "$logdir" ]] || continue
    local cnt
    cnt="$(find "$logdir" -maxdepth 1 -type f \( -name '*access*' -o -name '*.log' \) -mmin -60 -print0 2>/dev/null \
      | xargs -0 -r tail -n 500 2>/dev/null | grep -cE '" 50[0234] ' 2>/dev/null || true)"
    log_5xx=$((log_5xx + ${cnt:-0}))
  done
  if [[ "$log_5xx" -gt 20 ]]; then
    alert "Detected ${log_5xx} HTTP 5xx responses in recent web access log tails (last 60m active logs)"
  elif [[ "$log_5xx" -gt 0 ]]; then
    warn "Detected ${log_5xx} HTTP 5xx responses in recent web access log tails"
  else
    ok "No elevated 5xx responses detected in sampled web access logs"
  fi
  [[ "$slow_found" -eq 0 ]] && printf 'Info: No standard aaPanel/MySQL/PHP-FPM log paths found on this host.\n'

  # Summary Footer
  section "SUMMARY"
  printf 'Alerts  : %d\n' "$ALERT_COUNT"
  printf 'Warnings: %d\n' "$WARN_COUNT"
  printf 'Report  : %s\n' "$REPORT_FILE"

  if [[ "$ALERT_COUNT" -gt 0 ]]; then
    return 1
  fi
  return 0
}

mkdir -p "$(dirname "$REPORT_FILE")"
run_report | tee "$REPORT_FILE"
pipe_rc=("${PIPESTATUS[@]}")

if [[ "${pipe_rc[1]}" -ne 0 ]]; then
  exit "${pipe_rc[1]}"
fi
exit "${pipe_rc[0]}"
