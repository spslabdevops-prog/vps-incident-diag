#!/usr/bin/env python3
"""
vps-incident-diag: Zero-Dependency Read-Only Linux VPS Incident Triage CLI (v1.1.0)
===================================================================================
Built strictly on Python 3 stdlib so it runs immediately on any Ubuntu/Debian/RHEL
host without pip installs or external dependencies.

Modules:
  1. Host Resources (CPU Load, RAM/Swap, OOM-Killer, Disk/Inode, Docker Health)
  2. Apache/Nginx Default :443 VirtualHost Audit (prevents bare-IP tenant floods)
  3. PHP-FPM Systemd OOMPolicy & Restart Audit + max_children log signals
  4. Top 404 / 5xx Offending IPs (last N lines of active web access logs)
  5. Read-Only Security Hygiene (NODE_OPTIONS hooks, 0-byte index.php/wp-config.php)

Safety: Strictly READ-ONLY against host services and state. Only writes a report
file when --output is explicitly specified.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import glob
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
from typing import Any

VERSION = "1.1.0"

ACCESS_LOG_DIRS = (
    "/var/log/nginx",
    "/var/log/apache2",
    "/var/log/httpd",
    "/www/wwwlogs",
    "/usr/local/lsws/logs",
)

SHELL_PROFILE_PATHS = (
    "/etc/profile",
    "/etc/bash.bashrc",
    "/root/.bashrc",
    "/root/.profile",
)

WEBROOT_GLOBS = (
    "/var/www/*",
    "/var/www/*/public_html",
    "/www/wwwroot/*",
    "/home/*/public_html",
)

IP_LOG_RE = re.compile(
    r'^(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+(?P<status>\d{3})\b'
)


def run_cmd(args: list[str], timeout: int = 8) -> tuple[int, str, str]:
    """Execute a read-only system command safely without raising on missing binaries."""
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except OSError as exc:
        return 126, "", str(exc)


def add_finding(findings: list[dict[str, Any]], severity: str, module: str, message: str, detail: Any = None) -> None:
    entry: dict[str, Any] = {
        "severity": severity,  # OK | WARN | ALERT | INFO
        "module": module,
        "message": message,
    }
    if detail is not None:
        entry["detail"] = detail
    findings.append(entry)


# ==============================================================================
# PURE PARSERS (UNIT-TESTABLE WITHOUT LIVE LINUX DAEMONS)
# ==============================================================================
def parse_apache_vhost_output(raw_text: str) -> dict[str, Any]:
    """
    Parse `apachectl -S` / `httpd -S` output and detect missing explicit :443 catch-all.
    """
    port443_default = None
    port443_vhosts: list[str] = []
    in_443_block = False

    for line in raw_text.splitlines():
        stripped = line.strip()
        if re.match(r"^(?:\*|[\d\.]+|\[::\]):443\b", stripped):
            in_443_block = True
            if "is a NameVirtualHost" not in stripped:
                port443_vhosts.append(stripped)
            continue
        if re.match(r"^(?:\*|[\d\.]+|\[::\]):\d+\b", stripped):
            in_443_block = False
            continue
        if in_443_block:
            m_def = re.match(r"^default server\s+(\S+)\s+\((.+)\)$", stripped)
            if m_def:
                port443_default = {"server_name": m_def.group(1), "source": m_def.group(2)}
                continue
            m_nv = re.match(r"^port\s+443\s+namevhost\s+(\S+)\s+\((.+)\)$", stripped)
            if m_nv:
                port443_vhosts.append(m_nv.group(1))

    if not port443_default and not port443_vhosts:
        return {"detected": False, "has_safe_catchall": None, "default_server": None, "vhost_count": 0}

    safe_markers = ("000-default", "default", "catchall", "fallback", "deny", "_", "localhost")
    def_name = (port443_default or {}).get("server_name", "").lower()
    def_src = (port443_default or {}).get("source", "").lower()
    has_safe_catchall = any(m in def_name or m in def_src for m in safe_markers) if port443_default else False

    return {
        "detected": True,
        "has_safe_catchall": has_safe_catchall,
        "default_server": port443_default,
        "vhost_count": len(port443_vhosts),
    }


def parse_nginx_config_text(raw_text: str) -> dict[str, Any]:
    """
    Parse `nginx -T` output to check whether at least one :443 listen directive defines `default_server`.
    """
    listen_443_lines: list[str] = []
    has_default_server = False

    for line in raw_text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean.startswith("listen "):
            continue
        if re.search(r"\b443\b", clean):
            listen_443_lines.append(clean)
            if "default_server" in clean:
                has_default_server = True

    if not listen_443_lines:
        return {"detected": False, "has_default_server": None, "listen_443_count": 0}

    return {
        "detected": True,
        "has_default_server": has_default_server,
        "listen_443_count": len(listen_443_lines),
    }


def parse_systemd_show(raw_text: str) -> dict[str, str]:
    """Parse key=value lines returned by `systemctl show`."""
    props: dict[str, str] = {}
    for line in raw_text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def evaluate_php_fpm_unit(props: dict[str, str]) -> list[tuple[str, str]]:
    """Evaluate a parsed systemd PHP-FPM unit for OOMPolicy & Restart resilience."""
    unit = props.get("Id", "php-fpm.service")
    active = props.get("ActiveState", "unknown")
    oom_policy = props.get("OOMPolicy", "")
    restart = props.get("Restart", "no")
    issues: list[tuple[str, str]] = []

    if active != "active":
        issues.append(("ALERT", f"PHP-FPM unit {unit} is {active} (Restart={restart}, OOMPolicy={oom_policy or 'unset'})"))
    if oom_policy.lower() == "stop":
        issues.append(("WARN", f"PHP-FPM unit {unit} has OOMPolicy=stop (single OOM kill stops entire pool; recommend OOMPolicy=continue)"))
    if restart.lower() in ("", "no"):
        issues.append(("WARN", f"PHP-FPM unit {unit} has Restart={restart or 'no'} (recommend Restart=on-failure)"))
    return issues


def parse_access_log_lines(
    lines: list[str],
    top_n: int = 5,
    redact: bool = False,
) -> dict[str, Any]:
    """Aggregate Top N offending IPs for 404 and 5xx HTTP responses."""
    c404: collections.Counter[str] = collections.Counter()
    c5xx: collections.Counter[str] = collections.Counter()
    parsed_lines = 0

    for line in lines:
        m = IP_LOG_RE.match(line.strip())
        if not m:
            continue
        parsed_lines += 1
        ip = m.group("ip")
        status = int(m.group("status"))
        if status == 404:
            c404[ip] += 1
        elif 500 <= status <= 599:
            c5xx[ip] += 1

    ip_map: dict[str, str] = {}

    def fmt_ip(ip: str) -> str:
        if not redact:
            return ip
        if ip not in ip_map:
            ip_map[ip] = f"<IP_{len(ip_map) + 1}>"
        return ip_map[ip]

    top_404 = [{"ip": fmt_ip(ip), "count": cnt} for ip, cnt in c404.most_common(top_n)]
    top_5xx = [{"ip": fmt_ip(ip), "count": cnt} for ip, cnt in c5xx.most_common(top_n)]
    return {
        "parsed_lines": parsed_lines,
        "total_404": sum(c404.values()),
        "total_5xx": sum(c5xx.values()),
        "top_404": top_404,
        "top_5xx": top_5xx,
    }


def parse_node_options_lines(path: str, lines: list[str]) -> list[dict[str, Any]]:
    """Detect suspicious NODE_OPTIONS preload persistence hooks in shell profile files."""
    hits: list[dict[str, Any]] = []
    suspicious_re = re.compile(r"NODE_OPTIONS\s*=.*(--require|-r\s|\.cjs|/tmp/|configstore)", re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if suspicious_re.search(stripped):
            hits.append({"file": path, "line": idx, "snippet": stripped[:140]})
    return hits


# ==============================================================================
# LIVE SYSTEM AUDIT MODULES (STRICTLY READ-ONLY)
# ==============================================================================
def audit_host_resources(
    findings: list[dict[str, Any]],
    disk_warn: int,
    inode_warn: int,
    mem_warn: int,
) -> dict[str, Any]:
    metrics: dict[str, Any] = {}
    cpus = os.cpu_count() or 1
    metrics["vcpus"] = cpus

    # 1. Load average
    try:
        l1, l5, l15 = os.getloadavg()
        metrics["load"] = {"1m": round(l1, 2), "5m": round(l5, 2), "15m": round(l15, 2)}
        if l1 >= cpus * 1.5:
            add_finding(findings, "ALERT", "host", f"High 1m load average: {l1:.2f} (vCPUs={cpus}, 5m={l5:.2f})")
        else:
            add_finding(findings, "OK", "host", f"Load average normal ({l1:.2f}, {l5:.2f}, {l15:.2f} across {cpus} vCPU)")
    except OSError:
        pass

    # 2. Memory & Swap (/proc/meminfo on Linux)
    if os.path.isfile("/proc/meminfo"):
        meminfo: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    parts = v.strip().split()
                    if parts and parts[0].isdigit():
                        meminfo[k.strip()] = int(parts[0])  # KiB
        total_kib = meminfo.get("MemTotal", 0)
        avail_kib = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        swap_total_kib = meminfo.get("SwapTotal", 0)
        swap_free_kib = meminfo.get("SwapFree", 0)
        if total_kib > 0:
            used_pct = round(((total_kib - avail_kib) / total_kib) * 100.0, 1)
            metrics["memory"] = {
                "total_gib": round(total_kib / 1048576.0, 2),
                "available_gib": round(avail_kib / 1048576.0, 2),
                "used_pct": used_pct,
                "swap_total_gib": round(swap_total_kib / 1048576.0, 2),
                "swap_used_gib": round((swap_total_kib - swap_free_kib) / 1048576.0, 2),
            }
            if used_pct >= mem_warn:
                add_finding(findings, "ALERT", "memory", f"Memory usage high at {used_pct}% (threshold {mem_warn}%)")
            else:
                add_finding(
                    findings,
                    "OK",
                    "memory",
                    f"Memory usage at {used_pct}% ({metrics['memory']['available_gib']} GiB available / {metrics['memory']['total_gib']} GiB)",
                )
            if swap_total_kib == 0:
                add_finding(findings, "WARN", "memory", "Swap is 0 B — high risk of cascading OOM-Kill under traffic spikes")
            else:
                add_finding(
                    findings,
                    "OK",
                    "memory",
                    f"Swap configured ({metrics['memory']['swap_total_gib']} GiB total, {metrics['memory']['swap_used_gib']} GiB used)",
                )

    # 3. Kernel OOM-Killer signals
    oom_lines: list[str] = []
    for klog in ("/var/log/kern.log", "/var/log/syslog"):
        if os.access(klog, os.R_OK):
            rc, out, _ = run_cmd(["tail", "-n", "2000", klog])
            if rc == 0:
                oom_lines = [
                    l for l in out.splitlines() if "Out of memory: Killed process" in l or "oom-kill" in l
                ][-10:]
            break
    if not oom_lines:
        rc, out, _ = run_cmd(["journalctl", "-k", "-n", "500", "--no-pager"])
        if rc == 0:
            oom_lines = [
                l for l in out.splitlines() if "Out of memory: Killed process" in l or "oom-kill" in l
            ][-10:]
    metrics["oom_events_recent"] = len(oom_lines)
    if oom_lines:
        add_finding(findings, "ALERT", "oom", f"Detected {len(oom_lines)} recent OOM-Killer events", oom_lines[-5:])
    else:
        add_finding(findings, "OK", "oom", "No recent OOM-Killer events found in kernel logs")

    # 4. Disk & Inode check on root (and mounted real filesystems via df)
    rc, df_out, _ = run_cmd(["df", "-hPT", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay"])
    disk_alert = False
    if rc == 0:
        for line in df_out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 7 and parts[5].endswith("%"):
                pct = int(parts[5].rstrip("%"))
                if pct >= disk_warn:
                    disk_alert = True
                    add_finding(findings, "ALERT", "disk", f"Filesystem {parts[6]} ({parts[0]}) at {pct}% ({parts[3]}/{parts[2]})")
        if not disk_alert:
            add_finding(findings, "OK", "disk", f"All mounted filesystems below {disk_warn}% disk threshold")

    rc, dfi_out, _ = run_cmd(["df", "-Pi", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay"])
    inode_alert = False
    if rc == 0:
        for line in dfi_out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 6 and parts[4].endswith("%"):
                ipct = int(parts[4].rstrip("%"))
                if ipct >= inode_warn:
                    inode_alert = True
                    add_finding(findings, "ALERT", "disk", f"Inode usage on {parts[5]} ({parts[0]}) at {ipct}%")
        if not inode_alert:
            add_finding(findings, "OK", "disk", f"All mounted filesystems below {inode_warn}% inode threshold")

    # 5. Docker Container Health
    rc, d_out, _ = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}"])
    if rc == 0:
        bad = []
        running = 0
        for line in d_out.splitlines():
            if "\t" not in line:
                continue
            cname, status = line.split("\t", 1)
            if status.startswith("Up"):
                running += 1
            if re.search(r"unhealthy|restarting|exited \([1-9]", status, re.IGNORECASE):
                bad.append(f"{cname}: {status}")
        metrics["docker_running"] = running
        metrics["docker_unhealthy"] = bad
        if bad:
            add_finding(findings, "ALERT", "docker", f"{len(bad)} unhealthy/failed Docker container(s)", bad)
        else:
            add_finding(findings, "OK", "docker", f"All {running} running Docker containers look healthy")

    return metrics


def audit_default_443_vhosts(findings: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {"apache": None, "nginx": None}

    # Apache check
    for cmd in (["apachectl", "-S"], ["apache2ctl", "-S"], ["httpd", "-S"]):
        rc, out, err = run_cmd(cmd)
        if rc != 127:
            parsed = parse_apache_vhost_output(out + "\n" + err)
            result["apache"] = parsed
            if parsed["detected"]:
                if parsed["has_safe_catchall"]:
                    add_finding(findings, "OK", "vhost_443", f"Apache :443 default vhost uses catch-all ({parsed['default_server']})")
                else:
                    add_finding(
                        findings,
                        "ALERT",
                        "vhost_443",
                        "Apache :443 lacks explicit catch-all VirtualHost — bare-IP bot scans route to first alphabetical tenant",
                        parsed["default_server"],
                    )
            break

    # Nginx check
    rc, out, err = run_cmd(["nginx", "-T"])
    if rc != 127:
        parsed = parse_nginx_config_text(out + "\n" + err)
        result["nginx"] = parsed
        if parsed["detected"]:
            if parsed["has_default_server"]:
                add_finding(findings, "OK", "vhost_443", f"Nginx :443 defines explicit default_server ({parsed['listen_443_count']} HTTPS listeners)")
            else:
                add_finding(
                    findings,
                    "WARN",
                    "vhost_443",
                    f"Nginx has {parsed['listen_443_count']} HTTPS :443 listener(s) without an explicit default_server catch-all",
                )

    if result["apache"] is None and result["nginx"] is None:
        add_finding(findings, "INFO", "vhost_443", "Neither host Apache nor Nginx CLI detected (e.g. Caddy/containerized edge proxy)")
    return result


def audit_php_fpm_units(findings: list[dict[str, Any]]) -> dict[str, Any]:
    units_checked: list[dict[str, Any]] = []
    rc, out, _ = run_cmd(["systemctl", "list-unit-files", "php*fpm*.service", "--no-legend"])
    if rc == 0:
        unit_names = [line.split()[0] for line in out.splitlines() if line.strip()]
        for unit in unit_names:
            rc_s, show_out, _ = run_cmd(["systemctl", "show", "-p", "Id,ActiveState,SubState,OOMPolicy,Restart", unit])
            if rc_s != 0:
                continue
            props = parse_systemd_show(show_out)
            issues = evaluate_php_fpm_unit(props)
            units_checked.append(props)
            if not issues:
                add_finding(
                    findings,
                    "OK",
                    "php_fpm",
                    f"{unit} active (OOMPolicy={props.get('OOMPolicy') or 'default'}, Restart={props.get('Restart')})",
                )
            else:
                for sev, msg in issues:
                    add_finding(findings, sev, "php_fpm", msg, props)

    # Read-only PHP-FPM max_children / SIGKILL check
    log_hits = 0
    for pattern in ("/www/server/php/*/var/log/php-fpm.log", "/var/log/php*-fpm.log"):
        for path in glob.glob(pattern):
            if not os.access(path, os.R_OK):
                continue
            rc_t, tail_out, _ = run_cmd(["tail", "-n", "1000", path])
            if rc_t == 0:
                hits = len(re.findall(r"max_children|SIGKILL|server reached", tail_out))
                log_hits += hits
                if hits > 0:
                    add_finding(findings, "WARN", "php_fpm", f"PHP-FPM saturation/kill signals in {path}: {hits} hits in last 1000 lines")

    if not units_checked and log_hits == 0:
        add_finding(findings, "INFO", "php_fpm", "No host php*-fpm systemd units found")
    return {"units": units_checked, "log_saturation_hits": log_hits}


def audit_top_error_ips(findings: list[dict[str, Any]], log_lines: int, redact: bool) -> dict[str, Any]:
    candidate_files: list[str] = []
    for d in ACCESS_LOG_DIRS:
        if not os.path.isdir(d):
            continue
        for entry in glob.glob(os.path.join(d, "*.log")):
            if os.path.isfile(entry) and os.access(entry, os.R_OK) and "error" not in os.path.basename(entry).lower():
                candidate_files.append(entry)
    for entry in glob.glob("/home/*/access-logs/*"):
        if os.path.isfile(entry) and os.access(entry, os.R_OK) and not entry.endswith(".gz"):
            candidate_files.append(entry)

    # Sort by most recently modified, cap at 15 files so triage stays sub-second
    candidate_files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    sampled = candidate_files[:15]
    collected_lines: list[str] = []
    for path in sampled:
        rc, out, _ = run_cmd(["tail", "-n", str(log_lines), path])
        if rc == 0 and out:
            collected_lines.extend(out.splitlines())

    summary = parse_access_log_lines(collected_lines, top_n=5, redact=redact)
    summary["files_sampled"] = len(sampled)

    if not sampled:
        add_finding(findings, "INFO", "access_logs", "No standard host web access logs found in default paths")
    elif summary["total_5xx"] >= 20:
        add_finding(
            findings,
            "ALERT",
            "access_logs",
            f"Elevated HTTP 5xx traffic ({summary['total_5xx']} 5xx, {summary['total_404']} 404 across {len(sampled)} logs)",
            summary,
        )
    elif summary["total_404"] >= 200 or summary["total_5xx"] > 0:
        add_finding(
            findings,
            "WARN",
            "access_logs",
            f"Notable HTTP error activity ({summary['total_5xx']} 5xx, {summary['total_404']} 404 across {len(sampled)} logs)",
            summary,
        )
    else:
        add_finding(
            findings,
            "OK",
            "access_logs",
            f"Sampled {len(sampled)} access log(s): {summary['total_5xx']} 5xx, {summary['total_404']} 404",
        )
    return summary


def audit_security_hygiene(findings: list[dict[str, Any]]) -> dict[str, Any]:
    node_hits: list[dict[str, Any]] = []
    for p in SHELL_PROFILE_PATHS:
        if os.path.isfile(p) and os.access(p, os.R_OK):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    node_hits.extend(parse_node_options_lines(p, f.readlines()))
            except OSError:
                continue

    if node_hits:
        add_finding(findings, "ALERT", "security_hygiene", f"Suspicious NODE_OPTIONS hook found in {len(node_hits)} profile line(s)", node_hits)
    else:
        add_finding(findings, "OK", "security_hygiene", "No suspicious NODE_OPTIONS preload hooks in system/root shell profiles")

    zero_byte_core: list[str] = []
    exposed_archives: list[str] = []
    for pattern in WEBROOT_GLOBS:
        for webroot in glob.glob(pattern):
            if not os.path.isdir(webroot):
                continue
            for core_file in ("index.php", "wp-config.php"):
                fp = os.path.join(webroot, core_file)
                if os.path.isfile(fp):
                    try:
                        if os.path.getsize(fp) == 0:
                            zero_byte_core.append(fp)
                    except OSError:
                        pass
            for risk_rel in ("wp-content/uploads.zip", "wp-content/wp-content.zip", "wp-content/debug.log"):
                fp = os.path.join(webroot, risk_rel)
                if os.path.isfile(fp):
                    exposed_archives.append(fp)

    if zero_byte_core:
        add_finding(findings, "ALERT", "security_hygiene", f"Found {len(zero_byte_core)} zero-byte core PHP file(s)", zero_byte_core)
    if exposed_archives:
        add_finding(findings, "WARN", "security_hygiene", f"Found {len(exposed_archives)} potentially exposed backup/debug file(s) in webroots", exposed_archives)
    if not zero_byte_core and not exposed_archives:
        add_finding(findings, "OK", "security_hygiene", "No 0-byte index.php/wp-config.php or exposed backup archives detected in common webroots")

    return {"node_options_hits": node_hits, "zero_byte_core": zero_byte_core, "exposed_archives": exposed_archives}


# ==============================================================================
# OUTPUT FORMATTERS
# ==============================================================================
def format_text(report: dict[str, Any]) -> str:
    lines = [
        "=" * 72,
        f"VPS INCIDENT TRIAGE REPORT (vps-incident-diag diag.py v{report['version']})",
        f"Host      : {report['host']}",
        f"OS        : {report['os']}",
        f"Timestamp : {report['timestamp_utc']}",
        f"Duration  : {report['duration_ms']} ms",
        "=" * 72,
        "",
    ]
    for item in report["findings"]:
        lines.append(f"[{item['severity']:<5}] ({item['module']}) {item['message']}")
        if "detail" in item and item["detail"]:
            if isinstance(item["detail"], list):
                for sub in item["detail"][:5]:
                    lines.append(f"        - {sub}")
            elif isinstance(item["detail"], dict):
                lines.append(f"        {json.dumps(item['detail'], ensure_ascii=False)}")
    lines.extend([
        "",
        f"SUMMARY: Alerts={report['summary']['alerts']} | Warnings={report['summary']['warnings']} | OK={report['summary']['ok']}",
    ])
    return "\n".join(lines) + "\n"


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## VPS Incident Triage Report (`diag.py` v{report['version']})",
        "",
        f"- **Host:** `{report['host']}` · **OS:** `{report['os']}`",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}` · **Elapsed:** `{report['duration_ms']} ms`",
        f"- **Summary:** **{report['summary']['alerts']} Alerts**, **{report['summary']['warnings']} Warnings**, {report['summary']['ok']} OK",
        "",
        "| Severity | Module | Finding |",
        "| :--- | :--- | :--- |",
    ]
    for item in report["findings"]:
        msg = item["message"].replace("|", "\\|")
        lines.append(f"| **{item['severity']}** | `{item['module']}` | {msg} |")

    logs = report["modules"].get("access_logs") or {}
    if logs.get("top_404") or logs.get("top_5xx"):
        lines.extend(["", "### Top Offending IPs (Sampled Access Logs)", ""])
        if logs.get("top_5xx"):
            lines.append("- **Top 5xx:** " + ", ".join(f"`{x['ip']}` ({x['count']})" for x in logs["top_5xx"]))
        if logs.get("top_404"):
            lines.append("- **Top 404:** " + ", ".join(f"`{x['ip']}` ({x['count']})" for x in logs["top_404"]))
    return "\n".join(lines) + "\n"


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []

    host_metrics = audit_host_resources(findings, args.disk_warn, args.inode_warn, args.mem_warn)
    vhost_metrics = audit_default_443_vhosts(findings)
    fpm_metrics = audit_php_fpm_units(findings)
    log_metrics = audit_top_error_ips(findings, args.log_lines, args.redact)
    sec_metrics = audit_security_hygiene(findings)

    duration_ms = int(round((time.perf_counter() - t0) * 1000))
    alerts = sum(1 for f in findings if f["severity"] == "ALERT")
    warnings = sum(1 for f in findings if f["severity"] == "WARN")
    oks = sum(1 for f in findings if f["severity"] == "OK")

    host_name = "<HOST>" if args.redact else socket.gethostname()
    return {
        "version": VERSION,
        "host": host_name,
        "os": f"{platform.system()} {platform.release()}",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "duration_ms": duration_ms,
        "summary": {"alerts": alerts, "warnings": warnings, "ok": oks},
        "findings": findings,
        "modules": {
            "host": host_metrics,
            "vhost_443": vhost_metrics,
            "php_fpm": fpm_metrics,
            "access_logs": log_metrics,
            "security_hygiene": sec_metrics,
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only zero-dependency Linux VPS incident triage CLI (Python 3 stdlib)."
    )
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text", help="Output format")
    parser.add_argument("--output", default="", help="Optional file path to save the report")
    parser.add_argument("--log-lines", type=int, default=2000, help="Lines to tail per active access log (default: 2000)")
    parser.add_argument("--disk-warn", type=int, default=85, help="Disk alert threshold %% (default: 85)")
    parser.add_argument("--inode-warn", type=int, default=85, help="Inode alert threshold %% (default: 85)")
    parser.add_argument("--mem-warn", type=int, default=85, help="Memory alert threshold %% (default: 85)")
    parser.add_argument("--redact", action="store_true", help="Mask hostnames and IP addresses for safe report pasting")
    parser.add_argument("-v", "--version", action="version", version=f"vps-incident-diag diag.py v{VERSION}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = build_report(args)

    if args.format == "json":
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_text(report)

    sys.stdout.write(rendered)
    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(rendered)

    return 1 if report["summary"]["alerts"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
