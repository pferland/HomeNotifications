"""HTTP(S) & SimpleTessera Security Intrusion & Error Report Feature.

Analyzes Apache HTTP(S) access/error logs (local host and optional core host),
SimpleTessera production and demo audit/trace/console logs, live hardening
checks (loopback socket bindings, log permissions, systemd units), and
configurable HTTPS endpoint status checks.

Supports:
- Scheduled daily (at HH:MM) or interval-based HTML report generation & SMTP email
- Day-over-day trend deltas and newly observed external IP tracking
- Snapshot retention and Web UI/API report retrieval
- Real-time incremental log tailing with cooldown-throttled Telegram alerts
"""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import glob
import gzip
import html
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shutil
import smtplib
import socket
import ssl
import stat
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.request

from home_notifications.config import DEFAULT_SECURITY_ENDPOINTS
from home_notifications.features.base import BaseFeature
from home_notifications.features.vhost_classifier import (
    DEFAULT_EXTERNAL_DNS_SERVER,
    DEFAULT_EXTERNAL_DNS_TIMEOUT,
    DnsLookupFn,
    classify_domain,
    parse_apache_vhosts,
)

logger = logging.getLogger(__name__)


HARDENING_DATE = datetime(2026, 11, 18)

APACHE_ACCESS_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"'
)
SYSLOG_APACHE_PREFIX_RE = re.compile(r"^.*?apache-(?:access|error)\[[^\]]*\]:\s+")
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
SECRET_LEAK_RE = re.compile(
    r"(?:code|auth_code|authorization_code|totp_code|otp_code|mfa_code|"
    r"device_code|user_code|recovery_code|code_verifier|password|secret|"
    r"client_secret|bind_password|totp_secret|private_key|refresh_token|"
    r"mfa_token|device_token|registration_access_token|client_assertion)="
    r"'(?!\[REDACTED\])[^']+'|"
    r"\b(?:authcode_|rft_)[A-Za-z0-9_-]{8,}"
)
CHILD_DIED_RE = re.compile(r"Child process \[\d+\] died")
ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
REPORT_FILENAME_RE = re.compile(r"report_\d{8}_\d{6}\.html")

INTERNAL_NETS = (
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.20.17.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

SENSITIVE_EXACT_PREFIXES = (
    "/.env",
    "/.git",
    "/.aws",
    "/.htpasswd",
    "/.htaccess",
    "/.npmrc",
    "/.ssh",
    "/secrets.json",
    "/config.json",
    "/config.php",
    "/phpinfo.php",
    "/wp-admin",
    "/wp-login",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/server-status",
    "/server-info",
    "/proc/self",
    "/etc/passwd",
)
POST_HARDENING_BLOCKED_PATHS = ("/openapi.json", "/docs", "/redoc")

_CORE_REMOTE_SCRIPT = r"""
import glob, gzip, ipaddress, json, os, re, sys
from collections import Counter
from datetime import datetime, timedelta

APACHE_ACCESS_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"'
)
INTERNAL_NETS = (
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.20.17.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

def is_internal_ip(ip_str):
    cleaned = str(ip_str or "").strip("\\x00 \\t\\r\\n")
    if cleaned in ("-", "localhost", "unknown", ""):
        return True
    try:
        addr = ipaddress.ip_address(cleaned.split("%")[0])
        return any(addr in net for net in INTERNAL_NETS)
    except ValueError:
        return False

def open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")

def parse_apache_dt(dt_str):
    try:
        return datetime.strptime(dt_str.split()[0], "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None

def parse_error_dt(line):
    m = re.match(r"^\[[A-Za-z]{3}\s+([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(\d{4})\]", line)
    if not m:
        return None
    try:
        return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%b %d %H:%M:%S %Y")
    except Exception:
        return None

lookback_hours = int(sys.argv[1]) if len(sys.argv) > 1 else 24
now = datetime.now()
cutoff_recent = now - timedelta(hours=lookback_hours)
cutoff_48h = now - timedelta(hours=48)

access = {
    "total": 0, "internal": 0, "external": 0, "recent": 0,
    "statuses": Counter(), "ext_statuses": Counter(), "ext_ips": Counter(),
    "ext_2xx_3xx": Counter(), "ext_blocked": Counter(), "five_xx": [],
    "files": 0,
}
for fpath in sorted(glob.glob("/var/log/apache2/*access.log*")):
    access["files"] += 1
    try:
        with open_log(fpath) as f:
            for line in f:
                m = APACHE_ACCESS_RE.match(line.lstrip("\\x00"))
                if not m:
                    continue
                ip, dt_s, req, status, _, _, _ = m.groups()
                dt = parse_apache_dt(dt_s)
                access["total"] += 1
                access["statuses"][status] += 1
                if dt and dt >= cutoff_recent:
                    access["recent"] += 1
                if is_internal_ip(ip):
                    access["internal"] += 1
                else:
                    access["external"] += 1
                    access["ext_statuses"][status] += 1
                    access["ext_ips"][ip] += 1
                    if status in ("200", "201", "204", "206", "301", "302", "304"):
                        access["ext_2xx_3xx"][f"{status} {req}"] += 1
                    elif status != "404":
                        access["ext_blocked"][f"{status} {req}"] += 1
                if status.startswith("5"):
                    access["five_xx"].append(f"[{dt_s}] {ip} {req} -> {status}")
    except (FileNotFoundError, OSError):
        pass

error = {"total": 0, "cats": Counter(), "recent_48h": []}
for fpath in sorted(glob.glob("/var/log/apache2/*error.log*")):
    try:
        with open_log(fpath) as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                error["total"] += 1
                is_lc = any(c in s for c in ("AH00163", "AH00094", "AH00171", "AH00558", "AH00169"))
                cat = "Apache Lifecycle / Graceful Restart Notice" if is_lc else "Other Error / Notice"
                error["cats"][cat] += 1
                if not is_lc:
                    dt = parse_error_dt(s)
                    if dt and dt >= cutoff_48h:
                        error["recent_48h"].append(s[:220])
    except (FileNotFoundError, OSError):
        pass

print(json.dumps({
    "host": os.uname().nodename,
    "access": {
        "available": access["files"] > 0,
        "total": access["total"],
        "internal": access["internal"],
        "external": access["external"],
        "recent": access["recent"],
        "statuses": dict(access["statuses"].most_common()),
        "ext_statuses": dict(access["ext_statuses"].most_common()),
        "top_ext_ips": access["ext_ips"].most_common(10),
        "all_ext_ips": list(access["ext_ips"].keys()),
        "top_ext_2xx_3xx": access["ext_2xx_3xx"].most_common(10),
        "top_ext_blocked": access["ext_blocked"].most_common(8),
        "five_xx_count": len(access["five_xx"]),
        "recent_five_xx": access["five_xx"][-5:],
    },
    "error": {
        "available": True,
        "total": error["total"],
        "categories": error["cats"].most_common(),
        "recent_48h": error["recent_48h"][-10:],
        "recent_48h_count": len(error["recent_48h"]),
    },
}))
"""


def is_internal_ip(ip_str: str) -> bool:
    """Check whether an IP belongs to LAN, WireGuard VPN, or loopback."""
    cleaned = str(ip_str or "").strip("\x00 \t\r\n")
    if cleaned in ("-", "localhost", "unknown", ""):
        return True
    try:
        addr = ipaddress.ip_address(cleaned.split("%")[0])
        return any(addr in net for net in INTERNAL_NETS)
    except ValueError:
        return False


def is_local_target(target_host: str) -> bool:
    """Return True if target_host refers to the current machine."""
    if target_host in ("localhost", "127.0.0.1", "::1", ""):
        return True
    local_names = {socket.gethostname(), socket.getfqdn()}
    try:
        resolved = socket.gethostbyname(target_host)
        for addr_info in socket.getaddrinfo(socket.gethostname(), None):
            if addr_info[4][0] == resolved:
                return True
    except Exception:
        pass
    return target_host in local_names


def _open_log(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def _parse_apache_dt(dt_str: str) -> Optional[datetime]:
    try:
        return datetime.strptime(dt_str.split()[0], "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None


def _parse_error_dt(line: str) -> Optional[datetime]:
    m = re.match(
        r"^\[[A-Za-z]{3}\s+([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(\d{4})\]",
        line,
    )
    if not m:
        return None
    try:
        return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%b %d %H:%M:%S %Y")
    except Exception:
        return None


def _parse_iso_dt(line: str) -> Optional[datetime]:
    m = ISO_TS_RE.search(line)
    if not m:
        return None
    raw = m.group(1).replace("T", " ")
    try:
        return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def categorize_apache_error(line: str) -> Tuple[str, bool]:
    """Classify an Apache error log line and indicate if it is benign lifecycle noise."""
    if any(code in line for code in ("AH00163", "AH00094", "AH00171", "AH00558", "AH00169")):
        return "Apache Lifecycle / Graceful Restart Notice", True
    if "AH10244" in line:
        return "AH10244: Invalid URI path (Path Traversal Blocked)", False
    if "AH01630" in line or "AH01797" in line:
        return "AH01630/AH01797: Client denied by server configuration (403 ACL / Dotfile Blocked)", False
    if ("script" in line and "not found or unable to stat" in line) or "Primary script unknown" in line:
        return "PHP Script Not Found Probe (404 — ignored)", True
    if "AH00128" in line or "File does not exist:" in line:
        return "AH00128: File Does Not Exist (404 — ignored)", True
    if "AH02032" in line:
        return "AH02032: TLS SNI / Host Header Mismatch (421)", False
    if "AH01114" in line or "AH00957" in line:
        return "Proxy Backend Connection Failed (502/503)", False
    if "AH02042" in line or "SSL" in line or "ssl:" in line:
        return "SSL/TLS Error or Handshake Failure", False
    return "Other Error / Notice", False


def inspect_apache_vhosts(
    sites_dir: str = "/etc/apache2/sites-enabled",
    *,
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> Dict[str, Dict[str, Any]]:
    """Inspect enabled Apache VirtualHost configs for server names, root ACLs, DNS, and CustomLog streams."""
    vhost_meta: Dict[str, Dict[str, Any]] = {}
    parsed_vhosts = parse_apache_vhosts(
        sites_dir=sites_dir,
        external_dns_enabled=external_dns_enabled,
        external_dns_server=external_dns_server,
        external_dns_timeout=external_dns_timeout,
        public_domains=public_domains,
        internal_domains=internal_domains,
        dns_lookup_fn=dns_lookup_fn,
    )
    for vh in parsed_vhosts:
        for log_name in vh.get("custom_logs", []):
            stream = log_name.split(".log")[0]
            if not stream:
                continue
            vhost_meta[stream] = {
                "server_name": vh["server_name"],
                "aliases": vh["aliases"],
                "acl_restricted": vh["acl_restricted"],
                "require_ip": vh["require_ip"],
                "subpath_acl_restricted": vh["subpath_acl_restricted"],
                "internal_only": vh["internal_only"],
                "dns_status": vh["dns_status"],
                "dns_records": vh["dns_records"],
                "classification_reason": vh["classification_reason"],
                "conf_file": vh["conf_file"],
            }
    return vhost_meta


def check_hardening(
    log_root: str = "/opt/SimpleTessera/logs",
    ports: Tuple[int, ...] = (2443, 3001, 3443),
    services_to_check: Tuple[str, ...] = (
        "simpletessera-auth",
        "simpletessera-admin",
        "simpletessera-mfa",
        "apache2",
    ),
) -> Dict[str, Any]:
    """Verify loopback-only socket bindings, SimpleTessera log permissions, and systemd services."""
    sockets: Dict[str, Any] = {}
    try:
        out = subprocess.check_output(["ss", "-tln"], text=True, stderr=subprocess.STDOUT)
        for port in ports:
            matches = [
                line.split()[3]
                for line in out.splitlines()
                if len(line.split()) >= 4 and line.split()[3].endswith(f":{port}")
            ]
            loopback_only = bool(matches) and all(
                addr.startswith(("127.0.0.1:", "[::1]:")) for addr in matches
            )
            sockets[str(port)] = {"listeners": matches, "loopback_only": loopback_only}
    except Exception as e:
        sockets["error"] = str(e)

    perm_issues: List[str] = []
    checked_dirs = 0
    checked_files = 0
    if os.path.isdir(log_root):
        for root, dirs, files in os.walk(log_root):
            targets = [(root, "dir", 0o750)]
            targets.extend((os.path.join(root, d), "dir", 0o750) for d in dirs)
            targets.extend((os.path.join(root, fn), "file", 0o640) for fn in files)
            for path, kind, expected_mode in targets:
                try:
                    st = os.stat(path)
                    mode = stat.S_IMODE(st.st_mode)
                    if kind == "dir":
                        checked_dirs += 1
                    else:
                        checked_files += 1
                    if mode != expected_mode:
                        perm_issues.append(f"{path}: mode {oct(mode)} != {oct(expected_mode)}")
                except Exception as e:
                    perm_issues.append(f"{path}: stat error {e}")
    else:
        perm_issues.append(f"{log_root} missing")

    services: Dict[str, str] = {}
    for svc in services_to_check:
        try:
            res = subprocess.run(["systemctl", "is-active", svc], text=True, capture_output=True)
            services[svc] = res.stdout.strip() or res.stderr.strip() or "unknown"
        except Exception as e:
            services[svc] = f"error: {e}"

    return {
        "sockets": sockets,
        "log_permissions": {
            "checked_dirs": checked_dirs,
            "checked_files": checked_files,
            "issues": perm_issues,
            "ok": len(perm_issues) == 0 and (checked_dirs + checked_files) > 0,
        },
        "services": services,
    }


def _scan_simpletessera_logs(
    log_root: str,
    prefix: str,
    cutoff_recent: datetime,
    audit_groups: Dict[str, Dict[str, Any]],
    trace_groups: Dict[str, Dict[str, Any]],
) -> None:
    """Scan SimpleTessera audit, access, trace, and console logs under log_root."""
    if not os.path.isdir(log_root):
        return

    audit_files = sorted(
        glob.glob(os.path.join(log_root, "**", "*audit.log*"), recursive=True)
        + glob.glob(os.path.join(log_root, "**", "*access.log*"), recursive=True)
    )
    for fpath in audit_files:
        try:
            if not os.path.isfile(fpath) or os.path.getsize(fpath) == 0:
                continue
        except OSError:
            continue
        rel = os.path.relpath(fpath, log_root)
        clean_rel = re.sub(r"\.\d+$", "", rel)
        group_name = f"{prefix}{clean_rel}"
        g = audit_groups[group_name]
        g["files"] += 1
        try:
            with _open_log(fpath) as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    g["total"] += 1
                    kvs = {k: v.strip('"') for k, v in KV_RE.findall(line_s)}
                    outcome = kvs.get("outcome", "UNKNOWN")
                    action = kvs.get("action", "UNKNOWN")
                    ip = kvs.get("client_ip") or kvs.get("ip") or "-"
                    g["outcomes"][outcome] += 1
                    g["actions"][f"{action}:{outcome}"] += 1
                    dt = _parse_iso_dt(line_s)
                    if dt and dt >= cutoff_recent:
                        g["recent_events"] += 1
                    if not is_internal_ip(ip):
                        g["ext_ips"][ip] += 1
                        g["ext_events"].append(line_s[:220])
                    if outcome not in ("ALLOW", "ATTEMPT", "SUCCESS"):
                        g["deny_events"].append(line_s[:220])
        except (FileNotFoundError, OSError):
            pass

    trace_files = sorted(
        glob.glob(os.path.join(log_root, "**", "*trace.log*"), recursive=True)
        + glob.glob(os.path.join(log_root, "**", "*console.log*"), recursive=True)
    )
    for fpath in trace_files:
        try:
            if not os.path.isfile(fpath) or os.path.getsize(fpath) == 0:
                continue
        except OSError:
            continue
        rel = os.path.relpath(fpath, log_root)
        clean_rel = re.sub(r"\.\d+$", "", rel)
        group_name = f"{prefix}{clean_rel}"
        g = trace_groups[group_name]
        g["files"] += 1
        is_trace = "trace.log" in rel
        try:
            with _open_log(fpath) as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    g["lines"] += 1
                    dt = _parse_iso_dt(line_s)
                    is_recent = bool(dt and dt >= cutoff_recent)
                    if (
                        "[ERROR]" in line_s
                        or "[CRITICAL]" in line_s
                        or "Traceback" in line_s
                        or "KeyError:" in line_s
                        or "TypeError:" in line_s
                    ):
                        g["errors"].append(line_s[:220])
                        if is_recent:
                            g["recent_errors"].append(line_s[:220])
                    if "status 50" in line_s or " 500 Internal Server Error" in line_s:
                        g["five_xx"].append(line_s[:220])
                    if is_trace and SECRET_LEAK_RE.search(line_s):
                        g["leaks"].append(line_s[:180])
                    if is_recent and CHILD_DIED_RE.search(line_s):
                        g["child_died_recent"] += 1
        except (FileNotFoundError, OSError):
            pass


def collect_local_data(
    include_legacy_2024: bool = False,
    lookback_hours: int = 24,
    include_demo_logs: bool = True,
    sites_dir: str = "/etc/apache2/sites-enabled",
    apache_log_dir: str = "/var/log/apache2",
    simpletessera_log_dir: str = "/opt/SimpleTessera/logs",
    simpletessera_demo_log_dir: str = "/opt/SimpleTessera-Demo/logs",
    run_hardening_checks: bool = True,
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> Dict[str, Any]:
    """Collect Apache HTTP(S), SimpleTessera, and hardening telemetry from the local host."""
    now = datetime.now()
    cutoff_recent = now - timedelta(hours=max(1, lookback_hours))
    cutoff_48h = now - timedelta(hours=48)

    vhost_meta = inspect_apache_vhosts(
        sites_dir=sites_dir,
        external_dns_enabled=external_dns_enabled,
        external_dns_server=external_dns_server,
        external_dns_timeout=external_dns_timeout,
        public_domains=public_domains,
        internal_domains=internal_domains,
        dns_lookup_fn=dns_lookup_fn,
    )
    hardening = (
        check_hardening(log_root=simpletessera_log_dir)
        if run_hardening_checks
        else {"sockets": {}, "log_permissions": {"ok": True, "checked_dirs": 0, "checked_files": 0, "issues": []}, "services": {}}
    )

    access_streams: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "total": 0,
            "internal": 0,
            "external": 0,
            "recent": 0,
            "recent_external": 0,
            "statuses": Counter(),
            "ext_statuses": Counter(),
            "ext_ips": Counter(),
            "ext_2xx_3xx_paths": Counter(),
            "ext_blocked_probes": Counter(),
            "int_4xx_5xx": Counter(),
            "five_xx": [],
            "sensitive_ext_hits": [],
            "recent_sensitive_openapi": [],
        }
    )
    legacy_summary: Dict[str, Any] = {"files": 0, "total": 0, "statuses": Counter()}

    for fpath in sorted(glob.glob(os.path.join(apache_log_dir, "*access.log*"))):
        bname = os.path.basename(fpath)
        stream = bname.split(".log")[0]
        is_legacy = stream == "access"
        if is_legacy and not include_legacy_2024:
            legacy_summary["files"] += 1
            try:
                with _open_log(fpath) as f:
                    for line in f:
                        m = APACHE_ACCESS_RE.match(line.lstrip("\x00"))
                        if not m:
                            continue
                        legacy_summary["total"] += 1
                        legacy_summary["statuses"][m.group(4)] += 1
            except (FileNotFoundError, OSError):
                pass
            continue

        st = access_streams[stream]
        try:
            with _open_log(fpath) as f:
                for line in f:
                    m = APACHE_ACCESS_RE.match(line.lstrip("\x00"))
                    if not m:
                        continue
                    ip, dt_s, req, status, _, _, _ = m.groups()
                    parts = req.split()
                    method = parts[0] if len(parts) > 0 else "-"
                    raw_path = parts[1] if len(parts) > 1 else req
                    clean_path = raw_path.split("?", 1)[0].lower()
                    dt = _parse_apache_dt(dt_s)
                    is_recent = bool(dt and dt >= cutoff_recent)

                    st["total"] += 1
                    st["statuses"][status] += 1
                    if is_recent:
                        st["recent"] += 1

                    if is_internal_ip(ip):
                        st["internal"] += 1
                        if status.startswith(("4", "5")) and status != "404":
                            st["int_4xx_5xx"][f"{status} {method} {raw_path}"] += 1
                    else:
                        st["external"] += 1
                        if is_recent:
                            st["recent_external"] += 1
                        st["ext_statuses"][status] += 1
                        st["ext_ips"][ip] += 1
                        if status in ("200", "201", "204", "206", "301", "302", "304"):
                            st["ext_2xx_3xx_paths"][f"{status} {method} {raw_path}"] += 1
                            if ".." in raw_path or any(clean_path.startswith(p) for p in SENSITIVE_EXACT_PREFIXES):
                                st["sensitive_ext_hits"].append(f"[{dt_s}] {ip} {status} {method} {raw_path}")
                            if any(
                                clean_path == p or clean_path.startswith(p + "/")
                                for p in POST_HARDENING_BLOCKED_PATHS
                            ):
                                if dt and dt >= HARDENING_DATE:
                                    st["recent_sensitive_openapi"].append(
                                        f"[{dt_s}] {ip} {status} {method} {raw_path}"
                                    )
                        elif status != "404":
                            st["ext_blocked_probes"][f"{status} {method} {raw_path}"] += 1

                    if status.startswith("5"):
                        st["five_xx"].append(f"[{dt_s}] {ip} {method} {raw_path} -> {status}")
        except (FileNotFoundError, OSError) as e:
            st["read_error"] = str(e)

    formatted_access: List[Dict[str, Any]] = []
    all_external_ips: Set[str] = set()
    for stream in sorted(access_streams.keys()):
        st = access_streams[stream]
        if st["total"] == 0:
            continue
        meta = vhost_meta.get(stream, {})
        base_stream = stream.replace("_ssl_access", "").replace("_access", "")
        if not meta:
            meta = vhost_meta.get(f"{base_stream}_ssl_access") or vhost_meta.get(f"{base_stream}_access") or {}

        if "internal_only" in meta:
            is_internal_only = bool(meta["internal_only"])
            classification_reason = str(meta.get("classification_reason", ""))
            dns_status = str(meta.get("dns_status", "skipped"))
        else:
            fallback_cls = classify_domain(
                meta.get("server_name", base_stream),
                acl_restricted=bool(meta.get("acl_restricted")),
                external_dns_enabled=external_dns_enabled,
                external_dns_server=external_dns_server,
                external_dns_timeout=external_dns_timeout,
                public_domains=public_domains,
                internal_domains=internal_domains,
                dns_lookup_fn=dns_lookup_fn,
            )
            is_internal_only = bool(fallback_cls["internal_only"])
            classification_reason = str(fallback_cls["reason"])
            dns_status = str(fallback_cls["dns_status"])
        verdict = "CLEAN"
        reason = "No unauthorized traffic"
        if is_internal_only and st["external"] > 0:
            verdict = "ALERT"
            reason = f"{st['external']} external requests on internal-only vhost"
        elif st["recent_sensitive_openapi"]:
            verdict = "ALERT"
            reason = f"{len(st['recent_sensitive_openapi'])} post-hardening OpenAPI/Docs hits returned 2xx/3xx"
        elif st["sensitive_ext_hits"]:
            verdict = "ALERT"
            reason = f"{len(st['sensitive_ext_hits'])} sensitive path hits returned 2xx/3xx externally"

        ext_ip_keys = list(st["ext_ips"].keys())
        all_external_ips.update(ext_ip_keys)
        blocked_count = sum(st["ext_blocked_probes"].values())

        formatted_access.append(
            {
                "stream": stream,
                "server_name": meta.get("server_name", base_stream),
                "internal_only": is_internal_only,
                "dns_status": dns_status,
                "classification_reason": classification_reason,
                "total": st["total"],
                "internal": st["internal"],
                "external": st["external"],
                "recent": st["recent"],
                "recent_external": st["recent_external"],
                "blocked_count": blocked_count,
                "statuses": dict(st["statuses"].most_common()),
                "ext_statuses": dict(st["ext_statuses"].most_common()),
                "top_ext_ips": st["ext_ips"].most_common(6),
                "all_ext_ips": ext_ip_keys,
                "top_ext_2xx_3xx": st["ext_2xx_3xx_paths"].most_common(10),
                "top_ext_blocked": st["ext_blocked_probes"].most_common(8),
                "five_xx_count": len(st["five_xx"]),
                "recent_five_xx": st["five_xx"][-5:],
                "verdict": verdict,
                "reason": reason,
            }
        )

    # Apache error logs
    err_agg: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "cats": Counter(), "recent_48h": []}
    )
    for fpath in sorted(glob.glob(os.path.join(apache_log_dir, "*error.log*"))):
        stream = os.path.basename(fpath).split(".log")[0]
        st = err_agg[stream]
        try:
            with _open_log(fpath) as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    st["total"] += 1
                    cat, is_lifecycle = categorize_apache_error(line_s)
                    st["cats"][cat] += 1
                    if not is_lifecycle:
                        dt = _parse_error_dt(line_s)
                        if dt and dt >= cutoff_48h:
                            st["recent_48h"].append(line_s[:220])
        except (FileNotFoundError, OSError):
            pass

    error_streams = []
    for stream in sorted(err_agg.keys()):
        st = err_agg[stream]
        if st["total"] == 0:
            continue
        error_streams.append(
            {
                "stream": stream,
                "total": st["total"],
                "categories": st["cats"].most_common(),
                "recent_48h": st["recent_48h"][-10:],
                "recent_48h_count": len(st["recent_48h"]),
            }
        )

    # SimpleTessera Audit & Trace logs (production + optional demo)
    audit_groups: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "files": 0,
            "total": 0,
            "outcomes": Counter(),
            "actions": Counter(),
            "ext_events": [],
            "ext_ips": Counter(),
            "deny_events": [],
            "recent_events": 0,
        }
    )
    trace_groups: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "files": 0,
            "lines": 0,
            "errors": [],
            "recent_errors": [],
            "five_xx": [],
            "leaks": [],
            "child_died_recent": 0,
        }
    )

    _scan_simpletessera_logs(simpletessera_log_dir, "", cutoff_recent, audit_groups, trace_groups)
    if include_demo_logs and os.path.isdir(simpletessera_demo_log_dir):
        _scan_simpletessera_logs(simpletessera_demo_log_dir, "demo/", cutoff_recent, audit_groups, trace_groups)

    formatted_audits = []
    for gname in sorted(audit_groups.keys()):
        g = audit_groups[gname]
        is_admin = "admin" in gname and not gname.startswith("demo/")
        ext_count = len(g["ext_events"])
        verdict = "ALERT" if (is_admin and ext_count > 0) else "CLEAN"
        all_external_ips.update(g["ext_ips"].keys())
        formatted_audits.append(
            {
                "stream": gname,
                "files": g["files"],
                "total": g["total"],
                "outcomes": dict(g["outcomes"].most_common()),
                "top_actions": g["actions"].most_common(8),
                "ext_count": ext_count,
                "ext_ips": g["ext_ips"].most_common(10),
                "recent_ext_events": g["ext_events"][-8:],
                "deny_count": len(g["deny_events"]),
                "recent_deny_events": g["deny_events"][-10:],
                "recent_events": g["recent_events"],
                "verdict": verdict,
            }
        )

    formatted_traces = []
    for gname in sorted(trace_groups.keys()):
        g = trace_groups[gname]
        leak_count = len(g["leaks"])
        recent_err_count = len(g["recent_errors"])
        verdict = "CLEAN"
        if leak_count > 0:
            verdict = "ALERT"
        elif recent_err_count > 0:
            verdict = "WARNING"
        formatted_traces.append(
            {
                "stream": gname,
                "files": g["files"],
                "lines": g["lines"],
                "historical_errors": len(g["errors"]),
                "recent_errors_count": recent_err_count,
                "five_xx_count": len(g["five_xx"]),
                "leak_count": leak_count,
                "child_died_recent": g["child_died_recent"],
                "recent_errors": g["errors"][-6:],
                "leak_samples": g["leaks"][:5],
                "verdict": verdict,
            }
        )

    return {
        "target_host": os.uname().nodename,
        "collected_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "lookback_hours": lookback_hours,
        "hardening": hardening,
        "apache_access": formatted_access,
        "legacy_2024": {
            "included": include_legacy_2024,
            "files": legacy_summary["files"],
            "total": legacy_summary["total"],
            "statuses": dict(legacy_summary["statuses"].most_common()),
        },
        "apache_error": error_streams,
        "simpletessera_audit": formatted_audits,
        "simpletessera_trace": formatted_traces,
        "all_external_ips": sorted(all_external_ips),
    }


def collect_core_logs(
    syslog_dir: str = "/storage/files/Servers/syslog",
    core_host: str = "192.168.1.3",
    core_collect_via_ssh: bool = True,
    lookback_hours: int = 24,
) -> Dict[str, Any]:
    """Collect Apache access & error logs for core (192.168.1.3) via local syslog or SSH."""
    now = datetime.now()
    cutoff_recent = now - timedelta(hours=max(1, lookback_hours))
    cutoff_48h = now - timedelta(hours=48)

    access_path = os.path.join(syslog_dir, "by-service", "apache-access", "core.log")
    error_path = os.path.join(syslog_dir, "by-service", "apache-error", "core.log")

    if os.path.isfile(access_path):
        ext_ips: Counter = Counter()
        ext_2xx_3xx: Counter = Counter()
        ext_blocked: Counter = Counter()
        access_summary: Dict[str, Any] = {
            "stream": "core (192.168.1.3) syslog apache-access",
            "server_name": "core.home.randomintervals.com",
            "internal_only": True,
            "total": 0,
            "internal": 0,
            "external": 0,
            "recent": 0,
            "recent_external": 0,
            "blocked_count": 0,
            "statuses": Counter(),
            "ext_statuses": Counter(),
            "top_ext_ips": [],
            "all_ext_ips": [],
            "top_ext_2xx_3xx": [],
            "top_ext_blocked": [],
            "five_xx_count": 0,
            "recent_five_xx": [],
            "verdict": "CLEAN",
            "reason": "No unauthorized traffic",
            "available": True,
        }
        try:
            with open(access_path, "r", errors="replace") as f:
                for line in f:
                    stripped = SYSLOG_APACHE_PREFIX_RE.sub("", line.lstrip("\x00").strip())
                    m = APACHE_ACCESS_RE.match(stripped)
                    if not m:
                        continue
                    ip, dt_s, req, status, _, _, _ = m.groups()
                    dt = _parse_apache_dt(dt_s)
                    is_recent = bool(dt and dt >= cutoff_recent)
                    access_summary["total"] += 1
                    access_summary["statuses"][status] += 1
                    if is_recent:
                        access_summary["recent"] += 1
                    if is_internal_ip(ip):
                        access_summary["internal"] += 1
                    else:
                        access_summary["external"] += 1
                        if is_recent:
                            access_summary["recent_external"] += 1
                        access_summary["ext_statuses"][status] += 1
                        ext_ips[ip] += 1
                        if status in ("200", "201", "204", "206", "301", "302", "304"):
                            ext_2xx_3xx[f"{status} {req}"] += 1
                        elif status != "404":
                            ext_blocked[f"{status} {req}"] += 1
                    if status.startswith("5"):
                        access_summary["five_xx_count"] += 1
                        access_summary["recent_five_xx"].append(f"[{dt_s}] {ip} {req} -> {status}")
        except OSError as e:
            access_summary["reason"] = f"Syslog read error: {e}"

        access_summary["statuses"] = dict(access_summary["statuses"].most_common())
        access_summary["ext_statuses"] = dict(access_summary["ext_statuses"].most_common())
        access_summary["top_ext_ips"] = ext_ips.most_common(6)
        access_summary["all_ext_ips"] = sorted(ext_ips.keys())
        access_summary["top_ext_2xx_3xx"] = ext_2xx_3xx.most_common(10)
        access_summary["top_ext_blocked"] = ext_blocked.most_common(8)
        access_summary["blocked_count"] = sum(ext_blocked.values())
        access_summary["recent_five_xx"] = access_summary["recent_five_xx"][-5:]
        if access_summary["external"] > 0:
            access_summary["verdict"] = "ALERT"
            access_summary["reason"] = f"{access_summary['external']} external requests on internal server core"

        error_summary: Dict[str, Any] = {
            "stream": "core (192.168.1.3) syslog apache-error",
            "total": 0,
            "categories": Counter(),
            "recent_48h": [],
            "recent_48h_count": 0,
            "available": os.path.isfile(error_path),
        }
        if os.path.isfile(error_path):
            try:
                with open(error_path, "r", errors="replace") as f:
                    for line in f:
                        stripped = SYSLOG_APACHE_PREFIX_RE.sub("", line.strip())
                        if not stripped:
                            continue
                        error_summary["total"] += 1
                        cat, is_lifecycle = categorize_apache_error(stripped)
                        error_summary["categories"][cat] += 1
                        if not is_lifecycle:
                            dt = _parse_error_dt(stripped)
                            if dt and dt >= cutoff_48h:
                                error_summary["recent_48h"].append(stripped[:220])
            except OSError:
                pass
            error_summary["categories"] = error_summary["categories"].most_common()
            error_summary["recent_48h_count"] = len(error_summary["recent_48h"])
            error_summary["recent_48h"] = error_summary["recent_48h"][-10:]
        else:
            error_summary["categories"] = []

        return {"access": access_summary, "error": error_summary}

    # SSH fallback to core_host (e.g., 192.168.1.3) when local central syslog is absent
    if core_collect_via_ssh and core_host:
        try:
            proc = subprocess.run(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=8",
                    core_host,
                    "python3",
                    "-",
                    str(lookback_hours),
                ],
                input=_CORE_REMOTE_SCRIPT,
                text=True,
                capture_output=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                payload = json.loads(proc.stdout)
                acc = payload.get("access", {})
                err = payload.get("error", {})
                ext_cnt = int(acc.get("external", 0))
                verdict = "ALERT" if ext_cnt > 0 else "CLEAN"
                reason = (
                    f"{ext_cnt} external requests on internal server core"
                    if ext_cnt > 0
                    else "No unauthorized traffic"
                )
                return {
                    "access": {
                        "stream": f"core ({core_host}) ssh apache-access",
                        "server_name": "core.home.randomintervals.com",
                        "internal_only": True,
                        "total": acc.get("total", 0),
                        "internal": acc.get("internal", 0),
                        "external": ext_cnt,
                        "recent": acc.get("recent", 0),
                        "recent_external": acc.get("recent_external", 0),
                        "blocked_count": sum(v for _, v in acc.get("top_ext_blocked", [])),
                        "statuses": acc.get("statuses", {}),
                        "ext_statuses": acc.get("ext_statuses", {}),
                        "top_ext_ips": acc.get("top_ext_ips", []),
                        "all_ext_ips": acc.get("all_ext_ips", []),
                        "top_ext_2xx_3xx": acc.get("top_ext_2xx_3xx", []),
                        "top_ext_blocked": acc.get("top_ext_blocked", []),
                        "five_xx_count": acc.get("five_xx_count", 0),
                        "recent_five_xx": acc.get("recent_five_xx", []),
                        "verdict": verdict,
                        "reason": reason,
                        "available": bool(acc.get("available", True)),
                    },
                    "error": {
                        "stream": f"core ({core_host}) ssh apache-error",
                        "total": err.get("total", 0),
                        "categories": err.get("categories", []),
                        "recent_48h": err.get("recent_48h", []),
                        "recent_48h_count": err.get("recent_48h_count", 0),
                        "available": bool(err.get("available", True)),
                    },
                }
        except Exception as exc:
            logger.debug("SSH collection from core (%s) failed: %s", core_host, exc)

    return {
        "access": {
            "stream": f"core ({core_host}) apache-access",
            "server_name": "core.home.randomintervals.com",
            "internal_only": True,
            "total": 0,
            "internal": 0,
            "external": 0,
            "recent": 0,
            "recent_external": 0,
            "blocked_count": 0,
            "statuses": {},
            "ext_statuses": {},
            "top_ext_ips": [],
            "all_ext_ips": [],
            "top_ext_2xx_3xx": [],
            "top_ext_blocked": [],
            "five_xx_count": 0,
            "recent_five_xx": [],
            "verdict": "CLEAN",
            "reason": "Core logs unavailable (no local syslog and SSH skipped/failed)",
            "available": False,
        },
        "error": {
            "stream": f"core ({core_host}) apache-error",
            "total": 0,
            "categories": [],
            "recent_48h": [],
            "recent_48h_count": 0,
            "available": False,
        },
    }


def probe_live_endpoints(endpoint_specs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Probe configured HTTPS endpoints and verify HTTP status codes."""
    ctx = ssl.create_default_context()
    results: List[Dict[str, Any]] = []
    for spec in endpoint_specs:
        url = str(spec.get("url", "")).strip()
        if not url:
            continue
        label = str(spec.get("label", url))
        try:
            expected = int(spec.get("expected_status", 200))
        except (ValueError, TypeError):
            expected = 200
        req = urllib.request.Request(
            url, method="GET", headers={"User-Agent": "HomeNotificationsSecurityAudit/1.0"}
        )
        status: Any
        detail = ""
        try:
            with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
                status = resp.status
        except urllib.error.HTTPError as he:
            status = he.code
        except Exception as exc:
            status = "ERR"
            detail = str(exc)

        results.append(
            {
                "label": label,
                "url": url,
                "expected": expected,
                "actual": status,
                "passed": status == expected,
                "detail": detail,
            }
        )
    return results


def evaluate_overall_status(
    data: Dict[str, Any],
    core_data: Dict[str, Any],
    endpoint_results: List[Dict[str, Any]],
) -> Tuple[str, List[str]]:
    """Determine overall report verdict (CLEAN / WARNING / ALERT) and key findings."""
    alerts: List[str] = []
    warnings: List[str] = []
    lookback = data.get("lookback_hours", 24)

    hardening = data.get("hardening", {})
    for port, info in hardening.get("sockets", {}).items():
        if isinstance(info, dict) and not info.get("loopback_only"):
            alerts.append(f"Port {port} is NOT restricted to 127.0.0.1: {info.get('listeners')}")

    if not hardening.get("log_permissions", {}).get("ok", False):
        issues = hardening.get("log_permissions", {}).get("issues", [])
        alerts.append(f"SimpleTessera log permissions issue ({len(issues)} items)")

    for svc, state in hardening.get("services", {}).items():
        if state != "active":
            alerts.append(f"Service {svc} state is '{state}' (expected 'active')")

    for ep in endpoint_results:
        if not ep["passed"]:
            alerts.append(f"Endpoint {ep['url']} returned {ep['actual']} (expected {ep['expected']})")

    vhosts = list(data.get("apache_access", []))
    if core_data["access"].get("available"):
        vhosts.append(core_data["access"])
    for vh in vhosts:
        if vh.get("verdict") == "ALERT":
            alerts.append(f"Apache VHost {vh['stream']}: {vh['reason']}")

    for au in data.get("simpletessera_audit", []):
        if au.get("verdict") == "ALERT":
            alerts.append(f"SimpleTessera audit {au['stream']} has {au['ext_count']} external IP events")

    for tr in data.get("simpletessera_trace", []):
        if tr.get("leak_count", 0) > 0:
            alerts.append(
                f"SimpleTessera trace {tr['stream']} has {tr['leak_count']} unredacted secret/token leaks"
            )
        if tr.get("recent_errors_count", 0) > 0:
            warnings.append(
                f"SimpleTessera {tr['stream']} logged {tr['recent_errors_count']} error(s) in last {lookback}h"
            )

    if alerts:
        return "ALERT", alerts + warnings
    if warnings:
        return "WARNING", warnings
    return "CLEAN", ["Zero compromises, zero unredacted token/code leaks, zero post-hardening failures."]


def compute_trend_deltas(
    current_metrics: Dict[str, Any],
    previous_entry: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compute day-over-day metric deltas and newly observed external IPs vs prior snapshot."""
    curr_ips = set(current_metrics.get("external_ips", []))
    if not previous_entry:
        return {
            "has_previous": False,
            "previous_timestamp": None,
            "deltas": {},
            "new_external_ips": sorted(curr_ips)[:25],
            "new_external_ip_count": len(curr_ips),
        }

    prev_metrics = previous_entry.get("metrics", {})
    prev_ips = set(prev_metrics.get("external_ips", []))
    new_ips = sorted(curr_ips - prev_ips)

    tracked_keys = (
        ("total_requests", "Total HTTP(S) Requests"),
        ("recent_requests", "Recent HTTP(S) Requests"),
        ("external_requests", "External HTTP(S) Requests"),
        ("recent_external", "Recent External Requests"),
        ("blocked_probes", "Blocked Probes"),
        ("five_xx_count", "HTTP 5xx Responses"),
        ("recent_st_errors", "Recent SimpleTessera Errors"),
    )
    deltas: Dict[str, Dict[str, Any]] = {}
    for key, label in tracked_keys:
        curr_val = int(current_metrics.get(key, 0))
        prev_val = int(prev_metrics.get(key, 0))
        diff = curr_val - prev_val
        pct = round((diff / prev_val) * 100.0, 1) if prev_val > 0 else (100.0 if curr_val > 0 else 0.0)
        deltas[key] = {
            "label": label,
            "current": curr_val,
            "previous": prev_val,
            "delta": diff,
            "delta_pct": pct,
        }

    return {
        "has_previous": True,
        "previous_timestamp": previous_entry.get("generated_at"),
        "deltas": deltas,
        "new_external_ips": new_ips[:25],
        "new_external_ip_count": len(new_ips),
    }


def _badge_html(text: str, tone: str) -> str:
    palettes = {
        "green": ("#dcfce7", "#166534", "#86efac"),
        "red": ("#fee2e2", "#991b1b", "#fca5a5"),
        "amber": ("#fef3c7", "#92400e", "#fcd34d"),
        "blue": ("#dbeafe", "#1e40af", "#93c5fd"),
        "gray": ("#f3f4f6", "#374151", "#d1d5db"),
    }
    bg, fg, border = palettes.get(tone, palettes["gray"])
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:12px;'
        f'font-size:11px;font-weight:700;letter-spacing:0.3px;'
        f'background:{bg};color:{fg};border:1px solid {border};">'
        f"{html.escape(text)}</span>"
    )


def _format_counter_compact(items: Any, limit: int = 6) -> str:
    pairs = list(items.items()) if isinstance(items, dict) else list(items)
    if not pairs:
        return '<span style="color:#6b7280;">—</span>'
    parts = [f"<strong>{html.escape(str(k))}</strong>: {v:,}" for k, v in pairs[:limit]]
    return "<br>".join(parts)


def render_html_report(
    host: str,
    data: Dict[str, Any],
    core_data: Dict[str, Any],
    endpoint_results: List[Dict[str, Any]],
    overall_status: str,
    findings: List[str],
    trends: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate a self-contained, email-safe HTML security report with inline CSS."""
    all_vhosts = list(data.get("apache_access", []))
    if core_data["access"].get("available"):
        all_vhosts.append(core_data["access"])

    lookback = data.get("lookback_hours", 24)
    total_http_reqs = sum(v["total"] for v in all_vhosts)
    total_ext_reqs = sum(v["external"] for v in all_vhosts)
    total_audit_events = sum(a["total"] for a in data.get("simpletessera_audit", []))
    total_leaks = sum(t["leak_count"] for t in data.get("simpletessera_trace", []))
    total_recent_errors = sum(t["recent_errors_count"] for t in data.get("simpletessera_trace", []))
    endpoints_passed = sum(1 for e in endpoint_results if e["passed"])

    banner_colors = {
        "CLEAN": ("#065f46", "#ecfdf5", "#a7f3d0"),
        "WARNING": ("#92400e", "#fffbeb", "#fcd34d"),
        "ALERT": ("#991b1b", "#fef2f2", "#fca5a5"),
    }
    accent_fg, banner_bg, banner_border = banner_colors.get(overall_status, banner_colors["CLEAN"])

    th_style = (
        "text-align:left;padding:9px 10px;background:#f8fafc;color:#334155;"
        "font-size:12px;font-weight:700;border-bottom:2px solid #cbd5e1;"
        "border-top:1px solid #e2e8f0;white-space:nowrap;"
    )
    td_style = (
        "padding:8px 10px;font-size:12px;color:#1e293b;border-bottom:1px solid #e2e8f0;"
        "vertical-align:top;line-height:1.45;"
    )
    mono_td = (
        td_style
        + "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;word-break:break-word;"
    )

    # Hardening rows
    hardening = data.get("hardening", {})
    hardening_rows: List[str] = []
    for port in ("2443", "3001", "3443"):
        pinfo = hardening.get("sockets", {}).get(port, {})
        ok = bool(pinfo.get("loopback_only"))
        listeners = ", ".join(pinfo.get("listeners", [])) or "none"
        hardening_rows.append(
            f"<tr><td style='{td_style}'>Loopback Binding (Port {port})</td>"
            f"<td style='{mono_td}'>{html.escape(listeners)}</td>"
            f"<td style='{mono_td}'>127.0.0.1:{port} only</td>"
            f"<td style='{td_style}'>{_badge_html('PASS' if ok else 'FAIL', 'green' if ok else 'red')}</td></tr>"
        )

    perms = hardening.get("log_permissions", {})
    perms_ok = bool(perms.get("ok"))
    perms_detail = (
        f"{perms.get('checked_dirs', 0)} dirs (0750), {perms.get('checked_files', 0)} files (0640)"
        if perms_ok
        else "; ".join(perms.get("issues", ["Check failed"])[:5])
    )
    hardening_rows.append(
        f"<tr><td style='{td_style}'>SimpleTessera Log Permissions</td>"
        f"<td style='{mono_td}'>{html.escape(perms_detail)}</td>"
        f"<td style='{mono_td}'>0750 dirs / 0640 files</td>"
        f"<td style='{td_style}'>{_badge_html('PASS' if perms_ok else 'FAIL', 'green' if perms_ok else 'red')}</td></tr>"
    )

    for svc, state in hardening.get("services", {}).items():
        ok = state == "active"
        hardening_rows.append(
            f"<tr><td style='{td_style}'>Systemd Unit ({html.escape(svc)})</td>"
            f"<td style='{mono_td}'>{html.escape(state)}</td>"
            f"<td style='{mono_td}'>active</td>"
            f"<td style='{td_style}'>{_badge_html('PASS' if ok else 'FAIL', 'green' if ok else 'red')}</td></tr>"
        )

    for ep in endpoint_results:
        ok = ep["passed"]
        actual_text = f"HTTP {ep['actual']}" + (f" ({ep['detail']})" if ep["detail"] else "")
        hardening_rows.append(
            f"<tr><td style='{td_style}'>{html.escape(ep['label'])}<br>"
            f"<span style='color:#64748b;font-size:11px;'>{html.escape(ep['url'])}</span></td>"
            f"<td style='{mono_td}'>{html.escape(actual_text)}</td>"
            f"<td style='{mono_td}'>HTTP {ep['expected']}</td>"
            f"<td style='{td_style}'>{_badge_html('PASS' if ok else 'FAIL', 'green' if ok else 'red')}</td></tr>"
        )

    # Trend section HTML
    trends_section_html = ""
    if trends:
        if trends.get("has_previous"):
            trend_rows = []
            for d in trends.get("deltas", {}).values():
                sign = "+" if d["delta"] > 0 else ""
                pct_sign = "+" if d["delta_pct"] > 0 else ""
                trend_rows.append(
                    f"<tr><td style='{td_style}'>{html.escape(d['label'])}</td>"
                    f"<td style='{td_style}'><strong>{d['current']:,}</strong></td>"
                    f"<td style='{td_style}'>{d['previous']:,}</td>"
                    f"<td style='{mono_td}'>{sign}{d['delta']:,} ({pct_sign}{d['delta_pct']}%)</td></tr>"
                )
            new_ips = trends.get("new_external_ips", [])
            new_ip_cnt = trends.get("new_external_ip_count", len(new_ips))
            ip_note = (
                f"<p style='margin:10px 0 0;font-size:12px;color:#334155;'>"
                f"<strong>Newly Observed External IPs ({new_ip_cnt}):</strong> "
                + (
                    f"<code>{html.escape(', '.join(new_ips))}</code>"
                    if new_ips
                    else "<span style='color:#6b7280;'>None since previous run</span>"
                )
                + "</p>"
            )
            trends_section_html = (
                f"<tr><td style='padding:8px 24px 18px;'>"
                f"<h2 style='margin:0 0 10px;font-size:16px;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:6px;'>"
                f"Day-over-Day Trends (vs {html.escape(str(trends.get('previous_timestamp', '')))})</h2>"
                f"<table width='100%' cellspacing='0' cellpadding='0' style='border-collapse:collapse;border:1px solid #e2e8f0;'>"
                f"<thead><tr><th style='{th_style}'>Metric</th><th style='{th_style}'>Current</th>"
                f"<th style='{th_style}'>Previous</th><th style='{th_style}'>Delta</th></tr></thead>"
                f"<tbody>{''.join(trend_rows)}</tbody></table>{ip_note}</td></tr>"
            )
        else:
            trends_section_html = (
                "<tr><td style='padding:0 24px 12px;font-size:12px;color:#64748b;'>"
                "<em>Baseline snapshot recorded — day-over-day deltas will appear starting with the next report.</em>"
                "</td></tr>"
            )

    # Apache Access VHost rows
    vhost_rows = []
    for vh in all_vhosts:
        cls_reason = str(vh.get("classification_reason") or "")
        raw_badge = _badge_html("INTERNAL", "blue") if vh["internal_only"] else _badge_html("PUBLIC", "gray")
        scope_badge = (
            f"<span title='{html.escape(cls_reason)}'>{raw_badge}</span>"
            if cls_reason
            else raw_badge
        )
        verdict_tone = "green" if vh["verdict"] == "CLEAN" else "red"
        ext_paths_str = _format_counter_compact(vh.get("top_ext_2xx_3xx", []), limit=5)
        blocked_str = _format_counter_compact(vh.get("top_ext_blocked", []), limit=5)
        vhost_rows.append(
            f"<tr>"
            f"<td style='{td_style}'><strong>{html.escape(vh['stream'])}</strong><br>"
            f"<span style='color:#64748b;font-size:11px;'>{html.escape(vh['server_name'])}</span><br>{scope_badge}</td>"
            f"<td style='{td_style}'>Total: <strong>{vh['total']:,}</strong><br>"
            f"Int: {vh['internal']:,} | Ext: {vh['external']:,}<br>"
            f"Last {lookback}h: {vh['recent']:,} (Ext: {vh.get('recent_external', 0):,}) | 5xx: {vh['five_xx_count']:,}</td>"
            f"<td style='{mono_td}'>{_format_counter_compact(vh['statuses'], limit=6)}</td>"
            f"<td style='{mono_td}'>{ext_paths_str}</td>"
            f"<td style='{mono_td}'>{blocked_str}</td>"
            f"<td style='{td_style}'>{_badge_html(vh['verdict'], verdict_tone)}<br>"
            f"<span style='color:#475569;font-size:11px;'>{html.escape(vh['reason'])}</span></td>"
            f"</tr>"
        )

    all_errors = list(data.get("apache_error", []))
    if core_data["error"].get("available") and core_data["error"]["total"] > 0:
        all_errors.append(core_data["error"])

    error_rows = []
    recent_error_samples = []
    for err in all_errors:
        error_rows.append(
            f"<tr>"
            f"<td style='{td_style}'><strong>{html.escape(err['stream'])}</strong></td>"
            f"<td style='{td_style}'>{err['total']:,}</td>"
            f"<td style='{td_style}'>{err['recent_48h_count']:,}</td>"
            f"<td style='{mono_td}'>{_format_counter_compact(err['categories'], limit=8)}</td>"
            f"</tr>"
        )
        for sample in err.get("recent_48h", [])[-4:]:
            recent_error_samples.append(f"[{err['stream']}] {sample}")

    audit_rows = []
    deny_samples = []
    ext_audit_samples = []
    for au in data.get("simpletessera_audit", []):
        tone = "green" if au["verdict"] == "CLEAN" else "red"
        ext_ip_str = (
            _format_counter_compact(au.get("ext_ips", []), limit=5)
            if au["ext_count"]
            else '<span style="color:#6b7280;">0</span>'
        )
        audit_rows.append(
            f"<tr>"
            f"<td style='{mono_td}'><strong>{html.escape(au['stream'])}</strong><br>"
            f"<span style='color:#64748b;'>({au['files']} file(s))</span></td>"
            f"<td style='{td_style}'><strong>{au['total']:,}</strong><br>Last {lookback}h: {au['recent_events']:,}</td>"
            f"<td style='{mono_td}'>{_format_counter_compact(au['outcomes'], limit=5)}</td>"
            f"<td style='{mono_td}'>{ext_ip_str}</td>"
            f"<td style='{td_style}'>{au['deny_count']:,}</td>"
            f"<td style='{td_style}'>{_badge_html(au['verdict'], tone)}</td>"
            f"</tr>"
        )
        for d in au.get("recent_deny_events", [])[-4:]:
            deny_samples.append(f"[{au['stream']}] {d}")
        for ex in au.get("recent_ext_events", [])[-4:]:
            ext_audit_samples.append(f"[{au['stream']}] {ex}")

    trace_rows = []
    trace_error_samples = []
    for tr in data.get("simpletessera_trace", []):
        tone = {"CLEAN": "green", "WARNING": "amber", "ALERT": "red"}.get(tr["verdict"], "gray")
        leak_badge = _badge_html(f"{tr['leak_count']} leaks", "green" if tr["leak_count"] == 0 else "red")
        trace_rows.append(
            f"<tr>"
            f"<td style='{mono_td}'><strong>{html.escape(tr['stream'])}</strong><br>"
            f"<span style='color:#64748b;'>({tr['files']} file(s))</span></td>"
            f"<td style='{td_style}'>{tr['lines']:,}</td>"
            f"<td style='{td_style}'>{leak_badge}</td>"
            f"<td style='{td_style}'>{tr['recent_errors_count']:,}</td>"
            f"<td style='{td_style}'>{tr['historical_errors']:,}</td>"
            f"<td style='{td_style}'>{tr['child_died_recent']:,}</td>"
            f"<td style='{td_style}'>{_badge_html(tr['verdict'], tone)}</td>"
            f"</tr>"
        )
        for e in tr.get("recent_errors", [])[-3:]:
            trace_error_samples.append(f"[{tr['stream']}] {e}")

    legacy = data.get("legacy_2024", {})
    legacy_note = ""
    if not legacy.get("included") and legacy.get("total", 0) > 0:
        legacy_note = (
            f'<p style="margin:10px 0 0;font-size:12px;color:#475569;">'
            f"<strong>Note:</strong> Excluded {legacy['files']} legacy Jan 2024 default-vhost archive file(s) "
            f"(/var/log/apache2/access.log*, {legacy['total']:,} requests).</p>"
        )

    findings_html = "".join(f'<li style="margin:4px 0;">{html.escape(f)}</li>' for f in findings)

    def render_sample_block(title: str, lines: List[str]) -> str:
        if not lines:
            return ""
        escaped = "\n".join(html.escape(x) for x in lines[-12:])
        return (
            f'<div style="margin-top:12px;">'
            f'<div style="font-size:12px;font-weight:700;color:#334155;margin-bottom:4px;">{html.escape(title)}</div>'
            f'<pre style="margin:0;padding:10px 12px;background:#0f172a;color:#e2e8f0;border-radius:6px;'
            f'font-size:11px;line-height:1.45;overflow-x:auto;white-space:pre-wrap;word-break:break-word;">'
            f"{escaped}</pre></div>"
        )

    card_style = (
        "background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;padding:12px 14px;"
        "text-align:center;vertical-align:top;"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1.0">
  <title>HomeLab HTTP(S) &amp; SimpleTessera Intrusion / Error Report</title>
</head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f1f5f9;padding:20px 10px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:1120px;background:#ffffff;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;">
          <tr>
            <td style="background:#0f172a;color:#f8fafc;padding:20px 24px;">
              <div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#94a3b8;font-weight:700;">HomeNotifications Security Operations</div>
              <h1 style="margin:4px 0 6px;font-size:21px;font-weight:700;color:#ffffff;">HTTP(S) &amp; SimpleTessera Intrusion / Error Report</h1>
              <div style="font-size:12px;color:#cbd5e1;">
                Target Host: <strong>{html.escape(host)}</strong> ({html.escape(data.get('target_host', 'unknown'))}) &nbsp;|&nbsp;
                Window: <strong>Last {lookback}h</strong> &nbsp;|&nbsp;
                Generated: <strong>{html.escape(data.get('collected_at', ''))}</strong>
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding:18px 24px 10px;">
              <div style="background:{banner_bg};border:1px solid {banner_border};border-radius:8px;padding:14px 16px;">
                <div style="font-size:14px;font-weight:700;color:{accent_fg};margin-bottom:6px;">
                  Overall Security Status: {html.escape(overall_status)}
                </div>
                <ul style="margin:0;padding-left:18px;font-size:12px;color:#1e293b;">
                  {findings_html}
                </ul>
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 24px 16px;">
              <table role="presentation" width="100%" cellspacing="8" cellpadding="0">
                <tr>
                  <td width="16.6%" style="{card_style}">
                    <div style="font-size:11px;color:#64748b;font-weight:600;">HTTP(S) Requests</div>
                    <div style="font-size:20px;font-weight:700;color:#0f172a;margin-top:4px;">{total_http_reqs:,}</div>
                  </td>
                  <td width="16.6%" style="{card_style}">
                    <div style="font-size:11px;color:#64748b;font-weight:600;">External HTTP(S)</div>
                    <div style="font-size:20px;font-weight:700;color:#0f172a;margin-top:4px;">{total_ext_reqs:,}</div>
                  </td>
                  <td width="16.6%" style="{card_style}">
                    <div style="font-size:11px;color:#64748b;font-weight:600;">Audit Events</div>
                    <div style="font-size:20px;font-weight:700;color:#0f172a;margin-top:4px;">{total_audit_events:,}</div>
                  </td>
                  <td width="16.6%" style="{card_style}">
                    <div style="font-size:11px;color:#64748b;font-weight:600;">Secret Leaks</div>
                    <div style="font-size:20px;font-weight:700;color:{'#166534' if total_leaks == 0 else '#991b1b'};margin-top:4px;">{total_leaks:,}</div>
                  </td>
                  <td width="16.6%" style="{card_style}">
                    <div style="font-size:11px;color:#64748b;font-weight:600;">Last {lookback}h ST Errors</div>
                    <div style="font-size:20px;font-weight:700;color:{'#166534' if total_recent_errors == 0 else '#92400e'};margin-top:4px;">{total_recent_errors:,}</div>
                  </td>
                  <td width="16.6%" style="{card_style}">
                    <div style="font-size:11px;color:#64748b;font-weight:600;">Live Endpoints</div>
                    <div style="font-size:20px;font-weight:700;color:{'#166534' if endpoints_passed == len(endpoint_results) else '#991b1b'};margin-top:4px;">{endpoints_passed}/{len(endpoint_results)}</div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          {trends_section_html}
          <tr>
            <td style="padding:8px 24px 18px;">
              <h2 style="margin:0 0 10px;font-size:16px;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">
                1. Live Hardening &amp; Endpoint Verification
              </h2>
              <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #e2e8f0;">
                <thead>
                  <tr>
                    <th style="{th_style}">Check</th>
                    <th style="{th_style}">Observed Value</th>
                    <th style="{th_style}">Expected</th>
                    <th style="{th_style}">Status</th>
                  </tr>
                </thead>
                <tbody>{''.join(hardening_rows)}</tbody>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 24px 18px;">
              <h2 style="margin:0 0 10px;font-size:16px;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">
                2. HTTP(S) Access Log Intrusion Analysis (All VirtualHosts)
              </h2>
              <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #e2e8f0;">
                <thead>
                  <tr>
                    <th style="{th_style}">VirtualHost Stream</th>
                    <th style="{th_style}">Traffic Volume</th>
                    <th style="{th_style}">HTTP Statuses</th>
                    <th style="{th_style}">Top External 2xx/3xx Paths</th>
                    <th style="{th_style}">Top External Blocked Probes</th>
                    <th style="{th_style}">Verdict</th>
                  </tr>
                </thead>
                <tbody>{''.join(vhost_rows)}</tbody>
              </table>
              {legacy_note}
            </td>
          </tr>
          <tr>
            <td style="padding:8px 24px 18px;">
              <h2 style="margin:0 0 10px;font-size:16px;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">
                3. HTTP(S) Error Log Summary
              </h2>
              <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #e2e8f0;">
                <thead>
                  <tr>
                    <th style="{th_style}">Error Log Stream</th>
                    <th style="{th_style}">Total Lines</th>
                    <th style="{th_style}">Last 48h Non-Lifecycle</th>
                    <th style="{th_style}">Categorized Findings</th>
                  </tr>
                </thead>
                <tbody>{''.join(error_rows)}</tbody>
              </table>
              {render_sample_block("Recent (Last 48h) Non-Lifecycle Apache Error Samples", recent_error_samples)}
            </td>
          </tr>
          <tr>
            <td style="padding:8px 24px 18px;">
              <h2 style="margin:0 0 10px;font-size:16px;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">
                4. SimpleTessera Audit &amp; Access Logs
              </h2>
              <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #e2e8f0;">
                <thead>
                  <tr>
                    <th style="{th_style}">Log Stream</th>
                    <th style="{th_style}">Events</th>
                    <th style="{th_style}">Outcomes</th>
                    <th style="{th_style}">External Client IPs</th>
                    <th style="{th_style}">DENY Count</th>
                    <th style="{th_style}">Verdict</th>
                  </tr>
                </thead>
                <tbody>{''.join(audit_rows)}</tbody>
              </table>
              {render_sample_block("Recent SimpleTessera External IP Audit Events", ext_audit_samples)}
              {render_sample_block("Recent SimpleTessera DENY Events", deny_samples)}
            </td>
          </tr>
          <tr>
            <td style="padding:8px 24px 22px;">
              <h2 style="margin:0 0 10px;font-size:16px;color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">
                5. SimpleTessera Trace &amp; Console Log Integrity &amp; Errors
              </h2>
              <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #e2e8f0;">
                <thead>
                  <tr>
                    <th style="{th_style}">Log Stream</th>
                    <th style="{th_style}">Lines Scanned</th>
                    <th style="{th_style}">Unredacted Leaks</th>
                    <th style="{th_style}">Last {lookback}h Errors</th>
                    <th style="{th_style}">Historical Errors</th>
                    <th style="{th_style}">Worker Restarts ({lookback}h)</th>
                    <th style="{th_style}">Verdict</th>
                  </tr>
                </thead>
                <tbody>{''.join(trace_rows)}</tbody>
              </table>
              {render_sample_block("Recent Historical Trace/Console Errors", trace_error_samples)}
            </td>
          </tr>
          <tr>
            <td style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:12px 24px;font-size:11px;color:#64748b;">
              Generated by <strong>HomeNotifications SecurityReportFeature</strong> &bull; Self-contained HTML report.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""


def build_plain_text_summary(
    host: str,
    data: Dict[str, Any],
    core_data: Dict[str, Any],
    endpoint_results: List[Dict[str, Any]],
    overall_status: str,
    findings: List[str],
    trends: Optional[Dict[str, Any]] = None,
) -> str:
    """Create a plain-text fallback body for multipart/alternative emails."""
    all_vhosts = list(data.get("apache_access", []))
    if core_data["access"].get("available"):
        all_vhosts.append(core_data["access"])

    lines = [
        f"HomeLab Security Report ({overall_status})",
        f"Target Host: {host} ({data.get('target_host', 'unknown')})",
        f"Generated:   {data.get('collected_at', '')}",
        "",
        "Key Findings:",
        *[f"  - {f}" for f in findings],
        "",
        f"Live Endpoints: {sum(1 for e in endpoint_results if e['passed'])}/{len(endpoint_results)} PASS",
        f"HTTP(S) Streams Checked: {len(all_vhosts)} "
        f"(total={sum(v['total'] for v in all_vhosts):,}, external={sum(v['external'] for v in all_vhosts):,})",
        f"SimpleTessera Audit Events: {sum(a['total'] for a in data.get('simpletessera_audit', [])):,}",
        f"Unredacted Token/Code Leaks: {sum(t['leak_count'] for t in data.get('simpletessera_trace', [])):,}",
    ]

    if trends and trends.get("has_previous"):
        lines.append("")
        lines.append(f"Day-over-Day Trends (vs {trends.get('previous_timestamp', '')}):")
        for d in trends.get("deltas", {}).values():
            sign = "+" if d["delta"] > 0 else ""
            pct_sign = "+" if d["delta_pct"] > 0 else ""
            lines.append(f"  - {d['label']}: {d['current']:,} ({sign}{d['delta']:,}, {pct_sign}{d['delta_pct']}%)")
        lines.append(f"  - Newly Observed External IPs: {trends.get('new_external_ip_count', 0)}")

    lines.append("")
    lines.append("View the HTML version of this message for full VirtualHost and SimpleTessera tables.")
    return "\n".join(lines)


_PRINT_PDF_CSS = (
    "<style>"
    "@page { size: A4 landscape; margin: 10mm; }"
    "body { -webkit-print-color-adjust: exact; print-color-adjust: exact; }"
    "table { page-break-inside: auto; }"
    "tr { page-break-inside: avoid; }"
    "</style>"
)


def render_pdf_from_html(
    html_content: str,
    pdf_path: str,
    timeout: int = 60,
) -> Tuple[bool, str]:
    """Render an HTML security report to a landscape A4 PDF via WeasyPrint or wkhtmltopdf.

    Returns (success, error_message).
    """
    if "</head>" in html_content:
        styled_html = html_content.replace("</head>", f"{_PRINT_PDF_CSS}</head>", 1)
    else:
        styled_html = f"{_PRINT_PDF_CSS}{html_content}"

    tmp_html_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".html", encoding="utf-8", delete=False
        ) as tmp_f:
            tmp_f.write(styled_html)
            tmp_html_path = tmp_f.name

        weasy_bin = shutil.which("weasyprint")
        if weasy_bin:
            proc = subprocess.run(
                [weasy_bin, tmp_html_path, pdf_path],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if proc.returncode == 0 and os.path.isfile(pdf_path) and os.path.getsize(pdf_path) > 100:
                return True, ""
            err_detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return False, f"weasyprint failed: {err_detail[:240]}"

        try:
            import weasyprint  # type: ignore

            weasyprint.HTML(filename=tmp_html_path).write_pdf(pdf_path)
            if os.path.isfile(pdf_path) and os.path.getsize(pdf_path) > 100:
                return True, ""
            return False, "weasyprint Python API produced empty PDF"
        except ImportError:
            pass
        except Exception as exc:
            return False, f"weasyprint Python API error: {exc}"

        wk_bin = shutil.which("wkhtmltopdf")
        if wk_bin:
            proc = subprocess.run(
                [wk_bin, "--quiet", "--orientation", "Landscape", "--page-size", "A4", tmp_html_path, pdf_path],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if proc.returncode == 0 and os.path.isfile(pdf_path) and os.path.getsize(pdf_path) > 100:
                return True, ""
            err_detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            return False, f"wkhtmltopdf failed: {err_detail[:240]}"

        return False, "No HTML-to-PDF renderer installed (install weasyprint or wkhtmltopdf)"
    except Exception as exc:
        return False, f"PDF render error: {exc}"
    finally:
        if tmp_html_path and os.path.exists(tmp_html_path):
            try:
                os.unlink(tmp_html_path)
            except OSError:
                pass


def send_email_report(
    smtp_host: str,
    smtp_port: int,
    email_from: str,
    email_to: str,
    subject: str,
    plain_body: str,
    html_body: str,
    smtp_use_tls: bool = False,
    smtp_username: str = "",
    smtp_password: str = "",
) -> None:
    """Send the generated HTML report via SMTP."""
    recipients = [addr.strip() for addr in email_to.split(",") if addr.strip()]
    if not recipients:
        raise ValueError("No valid recipient addresses provided in email_to")

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = email_from
    msg["To"] = ", ".join(recipients)
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        if smtp_use_tls:
            server.starttls(context=ssl.create_default_context())
        if smtp_username and smtp_password:
            server.login(smtp_username, smtp_password)
        server.sendmail(email_from, recipients, msg.as_string())


class SecurityReportFeature(BaseFeature):
    """Generates daily/interval HTTP(S) & SimpleTessera security reports and real-time alerts."""

    def __init__(self, config, state, notifier):
        super().__init__("security_report", config, state, notifier)

    def get_endpoints(self) -> List[Dict[str, Any]]:
        """Parse configured endpoint checks or fall back to DEFAULT_SECURITY_ENDPOINTS."""
        raw = self.feature_config.get("endpoints")
        if not raw:
            return list(DEFAULT_SECURITY_ENDPOINTS)
        if isinstance(raw, list):
            return raw
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    return parsed
            except Exception as e:
                logger.warning("Invalid JSON in security_report.endpoints, using defaults: %s", e)
        return list(DEFAULT_SECURITY_ENDPOINTS)

    def get_report_dir(self) -> Path:
        """Resolve directory for storing latest and archived HTML reports."""
        raw_dir = str(self.feature_config.get("report_dir", "data/security_reports")).strip() or "data/security_reports"
        path = Path(raw_dir)
        if not path.is_absolute():
            path = self.config.base_dir / path
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _should_send_email(self, overall_status: str, force_email: Optional[bool]) -> bool:
        email_to = str(self.feature_config.get("email_to", "")).strip()
        if not email_to:
            return False
        if force_email is True:
            return True
        if force_email is False:
            return False
        if not self.feature_config.get_bool("email_enabled", True):
            return False

        mode = str(self.feature_config.get("email_mode", "always")).strip().lower()
        if mode == "alerts_only":
            return overall_status == "ALERT"
        if mode == "warnings_and_alerts":
            return overall_status in ("WARNING", "ALERT")
        return True

    def _save_report_snapshot(self, html_doc: str, now_dt: datetime) -> Tuple[str, Path]:
        report_dir = self.get_report_dir()
        filename = f"report_{now_dt.strftime('%Y%m%d_%H%M%S')}.html"
        snapshot_path = report_dir / filename
        snapshot_path.write_text(html_doc, encoding="utf-8")

        # Atomically update latest.html
        latest_path = report_dir / "latest.html"
        tmp = tempfile.NamedTemporaryFile(
            "w", dir=report_dir, delete=False, encoding="utf-8", suffix=".tmp"
        )
        try:
            tmp.write(html_doc)
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp.close()
            os.replace(tmp.name, latest_path)
        finally:
            if os.path.exists(tmp.name):
                try:
                    os.unlink(tmp.name)
                except OSError:
                    pass

        # Prune old snapshots beyond retention limit
        retention = max(1, self.feature_config.get_int("report_retention_count", 30))
        snapshots = sorted(
            [p for p in report_dir.iterdir() if p.is_file() and REPORT_FILENAME_RE.fullmatch(p.name)]
        )
        excess = len(snapshots) - retention
        if excess > 0:
            for old_file in snapshots[:excess]:
                try:
                    old_file.unlink()
                except OSError:
                    pass
                old_pdf = old_file.with_suffix(".pdf")
                if old_pdf.is_file():
                    try:
                        old_pdf.unlink()
                    except OSError:
                        pass

        return filename, snapshot_path

    def _run_collection_and_render(
        self,
        force_email: Optional[bool] = None,
        sites_dir: str = "/etc/apache2/sites-enabled",
        apache_log_dir: str = "/var/log/apache2",
        simpletessera_log_dir: str = "/opt/SimpleTessera/logs",
        simpletessera_demo_log_dir: str = "/opt/SimpleTessera-Demo/logs",
        run_hardening_checks: bool = True,
    ) -> Dict[str, Any]:
        cfg = self.feature_config
        target_host = str(cfg.get("target_host", "localhost")).strip() or "localhost"
        include_legacy = cfg.get_bool("include_legacy_2024", False)
        lookback_hours = max(1, cfg.get_int("lookback_hours", 24))
        include_demo = cfg.get_bool("include_demo_logs", True)
        core_host = str(cfg.get("core_host", "192.168.1.3")).strip()
        core_via_ssh = cfg.get_bool("core_collect_via_ssh", True)
        syslog_dir = str(cfg.get("syslog_dir", "/storage/files/Servers/syslog")).strip()
        ext_dns_enabled = cfg.get_bool("external_dns_enabled", True)
        ext_dns_server = str(cfg.get("external_dns_server", DEFAULT_EXTERNAL_DNS_SERVER)).strip() or DEFAULT_EXTERNAL_DNS_SERVER
        ext_dns_timeout = cfg.get_float("external_dns_timeout", DEFAULT_EXTERNAL_DNS_TIMEOUT)
        public_domains = cfg.get("public_domains", "")
        internal_domains = cfg.get("internal_domains", "")

        data = collect_local_data(
            include_legacy_2024=include_legacy,
            lookback_hours=lookback_hours,
            include_demo_logs=include_demo,
            sites_dir=sites_dir,
            apache_log_dir=apache_log_dir,
            simpletessera_log_dir=simpletessera_log_dir,
            simpletessera_demo_log_dir=simpletessera_demo_log_dir,
            run_hardening_checks=run_hardening_checks,
            external_dns_enabled=ext_dns_enabled,
            external_dns_server=ext_dns_server,
            external_dns_timeout=ext_dns_timeout,
            public_domains=public_domains,
            internal_domains=internal_domains,
        )
        core_data = collect_core_logs(
            syslog_dir=syslog_dir,
            core_host=core_host,
            core_collect_via_ssh=core_via_ssh,
            lookback_hours=lookback_hours,
        )
        endpoint_specs = self.get_endpoints()
        endpoint_results = probe_live_endpoints(endpoint_specs)
        overall_status, findings = evaluate_overall_status(data, core_data, endpoint_results)

        all_vhosts = list(data.get("apache_access", []))
        if core_data["access"].get("available"):
            all_vhosts.append(core_data["access"])

        ext_ip_set: Set[str] = set(data.get("all_external_ips", []))
        if core_data["access"].get("available"):
            ext_ip_set.update(core_data["access"].get("all_ext_ips", []))

        metrics = {
            "total_requests": sum(v["total"] for v in all_vhosts),
            "recent_requests": sum(v["recent"] for v in all_vhosts),
            "external_requests": sum(v["external"] for v in all_vhosts),
            "recent_external": sum(v.get("recent_external", 0) for v in all_vhosts),
            "blocked_probes": sum(v.get("blocked_count", 0) for v in all_vhosts),
            "five_xx_count": sum(v["five_xx_count"] for v in all_vhosts),
            "total_audit_events": sum(a["total"] for a in data.get("simpletessera_audit", [])),
            "secret_leaks": sum(t["leak_count"] for t in data.get("simpletessera_trace", [])),
            "recent_st_errors": sum(t["recent_errors_count"] for t in data.get("simpletessera_trace", [])),
            "endpoints_passed": sum(1 for e in endpoint_results if e["passed"]),
            "endpoints_total": len(endpoint_results),
            "external_ips": sorted(ext_ip_set),
        }

        prev_history = self.state.get_security_report_history(limit=1)
        prev_entry = prev_history[-1] if prev_history else None
        trends = compute_trend_deltas(metrics, prev_entry)

        html_doc = render_html_report(
            host=target_host,
            data=data,
            core_data=core_data,
            endpoint_results=endpoint_results,
            overall_status=overall_status,
            findings=findings,
            trends=trends,
        )
        plain_summary = build_plain_text_summary(
            host=target_host,
            data=data,
            core_data=core_data,
            endpoint_results=endpoint_results,
            overall_status=overall_status,
            findings=findings,
            trends=trends,
        )

        now_dt = datetime.now()
        filename, snapshot_path = self._save_report_snapshot(html_doc, now_dt)

        email_sent = False
        email_error = ""
        if self._should_send_email(overall_status, force_email):
            subject_base = str(
                cfg.get("email_subject", "[HomeLab Security] HTTP(S) & SimpleTessera Intrusion / Error Report")
            ).strip()
            prefixed_subject = f"[{overall_status}] {subject_base}"
            try:
                send_email_report(
                    smtp_host=str(cfg.get("smtp_host", "192.168.1.3")).strip(),
                    smtp_port=cfg.get_int("smtp_port", 25),
                    email_from=str(cfg.get("email_from", "security-report@randomintervals.com")).strip(),
                    email_to=str(cfg.get("email_to", "")).strip(),
                    subject=prefixed_subject,
                    plain_body=plain_summary,
                    html_body=html_doc,
                    smtp_use_tls=cfg.get_bool("smtp_use_tls", False),
                    smtp_username=str(cfg.get("smtp_username", "")).strip(),
                    smtp_password=str(cfg.get("smtp_password", "")).strip(),
                )
                email_sent = True
                logger.info("Security report email sent (%s) to %s", overall_status, cfg.get("email_to"))
            except Exception as exc:
                email_error = str(exc)
                logger.error("Failed to send security report email: %s", exc)

        history_entry = {
            "filename": filename,
            "generated_at": data.get("collected_at", now_dt.strftime("%Y-%m-%d %H:%M:%S")),
            "timestamp": time.time(),
            "status": overall_status,
            "findings": findings,
            "email_sent": email_sent,
            "email_error": email_error,
            "metrics": metrics,
            "trends": {
                "has_previous": trends["has_previous"],
                "new_external_ip_count": trends["new_external_ip_count"],
                "new_external_ips": trends["new_external_ips"],
                "deltas": trends.get("deltas", {}),
            },
        }
        return {
            "entry": history_entry,
            "snapshot_path": str(snapshot_path),
            "plain_summary": plain_summary,
        }

    async def execute(self, force_email: Optional[bool] = None, bypass_enabled: bool = False) -> Dict[str, Any]:
        """Generate the security intrusion/error report, save snapshot, optionally email & alert."""
        if not self.is_enabled and not bypass_enabled:
            return {"success": False, "skipped": True, "reason": "security_report is disabled"}

        result = await asyncio.to_thread(self._run_collection_and_render, force_email)
        entry = result["entry"]

        max_hist = max(1, self.feature_config.get_int("report_retention_count", 30))
        sec_state = self.state.get_security_report_state()
        sec_state.update(
            {
                "last_run": entry["timestamp"],
                "generated_at": entry["generated_at"],
                "status": entry["status"],
                "findings": entry["findings"],
                "email_sent": entry["email_sent"],
                "email_error": entry["email_error"],
                "latest_filename": entry["filename"],
                "metrics": {k: v for k, v in entry["metrics"].items() if k != "external_ips"},
                "trends": entry["trends"],
            }
        )
        self.state.add_security_report_history(entry, max_items=max_hist)
        await self.state.save()

        notify_tg = self.feature_config.get_bool("notify_telegram_on_alert", True)
        status = entry["status"]
        should_tg_text = notify_tg and (status in ("WARNING", "ALERT") or self.feature_config.notify_mode == "periodic")

        pdf_enabled = self.feature_config.get_bool("telegram_pdf_enabled", True)
        pdf_mode = str(self.feature_config.get("telegram_pdf_mode", "always")).strip().lower()
        should_tg_pdf = pdf_enabled and (
            pdf_mode == "always" or (pdf_mode == "on_alert" and status in ("WARNING", "ALERT"))
        )

        findings_lines = "\n".join(f"• {html.escape(f)}" for f in entry["findings"][:6])
        email_note = (
            f"\n📧 Email sent to <code>{html.escape(str(self.feature_config.get('email_to', '')))}</code>"
            if entry["email_sent"]
            else (f"\n⚠️ Email failed: {html.escape(entry['email_error'])}" if entry["email_error"] else "")
        )
        findings_section = f"\n\n<b>Findings:</b>\n{findings_lines}" if findings_lines else ""
        msg = (
            f"🛡️ <b>Security Report: {status}</b>\n"
            f"• Endpoints: {entry['metrics']['endpoints_passed']}/{entry['metrics']['endpoints_total']} PASS\n"
            f"• External HTTP(S): {entry['metrics']['external_requests']:,} "
            f"(+{entry['trends']['new_external_ip_count']} new IPs)"
            f"{findings_section}{email_note}"
        )

        pdf_sent = False
        pdf_error = ""
        if should_tg_pdf and self.notifier:
            snapshot_path = Path(result["snapshot_path"])
            pdf_path = snapshot_path.with_suffix(".pdf")
            try:
                html_content = snapshot_path.read_text(encoding="utf-8")
                ok, err = await asyncio.to_thread(render_pdf_from_html, html_content, str(pdf_path))
                if ok:
                    latest_pdf = snapshot_path.parent / "latest.pdf"
                    tmp_pdf = snapshot_path.parent / f".latest_{os.getpid()}.pdf.tmp"
                    try:
                        shutil.copy2(pdf_path, tmp_pdf)
                        os.replace(tmp_pdf, latest_pdf)
                    except OSError:
                        if tmp_pdf.exists():
                            try:
                                tmp_pdf.unlink()
                            except OSError:
                                pass
                    pdf_sent = await self.notifier.send_document(
                        str(pdf_path),
                        caption=msg,
                        filename=pdf_path.name,
                    )
                    if not pdf_sent:
                        pdf_error = "Telegram send_document returned False"
                else:
                    pdf_error = err
                    logger.warning("Security report PDF render failed: %s", err)
            except Exception as exc:
                pdf_error = str(exc)
                logger.warning("Security report PDF delivery failed: %s", exc)

        entry["pdf_sent"] = pdf_sent
        entry["pdf_error"] = pdf_error

        # Fall back to text-only alert if PDF was not sent
        if not pdf_sent and should_tg_text and self.notifier:
            level = "ERROR" if status == "ALERT" else ("WARNING" if status == "WARNING" else "INFO")
            await self.notifier.notify(
                category=self.name,
                title=f"Security Report ({status})",
                message=msg,
                level=level,
            )

        return {"success": True, **entry}

    def _scan_realtime_sync(
        self,
        apache_log_dir: str = "/var/log/apache2",
        simpletessera_log_dir: str = "/opt/SimpleTessera/logs",
        sites_dir: str = "/etc/apache2/sites-enabled",
    ) -> List[Dict[str, Any]]:
        """Incrementally read newly appended log lines using persistent inode+offset cursors."""
        cursors = self.state.get_security_log_cursors()
        cfg = self.feature_config
        ext_dns_enabled = cfg.get_bool("external_dns_enabled", True)
        ext_dns_server = str(cfg.get("external_dns_server", DEFAULT_EXTERNAL_DNS_SERVER)).strip() or DEFAULT_EXTERNAL_DNS_SERVER
        ext_dns_timeout = cfg.get_float("external_dns_timeout", DEFAULT_EXTERNAL_DNS_TIMEOUT)
        public_domains = cfg.get("public_domains", "")
        internal_domains = cfg.get("internal_domains", "")
        vhost_meta = inspect_apache_vhosts(
            sites_dir=sites_dir,
            external_dns_enabled=ext_dns_enabled,
            external_dns_server=ext_dns_server,
            external_dns_timeout=ext_dns_timeout,
            public_domains=public_domains,
            internal_domains=internal_domains,
        )
        burst_threshold = max(5, cfg.get_int("realtime_burst_threshold", 50))
        ignore_404_alerts = cfg.get_bool("ignore_404_alerts", True)
        alerts: List[Dict[str, Any]] = []
        burst_counts: Counter = Counter()
        burst_vhosts: Dict[str, Counter] = defaultdict(Counter)
        burst_paths: Dict[str, Counter] = defaultdict(Counter)

        def read_new_lines(fpath: str) -> List[str]:
            try:
                st = os.stat(fpath)
            except OSError:
                return []
            inode = st.st_ino
            size = st.st_size
            cur = cursors.get(fpath)
            if cur is None:
                # First observation: seek to EOF to avoid flooding historical alerts on startup
                cursors[fpath] = {"inode": inode, "offset": size}
                return []
            if cur.get("inode") != inode or size < cur.get("offset", 0):
                offset = 0
            else:
                offset = int(cur.get("offset", 0))
            if size == offset:
                return []

            lines: List[str] = []
            try:
                with open(fpath, "r", errors="replace") as f:
                    f.seek(offset)
                    lines = f.read().splitlines()
                    new_offset = f.tell()
                cursors[fpath] = {"inode": inode, "offset": new_offset}
            except OSError:
                return []
            return lines

        # 1. Active Apache access logs
        for fpath in sorted(glob.glob(os.path.join(apache_log_dir, "*access.log"))):
            stream = os.path.basename(fpath).split(".log")[0]
            if stream == "access":
                continue
            meta = vhost_meta.get(stream, {})
            base_stream = stream.replace("_ssl_access", "").replace("_access", "")
            if not meta:
                meta = vhost_meta.get(f"{base_stream}_ssl_access") or vhost_meta.get(f"{base_stream}_access") or {}
            if "internal_only" in meta:
                is_internal_only = bool(meta["internal_only"])
            else:
                is_internal_only = bool(
                    classify_domain(
                        meta.get("server_name", base_stream),
                        acl_restricted=bool(meta.get("acl_restricted")),
                        external_dns_enabled=ext_dns_enabled,
                        external_dns_server=ext_dns_server,
                        external_dns_timeout=ext_dns_timeout,
                        public_domains=public_domains,
                        internal_domains=internal_domains,
                    )["internal_only"]
                )

            for line in read_new_lines(fpath):
                m = APACHE_ACCESS_RE.match(line.lstrip("\x00"))
                if not m:
                    continue
                ip, _, req, status, _, _, _ = m.groups()
                if is_internal_ip(ip):
                    continue
                parts = req.split()
                method = parts[0] if len(parts) > 0 else "-"
                raw_path = parts[1] if len(parts) > 1 else req
                clean_path = raw_path.split("?", 1)[0].lower()

                if is_internal_only:
                    alerts.append(
                        {
                            "cooldown_key": f"sec_rt_internal_{stream}_{ip}",
                            "title": f"External Hit on Internal VHost ({stream})",
                            "message": f"🚨 External IP <code>{html.escape(ip)}</code> accessed internal vhost "
                            f"<code>{html.escape(stream)}</code>: <code>{html.escape(method)} {html.escape(raw_path)}</code> ({status})",
                            "level": "ERROR",
                        }
                    )
                if status in ("200", "201", "204", "206", "301", "302", "304") and (
                    ".." in raw_path or any(clean_path.startswith(p) for p in SENSITIVE_EXACT_PREFIXES)
                ):
                    alerts.append(
                        {
                            "cooldown_key": f"sec_rt_sens_{stream}_{ip}",
                            "title": f"Sensitive Path Returned {status} ({stream})",
                            "message": f"🚨 External IP <code>{html.escape(ip)}</code> received <b>HTTP {status}</b> on "
                            f"<code>{html.escape(raw_path)}</code> ({html.escape(stream)})",
                            "level": "ERROR",
                        }
                    )
                if status.startswith(("4", "5")) and not (ignore_404_alerts and status == "404"):
                    burst_counts[ip] += 1
                    vhost_label = str(meta.get("server_name") or stream)
                    burst_vhosts[ip][vhost_label] += 1
                    burst_paths[ip][f"{method} {raw_path} ({status})"] += 1

        for ip, count in burst_counts.items():
            if count >= burst_threshold:
                top_vhosts = ", ".join(
                    f"<code>{html.escape(vh, quote=False)}</code> ({cnt})"
                    for vh, cnt in burst_vhosts[ip].most_common(3)
                )
                top_paths_lines = "\n".join(
                    f"  • <code>{html.escape(p[:120], quote=False)}</code>"
                    + (f" ×{cnt}" if cnt > 1 else "")
                    for p, cnt in burst_paths[ip].most_common(5)
                )
                vhost_note = f"\n🎯 <b>Targeted Service(s):</b> {top_vhosts}" if top_vhosts else ""
                paths_note = f"\n📂 <b>Top Probed Paths:</b>\n{top_paths_lines}" if top_paths_lines else ""
                alerts.append(
                    {
                        "cooldown_key": f"sec_rt_burst_{ip}",
                        "title": f"HTTP 4xx/5xx Probe Burst from {ip}",
                        "message": f"⚠️ External IP <code>{html.escape(ip)}</code> generated <b>{count}</b> "
                        f"4xx/5xx responses in the last real-time window.{vhost_note}{paths_note}",
                        "level": "WARNING",
                    }
                )

        # 2. Active SimpleTessera trace & audit logs
        if os.path.isdir(simpletessera_log_dir):
            for fpath in sorted(glob.glob(os.path.join(simpletessera_log_dir, "**", "*trace.log"), recursive=True)):
                rel = os.path.relpath(fpath, simpletessera_log_dir)
                for line in read_new_lines(fpath):
                    if SECRET_LEAK_RE.search(line):
                        alerts.append(
                            {
                                "cooldown_key": f"sec_rt_leak_{rel}",
                                "title": f"Secret/Token Leak in {rel}",
                                "message": f"🚨 Unredacted secret/token detected in <code>{html.escape(rel)}</code>.",
                                "level": "ERROR",
                            }
                        )
            for fpath in sorted(glob.glob(os.path.join(simpletessera_log_dir, "**", "*audit.log"), recursive=True)):
                rel = os.path.relpath(fpath, simpletessera_log_dir)
                if "admin" not in rel:
                    continue
                for line in read_new_lines(fpath):
                    kvs = {k: v.strip('"') for k, v in KV_RE.findall(line)}
                    ip = kvs.get("client_ip") or kvs.get("ip") or "-"
                    if not is_internal_ip(ip):
                        alerts.append(
                            {
                                "cooldown_key": f"sec_rt_admin_audit_{ip}",
                                "title": f"External IP in Admin Audit ({rel})",
                                "message": f"🚨 External IP <code>{html.escape(ip)}</code> recorded in "
                                f"<code>{html.escape(rel)}</code>",
                                "level": "ERROR",
                            }
                        )

        return alerts

    async def execute_realtime(
        self,
        apache_log_dir: str = "/var/log/apache2",
        simpletessera_log_dir: str = "/opt/SimpleTessera/logs",
        sites_dir: str = "/etc/apache2/sites-enabled",
    ) -> List[Dict[str, Any]]:
        """Run incremental intrusion check on newly appended log lines."""
        if not self.is_enabled or not self.feature_config.get_bool("realtime_enabled", True):
            return []

        cooldown = max(60, self.feature_config.get_int("realtime_cooldown_seconds", 1800))
        raw_alerts = await asyncio.to_thread(
            self._scan_realtime_sync,
            apache_log_dir,
            simpletessera_log_dir,
            sites_dir,
        )
        dispatched: List[Dict[str, Any]] = []
        for alert in raw_alerts:
            if self.state.should_alert(alert["cooldown_key"], cooldown):
                dispatched.append(alert)
                if self.notifier:
                    await self.notifier.notify(
                        category=self.name,
                        title=alert["title"],
                        message=alert["message"],
                        level=alert["level"],
                        force_immediate=True,
                    )

        await self.state.save()
        return dispatched
