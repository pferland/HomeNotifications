"""Ban-app webhook enrichment, attack analysis, and Telegram alert formatting.

Normalizes ban/unban/block/lockout webhooks from Fail2Ban, CrowdSec, SSHGuard,
ModSecurity/WAF, UFW/iptables/nftables, and custom lockout hooks; correlates
attacker IPs against local Apache VirtualHosts and system logs when available;
classifies attempted probing/intrusion behavior; and formats HTML-safe Telegram alerts.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timedelta
import glob
import html
import ipaddress
import logging
import os
import re
import socket
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.parse

from home_notifications.features.vhost_classifier import (
    DEFAULT_EXTERNAL_DNS_SERVER,
    DEFAULT_EXTERNAL_DNS_TIMEOUT,
    DnsLookupFn,
    classify_domain,
    normalize_domain,
    parse_apache_vhosts,
)

logger = logging.getLogger(__name__)

BAN_CATEGORIES: Set[str] = {
    "fail2ban",
    "crowdsec",
    "sshguard",
    "ufw",
    "iptables",
    "nftables",
    "firewall",
    "modsecurity",
    "waf",
    "ban",
    "intrusion",
    "ids",
    "ips",
    "denyhosts",
    "reaction",
    "simpletessera_lockout",
}

BAN_ACTIONS: Set[str] = {"ban", "unban", "block", "unblock", "lockout"}

_APP_DISPLAY_NAMES: Dict[str, str] = {
    "fail2ban": "Fail2Ban",
    "crowdsec": "CrowdSec",
    "sshguard": "SSHGuard",
    "ufw": "UFW",
    "iptables": "iptables",
    "nftables": "nftables",
    "firewall": "Firewall",
    "modsecurity": "ModSecurity",
    "waf": "WAF",
    "denyhosts": "DenyHosts",
    "reaction": "Reaction",
    "simpletessera_lockout": "SimpleTessera Lockout",
    "ban": "Ban Manager",
    "intrusion": "Intrusion Prevention",
    "ids": "IDS",
    "ips": "IPS",
}

_IP_BOUNDARY_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])((?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Fa-f:.])"
)
_JAIL_FROM_MSG_RE = re.compile(r"\bJail\s+([A-Za-z0-9_.:/-]+)", re.IGNORECASE)
_FAILURES_FROM_MSG_RE = re.compile(r"\bafter\s+(\d+)\s+failures?\b", re.IGNORECASE)

APACHE_ACCESS_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"'
)
_APACHE_ERROR_TS_RE = re.compile(
    r"^\[[A-Za-z]{3}\s+([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(\d{4})\]"
)
_SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+")
_ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
_KV_RE = re.compile(r'(?:^|\s)(\w+)=("[^"]*"|\'[^\']*\'|\S+)')
_SHORT_HTTP_REQ_RE = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(/\S*)(?:\s+\((\d{3})\))?$")
_F2B_BAN_LINE_RE = re.compile(r"NOTICE\s+\[([^\]]+)\]\s+Ban\s+(\S+)", re.IGNORECASE)

_AH_CODE_RE = re.compile(r"\b(AH\d{5})\b")
_SCRIPT_NOT_FOUND_RE = re.compile(r"script\s+'([^']+)'\s+not found or unable to stat", re.IGNORECASE)
_FILE_NOT_EXIST_RE = re.compile(r"File does not exist:\s+(\S+)", re.IGNORECASE)
_CLIENT_DENIED_RE = re.compile(r"client denied by server configuration:\s+(\S+)", re.IGNORECASE)
_HTTP_USER_MISMATCH_RE = re.compile(r"user\s+([^:\s]+):\s+password mismatch", re.IGNORECASE)
_HTTP_USER_FAIL_RE = re.compile(
    r"user\s+(\S+)\s+(?:not found|authentication failure|authorization failure|denied by provider)",
    re.IGNORECASE,
)
_HTTP_AUTHZ_USER_RE = re.compile(r"Authorization of user\s+(\S+)\s+to access", re.IGNORECASE)
_INVALID_REQ_RE = re.compile(r"Invalid\s+(?:URI|method)\s+in request\s+(.+)", re.IGNORECASE)

_SSH_FAILED_USER_RE = re.compile(
    r"Failed\s+(password|publickey|keyboard-interactive(?:/pam)?)\s+for\s+(invalid user\s+)?(\S+)\s+from\s+",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(r"(?:Invalid|Illegal)\s+user\s+(\S+)\s+from\s+", re.IGNORECASE)
_SSH_NOT_ALLOWED_RE = re.compile(r"User\s+(\S+)\s+from\s+\S+\s+not allowed", re.IGNORECASE)
_SSH_PAM_USER_RE = re.compile(r"authentication failure.*?user=(\S+)", re.IGNORECASE)

_SENSITIVE_PREFIXES = (
    "/.env",
    "/.aws",
    "/.git",
    "/.ssh",
    "/.netrc",
    "/.bash_history",
    "/.npmrc",
    "/.pypirc",
    "/.htpasswd",
    "/.htaccess",
    "/secrets.json",
    "/config.json",
    "/config.php",
    "/wp-config",
)
_CICD_TOKENS = (
    ".github/workflows",
    ".gitlab-ci",
    ".circleci",
    ".travis.yml",
    ".drone.yml",
    "deploy.sh",
    "deploy.json",
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "docker-compose",
    "azure-pipelines",
    "bitbucket-pipelines",
    "ecosystem.config.js",
)
_CMS_ADMIN_TOKENS = (
    "wp-login",
    "wp-admin",
    "xmlrpc.php",
    "phpmyadmin",
    "/actuator",
    "/manager",
    "/admin",
)
_SCANNER_UAS = (
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "zgrab",
    "nuclei",
    "gobuster",
    "dirbuster",
    "wpscan",
    "ffuf",
    "acunetix",
    "jorgee",
)

_LOCAL_HOSTNAMES_CACHE: Optional[Set[str]] = None


def _get_local_hostnames() -> Set[str]:
    global _LOCAL_HOSTNAMES_CACHE
    if _LOCAL_HOSTNAMES_CACHE is None:
        hn = socket.gethostname()
        fqdn = socket.getfqdn()
        names = {hn.lower(), fqdn.lower(), hn.split(".")[0].lower(), "localhost", "127.0.0.1", "::1"}
        _LOCAL_HOSTNAMES_CACHE = {n for n in names if n}
    return _LOCAL_HOSTNAMES_CACHE


def _is_valid_ip(candidate: str) -> bool:
    if not candidate:
        return False
    try:
        ipaddress.ip_address(candidate.split("%")[0].strip())
        return True
    except ValueError:
        return False


def _extract_ip_from_text(text: str) -> str:
    if not text:
        return ""
    for m in _IP_BOUNDARY_RE.finditer(text):
        cand = m.group(1)
        if _is_valid_ip(cand):
            return cand
    return ""


def _normalize_str_list(value: Any) -> List[str]:
    out: List[str] = []
    if value is None:
        return out
    if isinstance(value, str):
        for item in value.splitlines():
            s = item.strip()
            if s:
                out.append(s)
        return out
    if isinstance(value, (list, tuple, set)):
        for item in value:
            if isinstance(item, (list, tuple)):
                for sub in item:
                    s = str(sub).strip()
                    if s:
                        out.append(s)
            else:
                s = str(item).strip()
                if s:
                    out.append(s)
        return out
    s = str(value).strip()
    if s:
        out.append(s)
    return out


def _flatten_matches(payload: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    for key in ("matches", "evidence", "log_lines"):
        raw = payload.get(key)
        if raw:
            lines.extend(_normalize_str_list(raw))

    events = payload.get("events")
    if isinstance(events, list):
        for ev in events:
            if isinstance(ev, dict):
                meta = ev.get("meta")
                if isinstance(meta, dict) and meta:
                    parts = [f"{k}={v}" for k, v in meta.items() if v not in (None, "")]
                    if parts:
                        lines.append(" ".join(parts))
                elif ev.get("line"):
                    lines.append(str(ev["line"]).strip())
                elif ev.get("message"):
                    lines.append(str(ev["message"]).strip())
            elif ev:
                lines.append(str(ev).strip())

    # Deduplicate while preserving order
    seen: Set[str] = set()
    deduped: List[str] = []
    for ln in lines:
        if ln and ln not in seen:
            seen.add(ln)
            deduped.append(ln)
    return deduped


def _parse_duration(raw: Any) -> Tuple[Optional[int], str]:
    """Parse seconds or duration strings (e.g. '1h', '6h', '4h0m0s', '-1') into (seconds, display)."""
    if raw is None or raw == "":
        return None, ""
    if isinstance(raw, (int, float)):
        secs = int(raw)
        if secs < 0:
            return secs, "permanent"
        return secs, _format_seconds(secs)

    s = str(raw).strip().lower()
    if not s:
        return None, ""
    if s in ("-1", "perm", "permanent", "forever"):
        return -1, "permanent"

    try:
        secs = int(float(s))
        if secs < 0:
            return secs, "permanent"
        return secs, _format_seconds(secs)
    except ValueError:
        pass

    # Parse compound durations like 4h0m0s, 1d, 6h, 30m, 45s
    total_secs = 0
    matched = False
    for num_str, unit in re.findall(r"(\d+)\s*([wdhms])", s):
        matched = True
        val = int(num_str)
        if unit == "w":
            total_secs += val * 604800
        elif unit == "d":
            total_secs += val * 86400
        elif unit == "h":
            total_secs += val * 3600
        elif unit == "m":
            total_secs += val * 60
        elif unit == "s":
            total_secs += val
    if matched:
        return total_secs, _format_seconds(total_secs)

    return None, str(raw).strip()


def _format_seconds(secs: int) -> str:
    if secs < 0:
        return "permanent"
    if secs == 0:
        return "0s"
    if secs % 86400 == 0:
        return f"{secs // 86400}d"
    if secs % 3600 == 0:
        return f"{secs // 3600}h"
    if secs % 60 == 0 and secs < 3600:
        return f"{secs // 60}m"
    parts: List[str] = []
    rem = secs
    for unit_secs, label in ((86400, "d"), (3600, "h"), (60, "m"), (1, "s")):
        if rem >= unit_secs:
            cnt = rem // unit_secs
            rem %= unit_secs
            parts.append(f"{cnt}{label}")
        if len(parts) >= 2:
            break
    return " ".join(parts) if parts else f"{secs}s"


def is_ban_webhook(payload: Dict[str, Any]) -> bool:
    """Return True if the incoming webhook payload represents a ban/unban/lockout security event."""
    if not isinstance(payload, dict):
        return False

    cat = str(payload.get("category") or "").strip().lower()
    app = str(payload.get("app") or "").strip().lower()
    if cat in BAN_CATEGORIES or app in BAN_CATEGORIES:
        return True

    if isinstance(payload.get("decisions"), list):
        return True
    if "scenario" in payload and isinstance(payload.get("source"), dict):
        return True

    if payload.get("ban_event"):
        return True

    ev_type = str(payload.get("event_type") or payload.get("action") or "").strip().lower()
    has_target = any(
        payload.get(k) for k in ("ip", "attacker_ip", "banned_ip", "jail", "scenario")
    )
    if ev_type in BAN_ACTIONS and has_target:
        return True

    if payload.get("jail") and (has_target or payload.get("message")):
        return True

    title = str(payload.get("title") or "").strip().lower()
    if title.startswith(("fail2ban ", "crowdsec ", "sshguard ")):
        return True

    return False


def infer_service_name(
    jail: str,
    port: str,
    protocol: str,
    log_files: List[str],
    matches: List[str],
    explicit_service: str = "",
) -> str:
    """Infer the human-readable targeted service name from jail, port, log paths, and evidence."""
    if explicit_service:
        return explicit_service

    j = jail.lower()
    logs_joined = " ".join(log_files).lower()
    matches_joined = " ".join(matches[:5]).lower()
    p = port.lower()

    if j == "recidive" or "recidive" in j:
        return "All Ports (Repeat Offender — Recidive)"
    if "nginx" in j or "/nginx/" in logs_joined:
        return "Nginx HTTP(S)"
    if "caddy" in j or "/caddy/" in logs_joined:
        return "Caddy HTTP(S)"
    if "modsecurity" in j or "modsec" in j or "modsecurity" in matches_joined:
        return "ModSecurity WAF / HTTP(S)"
    if j.startswith("apache") or "apache" in j or "/apache2/" in logs_joined or "/httpd/" in logs_joined:
        return "Apache HTTP(S)"
    if j in ("sshd", "ssh", "ssh-ddos") or "ssh" in j or "sshguard" in j or "auth.log" in logs_joined or "sshd[" in matches_joined:
        return "OpenSSH (sshd)"
    if "postfix" in j or "sasl" in j or "postfix" in logs_joined:
        return "Postfix SMTP"
    if "dovecot" in j or "dovecot" in logs_joined:
        return "Dovecot Mail"
    if "slapd" in j or "ldap" in j:
        return "OpenLDAP"
    if "simpletessera" in j or "simpletessera" in logs_joined:
        return "SimpleTessera Auth/IAM"
    if "mysql" in j or "mariadb" in j:
        return "MariaDB / MySQL"
    if "http" in j or "web" in j or "traef" in j or any(tok in p for tok in ("80", "443", "http")):
        return "HTTP(S) Web Service"
    if "22" in p.split(","):
        return "OpenSSH (sshd)"
    if p:
        proto = f"/{protocol}" if protocol else ""
        return f"Service on port {port}{proto}"
    if jail:
        return jail
    return "Protected Service"


def _normalize_app_name(raw_app: str, payload: Dict[str, Any]) -> str:
    key = raw_app.strip().lower()
    if key in _APP_DISPLAY_NAMES:
        return _APP_DISPLAY_NAMES[key]
    if raw_app.strip():
        return raw_app.strip()
    if isinstance(payload.get("decisions"), list) or "scenario" in payload:
        return "CrowdSec"
    title_l = str(payload.get("title") or "").lower()
    for k, disp in _APP_DISPLAY_NAMES.items():
        if title_l.startswith(k):
            return disp
    return "Ban Manager"


def parse_ban_payload(payload: Dict[str, Any], source_ip: str = "") -> Dict[str, Any]:
    """Normalize heterogeneous ban-app webhook payloads into a common schema."""
    title = str(payload.get("title") or "").strip()
    raw_message = str(payload.get("message") or payload.get("reason") or payload.get("text") or "").strip()
    cat = str(payload.get("category") or "").strip()
    raw_app = str(payload.get("app") or cat or "").strip()
    app = _normalize_app_name(raw_app, payload)

    decisions = payload.get("decisions") if isinstance(payload.get("decisions"), list) else []
    first_dec = decisions[0] if decisions and isinstance(decisions[0], dict) else {}
    source_obj = payload.get("source") if isinstance(payload.get("source"), dict) else {}

    # Action
    action = str(
        payload.get("action")
        or payload.get("event_type")
        or first_dec.get("type")
        or ""
    ).strip().lower()
    if action in ("captcha", "throttle"):
        action = "block"
    if not action:
        combined_tm = f"{title} {raw_message}".lower()
        if "unbanned" in combined_tm or "unban" in combined_tm:
            action = "unban"
        elif "unblock" in combined_tm:
            action = "unblock"
        elif "lockout" in combined_tm or "locked out" in combined_tm:
            action = "lockout"
        elif "blocked" in combined_tm or "block " in combined_tm:
            action = "block"
        else:
            action = "ban"

    # Attacker IP
    ip = ""
    for cand in (
        payload.get("ip"),
        payload.get("attacker_ip"),
        payload.get("banned_ip"),
        source_obj.get("ip"),
        source_obj.get("value"),
        first_dec.get("value"),
    ):
        if cand and _is_valid_ip(str(cand)):
            ip = str(cand).strip()
            break
    if not ip:
        ip = _extract_ip_from_text(f"{title} {raw_message}")

    # Jail / Scenario / Rule
    jail = str(
        payload.get("jail")
        or payload.get("scenario")
        or first_dec.get("scenario")
        or payload.get("rule")
        or ""
    ).strip()
    if not jail and raw_message:
        jm = _JAIL_FROM_MSG_RE.search(raw_message)
        if jm:
            jail = jm.group(1).strip()

    # Host
    host = str(
        payload.get("host")
        or payload.get("hostname")
        or payload.get("server")
        or payload.get("machine_id")
        or ""
    ).strip()
    if not host and source_ip in ("", "127.0.0.1", "::1"):
        host = socket.gethostname()

    # Port & Protocol
    port = str(payload.get("port") or "").strip()
    protocol = str(payload.get("protocol") or "").strip()
    if not port and jail:
        jl = jail.lower()
        if jl == "sshd" or "ssh" in jl:
            port = "22"
            protocol = protocol or "tcp"
        elif jl.startswith("apache") or "http" in jl or "nginx" in jl:
            port = "http,https"
            protocol = protocol or "tcp"

    # Ban duration
    bantime_raw = payload.get("bantime")
    if bantime_raw is None or bantime_raw == "":
        bantime_raw = payload.get("duration") or first_dec.get("duration")
    bantime_seconds, bantime_display = _parse_duration(bantime_raw)

    # Failures / Event counts
    def _to_int(v: Any) -> Optional[int]:
        if v is None or v == "":
            return None
        try:
            return int(v)
        except (ValueError, TypeError):
            return None

    failures = _to_int(payload.get("failures"))
    if failures is None:
        failures = _to_int(payload.get("events_count"))
    if failures is None and raw_message:
        fm = _FAILURES_FROM_MSG_RE.search(raw_message)
        if fm:
            failures = int(fm.group(1))
    total_failures = _to_int(payload.get("total_failures") if "total_failures" in payload else payload.get("ipfailures"))
    bancount = _to_int(payload.get("bancount") if "bancount" in payload else payload.get("ban_count"))

    # VHosts & Log files
    vhosts: List[str] = []
    for k in ("vhosts", "vhost", "server_name", "domain", "target_service"):
        for v in _normalize_str_list(payload.get(k)):
            if v not in vhosts:
                vhosts.append(v)

    log_files: List[str] = []
    for k in ("log_files", "logpath"):
        for lf in _normalize_str_list(payload.get(k)):
            if lf not in log_files:
                log_files.append(lf)

    matches = _flatten_matches(payload)

    captured_users: List[str] = []
    for k in ("captured_user", "usernames", "user"):
        for u in _normalize_str_list(payload.get(k)):
            if u not in captured_users:
                captured_users.append(u)

    geo_parts: List[str] = []
    cn = str(source_obj.get("cn") or payload.get("country") or "").strip()
    as_name = str(source_obj.get("as_name") or payload.get("as_name") or "").strip()
    as_num = str(source_obj.get("as_number") or payload.get("asn") or "").strip()
    if cn:
        geo_parts.append(cn)
    if as_name:
        geo_parts.append(as_name)
    elif as_num:
        geo_parts.append(f"AS{as_num}")
    geo = " / ".join(geo_parts)

    explicit_service = str(payload.get("service") or "").strip()
    service = infer_service_name(jail, port, protocol, log_files, matches, explicit_service=explicit_service)

    requested_level = str(payload.get("level") or payload.get("severity") or "").strip().upper()

    return {
        "app": app,
        "action": action,
        "ip": ip,
        "jail": jail,
        "host": host,
        "service": service,
        "port": port,
        "protocol": protocol,
        "bantime_seconds": bantime_seconds,
        "bantime_display": bantime_display,
        "failures": failures,
        "total_failures": total_failures,
        "bancount": bancount,
        "vhosts": vhosts,
        "log_files": log_files,
        "matches": matches,
        "captured_users": captured_users,
        "geo": geo,
        "raw_message": raw_message,
        "requested_level": requested_level,
        "source_ip": source_ip,
    }


def build_apache_vhost_map(
    sites_dir: str = "/etc/apache2/sites-enabled",
    *,
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> Dict[str, Any]:
    """Parse enabled Apache VirtualHost configs to map log filenames, DocumentRoots, and hostnames."""
    log_to_vhost: Dict[str, Dict[str, Any]] = {}
    docroot_to_vhost: Dict[str, Dict[str, Any]] = {}
    name_to_vhost: Dict[str, Dict[str, Any]] = {}
    if not sites_dir or not os.path.isdir(sites_dir):
        return {
            "log_to_vhost": log_to_vhost,
            "docroot_to_vhost": docroot_to_vhost,
            "name_to_vhost": name_to_vhost,
        }

    generic_docroots = {"/var/www/html", "/var/www", "/"}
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
        sname = vh.get("server_name", "")
        if not sname or sname == vh.get("conf_file"):
            continue
        docroot = vh.get("docroot", "")
        meta = {
            "server_name": sname,
            "aliases": vh.get("aliases", []),
            "docroot": docroot,
            "internal_only": bool(vh.get("internal_only", False)),
            "acl_restricted": bool(vh.get("acl_restricted", False)),
            "dns_status": vh.get("dns_status", "skipped"),
            "classification_reason": vh.get("classification_reason", ""),
            "backends": vh.get("backends", []),
            "conf_file": vh.get("conf_file", ""),
        }
        for log_name in list(vh.get("custom_logs", [])) + list(vh.get("error_logs", [])):
            clean_name = log_name.strip()
            if clean_name:
                log_to_vhost[clean_name] = meta
        if docroot and docroot not in generic_docroots:
            docroot_to_vhost[docroot] = meta
        norm_sname = normalize_domain(sname)
        if norm_sname:
            name_to_vhost[norm_sname] = meta
        for alias in vh.get("aliases", []):
            norm_alias = normalize_domain(alias)
            if norm_alias and "*" not in norm_alias:
                name_to_vhost[norm_alias] = meta

    return {
        "log_to_vhost": log_to_vhost,
        "docroot_to_vhost": docroot_to_vhost,
        "name_to_vhost": name_to_vhost,
    }


def _tail_read_lines(path: str, max_bytes: int = 262144) -> List[str]:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                # Discard partial first line after seek
                f.readline()
            data = f.read().decode("utf-8", errors="replace")
        return data.splitlines()
    except OSError:
        return []


def _parse_log_line_dt(line: str, now: datetime) -> Optional[datetime]:
    # Apache access: [03/Dec/2026:23:52:24 -0500]
    m_acc = APACHE_ACCESS_RE.match(line)
    if m_acc:
        try:
            return datetime.strptime(m_acc.group(2).split()[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            return None

    # Apache error: [Thu Dec 03 23:52:27.192696 2026]
    m_err = _APACHE_ERROR_TS_RE.match(line)
    if m_err:
        try:
            return datetime.strptime(f"{m_err.group(1)} {m_err.group(2)}", "%b %d %H:%M:%S %Y")
        except ValueError:
            return None

    # ISO timestamp
    m_iso = _ISO_TS_RE.search(line)
    if m_iso:
        try:
            return datetime.strptime(m_iso.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    # Syslog timestamp (Dec  3 23:52:27)
    m_sys = _SYSLOG_TS_RE.match(line)
    if m_sys:
        try:
            parsed = datetime.strptime(f"{m_sys.group(1)} {now.year}", "%b %d %H:%M:%S %Y")
            if parsed > now + timedelta(days=1):
                parsed = parsed.replace(year=now.year - 1)
            return parsed
        except ValueError:
            return None

    return None


def _is_local_host(host: str, source_ip: str) -> bool:
    if source_ip and source_ip not in ("127.0.0.1", "::1"):
        return False
    if not host:
        return source_ip in ("", "127.0.0.1", "::1")
    hl = host.strip().lower()
    local_names = _get_local_hostnames()
    return hl in local_names or hl.split(".")[0] in local_names


def enrich_from_local_logs(
    parsed: Dict[str, Any],
    vhost_map: Dict[str, Any],
    apache_log_dir: str = "/var/log/apache2",
    auth_log_path: str = "/var/log/auth.log",
    lookback_minutes: int = 15,
) -> Dict[str, Any]:
    """Correlate attacker IP against local Apache/auth logs and map VirtualHosts."""
    ip = parsed.get("ip", "")
    vhosts: List[str] = list(parsed.get("vhosts", []))
    internal_only_targeted = False
    log_to_vhost = vhost_map.get("log_to_vhost", {})

    # First map any explicitly supplied log_files via vhost_map
    for lf in parsed.get("log_files", []):
        bname = os.path.basename(lf)
        meta = log_to_vhost.get(bname)
        if meta:
            sname = meta["server_name"]
            if sname not in vhosts:
                vhosts.append(sname)
            if meta.get("internal_only"):
                internal_only_targeted = True

    if parsed.get("action") in ("unban", "unblock") or not ip:
        return {
            "vhosts": vhosts,
            "internal_only_targeted": internal_only_targeted,
            "access_lines": [],
            "other_lines": [],
            "recent_hits_count": 0,
            "matched_log_files": [],
        }

    if not _is_local_host(parsed.get("host", ""), parsed.get("source_ip", "")):
        return {
            "vhosts": vhosts,
            "internal_only_targeted": internal_only_targeted,
            "access_lines": [],
            "other_lines": [],
            "recent_hits_count": 0,
            "matched_log_files": [],
        }

    service_l = parsed.get("service", "").lower()
    jail_l = parsed.get("jail", "").lower()
    is_http = any(k in service_l or k in jail_l for k in ("apache", "http", "nginx", "caddy", "modsec", "waf"))
    is_ssh = any(k in service_l or k in jail_l for k in ("ssh", "sshd", "sshguard"))

    candidate_paths: List[str] = []
    seen_cand: Set[str] = set()

    def _add_cand(p: str) -> None:
        if p and p not in seen_cand and os.path.isfile(p):
            seen_cand.add(p)
            candidate_paths.append(p)

    for lf in parsed.get("log_files", []):
        _add_cand(lf)

    now_ts = time.time()
    now_dt = datetime.now()
    cutoff = now_dt - timedelta(minutes=max(1, lookback_minutes))

    if (is_http or not is_ssh) and apache_log_dir and os.path.isdir(apache_log_dir):
        for pattern in ("*access.log", "*error.log"):
            for p in sorted(glob.glob(os.path.join(apache_log_dir, pattern))):
                bname = os.path.basename(p)
                if bname == "access.log":
                    try:
                        if now_ts - os.path.getmtime(p) > 86400:
                            continue
                    except OSError:
                        continue
                _add_cand(p)

    if is_ssh or not is_http:
        if auth_log_path and os.path.isfile(auth_log_path):
            _add_cand(auth_log_path)
        elif os.path.isfile("/var/log/secure"):
            _add_cand("/var/log/secure")

    ip_re = re.compile(rf"(?<![0-9A-Fa-f:.]){re.escape(ip)}(?![0-9A-Fa-f:.])")
    access_lines: List[str] = []
    other_lines: List[str] = []
    matched_log_files: List[str] = []

    def _scan_file(fpath: str) -> List[str]:
        matched: List[str] = []
        for line in _tail_read_lines(fpath, max_bytes=262144):
            if not ip_re.search(line):
                continue
            dt = _parse_log_line_dt(line, now_dt)
            if dt is not None and dt < cutoff:
                continue
            matched.append(line.strip())
        return matched[-100:]

    for fpath in candidate_paths:
        hits = _scan_file(fpath)
        # Midnight logrotate fallback: if active .log is tiny or had no recent hits, check .log.1 if fresh
        if not hits:
            rotated = f"{fpath}.1"
            if os.path.isfile(rotated):
                try:
                    mtime = os.path.getmtime(rotated)
                    cur_size = os.path.getsize(fpath)
                    if cur_size < 4096 or (now_ts - mtime) <= 1200:
                        hits = _scan_file(rotated)
                except OSError:
                    pass

        if not hits:
            continue

        matched_log_files.append(os.path.basename(fpath))
        base_name = os.path.basename(fpath)
        if base_name.endswith(".1"):
            base_name = base_name[:-2]
        meta = log_to_vhost.get(base_name)
        if meta:
            sname = meta["server_name"]
            if sname not in vhosts:
                vhosts.append(sname)
            if meta.get("internal_only"):
                internal_only_targeted = True

        if "access" in base_name:
            access_lines.extend(hits)
        else:
            other_lines.extend(hits)

    # Deduplicate collected lines while keeping order
    def _dedup(seq: List[str]) -> List[str]:
        s: Set[str] = set()
        res: List[str] = []
        for item in seq:
            if item not in s:
                s.add(item)
                res.append(item)
        return res

    access_lines = _dedup(access_lines)
    other_lines = _dedup(other_lines)

    return {
        "vhosts": vhosts,
        "internal_only_targeted": internal_only_targeted,
        "access_lines": access_lines,
        "other_lines": other_lines,
        "recent_hits_count": len(access_lines) + len(other_lines),
        "matched_log_files": matched_log_files,
    }


def _map_fs_path_to_web(fs_path: str, docroot_to_vhost: Dict[str, Dict[str, Any]]) -> Tuple[str, str, bool]:
    """Map a local filesystem path to (server_name, web_path, internal_only)."""
    clean = fs_path.strip().rstrip(".,;")
    for docroot, meta in sorted(docroot_to_vhost.items(), key=lambda kv: len(kv[0]), reverse=True):
        if clean == docroot or clean.startswith(docroot + "/"):
            rel = clean[len(docroot):] or "/"
            if not rel.startswith("/"):
                rel = "/" + rel
            return meta["server_name"], rel, bool(meta.get("internal_only"))
    return "", clean, False


def _classify_attacks(
    jail: str,
    paths_joined: str,
    raw_joined: str,
    ua_joined: str,
    error_codes: List[str],
    users: List[str],
    internal_only_targeted: bool,
) -> List[str]:
    attacks: List[str] = []
    combined_raw = f"{paths_joined}\n{raw_joined}".lower()
    combined = f"{combined_raw}\n{urllib.parse.unquote_plus(combined_raw)}"
    jl = jail.lower()
    ual = ua_joined.lower()

    def _add(label: str) -> None:
        if label not in attacks:
            attacks.append(label)

    if jl == "recidive" or "recidive" in jl:
        _add("Repeat Offender / Persistent Intrusion")

    if any(tok in combined for tok in _SENSITIVE_PREFIXES) or any(
        tok in combined for tok in (".env", ".aws/", ".git/", ".ssh/", ".netrc", ".bash_history", ".htpasswd", ".htaccess", "wp-config")
    ):
        _add("Sensitive File / Credential Harvesting")

    if any(tok in combined for tok in _CICD_TOKENS):
        _add("CI/CD & Source Exposure Probe")

    if ".." in combined or "%2e%2e" in combined or "/etc/passwd" in combined or "/proc/self" in combined or "AH10244" in error_codes:
        _add("Path Traversal / LFI Probe")

    if any(tok in combined for tok in _CMS_ADMIN_TOKENS):
        _add("WordPress / CMS & Admin Probe")

    if (
        "noscript" in jl
        or "phpinfo" in combined
        or "info.php" in combined
        or "test.php" in combined
        or ("not found or unable to stat" in combined and (".php" in combined or "cgi-bin" in combined))
        or "primary script unknown" in combined
    ):
        _add("PHP / Script Reconnaissance")

    if (
        "AH01630" in error_codes
        or "AH01797" in error_codes
        or "/server-status" in combined
        or "/server-info" in combined
        or internal_only_targeted
    ):
        _add("ACL / Restricted Endpoint Attempt")

    if "apache-auth" in jl or "password mismatch" in combined or "wrong authentication scheme" in combined:
        _add("HTTP Auth Brute-Force")

    if "badbots" in jl or any(bot in ual for bot in _SCANNER_UAS):
        _add("Malicious Bot / Vulnerability Scanner")

    if (
        "overflow" in jl
        or any(code in error_codes for code in ("AH00134", "AH00135", "AH00136", "AH00565", "AH00566"))
        or "uri too long" in combined
        or "invalid uri in request" in combined
    ):
        _add("URI Overflow / Malformed Request")

    if (
        "sqli" in jl
        or "xss" in jl
        or any(tok in combined for tok in ("union select", "<script", "base64_decode", "/bin/sh", ";cat "))
    ):
        _add("SQLi / XSS / Command Injection Probe")

    if (
        jl in ("sshd", "ssh", "ssh-bf", "sshguard")
        or "ssh" in jl
        or "sshd" in combined
        or ("failed password" in combined or "invalid user" in combined or "failed publickey" in combined)
    ):
        _add("SSH Brute-Force / User Enumeration")

    if not attacks:
        if users:
            _add("Authentication Brute-Force")
        elif jail:
            _add(f"Rule Triggered: {jail}")
        else:
            _add("Suspicious / Malicious Activity")

    return attacks


def analyze_evidence(
    parsed: Dict[str, Any],
    local_enrichment: Dict[str, Any],
    vhost_map: Dict[str, Any],
    *,
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> Dict[str, Any]:
    """Parse raw match/log lines to extract paths, users, UAs, vhosts, codes, and attack types."""
    docroot_to_vhost = vhost_map.get("docroot_to_vhost", {})
    name_to_vhost = vhost_map.get("name_to_vhost", {})
    vhosts: List[str] = list(local_enrichment.get("vhosts") or parsed.get("vhosts") or [])
    internal_only_targeted = bool(local_enrichment.get("internal_only_targeted", False))

    all_lines: List[str] = []
    seen_lines: Set[str] = set()
    # Prefer local access lines + fail2ban matches + local other lines
    for line in (
        list(local_enrichment.get("access_lines", []))
        + list(parsed.get("matches", []))
        + list(local_enrichment.get("other_lines", []))
    ):
        s = line.strip()
        if s and s not in seen_lines:
            seen_lines.add(s)
            all_lines.append(s)

    path_counts: Counter = Counter()
    user_counts: Counter = Counter()
    user_agents: Counter = Counter()
    auth_methods: List[str] = []
    error_codes: List[str] = []
    sensitive_2xx_hits: List[str] = []
    evidence_samples: List[str] = []
    prior_jails: Counter = Counter()

    for u in parsed.get("captured_users", []):
        if u:
            user_counts[u] += 1

    for line in all_lines:
        # 1. Apache Access Log format
        m_acc = APACHE_ACCESS_RE.match(line)
        if m_acc:
            _ip, _dt, req, status, _size, _ref, ua = m_acc.groups()
            parts = req.split()
            method = parts[0] if len(parts) > 0 else "REQ"
            raw_path = parts[1] if len(parts) > 1 else req
            key = f"{method} {raw_path} ({status})"
            path_counts[key] += 1
            if ua and ua != "-":
                user_agents[ua] += 1

            clean_p = raw_path.split("?", 1)[0].lower()
            if status in ("200", "201", "204", "206", "301", "302", "304"):
                if ".." in raw_path or any(clean_p.startswith(p) for p in _SENSITIVE_PREFIXES):
                    sensitive_2xx_hits.append(key)

            if len(evidence_samples) < 5:
                evidence_samples.append(f"{method} {raw_path} -> HTTP {status}")
            continue

        # 1b. Fail2Ban recidive lines (NOTICE [<jail>] Ban <ip>)
        m_f2b = _F2B_BAN_LINE_RE.search(line)
        if m_f2b:
            prior_jails[m_f2b.group(1)] += 1
            if len(evidence_samples) < 5:
                evidence_samples.append(line[:160])
            continue

        # 2. Extract Apache AH codes
        for code in _AH_CODE_RE.findall(line):
            if code not in error_codes:
                error_codes.append(code)

        # 3. Apache Error Log: script not found / file not exist / client denied
        matched_err = False
        for rx, prefix in (
            (_SCRIPT_NOT_FOUND_RE, "GET"),
            (_FILE_NOT_EXIST_RE, "GET"),
            (_CLIENT_DENIED_RE, "ACL DENY"),
        ):
            m_fs = rx.search(line)
            if m_fs:
                fs_path = m_fs.group(1)
                sname, web_path, is_int = _map_fs_path_to_web(fs_path, docroot_to_vhost)
                if sname and sname not in vhosts:
                    vhosts.append(sname)
                if is_int:
                    internal_only_targeted = True
                if prefix == "ACL DENY":
                    path_counts[f"{web_path} (403 ACL)"] += 1
                else:
                    path_counts[f"{web_path} (404)"] += 1
                matched_err = True
                break

        m_inv = _INVALID_REQ_RE.search(line)
        if m_inv:
            snippet = m_inv.group(1).strip()[:100]
            path_counts[f"Malformed: {snippet}"] += 1
            matched_err = True

        # HTTP auth usernames
        for rx in (_HTTP_USER_MISMATCH_RE, _HTTP_USER_FAIL_RE, _HTTP_AUTHZ_USER_RE):
            m_u = rx.search(line)
            if m_u:
                user_counts[m_u.group(1)] += 1
                matched_err = True
                break

        # 4. SSH auth lines
        m_ssh_f = _SSH_FAILED_USER_RE.search(line)
        if m_ssh_f:
            method = m_ssh_f.group(1).lower()
            uname = m_ssh_f.group(3)
            user_counts[uname] += 1
            if method not in auth_methods:
                auth_methods.append(method)
            if "[preauth]" in line.lower() and "preauth" not in auth_methods:
                auth_methods.append("preauth")
            if len(evidence_samples) < 5:
                evidence_samples.append(line[:160])
            continue

        for rx in (_SSH_INVALID_USER_RE, _SSH_NOT_ALLOWED_RE, _SSH_PAM_USER_RE):
            m_su = rx.search(line)
            if m_su:
                user_counts[m_su.group(1)] += 1
                if "[preauth]" in line.lower() and "preauth" not in auth_methods:
                    auth_methods.append("preauth")
                break

        # 5. Short HTTP request lines (e.g. from WAF/custom hooks)
        m_short_http = _SHORT_HTTP_REQ_RE.match(line)
        if m_short_http:
            m_verb, m_path, m_st = m_short_http.groups()
            key = f"{m_verb} {m_path} ({m_st})" if m_st else f"{m_verb} {m_path}"
            path_counts[key] += 1
            if len(evidence_samples) < 5:
                evidence_samples.append(line[:160])
            continue

        # 6. Generic KV / CrowdSec meta / WAF lines
        kvs = {k.lower(): v.strip("\"'") for k, v in _KV_RE.findall(line)}
        if kvs:
            kv_uri = kvs.get("http_path") or kvs.get("uri") or kvs.get("path") or kvs.get("target_uri")
            kv_method = kvs.get("http_verb") or kvs.get("method") or ""
            kv_status = kvs.get("http_status") or kvs.get("status") or ""
            if kv_uri:
                label = f"{kv_method} {kv_uri}".strip()
                if kv_status:
                    label = f"{label} ({kv_status})"
                path_counts[label] += 1
            kv_ua = kvs.get("user_agent") or kvs.get("http_user_agent")
            if kv_ua:
                user_agents[kv_ua] += 1
            kv_user = kvs.get("user") or kvs.get("username") or kvs.get("client_user")
            if kv_user and kv_user != "-":
                user_counts[kv_user] += 1
            kv_vhost = kvs.get("vhost") or kvs.get("host") or kvs.get("server_name")
            if kv_vhost and "." in kv_vhost and kv_vhost not in vhosts:
                vhosts.append(kv_vhost)

        if matched_err or line:
            if len(evidence_samples) < 5:
                evidence_samples.append(line[:160])

    # Check if any vhost itself is internal-only (via parsed Apache vhost map or external DNS)
    for vh in vhosts:
        norm_vh = normalize_domain(vh)
        if not norm_vh:
            continue
        matched_meta = name_to_vhost.get(norm_vh)
        if matched_meta is not None:
            if matched_meta.get("internal_only"):
                internal_only_targeted = True
        else:
            cls = classify_domain(
                norm_vh,
                external_dns_enabled=external_dns_enabled,
                external_dns_server=external_dns_server,
                external_dns_timeout=external_dns_timeout,
                public_domains=public_domains,
                internal_domains=internal_domains,
                dns_lookup_fn=dns_lookup_fn,
            )
            if cls.get("internal_only"):
                internal_only_targeted = True

    paths_joined = "\n".join(path_counts.keys())
    raw_joined = "\n".join(all_lines[:30]) + "\n" + parsed.get("raw_message", "")
    ua_joined = "\n".join(user_agents.keys())

    attack_types = _classify_attacks(
        jail=parsed.get("jail", ""),
        paths_joined=paths_joined,
        raw_joined=raw_joined,
        ua_joined=ua_joined,
        error_codes=error_codes,
        users=list(user_counts.keys()),
        internal_only_targeted=internal_only_targeted,
    )

    analyzed_dict: Dict[str, Any] = {
        **parsed,
        "vhosts": vhosts,
        "internal_only_targeted": internal_only_targeted,
        "targeted_paths": path_counts.most_common(12),
        "total_unique_paths": len(path_counts),
        "targeted_users": user_counts.most_common(10),
        "user_agents": user_agents.most_common(3),
        "auth_methods": auth_methods,
        "error_codes": error_codes,
        "attack_types": attack_types,
        "sensitive_2xx_hits": sensitive_2xx_hits,
        "recent_hits_count": local_enrichment.get("recent_hits_count", 0),
        "evidence_samples": evidence_samples[:5],
        "prior_jails": prior_jails.most_common(8),
    }
    analyzed_dict["is_404_only"] = _is_404_only_ban(analyzed_dict)
    return analyzed_dict


_NON_SUPPRESSIBLE_JAIL_TOKENS = (
    "ssh",
    "recidive",
    "auth",
    "overflow",
    "badbot",
    "lockout",
    "pam",
    "postfix",
    "dovecot",
    "modsec",
    "waf",
)


def _is_404_only_ban(analyzed: Dict[str, Any]) -> bool:
    """Return True if a ban event consists solely of HTTP 404 requests on public vhosts."""
    if analyzed.get("internal_only_targeted"):
        return False
    if analyzed.get("sensitive_2xx_hits"):
        return False

    jail_l = str(analyzed.get("jail") or "").strip().lower()
    service_l = str(analyzed.get("service") or "").strip().lower()
    if any(tok in jail_l or tok in service_l for tok in _NON_SUPPRESSIBLE_JAIL_TOKENS):
        return False

    # Any non-404 Apache/HTTP error code (e.g., 403 AH01630, 400 AH10244) is actionable
    for code in analyzed.get("error_codes") or []:
        if str(code).strip().upper() != "AH00128":
            return False

    targeted_paths = analyzed.get("targeted_paths") or []
    if not targeted_paths:
        return False

    return all(str(path_label).rstrip().endswith("(404)") for path_label, _ in targeted_paths)


async def lookup_rdns_async(ip: str, timeout: float = 1.0) -> Optional[str]:
    """Perform a bounded reverse DNS lookup for global IP addresses."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.split("%")[0].strip())
        if not addr.is_global:
            return None
    except ValueError:
        return None

    def _resolve() -> Optional[str]:
        try:
            hostname, _, _ = socket.gethostbyaddr(str(addr))
            if hostname and hostname != str(addr):
                return hostname
        except Exception:
            return None
        return None

    try:
        return await asyncio.wait_for(asyncio.to_thread(_resolve), timeout=timeout)
    except Exception:
        return None


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=False)


def format_ban_alert(enriched: Dict[str, Any]) -> Tuple[str, str, str]:
    """Format an enriched ban/unban event into (title, html_message, level)."""
    app = enriched.get("app") or "Ban Manager"
    action = enriched.get("action") or "ban"
    ip = enriched.get("ip") or "unknown"
    jail = enriched.get("jail") or ""
    host = enriched.get("host") or ""
    service = enriched.get("service") or "Protected Service"
    vhosts = enriched.get("vhosts") or []
    port = enriched.get("port") or ""
    protocol = enriched.get("protocol") or ""
    bantime_seconds = enriched.get("bantime_seconds")
    bantime_display = enriched.get("bantime_display") or ""
    failures = enriched.get("failures")
    total_failures = enriched.get("total_failures")
    bancount = enriched.get("bancount")
    recent_hits = enriched.get("recent_hits_count") or 0
    prior_jails = enriched.get("prior_jails") or []
    attack_types = enriched.get("attack_types") or []
    rdns = enriched.get("rdns") or ""
    geo = enriched.get("geo") or ""
    user_agents = enriched.get("user_agents") or []
    targeted_users = enriched.get("targeted_users") or []
    auth_methods = enriched.get("auth_methods") or []
    error_codes = enriched.get("error_codes") or []
    targeted_paths = enriched.get("targeted_paths") or []
    total_unique_paths = enriched.get("total_unique_paths") or len(targeted_paths)
    evidence_samples = enriched.get("evidence_samples") or []
    internal_only = bool(enriched.get("internal_only_targeted"))
    sensitive_2xx = enriched.get("sensitive_2xx_hits") or []
    requested_level = enriched.get("requested_level") or ""
    raw_message = enriched.get("raw_message") or ""

    action_verbs = {
        "ban": "Banned",
        "block": "Blocked",
        "lockout": "Locked Out",
        "unban": "Unbanned",
        "unblock": "Unblocked",
    }
    verb = action_verbs.get(action, action.capitalize())

    svc_summary = service
    if vhosts:
        svc_summary = f"{service} — {', '.join(vhosts[:2])}"
        if len(vhosts) > 2:
            svc_summary += f" (+{len(vhosts) - 2})"

    title = _esc(f"{app} {verb} {ip} ({svc_summary})")

    if action in ("unban", "unblock"):
        level = "INFO"
        lines: List[str] = []
        rule_part = f" (<code>{_esc(jail)}</code>)" if jail else ""
        host_part = f" on <code>{_esc(host)}</code>" if host else ""
        lines.append(f"🛡️ <b>App / Rule:</b> {_esc(app)}{rule_part}{host_part}")

        svc_line = f"🎯 <b>Service:</b> {_esc(service)}"
        if vhosts:
            svc_line += " — " + ", ".join(f"<code>{_esc(v)}</code>" for v in vhosts[:3])
        if port:
            proto_s = f"/{_esc(protocol)}" if protocol else ""
            svc_line += f" (port <code>{_esc(port)}{proto_s}</code>)"
        lines.append(svc_line)

        ip_line = f"🌐 <b>IP:</b> <code>{_esc(ip)}</code>"
        if rdns:
            ip_line += f" (rDNS: <code>{_esc(rdns)}</code>)"
        lines.append(ip_line)
        lines.append(f"⏱️ <b>Action:</b> {_esc(verb)}")
        if raw_message and "unbanned ip" not in raw_message.lower():
            lines.append(f"📝 <b>Note:</b> {_esc(raw_message[:200])}")
        return title, "\n".join(lines), level

    # Ban / Block / Lockout
    if (
        requested_level in ("ERROR", "CRITICAL")
        or internal_only
        or sensitive_2xx
        or jail.lower() == "recidive"
        or bantime_seconds == -1
    ):
        level = "ERROR"
    else:
        level = "WARNING"

    lines = []
    rule_part = f" (<code>{_esc(jail)}</code>)" if jail else ""
    host_part = f" on <code>{_esc(host)}</code>" if host else ""
    lines.append(f"🛡️ <b>App / Rule:</b> {_esc(app)}{rule_part}{host_part}")

    svc_line = f"🎯 <b>Service:</b> {_esc(service)}"
    if vhosts:
        vh_rendered = ", ".join(f"<code>{_esc(v)}</code>" for v in vhosts[:4])
        if len(vhosts) > 4:
            vh_rendered += f" (+{len(vhosts) - 4} more)"
        svc_line += f" — {vh_rendered}"
    if port and not (port.lower() == "all" and "all ports" in service.lower()):
        proto_s = f"/{_esc(protocol)}" if (protocol and port.lower() != "all") else ""
        svc_line += f" (port <code>{_esc(port)}{proto_s}</code>)"
    lines.append(svc_line)

    act_line = f"⏱️ <b>Action:</b> {_esc(verb)}"
    if bantime_display == "permanent":
        act_line += " <b>permanently</b>"
    elif bantime_display:
        act_line += f" for <b>{_esc(bantime_display)}</b>"
    count_bits: List[str] = []
    if bancount is not None and bancount >= 2:
        count_bits.append(f"offense #{bancount}")
    if failures is not None:
        count_bits.append(f"{failures} failures")
    if total_failures is not None and total_failures != failures:
        count_bits.append(f"{total_failures} total")
    if recent_hits:
        count_bits.append(f"{recent_hits} recent log hits")
    if count_bits:
        act_line += f" ({', '.join(count_bits)})"
    lines.append(act_line)

    if prior_jails:
        pj_str = ", ".join(f"<code>{_esc(j)}</code> ({cnt})" for j, cnt in prior_jails[:6])
        lines.append(f"🔁 <b>Prior Offending Jails:</b> {pj_str}")

    if attack_types:
        lines.append(f"🔍 <b>Attempt:</b> {_esc(', '.join(attack_types))}")

    if sensitive_2xx:
        lines.append(
            f"🚨 <b>ALERT:</b> Sensitive path returned 2xx/3xx! (<code>{_esc(sensitive_2xx[0])}</code>)"
        )
    if internal_only:
        lines.append("🚨 <b>ALERT:</b> Internal-only vhost targeted!")

    ip_line = f"🌐 <b>Attacker IP:</b> <code>{_esc(ip)}</code>"
    ip_extras: List[str] = []
    if rdns:
        ip_extras.append(f"rDNS: <code>{_esc(rdns)}</code>")
    if geo:
        ip_extras.append(_esc(geo))
    if ip_extras:
        ip_line += f" ({', '.join(ip_extras)})"
    lines.append(ip_line)

    if user_agents:
        top_ua = user_agents[0][0]
        if len(top_ua) > 110:
            top_ua = top_ua[:107] + "..."
        ua_line = f"🤖 <b>User-Agent:</b> <code>{_esc(top_ua)}</code>"
        if len(user_agents) > 1:
            ua_line += f" (+{len(user_agents) - 1} other)"
        lines.append(ua_line)

    if targeted_users:
        u_str = ", ".join(f"<code>{_esc(u)}</code> ({cnt})" for u, cnt in targeted_users[:6])
        if len(targeted_users) > 6:
            u_str += f" (+{len(targeted_users) - 6} more)"
        user_line = f"👤 <b>Targeted Users:</b> {u_str}"
        if auth_methods:
            user_line += f" [methods: {_esc(', '.join(auth_methods))}]"
        lines.append(user_line)

    if error_codes:
        lines.append(f"⚠️ <b>Error Codes:</b> {', '.join(f'<code>{_esc(c)}</code>' for c in error_codes[:6])}")

    if targeted_paths:
        lines.append(f"📂 <b>Targeted Paths ({total_unique_paths}):</b>")
        for p_str, cnt in targeted_paths[:8]:
            cnt_suffix = f" ×{cnt}" if cnt > 1 else ""
            lines.append(f"  • <code>{_esc(p_str[:120])}</code>{cnt_suffix}")
        remaining = total_unique_paths - min(8, len(targeted_paths))
        if remaining > 0:
            lines.append(f"  • <i>… and {remaining} more</i>")
    elif raw_message and not evidence_samples:
        lines.append(f"📝 <b>Details:</b> {_esc(raw_message[:250])}")

    if evidence_samples:
        ev_text = "\n".join(_esc(s) for s in evidence_samples[:5])
        lines.append(f"🧾 <b>Evidence:</b>\n<pre>{ev_text}</pre>")

    message = "\n".join(lines)
    if len(message) > 3600:
        # Trim evidence block if oversized while keeping HTML tags balanced
        if "<pre>" in message:
            base, _ = message.split("🧾 <b>Evidence:</b>", 1)
            message = base.rstrip()
        if len(message) > 3600:
            message = message[:3590] + "…"

    return title, message, level


async def enrich_and_format_ban_webhook(
    payload: Dict[str, Any],
    source_ip: str = "",
    local_log_enrichment: bool = True,
    rdns_lookup: bool = True,
    sites_dir: str = "/etc/apache2/sites-enabled",
    apache_log_dir: str = "/var/log/apache2",
    auth_log_path: str = "/var/log/auth.log",
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> Tuple[str, str, str, Dict[str, Any]]:
    """Enrich a ban/unban webhook payload and return (title, html_message, level, ban_details)."""
    parsed = parse_ban_payload(payload, source_ip=source_ip)

    def _do_local_enrichment_and_analysis() -> Dict[str, Any]:
        vmap = build_apache_vhost_map(
            sites_dir=sites_dir,
            external_dns_enabled=external_dns_enabled,
            external_dns_server=external_dns_server,
            external_dns_timeout=external_dns_timeout,
            public_domains=public_domains,
            internal_domains=internal_domains,
            dns_lookup_fn=dns_lookup_fn,
        )
        if local_log_enrichment:
            loc = enrich_from_local_logs(
                parsed,
                vmap,
                apache_log_dir=apache_log_dir,
                auth_log_path=auth_log_path,
            )
        else:
            loc = {
                "vhosts": list(parsed.get("vhosts", [])),
                "internal_only_targeted": False,
                "access_lines": [],
                "other_lines": [],
                "recent_hits_count": 0,
                "matched_log_files": [],
            }
        return analyze_evidence(
            parsed,
            loc,
            vmap,
            external_dns_enabled=external_dns_enabled,
            external_dns_server=external_dns_server,
            external_dns_timeout=external_dns_timeout,
            public_domains=public_domains,
            internal_domains=internal_domains,
            dns_lookup_fn=dns_lookup_fn,
        )

    analyzed = await asyncio.to_thread(_do_local_enrichment_and_analysis)

    if rdns_lookup and analyzed.get("ip"):
        analyzed["rdns"] = await lookup_rdns_async(analyzed["ip"], timeout=1.0)
    else:
        analyzed["rdns"] = None

    title, message, level = format_ban_alert(analyzed)

    ban_details = {
        "app": analyzed.get("app"),
        "action": analyzed.get("action"),
        "ip": analyzed.get("ip"),
        "rdns": analyzed.get("rdns"),
        "jail": analyzed.get("jail"),
        "host": analyzed.get("host"),
        "service": analyzed.get("service"),
        "port": analyzed.get("port"),
        "protocol": analyzed.get("protocol"),
        "bantime_seconds": analyzed.get("bantime_seconds"),
        "bantime_display": analyzed.get("bantime_display"),
        "failures": analyzed.get("failures"),
        "total_failures": analyzed.get("total_failures"),
        "bancount": analyzed.get("bancount"),
        "prior_jails": analyzed.get("prior_jails"),
        "recent_hits_count": analyzed.get("recent_hits_count"),
        "vhosts": analyzed.get("vhosts"),
        "internal_only_targeted": analyzed.get("internal_only_targeted"),
        "is_404_only": bool(analyzed.get("is_404_only", False)),
        "attack_types": analyzed.get("attack_types"),
        "targeted_paths": analyzed.get("targeted_paths"),
        "targeted_users": analyzed.get("targeted_users"),
        "user_agents": analyzed.get("user_agents"),
        "auth_methods": analyzed.get("auth_methods"),
        "error_codes": analyzed.get("error_codes"),
        "sensitive_2xx_hits": analyzed.get("sensitive_2xx_hits"),
    }

    return title, message, level, ban_details
