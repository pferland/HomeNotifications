"""Unified Apache VirtualHost parser and internal/external domain classifier.

Combines:
1. Explicit config overrides (public_domains / internal_domains)
2. Internal domain naming patterns (.home., .local, .lan, .internal, etc.)
3. Scope-aware Apache 2.4 VirtualHost ACL inspection (distinguishing whole-vhost
   root Require ip directives from subpath restrictions like <Location /docs>)
4. External DNS verification directly against a public resolver (default 1.1.1.1)
   using a zero-dependency RFC 1035 UDP client with thread-safe TTL caching.
"""

from __future__ import annotations

import fnmatch
import glob
import ipaddress
import logging
import os
import random
import re
import socket
import struct
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

DEFAULT_EXTERNAL_DNS_SERVER = "1.1.1.1"
DEFAULT_EXTERNAL_DNS_TIMEOUT = 2.0
DEFAULT_EXTERNAL_DNS_CACHE_TTL = 900  # 15 minutes
_ERROR_CACHE_TTL = 60  # Retry transient DNS errors sooner

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

INTERNAL_DOMAIN_SUFFIXES: Tuple[str, ...] = (
    ".home",
    ".local",
    ".lan",
    ".internal",
    ".home.arpa",
    ".intranet",
    ".corp",
    ".localdomain",
)

# Thread-safe DNS cache: (domain, dns_server) -> (expires_at_monotonic, result_dict)
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: Dict[Tuple[str, str], Tuple[float, Dict[str, Any]]] = {}

# Type alias for injectable DNS resolver in tests
DnsLookupFn = Callable[[str, str, float], Dict[str, Any]]


def clear_dns_cache() -> None:
    """Clear the in-memory external DNS lookup cache."""
    with _DNS_CACHE_LOCK:
        _DNS_CACHE.clear()


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def normalize_domain(raw: str) -> str:
    """Normalize a hostname/domain string (lowercase, strip port and trailing dot)."""
    s = str(raw or "").strip().strip('"').strip("'").lower()
    if not s:
        return ""
    # Strip scheme if accidentally passed
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    # Strip :port (avoid mangling bare IPv6)
    if ":" in s and not s.startswith("[") and s.count(":") == 1:
        host, maybe_port = s.rsplit(":", 1)
        if maybe_port.isdigit():
            s = host
    return s.rstrip(".")


def is_queryable_fqdn(domain: str) -> bool:
    """Return True if domain is a valid FQDN suitable for external DNS lookup."""
    d = normalize_domain(domain)
    if not d or "." not in d or "*" in d or " " in d:
        return False
    if d == "localhost" or d.endswith(".conf"):
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        pass
    labels = d.split(".")
    if len(labels) < 2 or any(not lbl or len(lbl) > 63 for lbl in labels):
        return False
    return True


def is_internal_domain_name(domain: str) -> bool:
    """Return True if the domain uses a conventional internal-only naming pattern."""
    d = normalize_domain(domain)
    if not d:
        return False
    if d == "localhost":
        return True
    if ".home." in d or ".internal." in d:
        return True
    if any(d.endswith(sfx) for sfx in INTERNAL_DOMAIN_SUFFIXES):
        return True
    return False


def parse_domain_list(raw: Any) -> List[str]:
    """Parse a comma/whitespace-separated string or iterable of domain patterns."""
    if not raw:
        return []
    if isinstance(raw, str):
        items = re.split(r"[,\s;]+", raw.strip())
    elif isinstance(raw, Iterable):
        items = [str(x).strip() for x in raw]
    else:
        return []
    out: List[str] = []
    for item in items:
        norm = normalize_domain(item)
        if norm and norm not in out:
            out.append(norm)
    return out


def _matches_domain_pattern(domain: str, patterns: Sequence[str]) -> bool:
    d = normalize_domain(domain)
    if not d or not patterns:
        return False
    for pat in patterns:
        p = normalize_domain(pat)
        if not p:
            continue
        if "*" in p or "?" in p:
            if fnmatch.fnmatch(d, p):
                return True
        elif d == p:
            return True
    return False


# ---------------------------------------------------------------------------
# Pure-Python RFC 1035 UDP DNS client (queries 1.1.1.1:53 directly)
# ---------------------------------------------------------------------------

def _build_dns_query(domain: str, qtype: int) -> Tuple[int, bytes]:
    """Build a minimal RFC 1035 DNS query packet with RD=1."""
    txid = random.randint(0, 0xFFFF)
    # Header: ID, Flags (0x0100 = standard query, recursion desired), QD=1, AN=0, NS=0, AR=0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    ascii_domain = domain.encode("idna").decode("ascii").rstrip(".")
    qname_parts: List[bytes] = []
    for label in ascii_domain.split("."):
        b = label.encode("ascii")
        if not b or len(b) > 63:
            raise ValueError(f"Invalid DNS label in {domain!r}")
        qname_parts.append(bytes([len(b)]) + b)
    qname = b"".join(qname_parts) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)  # QCLASS=IN (1)
    return txid, header + question


def _read_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Decode a DNS domain name starting at offset, handling 0xC0 compression pointers."""
    labels: List[str] = []
    jumped = False
    orig_next = offset
    visited = set()
    data_len = len(data)

    while True:
        if offset >= data_len:
            raise ValueError("Truncated DNS name")
        length = data[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= data_len:
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if ptr in visited or ptr >= data_len:
                raise ValueError("Invalid/looping DNS compression pointer")
            visited.add(ptr)
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        if offset + length > data_len:
            raise ValueError("Truncated DNS label")
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length

    return ".".join(labels).lower(), orig_next


def _parse_dns_response(data: bytes, expected_txid: int) -> Tuple[int, List[str], List[str]]:
    """Parse an RFC 1035 DNS response and return (rcode, ip_records, cname_targets)."""
    if len(data) < 12:
        raise ValueError("DNS response too short")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if txid != expected_txid:
        raise ValueError(f"DNS transaction ID mismatch: {txid} != {expected_txid}")
    rcode = flags & 0x0F

    offset = 12
    for _ in range(qdcount):
        _, offset = _read_dns_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("Truncated DNS question section")
        offset += 4

    ips: List[str] = []
    cnames: List[str] = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        _, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata_start = offset
        rdata_end = offset + rdlength
        if rdata_end > len(data):
            break
        if rclass == 1:  # IN
            if rtype == 1 and rdlength == 4:  # A
                ips.append(socket.inet_ntop(socket.AF_INET, data[rdata_start:rdata_end]))
            elif rtype == 28 and rdlength == 16:  # AAAA
                ips.append(socket.inet_ntop(socket.AF_INET6, data[rdata_start:rdata_end]))
            elif rtype == 5:  # CNAME
                try:
                    cname, _ = _read_dns_name(data, rdata_start)
                    if cname:
                        cnames.append(cname)
                except ValueError:
                    pass
        offset = rdata_end

    return rcode, ips, cnames


def _query_dns_udp(
    domain: str,
    qtype: int,
    dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
) -> Tuple[Optional[int], List[str], List[str]]:
    """Send a single UDP DNS query to dns_server:53 and return (rcode, ips, cnames)."""
    try:
        txid, packet = _build_dns_query(domain, qtype)
    except ValueError:
        return None, [], []

    family = socket.AF_INET6 if ":" in dns_server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(max(0.2, float(timeout)))
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(4096)
        return _parse_dns_response(resp, txid)
    except (socket.timeout, OSError, ValueError) as exc:
        logger.debug("External DNS query (%s, qtype=%s) via %s failed: %s", domain, qtype, dns_server, exc)
        return None, [], []
    finally:
        sock.close()


def lookup_external_dns(
    domain: str,
    dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    cache_ttl: int = DEFAULT_EXTERNAL_DNS_CACHE_TTL,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Query an external DNS resolver (default 1.1.1.1) for public A/AAAA/CNAME records.

    Returns a dict with:
      - status: "public" | "private_record" | "nxdomain" | "nodata" | "error" | "skipped"
      - records: list of resolved IP strings
      - cnames: list of resolved CNAME targets
      - dns_server: resolver IP used
    """
    d = normalize_domain(domain)
    server = str(dns_server or "").strip() or DEFAULT_EXTERNAL_DNS_SERVER
    if not is_queryable_fqdn(d):
        return {"status": "skipped", "records": [], "cnames": [], "dns_server": server}

    cache_key = (d, server)
    now = time.monotonic()
    if use_cache:
        with _DNS_CACHE_LOCK:
            cached = _DNS_CACHE.get(cache_key)
            if cached and cached[0] > now:
                return dict(cached[1])

    all_ips: List[str] = []
    all_cnames: List[str] = []
    rcodes: List[int] = []

    # Query A (1) first; only query AAAA (28) if A did not already yield a public IP
    rcode_a, ips_a, cnames_a = _query_dns_udp(d, 1, dns_server=server, timeout=timeout)
    if rcode_a is not None:
        rcodes.append(rcode_a)
    all_ips.extend(ips_a)
    all_cnames.extend(cnames_a)

    has_public_a = any(is_public_ip(ip) for ip in all_ips)
    if not has_public_a and rcode_a != 3:
        rcode_aaaa, ips_aaaa, cnames_aaaa = _query_dns_udp(d, 28, dns_server=server, timeout=timeout)
        if rcode_aaaa is not None:
            rcodes.append(rcode_aaaa)
        for ip in ips_aaaa:
            if ip not in all_ips:
                all_ips.append(ip)
        for cn in cnames_aaaa:
            if cn not in all_cnames:
                all_cnames.append(cn)

    if any(is_public_ip(ip) for ip in all_ips):
        status = "public"
    elif all_ips:
        status = "private_record"
    elif all_cnames and any(not is_internal_domain_name(cn) for cn in all_cnames):
        status = "public"
    elif 3 in rcodes:
        status = "nxdomain"
    elif 0 in rcodes:
        status = "nodata"
    else:
        status = "error"

    result = {
        "status": status,
        "records": all_ips,
        "cnames": all_cnames,
        "dns_server": server,
    }

    if use_cache:
        ttl = _ERROR_CACHE_TTL if status == "error" else max(1, int(cache_ttl))
        with _DNS_CACHE_LOCK:
            _DNS_CACHE[cache_key] = (now + ttl, dict(result))

    return result


# ---------------------------------------------------------------------------
# Domain classification combining overrides, naming, Apache root ACL, and DNS
# ---------------------------------------------------------------------------

def classify_domain(
    domain: str,
    *,
    aliases: Sequence[str] = (),
    acl_restricted: bool = False,
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> Dict[str, Any]:
    """Classify a domain/vhost as internal-only vs public.

    Precedence:
      1. Explicit overrides (public_domains / internal_domains)
      2. Internal naming patterns (.home., .local, .lan, .internal, localhost)
      3. Whole-vhost Apache root ACL (acl_restricted=True)
      4. External DNS lookup via 1.1.1.1 (public A/AAAA -> PUBLIC;
         NXDOMAIN/NODATA/private IP -> INTERNAL; error/timeout -> fail-safe PUBLIC)
    """
    d = normalize_domain(domain)
    pub_patterns = parse_domain_list(public_domains)
    int_patterns = parse_domain_list(internal_domains)
    all_candidates = [d] + [normalize_domain(a) for a in aliases if normalize_domain(a)]

    # 1. Explicit config overrides
    if any(_matches_domain_pattern(c, pub_patterns) for c in all_candidates):
        return {
            "internal_only": False,
            "dns_status": "skipped",
            "dns_records": [],
            "reason": "explicit public_domains override",
        }
    if any(_matches_domain_pattern(c, int_patterns) for c in all_candidates):
        return {
            "internal_only": True,
            "dns_status": "skipped",
            "dns_records": [],
            "reason": "explicit internal_domains override",
        }

    # 2. Internal domain naming patterns
    if is_internal_domain_name(d):
        return {
            "internal_only": True,
            "dns_status": "skipped",
            "dns_records": [],
            "reason": f"internal domain naming ({d})",
        }

    # 3. Whole-vhost Apache root ACL
    if acl_restricted:
        return {
            "internal_only": True,
            "dns_status": "skipped",
            "dns_records": [],
            "reason": "Apache root-level IP ACL",
        }

    # 4. External DNS lookup against 1.1.1.1 (or configured resolver)
    server = str(external_dns_server or "").strip()
    if external_dns_enabled and server:
        resolver = dns_lookup_fn or (
            lambda host, srv, tout: lookup_external_dns(host, dns_server=srv, timeout=tout)
        )
        queryable = [c for c in all_candidates if is_queryable_fqdn(c)]
        if queryable:
            last_res: Dict[str, Any] = {"status": "skipped", "records": [], "cnames": [], "dns_server": server}
            for candidate in queryable:
                res = resolver(candidate, server, external_dns_timeout)
                last_res = res
                if res.get("status") == "public":
                    return {
                        "internal_only": False,
                        "dns_status": "public",
                        "dns_records": list(res.get("records", [])),
                        "reason": f"public DNS record via {server}",
                    }
            status = str(last_res.get("status", "error"))
            records = list(last_res.get("records", []))
            if status == "private_record":
                return {
                    "internal_only": True,
                    "dns_status": status,
                    "dns_records": records,
                    "reason": f"private IP only in DNS via {server}",
                }
            if status in ("nxdomain", "nodata"):
                return {
                    "internal_only": True,
                    "dns_status": status,
                    "dns_records": records,
                    "reason": f"no public DNS record via {server} ({status})",
                }
            if status == "error":
                return {
                    "internal_only": False,
                    "dns_status": "error",
                    "dns_records": records,
                    "reason": f"external DNS lookup via {server} failed; defaulting to public",
                }

    return {
        "internal_only": False,
        "dns_status": "skipped",
        "dns_records": [],
        "reason": "no root ACL or internal domain pattern",
    }


# ---------------------------------------------------------------------------
# Scope-aware Apache 2.4 VirtualHost parser
# ---------------------------------------------------------------------------

_TAG_OPEN_RE = re.compile(r"^<\s*([A-Za-z][A-Za-z0-9_-]*)(?:\s+([^>]*?))?\s*>$")
_TAG_CLOSE_RE = re.compile(r"^<\s*/\s*([A-Za-z][A-Za-z0-9_-]*)\s*>$")
_REQUIRE_RE = re.compile(r"^Require\s+(.+)$", re.IGNORECASE)

_TRANSPARENT_CONTAINERS = frozenset(
    {"virtualhost", "ifmodule", "ifdefine", "ifversion", "requireany", "requireall"}
)
_ROOT_LOCATION_MATCH_PATTERNS = frozenset({"/", ".*", "^/", "^/.*", "^/?.*"})


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1].strip()
    return s


def _normalize_dir_path(val: str) -> str:
    s = _strip_quotes(val)
    if s == "/":
        return "/"
    return s.rstrip("/")


def _extract_log_filename(line: str, directive: str) -> Optional[str]:
    """Extract log basename from a CustomLog or ErrorLog directive line."""
    m = re.match(rf"^\s*{directive}\s+(\"[^\"]+\"|'[^']+'|\S+)", line, re.IGNORECASE)
    if not m:
        return None
    raw_path = _strip_quotes(m.group(1))
    if not raw_path or raw_path.startswith("|"):
        return None
    # Handle /var/log/apache2/foo.log or ${APACHE_LOG_DIR}/foo.log
    bname = raw_path.rsplit("/", 1)[-1].strip()
    return bname or None


def _classify_container_scope(
    stack: List[Tuple[str, str]],
    docroot: str,
    root_proxy_targets: Sequence[str],
) -> str:
    """Classify the current Apache container stack into a scope bucket.

    Returns one of:
      - "ignore": inside <RequireNone>
      - "subpath": inside a subpath <Location /foo>, <LocationMatch ...>, <Files>, or subdir <Directory>
      - "root_location": inside <Location /> or catch-all <LocationMatch>
      - "root_directory": inside <Directory DocumentRoot> or <Directory />
      - "root_proxy": inside root <Proxy>
      - "top_level": directly inside <VirtualHost> (or transparent wrappers)
    """
    scope = "top_level"
    for tag, arg in stack:
        if tag == "requirenone":
            return "ignore"
        if tag in _TRANSPARENT_CONTAINERS:
            continue
        if tag in ("files", "filesmatch", "directorymatch", "if"):
            return "subpath"
        if tag == "location":
            loc = _strip_quotes(arg)
            if loc == "/":
                scope = "root_location"
            else:
                return "subpath"
        elif tag == "locationmatch":
            pat = _strip_quotes(arg)
            if pat in _ROOT_LOCATION_MATCH_PATTERNS:
                scope = "root_location"
            else:
                return "subpath"
        elif tag == "directory":
            dpath = _normalize_dir_path(arg)
            if dpath == "/" or (docroot and dpath == docroot):
                if scope != "root_location":
                    scope = "root_directory"
            else:
                return "subpath"
        elif tag in ("proxy", "proxymatch"):
            parg = _strip_quotes(arg).rstrip("/")
            if parg in ("*", ".*") or any(parg == t.rstrip("/") for t in root_proxy_targets):
                if scope != "root_location":
                    scope = "root_proxy"
            else:
                return "subpath"
        else:
            # Unknown container (e.g., <Limit>, <LimitExcept>) — treat conservatively as subpath
            return "subpath"
    return scope


def analyze_vhost_block(block: str) -> Dict[str, Any]:
    """Analyze a single Apache <VirtualHost> block with scope-aware ACL inspection."""
    clean_lines: List[str] = []
    for raw_line in block.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        clean_lines.append(stripped)

    server_name = ""
    aliases: List[str] = []
    docroot = ""
    custom_logs: List[str] = []
    error_logs: List[str] = []
    backends: List[str] = []
    root_proxy_targets: List[str] = []

    # First pass: collect ServerName, ServerAlias, DocumentRoot, logs, ProxyPass
    for line in clean_lines:
        m_sn = re.match(r"^ServerName\s+(\S+)", line, re.IGNORECASE)
        if m_sn and not server_name:
            server_name = normalize_domain(m_sn.group(1))
            continue
        m_sa = re.match(r"^ServerAlias\s+(.+)$", line, re.IGNORECASE)
        if m_sa:
            for tok in m_sa.group(1).split():
                norm_tok = normalize_domain(tok)
                if norm_tok and norm_tok not in aliases:
                    aliases.append(norm_tok)
            continue
        m_dr = re.match(r"^DocumentRoot\s+(\"[^\"]+\"|'[^']+'|\S+)", line, re.IGNORECASE)
        if m_dr and not docroot:
            docroot = _normalize_dir_path(m_dr.group(1))
            continue
        cl = _extract_log_filename(line, "CustomLog")
        if cl:
            if cl not in custom_logs:
                custom_logs.append(cl)
            continue
        el = _extract_log_filename(line, "ErrorLog")
        if el:
            if el not in error_logs:
                error_logs.append(el)
            continue
        m_pp = re.match(r"^ProxyPass\s+(\S+)\s+(\S+)", line, re.IGNORECASE)
        if m_pp:
            mount, target = m_pp.group(1), m_pp.group(2)
            if target != "!":
                if target not in backends:
                    backends.append(target)
                if mount == "/" and target not in root_proxy_targets:
                    root_proxy_targets.append(target)

    # Second pass: track container nesting and evaluate Require directives per scope
    scopes: Dict[str, Dict[str, Any]] = {
        "root_location": {"require_ips": [], "all_granted": False, "all_denied": False},
        "root_directory": {"require_ips": [], "all_granted": False, "all_denied": False},
        "root_proxy": {"require_ips": [], "all_granted": False, "all_denied": False},
        "top_level": {"require_ips": [], "all_granted": False, "all_denied": False},
        "subpath": {"require_ips": [], "all_granted": False, "all_denied": False},
    }

    stack: List[Tuple[str, str]] = []
    for line in clean_lines:
        m_close = _TAG_CLOSE_RE.match(line)
        if m_close:
            close_tag = m_close.group(1).lower()
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx][0] == close_tag:
                    del stack[idx:]
                    break
            continue

        m_open = _TAG_OPEN_RE.match(line)
        if m_open:
            open_tag = m_open.group(1).lower()
            open_arg = (m_open.group(2) or "").strip()
            stack.append((open_tag, open_arg))
            continue

        m_req = _REQUIRE_RE.match(line)
        if not m_req:
            continue

        bucket_name = _classify_container_scope(stack, docroot, root_proxy_targets)
        if bucket_name == "ignore":
            continue
        bucket = scopes[bucket_name]
        req_expr = m_req.group(1).strip()
        req_lower = req_expr.lower()

        if re.match(r"^all\s+granted\b", req_lower):
            bucket["all_granted"] = True
        elif re.match(r"^all\s+denied\b", req_lower):
            bucket["all_denied"] = True
        elif re.match(r"^not\s+", req_lower):
            # Denylist (e.g. "Require not ip 1.2.3.4") does not make a vhost internal-only
            continue
        elif re.match(r"^ip\s+(.+)$", req_expr, re.IGNORECASE):
            m_ip = re.match(r"^ip\s+(.+)$", req_expr, re.IGNORECASE)
            if m_ip:
                bucket["require_ips"].append(m_ip.group(1).strip())
        elif re.match(r"^local\b", req_lower):
            bucket["require_ips"].append("127.0.0.1 ::1")

    # Apache 2.4 precedence: <Location /> overrides <Directory DocumentRoot> / top-level
    rl = scopes["root_location"]
    if rl["require_ips"] or rl["all_granted"] or rl["all_denied"]:
        acl_restricted = bool(rl["require_ips"]) and not rl["all_granted"]
        effective_require_ips = list(rl["require_ips"])
    else:
        combined_ips = (
            scopes["root_directory"]["require_ips"]
            + scopes["root_proxy"]["require_ips"]
            + scopes["top_level"]["require_ips"]
        )
        combined_all_granted = (
            scopes["root_directory"]["all_granted"]
            or scopes["root_proxy"]["all_granted"]
            or scopes["top_level"]["all_granted"]
        )
        acl_restricted = bool(combined_ips) and not combined_all_granted
        effective_require_ips = combined_ips

    return {
        "server_name": server_name,
        "aliases": aliases,
        "docroot": docroot,
        "custom_logs": custom_logs,
        "error_logs": error_logs,
        "backends": backends,
        "acl_restricted": acl_restricted,
        "require_ip": effective_require_ips[0] if effective_require_ips else "",
        "subpath_acl_restricted": bool(scopes["subpath"]["require_ips"]),
    }


def parse_apache_vhosts(
    sites_dir: str = "/etc/apache2/sites-enabled",
    *,
    external_dns_enabled: bool = True,
    external_dns_server: str = DEFAULT_EXTERNAL_DNS_SERVER,
    external_dns_timeout: float = DEFAULT_EXTERNAL_DNS_TIMEOUT,
    public_domains: Any = None,
    internal_domains: Any = None,
    dns_lookup_fn: Optional[DnsLookupFn] = None,
) -> List[Dict[str, Any]]:
    """Parse all enabled Apache VirtualHost configs and classify each vhost block."""
    results: List[Dict[str, Any]] = []
    if not sites_dir or not os.path.isdir(sites_dir):
        return results

    for conf_path in sorted(glob.glob(os.path.join(sites_dir, "*.conf"))):
        try:
            with open(conf_path, "r", errors="replace") as f:
                content = f.read()
        except OSError:
            continue

        blocks = re.findall(
            r"<VirtualHost\b[^>]*>(.*?)</VirtualHost>",
            content,
            re.DOTALL | re.IGNORECASE,
        )
        if not blocks:
            blocks = [content]

        conf_name = os.path.basename(conf_path)
        for block in blocks:
            parsed = analyze_vhost_block(block)
            sname = parsed["server_name"] or conf_name
            classification = classify_domain(
                sname,
                aliases=parsed["aliases"],
                acl_restricted=parsed["acl_restricted"],
                external_dns_enabled=external_dns_enabled,
                external_dns_server=external_dns_server,
                external_dns_timeout=external_dns_timeout,
                public_domains=public_domains,
                internal_domains=internal_domains,
                dns_lookup_fn=dns_lookup_fn,
            )
            parsed["server_name"] = sname
            parsed["conf_file"] = conf_name
            parsed["internal_only"] = classification["internal_only"]
            parsed["dns_status"] = classification["dns_status"]
            parsed["dns_records"] = classification["dns_records"]
            parsed["classification_reason"] = classification["reason"]
            results.append(parsed)

    return results
