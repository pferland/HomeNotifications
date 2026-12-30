"""Unit tests for unified Apache VirtualHost parser and 1.1.1.1 external DNS classifier."""

from __future__ import annotations

from pathlib import Path
import socket
import struct
from unittest.mock import MagicMock, patch

import pytest

from home_notifications.features.vhost_classifier import (
    _build_dns_query,
    _parse_dns_response,
    analyze_vhost_block,
    classify_domain,
    clear_dns_cache,
    is_internal_domain_name,
    is_public_ip,
    is_queryable_fqdn,
    lookup_external_dns,
    parse_apache_vhosts,
)


def _encode_dns_name(name: str) -> bytes:
    parts = [bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".")]
    return b"".join(parts) + b"\x00"


def _build_fake_dns_response(
    txid: int,
    qname: str,
    qtype: int,
    rcode: int = 0,
    a_records: list[str] | None = None,
    aaaa_records: list[str] | None = None,
    cname_target: str | None = None,
) -> bytes:
    """Build a valid RFC 1035 DNS response packet (including compression pointers)."""
    answers = []
    # Use 0xC00C pointer back to question QNAME at offset 12
    name_ptr = b"\xc0\x0c"
    if cname_target:
        cname_bytes = _encode_dns_name(cname_target)
        answers.append(name_ptr + struct.pack("!HHIH", 5, 1, 300, len(cname_bytes)) + cname_bytes)
    for ip in a_records or []:
        rdata = socket.inet_pton(socket.AF_INET, ip)
        answers.append(name_ptr + struct.pack("!HHIH", 1, 1, 300, 4) + rdata)
    for ip6 in aaaa_records or []:
        rdata = socket.inet_pton(socket.AF_INET6, ip6)
        answers.append(name_ptr + struct.pack("!HHIH", 28, 1, 300, 16) + rdata)

    flags = 0x8180 | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    return header + question + b"".join(answers)


# ---------------------------------------------------------------------------
# Basic helper tests
# ---------------------------------------------------------------------------

def test_ip_and_domain_helpers():
    assert is_public_ip("1.1.1.1") is True
    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("2606:2800:220:1:248:1893:25c8:1946") is True
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("172.16.0.1") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("100.64.1.2") is False  # CGNAT / Tailscale
    assert is_public_ip("fc00::1") is False
    assert is_public_ip("fe80::1") is False

    assert is_internal_domain_name("auth-admin.home.randomintervals.com") is True
    assert is_internal_domain_name("nas.local") is True
    assert is_internal_domain_name("router.lan") is True
    assert is_internal_domain_name("app.internal") is True
    assert is_internal_domain_name("localhost") is True
    assert is_internal_domain_name("www.randomintervals.com") is False
    assert is_internal_domain_name("orders.platteclovepork.com") is False

    assert is_queryable_fqdn("www.randomintervals.com") is True
    assert is_queryable_fqdn("localhost") is False
    assert is_queryable_fqdn("192.168.1.5") is False
    assert is_queryable_fqdn("000-default.conf") is False
    assert is_queryable_fqdn("*.example.com") is False


# ---------------------------------------------------------------------------
# Pure-Python RFC 1035 DNS client tests (mocked UDP socket to 1.1.1.1)
# ---------------------------------------------------------------------------

def test_dns_packet_roundtrip_a_cname_and_nxdomain():
    txid, query = _build_dns_query("www.example.com", 1)
    assert len(query) > 12

    resp = _build_fake_dns_response(
        txid,
        "www.example.com",
        1,
        rcode=0,
        cname_target="edge.example.net",
        a_records=["93.184.216.34"],
    )
    rcode, ips, cnames = _parse_dns_response(resp, txid)
    assert rcode == 0
    assert ips == ["93.184.216.34"]
    assert cnames == ["edge.example.net"]

    resp_nx = _build_fake_dns_response(txid, "secret.example.com", 1, rcode=3)
    rcode_nx, ips_nx, cnames_nx = _parse_dns_response(resp_nx, txid)
    assert rcode_nx == 3
    assert ips_nx == []
    assert cnames_nx == []


def test_lookup_external_dns_public_private_nxdomain_and_cache():
    clear_dns_cache()

    def _mock_udp_factory(responder):
        class _FakeSocket:
            def __init__(self, *args, **kwargs):
                self._last_pkt = b""
                self._dest = None

            def settimeout(self, t):
                pass

            def sendto(self, pkt, dest):
                self._last_pkt = pkt
                self._dest = dest

            def recvfrom(self, bufsize):
                txid = struct.unpack("!H", self._last_pkt[:2])[0]
                # Extract qtype from last 4 bytes of query
                qtype = struct.unpack("!H", self._last_pkt[-4:-2])[0]
                return responder(txid, qtype, self._dest), (self._dest[0], 53)

            def close(self):
                pass

        return _FakeSocket

    calls = []

    def respond_public(txid, qtype, dest):
        calls.append((qtype, dest))
        assert dest == ("1.1.1.1", 53)
        return _build_fake_dns_response(txid, "orders.example.com", qtype, rcode=0, a_records=["93.184.216.34"])

    with patch("socket.socket", side_effect=_mock_udp_factory(respond_public)):
        res1 = lookup_external_dns("orders.example.com", dns_server="1.1.1.1")
        assert res1["status"] == "public"
        assert res1["records"] == ["93.184.216.34"]
        assert len(calls) == 1  # A returned public IP -> no unnecessary AAAA query

        # Second call hits cache
        res2 = lookup_external_dns("orders.example.com", dns_server="1.1.1.1")
        assert res2["status"] == "public"
        assert len(calls) == 1

    clear_dns_cache()

    def respond_private(txid, qtype, dest):
        if qtype == 1:
            return _build_fake_dns_response(txid, "lan.example.com", 1, rcode=0, a_records=["192.168.1.50"])
        return _build_fake_dns_response(txid, "lan.example.com", 28, rcode=0)

    with patch("socket.socket", side_effect=_mock_udp_factory(respond_private)):
        res_priv = lookup_external_dns("lan.example.com", dns_server="1.1.1.1")
        assert res_priv["status"] == "private_record"
        assert res_priv["records"] == ["192.168.1.50"]

    clear_dns_cache()

    def respond_nxdomain(txid, qtype, dest):
        return _build_fake_dns_response(txid, "internal-only.example.com", qtype, rcode=3)

    with patch("socket.socket", side_effect=_mock_udp_factory(respond_nxdomain)):
        res_nx = lookup_external_dns("internal-only.example.com", dns_server="1.1.1.1")
        assert res_nx["status"] == "nxdomain"

    clear_dns_cache()

    def respond_timeout(txid, qtype, dest):
        raise socket.timeout("timed out")

    with patch("socket.socket", side_effect=_mock_udp_factory(respond_timeout)):
        res_err = lookup_external_dns("flaky.example.com", dns_server="1.1.1.1")
        assert res_err["status"] == "error"


# ---------------------------------------------------------------------------
# Scope-aware Apache VirtualHost ACL parser tests
# ---------------------------------------------------------------------------

def test_public_vhost_with_subpath_require_ip_is_not_acl_restricted():
    block = """
    ServerName auth.randomintervals.com
    DocumentRoot /var/www/auth
    <Directory /var/www/auth>
        Require all granted
    </Directory>
    <Location /docs>
        Require ip 192.168.0.0/16 127.0.0.1
    </Location>
    <LocationMatch "^/(openapi\\.json|redoc)">
        Require ip 192.168.0.0/16
    </LocationMatch>
    <Files "config.php">
        Require ip 192.168.1.0/24
    </Files>
    CustomLog "${APACHE_LOG_DIR}/auth_ssl_access.log" combined
    """
    parsed = analyze_vhost_block(block)
    assert parsed["server_name"] == "auth.randomintervals.com"
    assert parsed["acl_restricted"] is False
    assert parsed["subpath_acl_restricted"] is True
    assert parsed["custom_logs"] == ["auth_ssl_access.log"]


def test_public_reverse_proxy_with_subpath_require_ip_is_not_acl_restricted():
    block = """
    ServerName mfa.randomintervals.com
    ProxyPass / http://127.0.0.1:3443/
    ProxyPassReverse / http://127.0.0.1:3443/
    <Location /metrics>
        Require ip 192.168.0.0/16
    </Location>
    # Require ip 10.0.0.0/8 (commented out)
    CustomLog /var/log/apache2/mfa_ssl_access.log combined
    """
    parsed = analyze_vhost_block(block)
    assert parsed["acl_restricted"] is False
    assert parsed["subpath_acl_restricted"] is True


def test_public_vhost_with_require_not_ip_denylist_is_not_acl_restricted():
    block = """
    ServerName www.randomintervals.com
    DocumentRoot /var/www/www
    <Directory /var/www/www>
        <RequireAll>
            Require all granted
            Require not ip 203.0.113.5
        </RequireAll>
    </Directory>
    """
    parsed = analyze_vhost_block(block)
    assert parsed["acl_restricted"] is False


def test_root_location_require_ip_overrides_directory_all_granted():
    block = """
    ServerName admin.example.com
    DocumentRoot /var/www/admin
    <Directory /var/www/admin>
        Require all granted
    </Directory>
    <Location />
        Require ip 192.168.0.0/16 10.20.17.0/24
    </Location>
    """
    parsed = analyze_vhost_block(block)
    assert parsed["acl_restricted"] is True
    assert "192.168.0.0/16" in parsed["require_ip"]


def test_root_directory_require_ip_is_acl_restricted():
    block = """
    ServerName panel.example.com
    DocumentRoot /var/www/panel/
    <Directory "/var/www/panel">
        Require ip 192.168.1.0/24
    </Directory>
    """
    parsed = analyze_vhost_block(block)
    assert parsed["acl_restricted"] is True


def test_multi_vhost_conf_file_isolated_per_block(tmp_path: Path):
    conf = tmp_path / "010-multi.conf"
    conf.write_text(
        """
<VirtualHost *:443>
    ServerName internal-tool.example.com
    <Location />
        Require ip 192.168.0.0/16
    </Location>
    CustomLog /var/log/apache2/internal_tool_ssl_access.log combined
</VirtualHost>

<VirtualHost *:443>
    ServerName public-site.example.com
    <Directory /var/www/public>
        Require all granted
    </Directory>
    <Location /admin>
        Require ip 192.168.0.0/16
    </Location>
    CustomLog /var/log/apache2/public_site_ssl_access.log combined
</VirtualHost>
        """,
        encoding="utf-8",
    )

    def fake_dns(host, server, timeout):
        if host == "public-site.example.com":
            return {"status": "public", "records": ["93.184.216.34"], "cnames": [], "dns_server": server}
        return {"status": "nxdomain", "records": [], "cnames": [], "dns_server": server}

    vhosts = parse_apache_vhosts(str(tmp_path), dns_lookup_fn=fake_dns)
    by_name = {v["server_name"]: v for v in vhosts}
    assert by_name["internal-tool.example.com"]["acl_restricted"] is True
    assert by_name["internal-tool.example.com"]["internal_only"] is True

    assert by_name["public-site.example.com"]["acl_restricted"] is False
    assert by_name["public-site.example.com"]["internal_only"] is False
    assert by_name["public-site.example.com"]["dns_status"] == "public"


# ---------------------------------------------------------------------------
# Classification precedence & overrides
# ---------------------------------------------------------------------------

def test_classify_domain_precedence_and_overrides():
    def dns_public(host, server, timeout):
        return {"status": "public", "records": ["93.184.216.34"], "cnames": [], "dns_server": server}

    def dns_nxdomain(host, server, timeout):
        return {"status": "nxdomain", "records": [], "cnames": [], "dns_server": server}

    def dns_error(host, server, timeout):
        return {"status": "error", "records": [], "cnames": [], "dns_server": server}

    # Public DNS record + no root ACL -> PUBLIC
    c1 = classify_domain("orders.example.com", acl_restricted=False, dns_lookup_fn=dns_public)
    assert c1["internal_only"] is False
    assert c1["dns_status"] == "public"

    # NXDOMAIN on 1.1.1.1 even without Apache Require ip -> INTERNAL
    c2 = classify_domain("nas.example.com", acl_restricted=False, dns_lookup_fn=dns_nxdomain)
    assert c2["internal_only"] is True
    assert c2["dns_status"] == "nxdomain"

    # DNS error -> fail-safe PUBLIC
    c3 = classify_domain("flaky.example.com", acl_restricted=False, dns_lookup_fn=dns_error)
    assert c3["internal_only"] is False
    assert c3["dns_status"] == "error"

    # Explicit public_domains override beats .home. and acl_restricted
    c4 = classify_domain(
        "portal.home.example.com",
        acl_restricted=True,
        public_domains="*.home.example.com",
        dns_lookup_fn=dns_nxdomain,
    )
    assert c4["internal_only"] is False
    assert "public_domains" in c4["reason"]

    # Explicit internal_domains override beats public DNS
    c5 = classify_domain(
        "staging.example.com",
        acl_restricted=False,
        internal_domains="staging.example.com",
        dns_lookup_fn=dns_public,
    )
    assert c5["internal_only"] is True
    assert "internal_domains" in c5["reason"]
