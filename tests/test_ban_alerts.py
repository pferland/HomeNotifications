"""Unit and integration tests for ban-app webhook enrichment, Fail2Ban action, CLI, and burst alerts."""

from __future__ import annotations

from datetime import datetime
import importlib.util
import os
from pathlib import Path
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from home_notifications.config import AppConfig, FeatureConfig, SystemConfig, TelegramConfig
from home_notifications.features.ban_alerts import (
    enrich_and_format_ban_webhook,
    is_ban_webhook,
    lookup_rdns_async,
)
from home_notifications.features.device_monitor import DeviceMonitorFeature
from home_notifications.features.discovery import NetworkDiscoveryFeature
from home_notifications.features.external_ip import ExternalIPFeature
from home_notifications.features.flag_status import FlagStatusFeature
from home_notifications.features.security_report import SecurityReportFeature
from home_notifications.features.webhooks import WebhookFeature
from home_notifications.notifier import NotificationDispatcher
from home_notifications.state import StateManager
from home_notifications.web.server import WebServer


def _write_sample_vhosts(sites_dir: Path) -> None:
    sites_dir.mkdir(parents=True, exist_ok=True)
    (sites_dir / "005-www.randomintervals.com.conf").write_text(
        """<VirtualHost *:443>
    ServerName www.randomintervals.com
    DocumentRoot /var/www/sites/www_ri
    ErrorLog /var/log/apache2/www_randomintervals_ssl_error.log
    CustomLog /var/log/apache2/www_randomintervals_ssl_access.log combined
</VirtualHost>
""",
        encoding="utf-8",
    )
    (sites_dir / "020-auth-admin.home.randomintervals.com.conf").write_text(
        """<VirtualHost *:443>
    ServerName auth-admin.home.randomintervals.com
    Require ip 192.168.0.0/16 10.20.17.0/24
    ProxyPass / http://127.0.0.1:3001/
    ErrorLog /var/log/apache2/auth_admin_ssl_error.log
    CustomLog /var/log/apache2/auth_admin_ssl_access.log combined
</VirtualHost>
""",
        encoding="utf-8",
    )


def _apache_access_dt_now() -> str:
    return datetime.now().strftime("%d/%b/%Y:%H:%M:%S -0500")


def _apache_error_dt_now() -> str:
    return datetime.now().strftime("%a %b %d %H:%M:%S.123456 %Y")


def _syslog_dt_now() -> str:
    return datetime.now().strftime("%b %e %H:%M:%S")


@pytest.mark.asyncio
async def test_apache_sensitive_probes_enrichment(tmp_path: Path):
    sites_dir = tmp_path / "sites-enabled"
    log_dir = tmp_path / "apache2"
    log_dir.mkdir(parents=True)
    _write_sample_vhosts(sites_dir)

    dt_s = _apache_access_dt_now()
    access_log = log_dir / "www_randomintervals_ssl_access.log"
    access_log.write_text(
        f'93.123.109.55 - - [{dt_s}] "GET /.env HTTP/1.1" 404 637 "-" "Mozilla/5.0 Chrome/124.0"\n'
        f'93.123.109.55 - - [{dt_s}] "GET /.aws/credentials HTTP/1.1" 404 637 "-" "Mozilla/5.0 Chrome/124.0"\n'
        f'93.123.109.55 - - [{dt_s}] "GET /.aws/config HTTP/1.1" 404 637 "-" "Mozilla/5.0 Chrome/124.0"\n',
        encoding="utf-8",
    )

    payload = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "apache-sensitive-probes",
        "ip": "93.123.109.55",
        "host": "localhost",
        "port": "http,https",
        "protocol": "tcp",
        "bantime": 21600,
        "failures": 3,
        "log_files": [str(access_log)],
        "matches": [
            f'93.123.109.55 - - [{dt_s}] "GET /.env HTTP/1.1" 404 637 "-" "Mozilla/5.0 Chrome/124.0"',
            f'93.123.109.55 - - [{dt_s}] "GET /.aws/credentials HTTP/1.1" 404 637 "-" "Mozilla/5.0 Chrome/124.0"',
            f'93.123.109.55 - - [{dt_s}] "GET /.aws/config HTTP/1.1" 404 637 "-" "Mozilla/5.0 Chrome/124.0"',
        ],
    }

    title, msg, level, details = await enrich_and_format_ban_webhook(
        payload,
        source_ip="127.0.0.1",
        local_log_enrichment=True,
        rdns_lookup=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(log_dir),
    )

    assert level == "WARNING"
    assert "93.123.109.55" in title
    assert "Apache HTTP(S)" in title
    assert "www.randomintervals.com" in title
    assert details["bantime_display"] == "6h"
    assert "Sensitive File / Credential Harvesting" in details["attack_types"]
    assert "Mozilla/5.0 Chrome/124.0" in msg
    assert "GET /.env (404)" in msg
    assert "GET /.aws/credentials (404)" in msg
    assert "<pre>" in msg


@pytest.mark.asyncio
async def test_apache_noscript_docroot_and_access_correlation(tmp_path: Path):
    sites_dir = tmp_path / "sites-enabled"
    log_dir = tmp_path / "apache2"
    log_dir.mkdir(parents=True)
    _write_sample_vhosts(sites_dir)

    acc_dt = _apache_access_dt_now()
    err_dt = _apache_error_dt_now()
    (log_dir / "www_randomintervals_ssl_access.log").write_text(
        f'93.123.109.55 - - [{acc_dt}] "GET /phpinfo.php HTTP/1.1" 404 637 "-" "ScannerBot/1.0"\n'
        f'93.123.109.55 - - [{acc_dt}] "GET /.github/workflows/build.yml HTTP/1.1" 404 637 "-" "ScannerBot/1.0"\n',
        encoding="utf-8",
    )
    err_log = log_dir / "www_randomintervals_ssl_error.log"
    err_log.write_text(
        f"[{err_dt}] [php7:error] [pid 123:tid 123] [client 93.123.109.55:47136] "
        "script '/var/www/sites/www_ri/phpinfo.php' not found or unable to stat\n",
        encoding="utf-8",
    )

    payload = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "apache-noscript",
        "ip": "93.123.109.55",
        "host": "localhost",
        "bantime": 3600,
        "failures": 5,
        "matches": [
            f"[{err_dt}] [php7:error] [pid 123:tid 123] [client 93.123.109.55:47136] "
            "script '/var/www/sites/www_ri/phpinfo.php' not found or unable to stat",
            f"[{err_dt}] [php7:error] [pid 124:tid 124] [client 93.123.109.55:47388] "
            "script '/var/www/sites/www_ri/info.php' not found or unable to stat",
            f"[{err_dt}] [php7:error] [pid 125:tid 125] [client 93.123.109.55:47086] "
            "script '/var/www/sites/www_ri/test.php' not found or unable to stat",
        ],
    }

    title, msg, level, details = await enrich_and_format_ban_webhook(
        payload,
        source_ip="127.0.0.1",
        local_log_enrichment=True,
        rdns_lookup=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(log_dir),
    )

    assert level == "WARNING"
    assert "www.randomintervals.com" in details["vhosts"]
    assert "www.randomintervals.com" in title
    assert "PHP / Script Reconnaissance" in details["attack_types"]
    assert "CI/CD & Source Exposure Probe" in details["attack_types"]
    assert "ScannerBot/1.0" in msg
    assert "/info.php (404)" in msg


@pytest.mark.asyncio
async def test_sshd_bruteforce_users_and_auth_methods(tmp_path: Path):
    sys_dt = _syslog_dt_now()
    payload = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "sshd",
        "ip": "203.0.113.45",
        "host": "app64",
        "port": "22",
        "protocol": "tcp",
        "bantime": 3600,
        "failures": 5,
        "matches": [
            f"{sys_dt} app64 sshd[1001]: Failed password for invalid user admin from 203.0.113.45 port 55210 ssh2",
            f"{sys_dt} app64 sshd[1002]: Failed password for root from 203.0.113.45 port 55211 ssh2",
            f"{sys_dt} app64 sshd[1003]: Failed password for root from 203.0.113.45 port 55212 ssh2",
            f"{sys_dt} app64 sshd[1004]: Failed publickey for invalid user deploy from 203.0.113.45 port 55213 ssh2 [preauth]",
        ],
    }

    title, msg, level, details = await enrich_and_format_ban_webhook(
        payload,
        source_ip="192.168.1.5",
        local_log_enrichment=False,
        rdns_lookup=False,
    )

    assert level == "WARNING"
    assert "OpenSSH (sshd)" in title
    assert "SSH Brute-Force / User Enumeration" in details["attack_types"]
    assert dict(details["targeted_users"])["root"] == 2
    assert dict(details["targeted_users"])["admin"] == 1
    assert "password" in details["auth_methods"]
    assert "publickey" in details["auth_methods"]
    assert "preauth" in details["auth_methods"]
    assert "Targeted Users:" in msg
    assert "<code>root</code> (2)" in msg


@pytest.mark.asyncio
async def test_apache_auth_badbots_and_overflows(tmp_path: Path):
    err_dt = _apache_error_dt_now()
    acc_dt = _apache_access_dt_now()

    # apache-auth
    _, msg_auth, _, det_auth = await enrich_and_format_ban_webhook(
        {
            "category": "fail2ban",
            "jail": "apache-auth",
            "ip": "198.51.100.10",
            "failures": 5,
            "matches": [
                f"[{err_dt}] [auth_basic:error] [client 198.51.100.10:1234] AH01617: user alice: password mismatch: /admin"
            ],
        },
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert "HTTP Auth Brute-Force" in det_auth["attack_types"]
    assert "AH01617" in det_auth["error_codes"]
    assert "<code>alice</code> (1)" in msg_auth

    # apache-badbots
    _, msg_bots, _, det_bots = await enrich_and_format_ban_webhook(
        {
            "category": "fail2ban",
            "jail": "apache-badbots",
            "ip": "198.51.100.11",
            "failures": 2,
            "matches": [
                f'198.51.100.11 - - [{acc_dt}] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0 Jorgee"'
            ],
        },
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert "Malicious Bot / Vulnerability Scanner" in det_bots["attack_types"]
    assert "Jorgee" in msg_bots

    # apache-overflows
    _, msg_ovf, _, det_ovf = await enrich_and_format_ban_webhook(
        {
            "category": "fail2ban",
            "jail": "apache-overflows",
            "ip": "198.51.100.12",
            "failures": 2,
            "matches": [
                f"[{err_dt}] [core:error] [client 198.51.100.12:3333] AH00565: request failed: URI too long (longer than 8190)"
            ],
        },
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert "URI Overflow / Malformed Request" in det_ovf["attack_types"]
    assert "AH00565" in msg_ovf


@pytest.mark.asyncio
async def test_other_ban_apps_crowdsec_sshguard_waf_ufw_and_legacy_logrotate(tmp_path: Path):
    # 1. Native CrowdSec HTTP webhook
    cs_payload = {
        "scenario": "crowdsecurity/http-sensitive-files",
        "machine_id": "edge-gw",
        "source": {"ip": "45.155.205.99", "cn": "RU", "as_name": "ExampleHost"},
        "decisions": [{"type": "ban", "duration": "4h0m0s", "value": "45.155.205.99", "scenario": "crowdsecurity/http-sensitive-files"}],
        "events": [
            {"meta": {"http_verb": "GET", "http_path": "/.env", "http_status": "404", "user_agent": "nuclei"}}
        ],
    }
    assert is_ban_webhook(cs_payload) is True
    title_cs, msg_cs, level_cs, det_cs = await enrich_and_format_ban_webhook(
        cs_payload, local_log_enrichment=False, rdns_lookup=False
    )
    assert level_cs == "WARNING"
    assert det_cs["app"] == "CrowdSec"
    assert "CrowdSec Banned 45.155.205.99" in title_cs
    assert det_cs["bantime_display"] == "4h"
    assert "RU / ExampleHost" in msg_cs
    assert "Sensitive File / Credential Harvesting" in det_cs["attack_types"]
    assert "Malicious Bot / Vulnerability Scanner" in det_cs["attack_types"]

    # 2. SSHGuard payload
    sg_payload = {
        "app": "sshguard",
        "category": "sshguard",
        "action": "block",
        "ip": "198.51.100.77",
        "host": "core",
        "bantime": 1800,
        "matches": ["sshd[99]: Invalid user oracle from 198.51.100.77 port 44444"],
    }
    assert is_ban_webhook(sg_payload) is True
    title_sg, msg_sg, _, det_sg = await enrich_and_format_ban_webhook(
        sg_payload, local_log_enrichment=False, rdns_lookup=False
    )
    assert "SSHGuard Blocked 198.51.100.77 (OpenSSH (sshd))" == title_sg
    assert det_sg["bantime_display"] == "30m"
    assert "<code>oracle</code> (1)" in msg_sg

    # 3. ModSecurity / WAF & UFW payloads
    waf_payload = {
        "app": "modsecurity",
        "category": "waf",
        "action": "block",
        "ip": "198.51.100.88",
        "jail": "modsec-sqli-942100",
        "vhost": "www.simpletessera.org",
        "matches": ['GET /login?user=1%20UNION%20SELECT%201 (403)'],
    }
    title_waf, msg_waf, _, det_waf = await enrich_and_format_ban_webhook(
        waf_payload, local_log_enrichment=False, rdns_lookup=False
    )
    assert "ModSecurity Blocked 198.51.100.88 (ModSecurity WAF / HTTP(S) — www.simpletessera.org)" == title_waf
    assert "SQLi / XSS / Command Injection Probe" in det_waf["attack_types"]

    ufw_payload = {
        "app": "ufw",
        "category": "firewall",
        "action": "block",
        "ip": "198.51.100.89",
        "port": "22",
        "protocol": "tcp",
        "reason": "Port scan rate limit exceeded",
    }
    title_ufw, msg_ufw, _, _ = await enrich_and_format_ban_webhook(
        ufw_payload, local_log_enrichment=False, rdns_lookup=False
    )
    assert "UFW Blocked 198.51.100.89 (OpenSSH (sshd))" == title_ufw
    assert "Port scan rate limit exceeded" in msg_ufw

    # 4. Legacy minimal Fail2Ban webhook + midnight logrotate (.log.1 fallback)
    sites_dir = tmp_path / "sites"
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    _write_sample_vhosts(sites_dir)
    active_log = log_dir / "www_randomintervals_ssl_access.log"
    active_log.write_text("", encoding="utf-8")
    rot_log = log_dir / "www_randomintervals_ssl_access.log.1"
    acc_dt = _apache_access_dt_now()
    rot_log.write_text(
        f'93.123.109.55 - - [{acc_dt}] "GET /wp-login.php HTTP/1.1" 404 637 "-" "curl/8.0"\n',
        encoding="utf-8",
    )
    os.utime(rot_log, (time.time(), time.time()))

    legacy_payload = {
        "title": "Fail2Ban Banned 93.123.109.55",
        "message": "Jail apache-noscript banned IP 93.123.109.55 after 5 failures.",
        "level": "WARNING",
        "category": "fail2ban",
    }
    title_leg, msg_leg, _, det_leg = await enrich_and_format_ban_webhook(
        legacy_payload,
        source_ip="127.0.0.1",
        local_log_enrichment=True,
        rdns_lookup=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(log_dir),
    )
    assert det_leg["jail"] == "apache-noscript"
    assert det_leg["failures"] == 5
    assert "www.randomintervals.com" in title_leg
    assert "GET /wp-login.php (404)" in msg_leg


@pytest.mark.asyncio
async def test_unban_html_escaping_escalation_and_rdns(tmp_path: Path):
    # Unban event -> concise INFO
    title_u, msg_u, level_u, _ = await enrich_and_format_ban_webhook(
        {
            "app": "fail2ban",
            "category": "fail2ban",
            "action": "unban",
            "jail": "apache-sensitive-probes",
            "ip": "93.123.109.55",
            "host": "app64",
        },
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert level_u == "INFO"
    assert "Fail2Ban Unbanned 93.123.109.55 (Apache HTTP(S))" == title_u
    assert "Action:</b> Unbanned" in msg_u

    # HTML injection / XSS payload safety
    acc_dt = _apache_access_dt_now()
    title_xss, msg_xss, _, _ = await enrich_and_format_ban_webhook(
        {
            "app": "fail2ban",
            "category": "fail2ban",
            "action": "ban",
            "jail": "apache-sensitive-probes",
            "ip": "198.51.100.50",
            "matches": [
                f'198.51.100.50 - - [{acc_dt}] "GET /<script>alert(1)</script>?a=1&b=2 HTTP/1.1" 404 123 "-" "<b>bad&ua</b>"'
            ],
        },
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert "<script>" not in title_xss
    assert "<script>" not in msg_xss
    assert "&lt;script&gt;alert(1)&lt;/script&gt;?a=1&amp;b=2" in msg_xss
    assert "&lt;b&gt;bad&amp;ua&lt;/b&gt;" in msg_xss

    # Severity escalation: internal .home. vhost OR 200 on /.env
    sites_dir = tmp_path / "sites"
    log_dir = tmp_path / "apache2"
    log_dir.mkdir()
    _write_sample_vhosts(sites_dir)
    (log_dir / "auth_admin_ssl_access.log").write_text(
        f'198.51.100.66 - - [{acc_dt}] "GET /.env HTTP/1.1" 200 512 "-" "BadClient/1.0"\n',
        encoding="utf-8",
    )
    _, msg_esc, level_esc, det_esc = await enrich_and_format_ban_webhook(
        {
            "app": "fail2ban",
            "category": "fail2ban",
            "action": "ban",
            "jail": "apache-sensitive-probes",
            "ip": "198.51.100.66",
            "host": "localhost",
            "failures": 3,
        },
        source_ip="127.0.0.1",
        local_log_enrichment=True,
        rdns_lookup=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(log_dir),
    )
    assert level_esc == "ERROR"
    assert det_esc["internal_only_targeted"] is True
    assert det_esc["sensitive_2xx_hits"]
    assert "Internal-only vhost targeted!" in msg_esc
    assert "Sensitive path returned 2xx/3xx!" in msg_esc

    # rDNS lookup helper (mocked)
    with patch("socket.gethostbyaddr", return_value=("scanner.example.net", [], ["93.123.109.55"])):
        assert await lookup_rdns_async("93.123.109.55", timeout=1.0) == "scanner.example.net"
    assert await lookup_rdns_async("192.168.1.50", timeout=1.0) is None


@pytest.mark.asyncio
async def test_non_ban_webhook_passes_through_and_aiohttp_integration(tmp_path: Path, aiohttp_client):
    assert is_ban_webhook({"title": "Front Door", "message": "Door opened", "level": "WARNING"}) is False

    sites_dir = tmp_path / "sites-enabled"
    log_dir = tmp_path / "apache2"
    log_dir.mkdir()
    _write_sample_vhosts(sites_dir)
    acc_dt = _apache_access_dt_now()

    telegram_cfg = TelegramConfig(bot_token="test-token", chat_id=123456)
    system_cfg = SystemConfig(
        devices_file="devices.yaml",
        state_file=str(tmp_path / "state.json"),
        web_enabled=True,
    )
    features = {
        "external_ip": FeatureConfig("external_ip", enabled=True, interval_seconds=3600),
        "network_discovery": FeatureConfig("network_discovery", enabled=True, interval_seconds=300),
        "device_monitor": FeatureConfig("device_monitor", enabled=True, interval_seconds=60),
        "webhooks": FeatureConfig(
            "webhooks",
            enabled=True,
            options={
                "api_key": "homenotify-secret-key",
                "ban_local_log_enrichment": "true",
                "ban_rdns_lookup": "false",
                "apache_sites_dir": str(sites_dir),
                "apache_log_dir": str(log_dir),
            },
        ),
    }
    config = AppConfig(
        base_dir=tmp_path,
        telegram=telegram_cfg,
        system=system_cfg,
        features=features,
        devices={},
    )
    (tmp_path / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    state = StateManager(tmp_path / "state.json")
    mock_bot = MagicMock()
    mock_bot.send_message = AsyncMock(return_value=True)
    notifier = NotificationDispatcher(mock_bot, config, state)

    server = WebServer(
        config=config,
        state=state,
        notifier=notifier,
        discovery_feature=NetworkDiscoveryFeature(config, state, notifier),
        device_feature=DeviceMonitorFeature(config, state, notifier),
        ip_feature=ExternalIPFeature(config, state, notifier),
        flag_feature=FlagStatusFeature(config, state, notifier),
        webhook_feature=WebhookFeature(config, state, notifier),
    )

    client = await aiohttp_client(server.app)

    # Normal smart home webhook
    resp_normal = await client.post(
        "/api/webhook/notify",
        headers={"X-Webhook-Token": "homenotify-secret-key"},
        json={"title": "Front Door", "message": "Door opened", "level": "WARNING"},
    )
    assert resp_normal.status == 200
    data_normal = await resp_normal.json()
    assert data_normal["entry"]["title"] == "Front Door"
    assert "ban_details" not in data_normal["entry"]

    # Rich Fail2Ban webhook (non-404 403 hit -> dispatched to Telegram)
    resp_ban = await client.post(
        "/api/webhook/notify",
        headers={"X-Webhook-Token": "homenotify-secret-key"},
        json={
            "app": "fail2ban",
            "category": "fail2ban",
            "action": "ban",
            "jail": "apache-sensitive-probes",
            "ip": "93.123.109.55",
            "host": "localhost",
            "bantime": 21600,
            "failures": 3,
            "log_files": ["/var/log/apache2/www_randomintervals_ssl_access.log"],
            "matches": [
                f'93.123.109.55 - - [{acc_dt}] "GET /.env HTTP/1.1" 403 637 "-" "Mozilla/5.0"'
            ],
        },
    )
    assert resp_ban.status == 200
    data_ban = await resp_ban.json()
    assert data_ban["success"] is True
    assert data_ban["dispatched"] is True
    assert data_ban["entry"]["ban_details"]["service"] == "Apache HTTP(S)"
    assert "www.randomintervals.com" in data_ban["entry"]["ban_details"]["vhosts"]

    # 404-only Fail2Ban webhook -> logged to state, suppressed from Telegram
    resp_404 = await client.post(
        "/api/webhook/notify",
        headers={"X-Webhook-Token": "homenotify-secret-key"},
        json={
            "app": "fail2ban",
            "category": "fail2ban",
            "action": "ban",
            "jail": "apache-noscript",
            "ip": "93.123.109.56",
            "host": "localhost",
            "bantime": 21600,
            "failures": 5,
            "log_files": ["/var/log/apache2/www_randomintervals_ssl_access.log"],
            "matches": [
                f'93.123.109.56 - - [{acc_dt}] "GET /wp-login.php HTTP/1.1" 404 637 "-" "Mozilla/5.0"'
            ],
        },
    )
    assert resp_404.status == 200
    data_404 = await resp_404.json()
    assert data_404["success"] is True
    assert data_404["dispatched"] is False
    assert data_404["suppressed"] is True
    assert data_404["entry"]["ban_details"]["is_404_only"] is True

    logs = state.get_webhook_logs()
    assert len(logs) == 3
    assert "ban_details" in logs[1]
    assert logs[2].get("suppressed") is True
    assert mock_bot.send_message.call_count == 2
    sent_text = mock_bot.send_message.call_args_list[1][1]["text"]
    assert "Apache HTTP(S)" in sent_text
    assert "GET /.env (403)" in sent_text


def test_fail2ban_action_and_cli_scripts():
    repo_root = Path(__file__).resolve().parent.parent

    # 1. Load scripts/fail2ban/homenotifications-webhook.py
    f2b_path = repo_root / "scripts" / "fail2ban" / "homenotifications-webhook.py"
    spec = importlib.util.spec_from_file_location("f2b_hn_action", str(f2b_path))
    assert spec and spec.loader
    f2b_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(f2b_mod)

    fake_jail = MagicMock()
    fake_jail.name = "apache-sensitive-probes"
    fake_jail.actions.getBanTime.return_value = 21600
    fake_jail.filter.getLogPaths.return_value = ["/var/log/apache2/www_randomintervals_ssl_access.log"]

    action = f2b_mod.Action(
        fake_jail,
        "homenotifications-webhook",
        webhook_url="http://127.0.0.1:8096/api/webhook/notify",
        api_key="test-key",
        port="http,https",
        protocol="tcp",
        timeout="5",
    )

    with patch.object(f2b_mod, "post_webhook") as mock_post:
        # Restored ticket should be ignored
        action.ban({"ip": "1.2.3.4", "restored": 1})
        mock_post.assert_not_called()

        # Real ban ticket
        action.ban(
            {
                "ip": "93.123.109.55",
                "failures": 3,
                "ipfailures": 9,
                "bancount": 3,
                "matches": [["93.123.109.55 ", "GET /.env"], "line2"],
                "F-USER": "alice",
            }
        )
        mock_post.assert_called_once()
        sent_payload = mock_post.call_args[0][2]
        assert sent_payload["app"] == "fail2ban"
        assert sent_payload["action"] == "ban"
        assert sent_payload["jail"] == "apache-sensitive-probes"
        assert sent_payload["bantime"] == 21600
        assert sent_payload["failures"] == 3
        assert sent_payload["total_failures"] == 9
        assert sent_payload["bancount"] == 3
        assert sent_payload["captured_user"] == "alice"
        assert sent_payload["log_files"] == ["/var/log/apache2/www_randomintervals_ssl_access.log"]
        assert sent_payload["matches"] == ["93.123.109.55 GET /.env", "line2"]

        # Unban ticket
        action.unban({"ip": "93.123.109.55"})
        assert mock_post.call_count == 2
        unban_payload = mock_post.call_args[0][2]
        assert unban_payload["action"] == "unban"
        assert unban_payload["ip"] == "93.123.109.55"

    # 2. Load scripts/ban_notify.py
    cli_path = repo_root / "scripts" / "ban_notify.py"
    spec_cli = importlib.util.spec_from_file_location("ban_notify_cli", str(cli_path))
    assert spec_cli and spec_cli.loader
    cli_mod = importlib.util.module_from_spec(spec_cli)
    spec_cli.loader.exec_module(cli_mod)

    args = cli_mod.parse_args(
        [
            "--app",
            "crowdsec",
            "--action",
            "ban",
            "--ip",
            "203.0.113.5",
            "--jail",
            "crowdsecurity/ssh-bf",
            "--port",
            "22",
            "--protocol",
            "tcp",
            "--bantime",
            "4h",
            "--failures",
            "6",
            "--match",
            "Failed password for root from 203.0.113.5",
        ]
    )
    cli_payload = cli_mod.build_payload(args, stdin_lines=["Invalid user admin from 203.0.113.5"])
    assert cli_payload["app"] == "crowdsec"
    assert cli_payload["ip"] == "203.0.113.5"
    assert cli_payload["jail"] == "crowdsecurity/ssh-bf"
    assert cli_payload["bantime"] == "4h"
    assert cli_payload["failures"] == 6
    assert len(cli_payload["matches"]) == 2


def test_security_report_realtime_burst_includes_vhost_and_paths(tmp_path: Path):
    sites_dir = tmp_path / "sites"
    log_dir = tmp_path / "apache2"
    st_dir = tmp_path / "st_logs"
    log_dir.mkdir()
    st_dir.mkdir()
    _write_sample_vhosts(sites_dir)

    acc_log = log_dir / "www_randomintervals_ssl_access.log"
    acc_log.write_text("", encoding="utf-8")

    cfg = AppConfig(
        base_dir=tmp_path,
        telegram=TelegramConfig(bot_token="tok", chat_id=1),
        system=SystemConfig(state_file=str(tmp_path / "state.json")),
        features={
            "security_report": FeatureConfig(
                "security_report",
                enabled=True,
                options={"realtime_burst_threshold": "5"},
            )
        },
        devices={},
    )
    state = StateManager(tmp_path / "state.json")
    sec = SecurityReportFeature(cfg, state, MagicMock())

    # First scan initializes EOF cursor
    assert sec._scan_realtime_sync(
        apache_log_dir=str(log_dir),
        simpletessera_log_dir=str(st_dir),
        sites_dir=str(sites_dir),
    ) == []

    # Append 6 404 probes (must NOT trigger burst alert) + 6 403 probes (MUST trigger)
    acc_dt = _apache_access_dt_now()
    with acc_log.open("a", encoding="utf-8") as f:
        for p in ("/.env", "/.env", "/wp-login.php", "/.aws/credentials", "/phpinfo.php", "/admin"):
            f.write(f'93.123.109.54 - - [{acc_dt}] "GET {p} HTTP/1.1" 404 512 "-" "ProbeUA"\n')
            f.write(f'93.123.109.55 - - [{acc_dt}] "GET {p} HTTP/1.1" 403 512 "-" "ProbeUA"\n')

    alerts = sec._scan_realtime_sync(
        apache_log_dir=str(log_dir),
        simpletessera_log_dir=str(st_dir),
        sites_dir=str(sites_dir),
    )
    burst_alerts = [a for a in alerts if a["cooldown_key"].startswith("sec_rt_burst_")]
    assert len(burst_alerts) == 1
    assert burst_alerts[0]["cooldown_key"] == "sec_rt_burst_93.123.109.55"
    msg = burst_alerts[0]["message"]
    assert "www.randomintervals.com" in msg
    assert "GET /.env (403)" in msg
    assert "GET /wp-login.php (403)" in msg


@pytest.mark.asyncio
async def test_escalated_bancount_alert():
    acc_dt = _apache_access_dt_now()
    payload = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "apache-noscript",
        "ip": "198.51.100.200",
        "host": "app64",
        "port": "http,https",
        "protocol": "tcp",
        "bantime": 14400,
        "failures": 5,
        "bancount": 3,
        "matches": [
            f'198.51.100.200 - - [{acc_dt}] "GET /phpinfo.php HTTP/1.1" 404 512 "-" "Scanner/1.0"'
        ],
    }

    title, msg, level, details = await enrich_and_format_ban_webhook(
        payload,
        source_ip="192.168.1.9",
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert level == "WARNING"
    assert "198.51.100.200" in title
    assert details["bantime_display"] == "4h"
    assert details["bancount"] == 3
    assert "Banned for <b>4h</b> (offense #3, 5 failures)" in msg


@pytest.mark.asyncio
async def test_recidive_permaban_alert():
    payload = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "recidive",
        "ip": "93.123.109.55",
        "host": "app64",
        "port": "all",
        "protocol": "tcp",
        "bantime": -1,
        "failures": 5,
        "bancount": 1,
        "matches": [
            "2026-12-03 23:52:27,278 fail2ban.actions [522165]: NOTICE [apache-sensitive-probes] Ban 93.123.109.55",
            "2026-12-03 23:52:27,277 fail2ban.actions [522165]: NOTICE [apache-noscript] Ban 93.123.109.55",
            "2026-12-04 01:10:00,100 fail2ban.actions [522165]: NOTICE [apache-sensitive-probes] Ban 93.123.109.55",
            "2026-12-04 02:15:00,200 fail2ban.actions [522165]: NOTICE [apache-noscript] Ban 93.123.109.55",
            "2026-12-04 03:20:00,300 fail2ban.actions [522165]: NOTICE [apache-sensitive-probes] Ban 93.123.109.55",
        ],
    }

    title, msg, level, details = await enrich_and_format_ban_webhook(
        payload,
        source_ip="192.168.1.9",
        local_log_enrichment=False,
        rdns_lookup=False,
    )
    assert level == "ERROR"
    assert "All Ports (Repeat Offender — Recidive)" in title
    assert "(port <code>all" not in msg
    assert "Banned <b>permanently</b>" in msg
    assert "Repeat Offender / Persistent Intrusion" in details["attack_types"]
    assert details["prior_jails"] == [("apache-sensitive-probes", 3), ("apache-noscript", 2)]
    assert "Prior Offending Jails:" in msg
    assert "<code>apache-sensitive-probes</code> (3)" in msg
    assert "<code>apache-noscript</code> (2)" in msg


@pytest.mark.asyncio
async def test_ban_alert_public_vhost_with_subpath_require_ip_not_escalated(tmp_path: Path):
    """Public vhost with <Location /admin> Require ip must NOT trigger internal-only escalation."""
    sites_dir = tmp_path / "sites"
    log_dir = tmp_path / "apache2"
    sites_dir.mkdir()
    log_dir.mkdir()

    (sites_dir / "010-public.conf").write_text(
        "<VirtualHost *:443>\n"
        "  ServerName orders.platteclovepork.com\n"
        "  DocumentRoot /var/www/orders\n"
        "  <Directory /var/www/orders>\n"
        "    Require all granted\n"
        "  </Directory>\n"
        "  <Location /admin>\n"
        "    Require ip 192.168.0.0/16\n"
        "  </Location>\n"
        "  CustomLog /var/log/apache2/orders_ssl_access.log combined\n"
        "</VirtualHost>\n",
        encoding="utf-8",
    )

    acc_dt = _apache_access_dt_now()
    (log_dir / "orders_ssl_access.log").write_text(
        f'203.0.113.88 - - [{acc_dt}] "GET /wp-login.php HTTP/1.1" 404 312 "-" "Scanner/1.0"\n',
        encoding="utf-8",
    )

    def fake_dns(host, server, timeout):
        if host == "orders.platteclovepork.com":
            return {"status": "public", "records": ["93.184.216.34"], "cnames": [], "dns_server": server}
        return {"status": "nxdomain", "records": [], "cnames": [], "dns_server": server}

    payload = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "apache-noscript",
        "ip": "203.0.113.88",
        "host": "localhost",
        "failures": 5,
    }
    _, msg, _, details = await enrich_and_format_ban_webhook(
        payload,
        local_log_enrichment=True,
        rdns_lookup=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(log_dir),
        auth_log_path=str(tmp_path / "missing_auth.log"),
        dns_lookup_fn=fake_dns,
    )
    assert "orders.platteclovepork.com" in details["vhosts"]
    assert details["internal_only_targeted"] is False
    assert "Internal-only vhost targeted!" not in msg

    # Webhook-supplied domain with NXDOMAIN on 1.1.1.1 IS flagged as internal-only
    payload_int = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": "ban",
        "jail": "apache-auth",
        "ip": "203.0.113.89",
        "host": "web1",
        "vhosts": ["secret-nas.platteclovepork.com"],
        "failures": 5,
    }
    _, msg_int, _, details_int = await enrich_and_format_ban_webhook(
        payload_int,
        local_log_enrichment=False,
        rdns_lookup=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(log_dir),
        auth_log_path=str(tmp_path / "missing_auth.log"),
        dns_lookup_fn=fake_dns,
    )
    assert details_int["internal_only_targeted"] is True
    assert "Internal-only vhost targeted!" in msg_int
