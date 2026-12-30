"""Unit and integration tests for SecurityReportFeature, scheduling, and Web API."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import json

import pytest
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from home_notifications.config import (
    AppConfig,
    FeatureConfig,
    SystemConfig,
    TelegramConfig,
    load_config,
)
from home_notifications.features.device_monitor import DeviceMonitorFeature
from home_notifications.features.discovery import NetworkDiscoveryFeature
from home_notifications.features.external_ip import ExternalIPFeature
from home_notifications.features.flag_status import FlagStatusFeature
from home_notifications.features.security_report import (
    SecurityReportFeature,
    collect_local_data,
    compute_trend_deltas,
)
from home_notifications.notifier import NotificationDispatcher
from home_notifications.state import StateManager
from home_notifications.web.server import WebServer
from main import HomeNotificationApp


def _make_app_env(tmp_path: Path, extra_opts: dict | None = None):
    opts = {
        "schedule_mode": "daily",
        "schedule_time": "00:05",
        "email_enabled": True,
        "email_mode": "always",
        "email_to": "pferland@randomintervals.com",
        "email_from": "security-report@randomintervals.com",
        "smtp_host": "192.168.1.3",
        "smtp_port": 25,
        "report_dir": str(tmp_path / "reports"),
        "report_retention_count": 3,
        "realtime_enabled": True,
        "realtime_interval_seconds": 300,
        "realtime_burst_threshold": 5,
        "realtime_cooldown_seconds": 1800,
        "core_collect_via_ssh": False,
        "syslog_dir": str(tmp_path / "no_syslog"),
    }
    if extra_opts:
        opts.update(extra_opts)

    telegram_cfg = TelegramConfig(bot_token="test-token", chat_id=123456)
    system_cfg = SystemConfig(state_file=str(tmp_path / "state.json"))
    features = {
        "security_report": FeatureConfig(
            name="security_report",
            enabled=True,
            interval_seconds=86400,
            notify_mode="on_change",
            options=opts,
        )
    }
    config = AppConfig(
        base_dir=tmp_path,
        telegram=telegram_cfg,
        system=system_cfg,
        features=features,
        devices={},
    )
    state = StateManager(tmp_path / "state.json")
    mock_bot = MagicMock()
    mock_bot.send_message = AsyncMock(return_value=True)
    notifier = NotificationDispatcher(mock_bot, config, state)
    feature = SecurityReportFeature(config, state, notifier)
    return config, state, mock_bot, notifier, feature


def _apache_line(ip: str, path: str, status: int = 200, dt: datetime | None = None) -> str:
    ts = (dt or datetime.now()).strftime("%d/%b/%Y:%H:%M:%S -0500")
    return f'{ip} - - [{ts}] "GET {path} HTTP/1.1" {status} 512 "-" "pytest-agent"'


def test_security_report_config_defaults(tmp_path: Path):
    (tmp_path / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    (tmp_path / "config.ini").write_text("[telegram]\nenabled = false\n", encoding="utf-8")
    cfg = load_config(tmp_path)
    sec = cfg.get_feature("security_report")
    assert sec.enabled is True
    assert sec.get("schedule_mode") == "daily"
    assert sec.get("schedule_time") == "00:05"
    assert sec.get("email_to") == "pferland@randomintervals.com"
    assert sec.get("smtp_host") == "192.168.1.3"


def test_collect_local_data_vhosts_and_simpletessera(tmp_path: Path):
    sites_dir = tmp_path / "sites"
    apache_dir = tmp_path / "apache"
    st_dir = tmp_path / "st_logs"
    demo_dir = tmp_path / "st_demo_logs"
    sites_dir.mkdir()
    apache_dir.mkdir()
    (st_dir / "admin").mkdir(parents=True)
    (st_dir / "auth").mkdir(parents=True)
    (demo_dir / "auth").mkdir(parents=True)

    # Public orders vhost (must NOT be treated as internal-only)
    (sites_dir / "018-orders.conf").write_text(
        "ServerName orders.platteclovepork.com\n"
        "Require all granted\n"
        "CustomLog /var/log/apache2/orders_platteclovepork_ssl_access.log combined\n",
        encoding="utf-8",
    )
    # Internal .home. vhost
    (sites_dir / "020-auth-admin.conf").write_text(
        "ServerName auth-admin.home.randomintervals.com\n"
        "Require ip 192.168.0.0/16\n"
        "CustomLog /var/log/apache2/auth_admin_ssl_access.log combined\n",
        encoding="utf-8",
    )
    # Public www vhost
    (sites_dir / "005-www.conf").write_text(
        "ServerName www.randomintervals.com\n"
        "Require all granted\n"
        "CustomLog /var/log/apache2/www_ssl_access.log combined\n",
        encoding="utf-8",
    )

    # External traffic to orders is CLEAN; external traffic to auth-admin is ALERT;
    # external 200 on /.env on www is ALERT
    (apache_dir / "orders_platteclovepork_ssl_access.log").write_text(
        _apache_line("8.8.8.8", "/", 200) + "\n", encoding="utf-8"
    )
    (apache_dir / "auth_admin_ssl_access.log").write_text(
        _apache_line("192.168.1.42", "/login", 200) + "\n"
        + _apache_line("1.2.3.4", "/login", 403) + "\n",
        encoding="utf-8",
    )
    (apache_dir / "www_ssl_access.log").write_text(
        _apache_line("4.5.6.7", "/.env", 200) + "\n"
        + _apache_line("4.5.6.7", "/wp-login.php", 404) + "\n",
        encoding="utf-8",
    )

    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    (st_dir / "admin" / "audit.log").write_text(
        f'{now_iso} action=LOGIN outcome=DENY client_ip="9.9.9.9"\n', encoding="utf-8"
    )
    (st_dir / "auth" / "trace.log").write_text(
        f"{now_iso} [ERROR] client_secret='super_secret_123'\n", encoding="utf-8"
    )
    (demo_dir / "auth" / "trace.log").write_text(
        f"{now_iso} [INFO] demo startup ok\n", encoding="utf-8"
    )

    data = collect_local_data(
        lookback_hours=24,
        include_demo_logs=True,
        sites_dir=str(sites_dir),
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        simpletessera_demo_log_dir=str(demo_dir),
        run_hardening_checks=False,
    )

    by_stream = {v["stream"]: v for v in data["apache_access"]}
    assert by_stream["orders_platteclovepork_ssl_access"]["internal_only"] is False
    assert by_stream["orders_platteclovepork_ssl_access"]["verdict"] == "CLEAN"

    assert by_stream["auth_admin_ssl_access"]["internal_only"] is True
    assert by_stream["auth_admin_ssl_access"]["verdict"] == "ALERT"

    assert by_stream["www_ssl_access"]["verdict"] == "ALERT"
    assert "sensitive path" in by_stream["www_ssl_access"]["reason"]

    audits = {a["stream"]: a for a in data["simpletessera_audit"]}
    assert audits["admin/audit.log"]["verdict"] == "ALERT"

    traces = {t["stream"]: t for t in data["simpletessera_trace"]}
    assert traces["auth/trace.log"]["leak_count"] == 1
    assert traces["auth/trace.log"]["verdict"] == "ALERT"
    assert "demo/auth/trace.log" in traces
    assert traces["demo/auth/trace.log"]["verdict"] == "CLEAN"


def test_compute_trend_deltas():
    prev = {
        "generated_at": "2026-12-02 00:05:00",
        "metrics": {
            "total_requests": 100,
            "recent_requests": 40,
            "external_requests": 20,
            "recent_external": 10,
            "blocked_probes": 5,
            "five_xx_count": 1,
            "recent_st_errors": 0,
            "external_ips": ["1.1.1.1", "2.2.2.2"],
        },
    }
    curr = {
        "total_requests": 150,
        "recent_requests": 50,
        "external_requests": 35,
        "recent_external": 15,
        "blocked_probes": 8,
        "five_xx_count": 1,
        "recent_st_errors": 2,
        "external_ips": ["1.1.1.1", "3.3.3.3"],
    }
    trends = compute_trend_deltas(curr, prev)
    assert trends["has_previous"] is True
    assert trends["deltas"]["total_requests"]["delta"] == 50
    assert trends["deltas"]["total_requests"]["delta_pct"] == 50.0
    assert trends["new_external_ip_count"] == 1
    assert trends["new_external_ips"] == ["3.3.3.3"]


@pytest.mark.asyncio
async def test_execute_email_modes_and_retention(tmp_path: Path):
    _, state, mock_bot, _, feature = _make_app_env(tmp_path, {"email_mode": "alerts_only"})

    fake_data = {
        "target_host": "app64",
        "collected_at": "2026-12-03 00:05:00",
        "lookback_hours": 24,
        "hardening": {
            "sockets": {"2443": {"listeners": ["127.0.0.1:2443"], "loopback_only": True},
                        "3001": {"listeners": ["127.0.0.1:3001"], "loopback_only": True},
                        "3443": {"listeners": ["127.0.0.1:3443"], "loopback_only": True}},
            "log_permissions": {"ok": True, "checked_dirs": 3, "checked_files": 5, "issues": []},
            "services": {"apache2": "active"},
        },
        "apache_access": [],
        "legacy_2024": {"included": False, "files": 0, "total": 0, "statuses": {}},
        "apache_error": [],
        "simpletessera_audit": [],
        "simpletessera_trace": [],
        "all_external_ips": [],
    }
    fake_core = {
        "access": {"available": False, "verdict": "CLEAN", "total": 0, "internal": 0, "external": 0,
                   "recent": 0, "recent_external": 0, "blocked_count": 0, "five_xx_count": 0,
                   "statuses": {}, "ext_statuses": {}, "top_ext_ips": [], "all_ext_ips": [],
                   "top_ext_2xx_3xx": [], "top_ext_blocked": [], "recent_five_xx": [],
                   "stream": "core", "server_name": "core", "internal_only": True, "reason": ""},
        "error": {"available": False, "total": 0, "categories": [], "recent_48h": [], "recent_48h_count": 0},
    }

    with patch("home_notifications.features.security_report.collect_local_data", return_value=fake_data), \
         patch("home_notifications.features.security_report.collect_core_logs", return_value=fake_core), \
         patch("home_notifications.features.security_report.probe_live_endpoints", return_value=[]), \
         patch("home_notifications.features.security_report.send_email_report") as mock_smtp:

        # CLEAN run under alerts_only should NOT send email
        res1 = await feature.execute()
        assert res1["success"] is True
        assert res1["status"] == "CLEAN"
        assert res1["email_sent"] is False
        mock_smtp.assert_not_called()

        # Explicit force_email=True sends email even under alerts_only
        res2 = await feature.execute(force_email=True)
        assert res2["email_sent"] is True
        mock_smtp.assert_called_once()
        assert mock_smtp.call_args.kwargs["email_to"] == "pferland@randomintervals.com"
        assert mock_smtp.call_args.kwargs["subject"].startswith("[CLEAN]")

        # Run 3 more times with tiny delay in filenames via retention test
        for idx in range(4):
            feature._save_report_snapshot(f"<html>{idx}</html>", datetime(2026, 12, 3, 0, 5, idx + 10))
        snapshots = [p for p in feature.get_report_dir().iterdir() if p.name.startswith("report_")]
        assert len(snapshots) == 3
        assert (feature.get_report_dir() / "latest.html").is_file()


@pytest.mark.asyncio
async def test_realtime_cursor_tailing_and_rotation(tmp_path: Path):
    sites_dir = tmp_path / "sites"
    apache_dir = tmp_path / "apache"
    st_dir = tmp_path / "st_logs"
    sites_dir.mkdir()
    apache_dir.mkdir()
    st_dir.mkdir()

    (sites_dir / "020-admin.conf").write_text(
        "ServerName auth-admin.home.randomintervals.com\n"
        "Require ip 192.168.0.0/16\n"
        "CustomLog /var/log/apache2/admin_ssl_access.log combined\n",
        encoding="utf-8",
    )
    log_file = apache_dir / "admin_ssl_access.log"
    log_file.write_text(_apache_line("203.0.113.10", "/old", 403) + "\n", encoding="utf-8")

    _, state, mock_bot, _, feature = _make_app_env(tmp_path)

    # First run seeds EOF cursor without alerting on old lines
    alerts1 = await feature.execute_realtime(
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        sites_dir=str(sites_dir),
    )
    assert alerts1 == []
    mock_bot.send_message.assert_not_called()

    # Append external hit on internal vhost + burst of 5 non-404 errors (403) from 198.51.100.7
    # plus 6 404s from 198.51.100.8 (which must NOT trigger a burst alert)
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(_apache_line("203.0.113.11", "/login", 403) + "\n")
        for i in range(5):
            f.write(_apache_line("198.51.100.7", f"/p{i}", 403) + "\n")
        for i in range(6):
            f.write(_apache_line("198.51.100.8", f"/missing{i}", 404) + "\n")

    alerts2 = await feature.execute_realtime(
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        sites_dir=str(sites_dir),
    )
    keys = {a["cooldown_key"] for a in alerts2}
    assert "sec_rt_internal_admin_ssl_access_203.0.113.11" in keys
    assert "sec_rt_burst_198.51.100.7" in keys
    assert "sec_rt_burst_198.51.100.8" not in keys
    assert mock_bot.send_message.call_count >= 2

    # Repeating immediately should be suppressed by cooldown
    mock_bot.send_message.reset_mock()
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(_apache_line("203.0.113.11", "/login", 403) + "\n")
    alerts3 = await feature.execute_realtime(
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        sites_dir=str(sites_dir),
    )
    assert alerts3 == []
    mock_bot.send_message.assert_not_called()

    # Truncate/rotate file -> resets cursor to 0 and detects new IP
    log_file.write_text(_apache_line("203.0.113.99", "/rotated", 403) + "\n", encoding="utf-8")
    alerts4 = await feature.execute_realtime(
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        sites_dir=str(sites_dir),
    )
    assert any(a["cooldown_key"] == "sec_rt_internal_admin_ssl_access_203.0.113.99" for a in alerts4)


@pytest.mark.asyncio
async def test_scheduler_daily_cron_and_live_reschedule(tmp_path: Path):
    (tmp_path / "devices.yaml").write_text("devices: []\n", encoding="utf-8")
    (tmp_path / "config.ini").write_text(
        "[telegram]\nenabled = false\n[system]\nweb_enabled = false\n"
        "[feature:security_report]\nenabled = true\nschedule_mode = daily\nschedule_time = 00:05\n",
        encoding="utf-8",
    )

    app = HomeNotificationApp(base_dir=tmp_path)
    app.schedule_jobs()
    app.scheduler.start(paused=True)
    try:
        job = app.scheduler.get_job("security_report")
        assert job is not None
        assert isinstance(job.trigger, CronTrigger)
        rt_job = app.scheduler.get_job("security_report_realtime")
        assert rt_job is not None
        assert isinstance(rt_job.trigger, IntervalTrigger)

        # Switch dynamically to interval mode and disable real-time
        sec_cfg = app.config.get_feature("security_report")
        sec_cfg.options["schedule_mode"] = "interval"
        sec_cfg.interval_seconds = 7200
        sec_cfg.options["realtime_enabled"] = False
        app.reschedule_features(["security_report"])

        job2 = app.scheduler.get_job("security_report")
        assert job2 is not None
        assert isinstance(job2.trigger, IntervalTrigger)
        assert app.scheduler.get_job("security_report_realtime") is None
    finally:
        app.scheduler.shutdown(wait=False)


@pytest.mark.asyncio
async def test_web_api_security_report_endpoints(tmp_path: Path, aiohttp_client):
    config, state, _, notifier, sec_feat = _make_app_env(tmp_path)
    server = WebServer(
        config=config,
        state=state,
        notifier=notifier,
        discovery_feature=NetworkDiscoveryFeature(config, state, notifier),
        device_feature=DeviceMonitorFeature(config, state, notifier),
        ip_feature=ExternalIPFeature(config, state, notifier),
        flag_feature=FlagStatusFeature(config, state, notifier),
        security_report_feature=sec_feat,
    )
    client = await aiohttp_client(server.app)

    # Before first run, /latest returns 404
    resp_missing = await client.get("/api/security_report/latest")
    assert resp_missing.status == 404

    fake_data = {
        "target_host": "app64",
        "collected_at": "2026-12-03 00:05:00",
        "lookback_hours": 24,
        "hardening": {
            "sockets": {"2443": {"listeners": ["127.0.0.1:2443"], "loopback_only": True}},
            "log_permissions": {"ok": True, "checked_dirs": 1, "checked_files": 1, "issues": []},
            "services": {"apache2": "active"},
        },
        "apache_access": [],
        "legacy_2024": {"included": False, "files": 0, "total": 0, "statuses": {}},
        "apache_error": [],
        "simpletessera_audit": [],
        "simpletessera_trace": [],
        "all_external_ips": [],
    }
    fake_core = {
        "access": {"available": False, "verdict": "CLEAN", "total": 0, "internal": 0, "external": 0,
                   "recent": 0, "recent_external": 0, "blocked_count": 0, "five_xx_count": 0,
                   "statuses": {}, "ext_statuses": {}, "top_ext_ips": [], "all_ext_ips": [],
                   "top_ext_2xx_3xx": [], "top_ext_blocked": [], "recent_five_xx": [],
                   "stream": "core", "server_name": "core", "internal_only": True, "reason": ""},
        "error": {"available": False, "total": 0, "categories": [], "recent_48h": [], "recent_48h_count": 0},
    }

    with patch("home_notifications.features.security_report.collect_local_data", return_value=fake_data), \
         patch("home_notifications.features.security_report.collect_core_logs", return_value=fake_core), \
         patch("home_notifications.features.security_report.probe_live_endpoints", return_value=[]):
        resp_run = await client.post("/api/security_report/run", json={"send_email": False})
        assert resp_run.status == 200
        run_json = await resp_run.json()
        assert run_json["success"] is True
        fname = run_json["filename"]

    resp_latest = await client.get("/api/security_report/latest")
    assert resp_latest.status == 200
    assert "HomeNotifications Security Operations" in await resp_latest.text()

    resp_hist = await client.get("/api/security_report/history")
    assert resp_hist.status == 200
    hist_json = await resp_hist.json()
    assert len(hist_json["history"]) == 1
    assert hist_json["history"][0]["filename"] == fname

    resp_file = await client.get(f"/api/security_report/report/{fname}")
    assert resp_file.status == 200

    # Path traversal / invalid filename must be rejected
    resp_bad = await client.get("/api/security_report/report/..%2F..%2Fetc%2Fpasswd")
    assert resp_bad.status == 400


def test_security_report_public_vhost_with_subpath_require_ip_and_dns(tmp_path: Path):
    """Public vhosts with subpath Require ip (<Location /docs>) must stay PUBLIC,
    while domains with NXDOMAIN on 1.1.1.1 are classified INTERNAL."""
    sites_dir = tmp_path / "sites"
    apache_dir = tmp_path / "apache"
    st_dir = tmp_path / "st_logs"
    sites_dir.mkdir()
    apache_dir.mkdir()
    st_dir.mkdir()

    # Public vhost that restricts only /docs and /admin with Require ip
    (sites_dir / "010-auth.conf").write_text(
        "<VirtualHost *:443>\n"
        "  ServerName auth.randomintervals.com\n"
        "  ProxyPass / http://127.0.0.1:2443/\n"
        "  <Location /docs>\n"
        "    Require ip 192.168.0.0/16\n"
        "  </Location>\n"
        "  CustomLog /var/log/apache2/auth_ssl_access.log combined\n"
        "</VirtualHost>\n",
        encoding="utf-8",
    )
    # Internal-only domain with NO Apache Require ip, detected via 1.1.1.1 NXDOMAIN
    (sites_dir / "025-nas.conf").write_text(
        "<VirtualHost *:443>\n"
        "  ServerName nas.randomintervals.com\n"
        "  CustomLog /var/log/apache2/nas_ssl_access.log combined\n"
        "</VirtualHost>\n",
        encoding="utf-8",
    )

    (apache_dir / "auth_ssl_access.log").write_text(
        _apache_line("8.8.8.8", "/.well-known/openid-configuration", 200) + "\n",
        encoding="utf-8",
    )
    (apache_dir / "nas_ssl_access.log").write_text(
        _apache_line("8.8.8.8", "/", 200) + "\n",
        encoding="utf-8",
    )

    def fake_dns(host, server, timeout):
        if host == "auth.randomintervals.com":
            return {"status": "public", "records": ["93.184.216.34"], "cnames": [], "dns_server": server}
        return {"status": "nxdomain", "records": [], "cnames": [], "dns_server": server}

    data = collect_local_data(
        lookback_hours=24,
        include_demo_logs=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        run_hardening_checks=False,
        dns_lookup_fn=fake_dns,
    )
    by_stream = {v["stream"]: v for v in data["apache_access"]}

    assert by_stream["auth_ssl_access"]["internal_only"] is False
    assert by_stream["auth_ssl_access"]["dns_status"] == "public"
    assert by_stream["auth_ssl_access"]["verdict"] == "CLEAN"

    assert by_stream["nas_ssl_access"]["internal_only"] is True
    assert by_stream["nas_ssl_access"]["dns_status"] == "nxdomain"
    assert by_stream["nas_ssl_access"]["verdict"] == "ALERT"


def test_security_audit_excludes_404_from_blocked_probes_and_error_samples(tmp_path: Path):
    """404s must not pollute ext_blocked_probes or recent Apache error audit samples."""
    from home_notifications.features.security_report import categorize_apache_error

    cat_fne, ignore_fne = categorize_apache_error(
        "[Tue Dec 29 23:00:00 2026] [core:info] [pid 1] AH00128: File does not exist: /var/www/html/wp-login.php"
    )
    assert ignore_fne is True
    assert "404" in cat_fne

    cat_php, ignore_php = categorize_apache_error(
        "[Tue Dec 29 23:00:00 2026] [proxy_fcgi:error] Primary script unknown"
    )
    assert ignore_php is True

    sites_dir = tmp_path / "sites"
    apache_dir = tmp_path / "apache"
    st_dir = tmp_path / "st_logs"
    sites_dir.mkdir()
    apache_dir.mkdir()
    st_dir.mkdir()

    (sites_dir / "005-www.conf").write_text(
        "<VirtualHost *:443>\n"
        "  ServerName www.randomintervals.com\n"
        "  CustomLog /var/log/apache2/www_ssl_access.log combined\n"
        "</VirtualHost>\n",
        encoding="utf-8",
    )
    (apache_dir / "www_ssl_access.log").write_text(
        _apache_line("8.8.8.8", "/nonexistent.php", 404) + "\n"
        + _apache_line("8.8.8.8", "/admin", 403) + "\n",
        encoding="utf-8",
    )

    def fake_dns(host, server, timeout):
        return {"status": "public", "records": ["206.245.177.201"], "cnames": [], "dns_server": server}

    data = collect_local_data(
        lookback_hours=24,
        include_demo_logs=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        run_hardening_checks=False,
        dns_lookup_fn=fake_dns,
    )
    vh = data["apache_access"][0]
    assert vh["blocked_count"] == 1
    blocked_paths = [p for p, _ in vh["top_ext_blocked"]]
    assert any("403" in p for p in blocked_paths)
    assert not any("404" in p for p in blocked_paths)


def test_null_byte_prefixed_internal_ip_not_flagged_as_external(tmp_path: Path):
    """Log lines prefixed with NUL bytes (e.g. after reboot/logrotate) must not misclassify LAN IPs."""
    from home_notifications.features.security_report import is_internal_ip

    assert is_internal_ip("\x00\x00\x00192.168.1.160") is True
    assert is_internal_ip("\x00\x008.8.8.8") is False

    sites_dir = tmp_path / "sites"
    apache_dir = tmp_path / "apache"
    st_dir = tmp_path / "st_logs"
    sites_dir.mkdir()
    apache_dir.mkdir()
    st_dir.mkdir()

    (sites_dir / "020-auth-admin.conf").write_text(
        "<VirtualHost *:443>\n"
        "  ServerName auth-admin.home.randomintervals.com\n"
        "  <Location />\n"
        "    Require ip 192.168.0.0/16\n"
        "  </Location>\n"
        "  CustomLog /var/log/apache2/auth_admin_ssl_access.log combined\n"
        "</VirtualHost>\n",
        encoding="utf-8",
    )
    (apache_dir / "auth_admin_ssl_access.log").write_text(
        ("\x00" * 50) + _apache_line("192.168.1.160", "/login?message=session_expired", 200) + "\n",
        encoding="utf-8",
    )

    data = collect_local_data(
        lookback_hours=24,
        include_demo_logs=False,
        sites_dir=str(sites_dir),
        apache_log_dir=str(apache_dir),
        simpletessera_log_dir=str(st_dir),
        run_hardening_checks=False,
    )
    vh = data["apache_access"][0]
    assert vh["internal"] == 1
    assert vh["external"] == 0
    assert vh["verdict"] == "CLEAN"


def test_render_pdf_from_html_injects_landscape_css(tmp_path: Path):
    from home_notifications.features.security_report import render_pdf_from_html

    out_pdf = tmp_path / "out.pdf"
    captured_html = []

    def fake_run(cmd, capture_output, text, timeout):
        # cmd = [weasyprint, tmp_html, pdf_path]
        captured_html.append(Path(cmd[1]).read_text(encoding="utf-8"))
        Path(cmd[2]).write_bytes(b"%PDF-1.4\n" + b"x" * 250)
        res = MagicMock()
        res.returncode = 0
        res.stderr = ""
        res.stdout = ""
        return res

    with patch("shutil.which", side_effect=lambda name: "/usr/bin/weasyprint" if name == "weasyprint" else None), \
         patch("subprocess.run", side_effect=fake_run):
        ok, err = render_pdf_from_html("<html><head><title>R</title></head><body>Hi</body></html>", str(out_pdf))

    assert ok is True
    assert err == ""
    assert out_pdf.is_file()
    assert "@page { size: A4 landscape; margin: 10mm; }" in captured_html[0]


@pytest.mark.asyncio
async def test_security_report_execute_sends_pdf_to_telegram_and_falls_back(tmp_path: Path):
    _, state, mock_bot, _, feature = _make_app_env(tmp_path)
    mock_bot.send_document = AsyncMock(return_value=True)

    fake_data = {
        "collected_at": "2026-12-30 00:05:00",
        "lookback_hours": 24,
        "apache_access": [],
        "apache_error": [],
        "legacy_access": {"files": 0, "total": 0, "statuses": {}},
        "simpletessera_audit": [],
        "simpletessera_trace": [],
        "hardening": {"sockets": {}, "log_permissions": {"ok": True, "checked_dirs": 1, "checked_files": 1, "issues": []}, "services": {}},
        "all_external_ips": [],
    }
    fake_core = {
        "access": {"available": False, "verdict": "CLEAN", "total": 0, "internal": 0, "external": 0,
                   "recent": 0, "recent_external": 0, "blocked_count": 0, "five_xx_count": 0,
                   "statuses": {}, "ext_statuses": {}, "top_ext_ips": [], "all_ext_ips": [],
                   "top_ext_2xx_3xx": [], "top_ext_blocked": [], "recent_five_xx": [],
                   "stream": "core", "server_name": "core", "internal_only": True, "reason": ""},
        "error": {"available": False, "total": 0, "categories": [], "recent_48h": [], "recent_48h_count": 0},
    }

    def fake_pdf_ok(html_content, pdf_path, timeout=60):
        Path(pdf_path).write_bytes(b"%PDF-1.4\n" + b"0" * 300)
        return True, ""

    with patch("home_notifications.features.security_report.collect_local_data", return_value=fake_data), \
         patch("home_notifications.features.security_report.collect_core_logs", return_value=fake_core), \
         patch("home_notifications.features.security_report.probe_live_endpoints", return_value=[]), \
         patch("home_notifications.features.security_report.render_pdf_from_html", side_effect=fake_pdf_ok):
        res = await feature.execute(force_email=False)

    assert res["success"] is True
    assert res["pdf_sent"] is True
    mock_bot.send_document.assert_called_once()
    mock_bot.send_message.assert_not_called()
    assert (feature.get_report_dir() / "latest.pdf").is_file()

    # If PDF render fails on an ALERT report, fall back to text-only Telegram alert
    mock_bot.send_document.reset_mock()
    mock_bot.send_message.reset_mock()
    fake_data_alert = dict(fake_data)
    fake_data_alert["hardening"] = {
        "sockets": {"2443": {"listeners": ["0.0.0.0:2443"], "loopback_only": False}},
        "log_permissions": {"ok": True, "checked_dirs": 1, "checked_files": 1, "issues": []},
        "services": {},
    }
    with patch("home_notifications.features.security_report.collect_local_data", return_value=fake_data_alert), \
         patch("home_notifications.features.security_report.collect_core_logs", return_value=fake_core), \
         patch("home_notifications.features.security_report.probe_live_endpoints", return_value=[]), \
         patch("home_notifications.features.security_report.render_pdf_from_html", return_value=(False, "no renderer")):
        res2 = await feature.execute(force_email=False)

    assert res2["pdf_sent"] is False
    assert "no renderer" in res2["pdf_error"]
    mock_bot.send_document.assert_not_called()
    mock_bot.send_message.assert_called_once()
