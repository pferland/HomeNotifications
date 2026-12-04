"""Fail2Ban native Python action to send rich ban/unban telemetry to HomeNotifications.

Install as: /etc/fail2ban/action.d/homenotifications-webhook.py
Configure in /etc/fail2ban/jail.local under [DEFAULT]:
  action = %(action_)s
           homenotifications-webhook.py[port="%(port)s", protocol="%(protocol)s", api_key=..., webhook_url="http://127.0.0.1:8096/api/webhook/notify"]
"""

from __future__ import annotations

import json
import logging
import socket
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request

try:
    from fail2ban.server.actions import ActionBase
except ImportError:  # pragma: no cover - allows importing/testing outside Fail2Ban runtime
    class ActionBase(object):  # type: ignore[no-redef]
        def __init__(self, jail: Any, name: str) -> None:
            self._jail = jail
            self._name = name
            self._logSys = logging.getLogger(f"fail2ban.action.{name}")


def extract_matches_list(raw_matches: Any, max_lines: int = 25, max_chars: int = 500) -> List[str]:
    """Normalize Fail2Ban matches (string, list of strings, or nested fragments) into bounded lines."""
    lines: List[str] = []
    if not raw_matches:
        return lines

    if isinstance(raw_matches, str):
        for ln in raw_matches.splitlines():
            s = ln.strip()
            if s:
                lines.append(s[:max_chars])
    elif isinstance(raw_matches, (list, tuple)):
        for item in raw_matches:
            if isinstance(item, (list, tuple)):
                joined = "".join(str(part) for part in item).strip()
                if joined:
                    lines.append(joined[:max_chars])
            elif isinstance(item, str):
                for ln in item.splitlines():
                    s = ln.strip()
                    if s:
                        lines.append(s[:max_chars])
            elif item is not None:
                s = str(item).strip()
                if s:
                    lines.append(s[:max_chars])
    else:
        s = str(raw_matches).strip()
        if s:
            lines.append(s[:max_chars])

    return lines[-max_lines:]


def build_ban_payload(
    jail_name: str,
    action_type: str,
    aInfo: Dict[str, Any],
    bantime: Optional[Any] = None,
    port: str = "",
    protocol: str = "",
    log_files: Optional[List[str]] = None,
    host: str = "",
) -> Dict[str, Any]:
    """Build structured HomeNotifications webhook JSON payload from Fail2Ban aInfo."""
    ip = str(aInfo.get("ip") or "")
    host_name = host or socket.gethostname()

    payload: Dict[str, Any] = {
        "app": "fail2ban",
        "category": "fail2ban",
        "action": action_type,
        "jail": jail_name,
        "ip": ip,
        "host": host_name,
        "port": str(port or aInfo.get("port") or ""),
        "protocol": str(protocol or aInfo.get("protocol") or ""),
        "immediate": True,
    }

    if action_type == "ban":
        failures = aInfo.get("failures")
        ipfailures = aInfo.get("ipfailures")
        if failures is not None:
            try:
                payload["failures"] = int(failures)
            except (ValueError, TypeError):
                pass
        if ipfailures is not None:
            try:
                payload["total_failures"] = int(ipfailures)
            except (ValueError, TypeError):
                pass

        bancount = aInfo.get("bancount")
        if bancount is not None and bancount != "":
            try:
                bc_int = int(bancount)
                if bc_int > 0:
                    payload["bancount"] = bc_int
            except (ValueError, TypeError):
                pass

        eff_bantime = aInfo.get("bantime") if aInfo.get("bantime") is not None else bantime
        if eff_bantime is not None and eff_bantime != "":
            try:
                payload["bantime"] = int(eff_bantime)
            except (ValueError, TypeError):
                payload["bantime"] = str(eff_bantime)

        raw_matches = aInfo.get("matches") or aInfo.get("ipjailmatches") or aInfo.get("ipmatches")
        matches = extract_matches_list(raw_matches)
        if matches:
            payload["matches"] = matches

        captured_user = aInfo.get("F-USER") or aInfo.get("user")
        if captured_user:
            payload["captured_user"] = str(captured_user)

        if log_files:
            payload["log_files"] = list(log_files)[:30]

        payload["title"] = f"Fail2Ban Banned {ip}"
        payload["level"] = "WARNING"
    else:
        payload["title"] = f"Fail2Ban Unbanned {ip}"
        payload["level"] = "INFO"

    return payload


def post_webhook(
    webhook_url: str,
    api_key: str,
    payload: Dict[str, Any],
    timeout: float = 5.0,
) -> bytes:
    """POST JSON payload to HomeNotifications /api/webhook/notify."""
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-Webhook-Token"] = api_key
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


class HomeNotificationsWebhookAction(ActionBase):
    """Fail2Ban Python action sending detailed ban/unban context to HomeNotifications."""

    def __init__(
        self,
        jail: Any,
        name: str,
        webhook_url: str = "http://127.0.0.1:8096/api/webhook/notify",
        api_key: str = "",
        port: str = "",
        protocol: str = "tcp",
        timeout: Any = 5,
        **kwargs: Any,
    ) -> None:
        super(HomeNotificationsWebhookAction, self).__init__(jail, name)
        self.webhook_url = str(webhook_url).strip() or "http://127.0.0.1:8096/api/webhook/notify"
        self.api_key = str(api_key).strip()
        self.port = str(port).strip()
        self.protocol = str(protocol).strip()
        try:
            self.timeout = float(timeout)
        except (ValueError, TypeError):
            self.timeout = 5.0
        self.norestored = 1

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def _get_jail_name(self) -> str:
        if self._jail is not None and hasattr(self._jail, "name"):
            return str(self._jail.name)
        return str(getattr(self, "_name", "default"))

    def _get_bantime(self) -> Optional[int]:
        try:
            if self._jail is not None and hasattr(self._jail, "actions"):
                return int(self._jail.actions.getBanTime())
        except Exception:
            pass
        return None

    def _get_log_files(self) -> List[str]:
        try:
            if (
                self._jail is not None
                and hasattr(self._jail, "filter")
                and hasattr(self._jail.filter, "getLogPaths")
            ):
                return [str(p) for p in self._jail.filter.getLogPaths()]
        except Exception:
            pass
        return []

    def _dispatch(self, action_type: str, aInfo: Dict[str, Any]) -> None:
        if aInfo.get("restored"):
            return
        payload = build_ban_payload(
            jail_name=self._get_jail_name(),
            action_type=action_type,
            aInfo=aInfo,
            bantime=self._get_bantime(),
            port=self.port,
            protocol=self.protocol,
            log_files=self._get_log_files() if action_type == "ban" else None,
        )
        try:
            post_webhook(self.webhook_url, self.api_key, payload, timeout=self.timeout)
        except Exception as exc:
            self._logSys.error(
                "HomeNotifications webhook failed for %s (%s): %s",
                action_type,
                aInfo.get("ip"),
                exc,
            )

    def ban(self, aInfo: Dict[str, Any]) -> None:
        self._dispatch("ban", aInfo)

    def unban(self, aInfo: Dict[str, Any]) -> None:
        self._dispatch("unban", aInfo)


Action = HomeNotificationsWebhookAction
