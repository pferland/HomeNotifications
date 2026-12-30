"""Smart Home Webhook Notification Ingestor Feature.

Provides an authenticated HTTP endpoint (/api/webhook/notify) allowing external
smart home systems (Home Assistant, 3D printers, Frigate NVR, Zigbee sensors)
to trigger high-priority or batched Telegram alerts.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict

from home_notifications.features.ban_alerts import enrich_and_format_ban_webhook, is_ban_webhook
from home_notifications.features.base import BaseFeature

logger = logging.getLogger(__name__)


class WebhookFeature(BaseFeature):
    """Processes incoming third-party smart home webhooks and forwards them to Telegram."""

    def __init__(self, config, state, notifier):
        super().__init__("webhooks", config, state, notifier)

    def validate_token(self, provided_token: str) -> bool:
        """Check if incoming request authorization matches configured api_key."""
        if self.feature_config.get_bool("allow_unauthenticated", False):
            return True
        expected = str(self.feature_config.get("api_key", "homenotify-secret-key")).strip()
        if not expected:
            return True
        return provided_token.strip() == expected

    async def ingest_webhook(self, payload: Dict[str, Any], source_ip: str = "") -> Dict[str, Any]:
        """Process, validate, log, and dispatch an incoming webhook."""
        if not self.is_enabled:
            return {"success": False, "error": "Webhook feature is disabled in configuration"}

        force_immediate = bool(payload.get("immediate", payload.get("force_immediate", True)))

        if is_ban_webhook(payload):
            local_enrich = self.feature_config.get_bool("ban_local_log_enrichment", True)
            rdns_lookup = self.feature_config.get_bool("ban_rdns_lookup", True)
            sites_dir = str(
                self.feature_config.get("apache_sites_dir", "/etc/apache2/sites-enabled")
            ).strip() or "/etc/apache2/sites-enabled"
            apache_log_dir = str(
                self.feature_config.get("apache_log_dir", "/var/log/apache2")
            ).strip() or "/var/log/apache2"
            auth_log_path = str(
                self.feature_config.get("auth_log_path", "/var/log/auth.log")
            ).strip() or "/var/log/auth.log"
            ext_dns_enabled = self.feature_config.get_bool("external_dns_enabled", True)
            ext_dns_server = (
                str(self.feature_config.get("external_dns_server", "1.1.1.1")).strip() or "1.1.1.1"
            )
            ext_dns_timeout = self.feature_config.get_float("external_dns_timeout", 2.0)
            public_domains = self.feature_config.get("public_domains", "")
            internal_domains = self.feature_config.get("internal_domains", "")

            title, message, level, ban_details = await enrich_and_format_ban_webhook(
                payload,
                source_ip=source_ip,
                local_log_enrichment=local_enrich,
                rdns_lookup=rdns_lookup,
                sites_dir=sites_dir,
                apache_log_dir=apache_log_dir,
                auth_log_path=auth_log_path,
                external_dns_enabled=ext_dns_enabled,
                external_dns_server=ext_dns_server,
                external_dns_timeout=ext_dns_timeout,
                public_domains=public_domains,
                internal_domains=internal_domains,
            )
            category = str(
                payload.get("category") or ban_details.get("app") or "ban"
            ).strip().lower()
            ignore_404 = self.feature_config.get_bool("ignore_404_alerts", True)
            suppress_404 = bool(ignore_404 and ban_details.get("is_404_only"))
            entry: Dict[str, Any] = {
                "timestamp": time.time(),
                "source_ip": source_ip,
                "title": title,
                "message": message,
                "level": level,
                "category": category,
                "ban_details": ban_details,
            }
            if suppress_404:
                entry["suppressed"] = True
                entry["suppressed_reason"] = "404-only requests"
                self.state.add_webhook_log(entry)
                await self.state.save()
                logger.info(
                    "Suppressed Telegram alert for 404-only ban webhook (ip=%s, jail=%s)",
                    ban_details.get("ip"),
                    ban_details.get("jail"),
                )
                return {
                    "success": True,
                    "dispatched": False,
                    "suppressed": True,
                    "reason": "404-only requests",
                    "entry": entry,
                }
        else:
            title = str(payload.get("title") or payload.get("event") or "Smart Home Event").strip()
            message = str(payload.get("message") or payload.get("text") or payload.get("description") or "").strip()
            level = str(payload.get("level") or payload.get("severity") or "INFO").strip().upper()
            category = str(payload.get("category") or "smart_home").strip()

            if not message:
                message = f"Event triggered from source: {source_ip or 'webhook'}"

            entry = {
                "timestamp": time.time(),
                "source_ip": source_ip,
                "title": title,
                "message": message,
                "level": level,
                "category": category,
            }

        # Record event in state
        self.state.add_webhook_log(entry)
        await self.state.save()

        # Dispatch alert
        sent = await self.notifier.notify(
            category=self.name,
            title=title,
            message=message,
            level=level,
            force_immediate=force_immediate,
        )

        return {"success": True, "dispatched": sent, "entry": entry}

    async def execute(self) -> None:
        """Periodic housekeeping / pruning if needed."""
        pass
