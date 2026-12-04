#!/usr/bin/env python3
"""Universal CLI webhook sender for ban/IPS/WAF/firewall integrations with HomeNotifications.

Works with CrowdSec, SSHGuard, UFW, iptables/nftables, ModSecurity, or custom lockout scripts.
Uses Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request


def build_payload(args: argparse.Namespace, stdin_lines: Optional[List[str]] = None) -> Dict[str, Any]:
    """Build a structured ban/unban JSON payload from CLI arguments."""
    matches: List[str] = []
    if getattr(args, "match", None):
        for m in args.match:
            for ln in str(m).splitlines():
                s = ln.strip()
                if s:
                    matches.append(s[:500])
    if stdin_lines:
        for ln in stdin_lines:
            s = ln.strip()
            if s:
                matches.append(s[:500])

    app_name = str(args.app).strip()
    action = str(args.action).strip().lower()
    ip = str(args.ip or "").strip()

    payload: Dict[str, Any] = {
        "app": app_name,
        "category": app_name.lower(),
        "action": action,
        "host": str(args.host or socket.gethostname()).strip(),
        "immediate": True,
    }
    if ip:
        payload["ip"] = ip
    if args.jail:
        payload["jail"] = str(args.jail).strip()
    if args.service:
        payload["service"] = str(args.service).strip()
    if args.port:
        payload["port"] = str(args.port).strip()
    if args.protocol:
        payload["protocol"] = str(args.protocol).strip()
    if args.bantime is not None and args.bantime != "":
        try:
            payload["bantime"] = int(args.bantime)
        except ValueError:
            payload["bantime"] = str(args.bantime).strip()
    if args.failures is not None:
        payload["failures"] = int(args.failures)
    if args.vhost:
        payload["vhosts"] = [str(v).strip() for v in args.vhost if str(v).strip()]
    if args.reason:
        payload["reason"] = str(args.reason).strip()
    if args.log_file:
        payload["log_files"] = [str(lf).strip() for lf in args.log_file if str(lf).strip()]
    if matches:
        payload["matches"] = matches[-25:]

    payload["level"] = "INFO" if action in ("unban", "unblock") else "WARNING"
    return payload


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Send structured ban/unban alerts to HomeNotifications."
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8096/api/webhook/notify",
        help="HomeNotifications webhook URL (default: http://127.0.0.1:8096/api/webhook/notify)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("HOMENOTIFICATIONS_WEBHOOK_TOKEN", ""),
        help="Webhook token (or set HOMENOTIFICATIONS_WEBHOOK_TOKEN)",
    )
    parser.add_argument(
        "--app",
        required=True,
        help="Ban application name (e.g. fail2ban, crowdsec, sshguard, ufw, nftables, modsecurity)",
    )
    parser.add_argument(
        "--action",
        default="ban",
        choices=["ban", "unban", "block", "unblock", "lockout"],
        help="Ban action type (default: ban)",
    )
    parser.add_argument("--ip", default="", help="Attacker IP address")
    parser.add_argument("--jail", default="", help="Jail, scenario, or rule name")
    parser.add_argument("--service", default="", help="Targeted service name")
    parser.add_argument("--port", default="", help="Targeted port(s)")
    parser.add_argument("--protocol", default="", help="Protocol (e.g. tcp, udp)")
    parser.add_argument("--bantime", default="", help="Ban duration (seconds or string like 1h)")
    parser.add_argument("--failures", type=int, default=None, help="Number of failed/matched events")
    parser.add_argument("--host", default="", help="Hostname where the ban occurred")
    parser.add_argument("--vhost", action="append", default=[], help="Targeted VirtualHost/domain (repeatable)")
    parser.add_argument("--reason", default="", help="Reason or summary string")
    parser.add_argument("--log-file", action="append", default=[], help="Source log path (repeatable)")
    parser.add_argument("--match", action="append", default=[], help="Matched log line / evidence (repeatable)")
    parser.add_argument(
        "--matches-stdin",
        action="store_true",
        help="Read additional matched evidence lines from stdin",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP timeout in seconds (default: 5.0)")
    parser.add_argument("--dry-run", action="store_true", help="Print JSON payload instead of sending")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    stdin_lines: Optional[List[str]] = None
    if args.matches_stdin:
        stdin_lines = sys.stdin.read().splitlines()

    payload = build_payload(args, stdin_lines=stdin_lines)
    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    headers = {"Content-Type": "application/json"}
    if args.token:
        headers["X-Webhook-Token"] = args.token

    req = urllib.request.Request(
        args.url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                print(f"Webhook error HTTP {resp.status}: {body}", file=sys.stderr)
                return 1
            return 0
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        print(f"Webhook HTTP error {exc.code}: {err_body}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Webhook request failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
