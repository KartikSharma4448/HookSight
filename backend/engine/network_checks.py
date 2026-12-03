"""SSRF-safe live DNS, TLS/SSL certificate, HTTP redirect, and HTML form inspection."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

TIMEOUT_SEC = 4.0
MAX_HTML_BYTES = 250_000


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
    except ValueError:
        return False


def check_dns(hostname: str) -> Dict[str, Any]:
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos})
        public_ips = [ip for ip in ips if _is_public_ip(ip)]
        return {
            "resolved": len(ips) > 0,
            "ips": ips[:6],
            "has_private_ip": len(public_ips) < len(ips),
            "safe_to_fetch": len(public_ips) > 0 and len(public_ips) == len(ips),
        }
    except Exception as exc:
        return {"resolved": False, "ips": [], "has_private_ip": False, "safe_to_fetch": False, "error": str(exc)}


def check_tls_certificate(hostname: str, port: int = 443) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=TIMEOUT_SEC) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer_tuples = cert.get("issuer", ())
                issuer_dict = {k: v for rdn in issuer_tuples for k, v in rdn}
                not_after_raw = cert.get("notAfter")
                days_remaining = None
                if not_after_raw:
                    exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                return {
                    "valid": True,
                    "issuer": issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown CA",
                    "expires": not_after_raw,
                    "days_remaining": days_remaining,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"valid": False, "error": f"Certificate verification failed: {exc.verify_message}"}
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


async def inspect_http_and_html(url: str, registrable_domain: str) -> Dict[str, Any]:
    headers = {"User-Agent": "HookSight-Scanner/2.4 (+security-audit)"}
    try:
        async with httpx.AsyncClient(follow_redirects=True, max_redirects=5, timeout=TIMEOUT_SEC, verify=True) as client:
            resp = await client.get(url, headers=headers)
            chain = [str(r.url) for r in resp.history] + [str(resp.url)]
            final_host = (urlparse(str(resp.url)).hostname or "").lower()
            cross_domain_redirect = bool(final_host and registrable_domain not in final_host)

            content_type = resp.headers.get("content-type", "")
            has_password_form = False
            external_form_action = False
            page_title = ""

            if "text/html" in content_type.lower():
                html = resp.text[:MAX_HTML_BYTES]
                title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
                if title_m:
                    page_title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120]
                has_password_form = bool(re.search(r'<input[^>]+type=["\']?password["\']?', html, re.I))
                for m in re.finditer(r'<form[^>]+action=["\']([^"\']+)["\']', html, re.I):
                    action = m.group(1).strip()
                    if action.startswith(("http://", "https://")):
                        action_host = (urlparse(action).hostname or "").lower()
                        if action_host and registrable_domain not in action_host:
                            external_form_action = True

            return {
                "reachable": True,
                "status_code": resp.status_code,
                "redirect_chain": chain,
                "redirect_count": len(resp.history),
                "final_url": str(resp.url),
                "cross_domain_redirect": cross_domain_redirect,
                "page_title": page_title,
                "has_password_form": has_password_form,
                "external_form_action": external_form_action,
            }
    except Exception as exc:
        return {"reachable": False, "error": str(exc), "redirect_chain": [], "redirect_count": 0}


async def run_live_network_checks(url: str, hostname: str, registrable_domain: str, protocol: str, port: str) -> Dict[str, Any]:
    dns_info = check_dns(hostname)
    tls_info: Optional[Dict[str, Any]] = None
    http_info: Dict[str, Any] = {"reachable": False, "skipped": True}

    if dns_info.get("safe_to_fetch"):
        if protocol == "https":
            tls_info = check_tls_certificate(hostname, int(port) if port else 443)
        http_info = await inspect_http_and_html(url, registrable_domain)
    elif dns_info.get("has_private_ip"):
        http_info = {"reachable": False, "skipped": True, "reason": "Blocked private/internal IP (SSRF protection)"}

    return {"dns": dns_info, "tls": tls_info, "http": http_info}
