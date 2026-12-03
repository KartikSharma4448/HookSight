"""Live RDAP domain-age lookup and optional threat-intelligence feed connectors."""
from __future__ import annotations

import base64
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx

TIMEOUT_SEC = 4.5


async def lookup_rdap_domain_age(registrable_domain: str, is_ip: bool) -> Dict[str, Any]:
    """Keyless RDAP lookup to determine domain registration date and age in days."""
    if is_ip or not registrable_domain or "." not in registrable_domain:
        return {"available": False, "reason": "Not a standard domain"}
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=TIMEOUT_SEC) as client:
            resp = await client.get(f"https://rdap.org/domain/{registrable_domain}")
            if resp.status_code != 200:
                return {"available": False, "status_code": resp.status_code}
            data = resp.json()
            created_str: Optional[str] = None
            for ev in data.get("events", []):
                if ev.get("eventAction") in ("registration", "registered"):
                    created_str = ev.get("eventDate")
                    break
            if not created_str:
                return {"available": False, "reason": "Registration date not listed in RDAP"}
            created_dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
            age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
            return {
                "available": True,
                "created_at": created_dt.date().isoformat(),
                "age_days": age_days,
                "newly_registered": age_days < 30,
            }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


async def check_google_safe_browsing(url: str) -> Dict[str, Any]:
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"configured": False}
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "hooksight", "clientVersion": "2.4"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SEC) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return {"configured": True, "error": f"HTTP {resp.status_code}"}
            matches = resp.json().get("matches", [])
            return {
                "configured": True,
                "flagged": len(matches) > 0,
                "threat_types": [m.get("threatType") for m in matches],
            }
    except Exception as exc:
        return {"configured": True, "error": str(exc)}


async def check_virustotal(url: str) -> Dict[str, Any]:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"configured": False}
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SEC) as client:
            resp = await client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return {"configured": True, "found": False, "malicious": 0, "suspicious": 0}
            if resp.status_code != 200:
                return {"configured": True, "error": f"HTTP {resp.status_code}"}
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            return {"configured": True, "found": True, "flagged": (mal + susp) > 0, "malicious": mal, "suspicious": susp}
    except Exception as exc:
        return {"configured": True, "error": str(exc)}


async def run_threat_intel_checks(url: str, registrable_domain: str, is_ip: bool) -> Dict[str, Any]:
    rdap = await lookup_rdap_domain_age(registrable_domain, is_ip)
    gsb = await check_google_safe_browsing(url)
    vt = await check_virustotal(url)
    return {"rdap": rdap, "google_safe_browsing": gsb, "virustotal": vt}
