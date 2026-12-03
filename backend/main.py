"""HookSight Full-Stack FastAPI Backend."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.database import (
    clear_scans,
    get_db_counts,
    get_quiz_stats,
    init_db,
    list_reports,
    list_scans,
    save_quiz_attempt,
    save_report,
    save_scan,
)
from backend.engine.heuristics import analyze_url_heuristics
from backend.engine.network_checks import run_live_network_checks
from backend.engine.threat_intel import run_threat_intel_checks

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

app = FastAPI(
    title="HookSight API",
    description="Full-Stack Phishing URL Detection & Security Awareness System",
    version="2.4.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    deep_scan: bool = Field(default=True, description="Run live DNS, TLS, RDAP, and threat-intel checks")


class BulkScanRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1, max_length=100)
    deep_scan: bool = Field(default=False)


class ReportRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    notes: str = Field(default="", max_length=500)


class QuizSubmitRequest(BaseModel):
    score: int = Field(..., ge=0)
    total: int = Field(..., ge=1)
    best_streak: int = Field(..., ge=0)


def _merge_live_signals(result: Dict[str, Any], live: Dict[str, Any]) -> Dict[str, Any]:
    """Fold live DNS/TLS/HTTP/RDAP/threat-intel findings into the overall score & rule list."""
    dns = live.get("network", {}).get("dns", {})
    tls = live.get("network", {}).get("tls")
    http = live.get("network", {}).get("http", {})
    intel = live.get("threat_intel", {})
    rdap = intel.get("rdap", {})
    gsb = intel.get("google_safe_browsing", {})
    vt = intel.get("virustotal", {})

    extra_rules = []

    def add_live_rule(rule_id: str, name: str, category: str, status: str, points: int, detail: str):
        extra_rules.append({
            "id": rule_id,
            "name": name,
            "category": category,
            "status": status,
            "points": points,
            "detail": detail,
        })
        if points > 0:
            result["categories"][category] = result["categories"].get(category, 0) + points

    if dns.get("has_private_ip"):
        add_live_rule("live_private_ip", "Resolves to Private/Internal IP", "Protocol & Network", "fail", 20,
                      "Domain resolves to a non-public IP range; live fetch blocked for SSRF safety.")
    elif not dns.get("resolved"):
        add_live_rule("live_dns", "DNS Unresolvable / Offline Host", "Protocol & Network", "warn", 6,
                      "Hostname did not resolve via DNS (may be taken down or unreachable).")

    if tls is not None and not tls.get("valid"):
        add_live_rule("live_tls", "Invalid or Untrusted TLS Certificate", "Protocol & Network", "fail", 22,
                      tls.get("error", "TLS certificate validation failed."))

    if http.get("cross_domain_redirect"):
        add_live_rule("live_redirect", "Cross-Domain Redirect Detected", "Obfuscation", "warn", 14,
                      f"Redirects away from {result['hostParts']['registrable']} to {http.get('final_url')}.")

    if http.get("external_form_action"):
        add_live_rule("live_ext_form", "External Credential Form Submission", "Social Engineering", "fail", 28,
                      "Live page submits a form to a different external domain — strong credential-harvesting indicator.")

    if rdap.get("available"):
        age_days = rdap.get("age_days", 999)
        if age_days < 30:
            add_live_rule("live_rdap_age", "Newly Registered Domain (< 30 Days)", "Domain & Identity", "fail", 24,
                          f"Domain registered on {rdap.get('created_at')} ({age_days} days old). Newly created domains are heavily abused for phishing.")
        elif age_days < 90:
            add_live_rule("live_rdap_age", "Young Domain (< 90 Days)", "Domain & Identity", "warn", 10,
                          f"Domain registered on {rdap.get('created_at')} ({age_days} days old).")

    if gsb.get("flagged"):
        add_live_rule("live_gsb", "Google Safe Browsing Match", "Domain & Identity", "fail", 50,
                      f"Flagged by Google Safe Browsing: {', '.join(gsb.get('threat_types', []))}.")

    if vt.get("flagged"):
        add_live_rule("live_vt", "VirusTotal Security Vendors Flagged", "Domain & Identity", "fail", 45,
                      f"VirusTotal reports {vt.get('malicious', 0)} malicious and {vt.get('suspicious', 0)} suspicious detections.")

    if extra_rules:
        result["rules"].extend(extra_rules)
        result["score"] = min(100, sum(r["points"] for r in result["rules"]))
        result["verdict"] = "HIGH" if result["score"] >= 50 else ("SUSPICIOUS" if result["score"] >= 20 else "SAFE")
        result["flaggedRules"] = sorted([r for r in result["rules"] if r["status"] != "pass"], key=lambda x: -x["points"])

    result["liveIntel"] = live
    return result


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "version": "2.4.0",
        "connectors": {
            "heuristics": True,
            "live_dns_tls_http": True,
            "rdap_domain_age": True,
            "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")),
            "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        },
        "database": get_db_counts(),
    }


@app.post("/api/scan")
async def scan_url(req: ScanRequest) -> Dict[str, Any]:
    try:
        result = analyze_url_heuristics(req.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if req.deep_scan:
        net_task = run_live_network_checks(
            result["normalized"],
            result["hostname"],
            result["hostParts"]["registrable"],
            result["protocol"],
            result["port"],
        )
        intel_task = run_threat_intel_checks(
            result["normalized"],
            result["hostParts"]["registrable"],
            result["hostParts"]["isIp"],
        )
        network, threat_intel = await asyncio.gather(net_task, intel_task)
        result = _merge_live_signals(result, {"network": network, "threat_intel": threat_intel})
    else:
        result["liveIntel"] = None

    scan_id = save_scan(result, deep_scan=req.deep_scan)
    result["id"] = scan_id
    return result


@app.post("/api/scan/bulk")
async def scan_bulk(req: BulkScanRequest) -> Dict[str, Any]:
    results = []
    for raw in req.urls:
        candidate = raw.strip()
        if not candidate:
            continue
        try:
            res = analyze_url_heuristics(candidate)
            if req.deep_scan:
                network, threat_intel = await asyncio.gather(
                    run_live_network_checks(
                        res["normalized"],
                        res["hostname"],
                        res["hostParts"]["registrable"],
                        res["protocol"],
                        res["port"],
                    ),
                    run_threat_intel_checks(
                        res["normalized"],
                        res["hostParts"]["registrable"],
                        res["hostParts"]["isIp"],
                    ),
                )
                res = _merge_live_signals(res, {"network": network, "threat_intel": threat_intel})
            else:
                res["liveIntel"] = None
            save_scan(res, deep_scan=req.deep_scan)
            results.append(res)
        except ValueError:
            continue

    summary = {
        "total": len(results),
        "high": sum(1 for r in results if r["verdict"] == "HIGH"),
        "suspicious": sum(1 for r in results if r["verdict"] == "SUSPICIOUS"),
        "safe": sum(1 for r in results if r["verdict"] == "SAFE"),
    }
    return {"summary": summary, "results": results}


@app.get("/api/history")
def api_history(limit: int = 25) -> Dict[str, Any]:
    return {"items": list_scans(limit=min(limit, 100))}


@app.delete("/api/history")
def api_clear_history() -> Dict[str, str]:
    clear_scans()
    return {"status": "cleared"}


@app.post("/api/report")
def api_report_url(req: ReportRequest) -> Dict[str, Any]:
    report_id = save_report(req.url, req.notes)
    return {"id": report_id, "status": "reported", "url": req.url}


@app.get("/api/reports")
def api_list_reports(limit: int = 50) -> Dict[str, Any]:
    return {"items": list_reports(limit=min(limit, 100))}


@app.post("/api/quiz/submit")
def api_quiz_submit(req: QuizSubmitRequest) -> Dict[str, Any]:
    attempt_id = save_quiz_attempt(req.score, req.total, req.best_streak)
    return {"id": attempt_id, "stats": get_quiz_stats()}


@app.get("/api/quiz/stats")
def api_quiz_stats() -> Dict[str, Any]:
    return get_quiz_stats()


if (FRONTEND_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR / "assets")), name="assets")


@app.get("/")
def serve_frontend():
    return FileResponse(str(FRONTEND_DIR / "index.html"))
