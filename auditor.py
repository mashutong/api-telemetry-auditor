"""Concurrent API & Endpoint Telemetry Auditor with Fake-HTTP-200 Detection.

Catches the #1 silent bug in production scrapers and AI data pipelines:
endpoints returning HTTP 200 with a tiny 1 KB WAF stub or embedded CAPTCHA instead of real JSON/HTML.
"""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


WAF_HINTS = (
    ("cloudflare", "Cloudflare"),
    ("cf-chl", "Cloudflare-Challenge"),
    ("datadome", "DataDome"),
    ("perimeterx", "PerimeterX"),
    ("_px", "PerimeterX"),
    ("akamai", "Akamai"),
    ("captcha", "Captcha"),
    ("verify you are human", "BotCheck"),
)


@dataclass
class AuditResult:
    name: str
    url: str
    status: Optional[int]
    latency_ms: float
    payload_bytes: int
    verdict: str  # HEALTHY | FAKE_200_SUSPECT | BLOCKED | ERROR
    is_valid_json: bool
    waf_signals: List[str]
    error: Optional[str] = None


def audit_endpoint(
    name: str,
    url: str,
    expect_json: bool = False,
    min_bytes: int = 2048,
    timeout: float = 8.0,
) -> AuditResult:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; TelemetryAuditor/1.0)",
            "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
        },
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            raw = resp.read()
            ms = round((time.perf_counter() - t0) * 1000, 1)
            text = raw.decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return _classify(name, url, resp.status, ms, raw, text, hdrs, expect_json, min_bytes)
    except urllib.error.HTTPError as e:
        raw = e.read() if hasattr(e, "read") else b""
        ms = round((time.perf_counter() - t0) * 1000, 1)
        text = raw.decode("utf-8", errors="ignore")
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return _classify(name, url, e.code, ms, raw, text, hdrs, expect_json, min_bytes)
    except Exception as exc:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return AuditResult(
            name=name, url=url, status=None, latency_ms=ms, payload_bytes=0,
            verdict="ERROR", is_valid_json=False, waf_signals=[], error=str(exc),
        )


def _classify(
    name: str, url: str, status: int, ms: float, raw: bytes, text: str,
    hdrs: Dict[str, str], expect_json: bool, min_bytes: int,
) -> AuditResult:
    low = text[:8192].lower()
    signals = sorted({label for sig, label in WAF_HINTS if sig in low})
    if "x-datadome" in hdrs:
        signals = sorted(set(signals) | {"DataDome-Header"})

    is_json = False
    try:
        json.loads(text)
        is_json = True
    except Exception:
        pass

    if status in (401, 403, 429, 503):
        verdict = "BLOCKED"
    elif status == 200:
        if expect_json and not is_json:
            verdict = "FAKE_200_SUSPECT"
        elif len(raw) < min_bytes and not is_json:
            verdict = "FAKE_200_SUSPECT"
        elif any(s in ("Captcha", "BotCheck", "Cloudflare-Challenge", "DataDome-Header") for s in signals):
            verdict = "FAKE_200_SUSPECT"
        else:
            verdict = "HEALTHY"
    else:
        verdict = "ERROR"

    return AuditResult(
        name=name, url=url, status=status, latency_ms=ms, payload_bytes=len(raw),
        verdict=verdict, is_valid_json=is_json, waf_signals=signals,
    )


def audit_batch(targets: List[Dict], max_workers: int = 8) -> List[Dict]:
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [
            pool.submit(
                audit_endpoint,
                t["name"], t["url"], t.get("expect_json", False), t.get("min_bytes", 2048), t.get("timeout", 8.0)
            )
            for t in targets
        ]
        return [asdict(f.result()) for f in futs]
