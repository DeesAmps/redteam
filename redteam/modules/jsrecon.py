"""Client-bundle mining for Next.js/SPA apps.

The JS a site ships to the browser often reveals more than any endpoint:
API routes, internal service URLs, cookie names, build IDs, embedded keys
and server-action IDs. Mine every script the index page references.
"""
import re

import requests

from ..core import net
from ..core.db import Store

CHUNK_RE = re.compile(r'(?:src|href)="(/[^"]+\.js[^"]*)"')
API_RE = re.compile(r'["\'](/api/[a-zA-Z0-9_/.-]{1,60})["\']')
INTERNAL_RE = re.compile(r'https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?[^"\'\s<>]*')
COOKIE_RE = re.compile(r'cookies?\.set\(\s*["\']([\w-]+)')
BUILDID_RE = re.compile(r'"buildId"\s*:\s*"([^"]+)"|"b"\s*:\s*"([A-Za-z0-9_-]{10,30})"')
SECRET_RE = re.compile(r'(sk-[A-Za-z0-9_-]{8,}|AIzaSy[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})')
ACTION_RE = re.compile(r'"([0-9a-f]{40})"')
FORMACTION_RE = re.compile(r'action="(https?://[^"]+)"')


def _get(s, url, timeout=10.0):
    try:
        r = s.get(url, timeout=timeout)
        return r.text if r.status_code == 200 else ""
    except requests.RequestException:
        return ""


def jsrecon(target: str, store: Store, base: str | None = None,
            max_chunks: int = 25, timeout: float = 10.0) -> dict:
    """Fetch the index page + all referenced JS; extract recon intel."""
    base = base or f"https://{target}"
    s = requests.Session()
    s.headers["User-Agent"] = net.UA
    s.verify = False

    html = _get(s, base + "/", timeout)
    if not html:
        return {"error": f"no response from {base}"}

    chunks = list(dict.fromkeys(CHUNK_RE.findall(html)))[:max_chunks]
    chunks += [p for p in ("/_next/static/chunks/" in html and re.findall(
        r'/_next/static/chunks/[a-zA-Z0-9_.-]+\.js', html) or [])][:max_chunks]
    chunks = list(dict.fromkeys(chunks))[:max_chunks]

    js = html
    for c in chunks:
        if c.startswith("/"):
            js += _get(s, base + c, timeout)

    out = {
        "chunks": chunks,
        "api_routes": sorted(set(API_RE.findall(js))),
        "internal_hosts": sorted(set(INTERNAL_RE.findall(js))),
        "cookie_names": sorted(set(COOKIE_RE.findall(js))),
        "build_ids": [m for m in BUILDID_RE.findall(html) for m in m if m][:3],
        "secrets": sorted(set(SECRET_RE.findall(js))),
        "action_ids": sorted(set(ACTION_RE.findall(js)))[:10],
        "form_actions": sorted(set(FORMACTION_RE.findall(html))),
    }

    def rec(sev, title, detail):
        store.add_finding(target, "jsrecon", sev, title, detail)

    if out["api_routes"]:
        rec("info", f"{len(out['api_routes'])} API routes mined from client bundles",
            ", ".join(out["api_routes"][:30]))
    if out["internal_hosts"]:
        rec("medium", "Internal service URLs disclosed in client bundle",
            "; ".join(out["internal_hosts"][:10]))
    if out["cookie_names"]:
        rec("info", "Cookie names leaked in client bundle", ", ".join(out["cookie_names"]))
    if out["build_ids"]:
        rec("info", "Build IDs", ", ".join(out["build_ids"]))
    if out["secrets"]:
        rec("high", "Secret-looking strings in client bundle", "; ".join(out["secrets"][:5]))
    if out["form_actions"]:
        rec("info", "Form action endpoints", "; ".join(out["form_actions"][:5]))
    return out
