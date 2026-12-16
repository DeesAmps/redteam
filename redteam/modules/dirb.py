"""Directory / endpoint busting with status+size filtering."""
import time
import concurrent.futures as cf

import requests

from ..core import net
from ..core.db import Store

# status codes worth reporting; sizes within +-10% of the 404 baseline are
# treated as soft-404 noise and dropped.
KEEP_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 500}


def _probe(s: requests.Session, base: str, path: str, timeout: float):
    url = base.rstrip("/") + "/" + path.lstrip("/")
    try:
        r = s.get(url, timeout=timeout, allow_redirects=False, stream=True)
        length = int(r.headers.get("Content-Length", -1))
        if length < 0:  # chunked / unknown: read a bit
            try:
                body = r.raw.read(512, decode_content=True)
                length = len(body)
            except Exception:
                length = 0
        r.close()
        return {"path": path, "status": r.status_code, "length": length,
                "location": r.headers.get("Location", "")}
    except requests.RequestException:
        return None


def dirb(host: str, store: Store, base: str | None = None,
         wordlist: list[str] | None = None, threads: int = 10,
         timeout: float = 6.0, delay: float = 0.0, port: int = 443,
         scheme: str = "https") -> list[dict]:
    """Bust paths against `base` (default https://host). Records findings."""
    import re
    base = base or net_http_base(host, port, scheme)
    wordlist = wordlist or _load_default_wordlist()
    s = requests.Session()
    s.headers["User-Agent"] = net.UA
    s.verify = False

    # baseline: response for a random nonexistent path (soft-404 detection)
    baseline = _probe(s, base, f"/rt-baseline-{abs(hash(base)) % 99999}", timeout)
    base_len = baseline["length"] if baseline else -1

    hits: list[dict] = []
    batches = [wordlist[i:i + threads] for i in range(0, len(wordlist), threads)]
    for n, batch in enumerate(batches):
        with cf.ThreadPoolExecutor(max_workers=threads) as ex:
            futs = [ex.submit(_probe, s, base, p, timeout) for p in batch]
            for f in cf.as_completed(futs):
                res = f.result()
                if not res or res["status"] not in KEEP_STATUSES:
                    continue
                # soft-404 filter: same size as baseline -> noise
                if base_len > 0 and abs(res["length"] - base_len) <= max(64, base_len * 0.1):
                    continue
                hits.append(res)
        if delay > 0 and n < len(batches) - 1:
            time.sleep(delay)

    for h in sorted(hits, key=lambda h: h["status"]):
        sev = "medium" if h["status"] in (200, 401, 500) else "info"
        store.add_finding(host, "recon.dirb", sev,
                          f"{h['status']} {h['path']} (len={h['length']})",
                          f"redirect: {h['location']}" if h["location"] else "")
    return hits


def net_http_base(host: str, port: int, scheme: str) -> str:
    return f"{scheme}://{host}" if port in (80, 443) else f"{scheme}://{host}:{port}"


def _load_default_wordlist() -> list[str]:
    from importlib import resources
    return [l.strip() for l in
            resources.files("redteam.wordlists").joinpath("dirs.txt")
            .read_text().splitlines() if l.strip() and not l.startswith("#")]
