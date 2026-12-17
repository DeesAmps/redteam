"""Error-oracle mapping + identity enumeration techniques.

Validation errors are free documentation: "Missing field: X",
"Username must be 2-24 chars", 409-on-conflict, 500-on-type-confusion.
Systematically poke a write endpoint and record every distinct message,
then use conflict codes as an identity-enum oracle.
"""
import requests

from ..core import net
from ..core.db import Store

COMMON_FIELDS = ["name", "email", "username", "user", "value", "key", "password",
                 "message", "amount", "data", "payload", "id", "field"]


def map_validation_oracle(url: str, store: Store, method: str = "POST",
                          body: dict | None = None, timeout: float = 10.0) -> dict:
    """Poke an endpoint with malformed/partial bodies; collect distinct errors."""
    s = requests.Session()
    s.headers["User-Agent"] = net.UA
    s.verify = False
    messages: dict[str, str] = {}  # message -> trigger

    def send(payload, label, content_type="application/json", raw=None):
        try:
            if raw is not None:
                r = s.request(method, url, data=raw,
                              headers={"Content-Type": content_type}, timeout=timeout)
            else:
                r = s.request(method, url, json=payload, timeout=timeout)
            text = (r.text or "")[:200]
            messages.setdefault(f"{r.status_code}: {text}", label)
        except requests.RequestException as e:
            messages.setdefault(f"exc: {type(e).__name__}", label)

    base = body if body is not None else {}
    send(base, "baseline")
    send(None, "no-body", raw=b"")
    send({}, "empty-json", raw=b"{}")
    send({}, "malformed-json", raw=b'{"key":')
    send({}, "form-encoded", raw=b"a=1")
    for f in COMMON_FIELDS:
        send({f: "rt-oracle-probe"}, f"only-{f}")
    for f in COMMON_FIELDS:
        send({**base, f: None}, f"null-{f}")

    for msg, label in messages.items():
        store.add_finding(url, "oracle", "info",
                          f"Validation oracle: {msg[:120]}", f"trigger: {label}")
    return {"distinct_responses": len(messages), "responses": messages}


def identity_enum(url: str, store: Store, names: list[str], method: str = "POST",
                  field: str = "value", body: dict | None = None,
                  conflict_codes=(409,), timeout: float = 8.0) -> dict:
    """Taken-vs-free oracle: conflict status codes reveal existing identities."""
    s = requests.Session()
    s.headers["User-Agent"] = net.UA
    s.verify = False
    taken, free = [], []
    for n in names:
        payload = {**(body or {}), field: n}
        try:
            r = s.request(method, url, json=payload, timeout=timeout)
            if r.status_code in conflict_codes:
                taken.append(n)
            else:
                free.append(n)
        except requests.RequestException:
            continue
    if taken:
        store.add_finding(url, "oracle", "info",
                          f"{len(taken)} identities already taken (exist in system)",
                          ", ".join(taken[:40]))
    return {"taken": taken, "free_count": len(free)}


def live_patch_detector(url: str, store: Store, payload: dict, attempts: int = 6,
                        delay: float = 2.0, method: str = "POST",
                        timeout: float = 10.0) -> bool:
    """Re-run an identical request; changed responses = defender is deploying."""
    import time
    seen = []
    for _ in range(attempts):
        try:
            r = s_request(method, url, payload, timeout)
            seen.append((r.status_code, (r.text or "")[:80]))
        except requests.RequestException as e:
            seen.append((0, type(e).__name__))
        time.sleep(delay)
    changed = len(set(seen)) > 1
    if changed:
        store.add_finding(url, "oracle", "medium",
                          "Live patching detected (identical request, changing responses)",
                          "; ".join(f"{c}:{t[:40]}" for c, t in seen))
    return changed


def s_request(method, url, payload, timeout):
    s = requests.Session()
    s.headers["User-Agent"] = net.UA
    s.verify = False
    return s.request(method, url, json=payload, timeout=timeout)
